"""WebVPN URL encoding + authenticated session for Fudan University.

Fudan's WebVPN (webvpn.fudan.edu.cn) rewrites every upstream URL into a
proxy URL whose host segment is the AES-128-CFB ciphertext of the real
hostname, hex-encoded and prefixed with the IV.

    https://fdjwgl.fudan.edu.cn/student/for-std/grade/sheet/
        ->
    https://webvpn.fudan.edu.cn/https/<iv><ciphertext>/student/for-std/grade/sheet/

The URL-encoding helpers come first; ``WebVPNSession`` below them owns
the full IDP (id.fudan.edu.cn) login that establishes the VPN session,
plus the per-host SSO handshake fdjwgl needs.
"""

import html as html_mod
import re
import base64
import time
from binascii import hexlify, unhexlify
from urllib.parse import urlparse, quote, urljoin

import requests
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5

from src import config


def _extract_lck(resp: requests.Response) -> str | None:
    """Pull the ``lck`` token out of an IDP redirect response.

    The IDP drops lck into the *fragment* of its SPA landing URL
    (``/ac/#/index?lck=…``), so we scan the redirect history's Location
    headers, every visited URL, and finally the page body.
    """
    candidates: list[str] = []
    for hop in (resp.history or []):
        candidates.append(hop.url)
        location = hop.headers.get("Location", "")
        if location:
            candidates.append(location)
            candidates.append(urljoin(hop.url, location))
    candidates.append(resp.url)
    candidates.append(resp.text or "")
    for src in candidates:
        match = re.search(r"lck=([^&#\"'\s]+)", src)
        if match:
            return match.group(1)
    return None


def encrypt_host(hostname: str) -> str:
    """Encrypt a hostname with AES-128-CFB; return hex ciphertext.

    The IV is fixed (config.WEBVPN_AES_IV) and prepended to the proxy URL
    in the clear, so we only return the ciphertext half here.
    """
    cipher = AES.new(
        config.WEBVPN_AES_KEY, AES.MODE_CFB, config.WEBVPN_AES_IV, segment_size=128
    )
    return hexlify(cipher.encrypt(hostname.encode("utf-8"))).decode("ascii")


def decrypt_host(ciphertext_hex: str) -> str:
    """Inverse of :func:`encrypt_host`."""
    cipher = AES.new(
        config.WEBVPN_AES_KEY, AES.MODE_CFB, config.WEBVPN_AES_IV, segment_size=128
    )
    return cipher.decrypt(unhexlify(ciphertext_hex)).decode("utf-8")


def get_vpn_url(url: str) -> str:
    """Convert a real URL into its WebVPN proxy URL.

    Example::

        https://fdjwgl.fudan.edu.cn/student/for-std/grade/sheet/info/123
        ->
        https://webvpn.fudan.edu.cn/https/<iv><host>/student/for-std/grade/sheet/info/123

    Non-standard ports are encoded as ``<scheme>-<port>``.
    """
    parsed = urlparse(url)
    protocol = parsed.scheme
    hostname = parsed.hostname
    port = parsed.port

    # Re-attach path + query + fragment onto the proxy URL's tail.
    path = parsed.path
    if parsed.query:
        path += "?" + parsed.query
    if parsed.fragment:
        path += "#" + parsed.fragment
    path = path.lstrip("/")

    iv_hex = hexlify(config.WEBVPN_AES_IV).decode("ascii")
    encrypted = encrypt_host(hostname)

    # Encode non-default ports so the proxy can dial them.
    port_suffix = ""
    if port and not (
        (protocol == "http" and port == 80)
        or (protocol == "https" and port == 443)
    ):
        port_suffix = f"-{port}"

    vpn_url = f"{config.WEBVPN_BASE}/{protocol}{port_suffix}/{iv_hex}{encrypted}"
    if path:
        vpn_url += f"/{path}"
    return vpn_url


def get_ordinary_url(vpn_url: str) -> str:
    """Convert a WebVPN proxy URL back to the real URL it points at."""
    parsed = urlparse(vpn_url)
    parts = parsed.path.strip("/").split("/", 2)
    if len(parts) < 2:
        raise ValueError(f"Invalid WebVPN URL: {vpn_url}")

    protocol_part, encoded_host = parts[0], parts[1]
    rest = parts[2] if len(parts) > 2 else ""

    # protocol_part looks like "https" or "https-8080"
    if "-" in protocol_part:
        protocol, port_str = protocol_part.rsplit("-", 1)
        port = f":{port_str}"
    else:
        protocol, port = protocol_part, ""

    # Strip the 32-char IV hex prefix, then decrypt the host.
    hostname = decrypt_host(encoded_host[32:])

    original = f"{protocol}://{hostname}{port}"
    if rest:
        original += f"/{rest}"
    if parsed.query:
        original += f"?{parsed.query}"
    return original


class WebVPNSessionCold(RuntimeError):
    """The gateway has not picked up the authenticated session yet."""


class WebVPNBrowserSignIn(RuntimeError):
    """The application needs the standard browser sign-in flow."""


class WebVPNAppAuthError(RuntimeError):
    def __init__(self, result: dict):
        self.result = result
        code = str(result.get("code", ""))
        detail = f"（结果码 {code}）" if re.fullmatch(r"-?\d{1,5}", code) else ""
        super().__init__(f"应用的 UIS 登录未完成{detail}。")


class WebVPNSession:
    """An authenticated WebVPN session.

    ``login()`` runs the 7-step IDP flow that proves who we are to the VPN
    gateway itself.  Once that succeeds, the session cookie lets us reach
    *any* fudan.edu.cn host through ``get_vpn_url`` — but each protected
    host (e.g. fdjwgl) still needs its own SSO handshake, handled by
    :meth:`authenticate_grade`.
    """

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": config.USER_AGENT})
        self.logged_in = False

    # ── public API ───────────────────────────────────────────────────────

    def login(self, student_id: str = None, password: str = None) -> bool:
        """Run the full 7-step IDP authentication for the WebVPN gateway.

        Returns True on success; raises on any step that fails.
        """
        student_id = student_id or config.STUDENT_ID
        password = password or config.PASSWORD
        if not student_id or not password:
            raise ValueError(
                "Student ID and password are required. "
                "Set StuId and UISPsw environment variables."
            )

        print("[1/7] Getting authentication context...")
        lck, entity_id = self._get_auth_context()

        print("[2/7] Querying authentication methods...")
        auth_chain_code, request_type = self._query_auth_methods(lck, entity_id)

        print("[3/7] Getting RSA public key...")
        pub_key_pem = self._get_public_key()

        print("[4/7] Encrypting password...")
        encrypted_password = self._encrypt_password(password, pub_key_pem)

        print("[5/7] Executing authentication...")
        login_token = self._auth_execute(
            student_id, encrypted_password, lck, entity_id,
            auth_chain_code, request_type,
        )

        print("[6/7] Getting CAS ticket...")
        ticket_url = self._get_cas_ticket(login_token)

        print("[7/7] Establishing WebVPN session...")
        self._establish_session(ticket_url)

        self.logged_in = True
        print("[*] WebVPN login successful!")
        return True

    def get(self, url: str, **kwargs) -> requests.Response:
        """GET a *real* URL through WebVPN (auto-converted)."""
        kwargs.setdefault("timeout", 30)
        return self.session.get(get_vpn_url(url), **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response:
        """POST a *real* URL through WebVPN (auto-converted)."""
        kwargs.setdefault("timeout", 30)
        return self.session.post(get_vpn_url(url), **kwargs)

    def get_raw(self, url: str, **kwargs) -> requests.Response:
        """GET without URL conversion (for already-converted VPN URLs)."""
        kwargs.setdefault("timeout", 30)
        return self.session.get(url, **kwargs)

    def post_raw(self, url: str, **kwargs) -> requests.Response:
        """POST without URL conversion."""
        kwargs.setdefault("timeout", 30)
        return self.session.post(url, **kwargs)

    def ensure_portal_ready(self) -> None:
        """Wait for the authenticated portal to answer on the active route."""
        for attempt in range(3):
            response = self.session.get(
                config.WEBVPN_BASE + "/", allow_redirects=False, timeout=15,
            )
            if response.status_code == 200 and "/login" not in response.headers.get("Location", ""):
                return
            if attempt < 2:
                time.sleep(2)
        raise WebVPNSessionCold("WebVPN session cold — re-login needed")

    def authenticate_grade(self, student_id: str = None, password: str = None) -> bool:
        """Keep the original undergraduate entry point."""
        return self.authenticate_application(
            config.GRADE_HOME_URL, config.GRADE_BASE, student_id, password, verify_policy=False,
        )

    def authenticate_application(
        self, entry: str, entity_id: str, student_id: str = None, password: str = None, *, verify_policy: bool = True,
    ) -> bool:
        """Complete an application's ordinary CAS sign-in in the WebVPN session."""
        student_id = student_id or config.STUDENT_ID
        password = password or config.PASSWORD
        if not student_id or not password:
            raise ValueError(
                "Student ID and password are required. "
                "Set StuId and UISPsw environment variables."
            )

        idp_vpn_base = get_vpn_url(config.IDP_BASE)
        app_vpn_base = get_vpn_url(entity_id)

        # Pre-flight: the WebVPN gateway is load-balanced (the ``route``
        # cookie) and a newly authenticated session may land on a backend
        # that does not yet hold it, 302-ing us to ``/login``.  Probe the
        # portal root: a warm session returns 200; a cold one 302s.  Try a
        # couple of times with a small delay — a single hit to the wrong
        # backend is a transient routing miss and not worth a full re-login.
        # If still cold after those tries, signal ``login_with_retry`` to
        # re-authenticate.
        self.ensure_portal_ready()

        print("[应用 SSO] 请求学校登录入口。", flush=True)
        resp = self.get(entry, allow_redirects=True, timeout=45)
        lck = _extract_lck(resp)
        if not lck:
            if resp.ok and resp.url.startswith(app_vpn_base + "/"):
                return True
            raise WebVPNBrowserSignIn("应用未返回可用的 UIS 登录入口。")
        if resp.url.startswith(idp_vpn_base + "/"):
            idp_base, origin = idp_vpn_base, config.WEBVPN_BASE
        elif resp.url.startswith(config.IDP_BASE + "/"):
            idp_base = origin = config.IDP_BASE
        else:
            raise WebVPNBrowserSignIn("应用未到达官方 UIS 登录页。")
        headers = {"Referer": f"{idp_base}/ac/", "Origin": origin}

        resp = self.session.post(
            f"{idp_base}/idp/authn/queryAuthMethods",
            json={"lck": lck, "entityId": entity_id},
            headers=headers, timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        request_type = data.get("requestType", "chain_type")
        auth_chain_code = ""
        for method in (data.get("data") or []):
            if method.get("moduleCode") == "userAndPwd":
                auth_chain_code = method.get("authChainCode", "")
                break
        if not auth_chain_code:
            raise RuntimeError("UIS 未为此应用提供学号密码登录。")
        if verify_policy:
            self._verify_application_policy(idp_base, headers, student_id, auth_chain_code)

        resp = self.session.get(
            f"{idp_base}/idp/authn/getJsPublicKey", headers=headers, timeout=30,
        )
        resp.raise_for_status()
        pub_key_b64 = resp.json().get("data", "")
        if not pub_key_b64:
            raise RuntimeError("无法读取应用 UIS 的登录公钥。")
        encrypted_password = self._encrypt_password(password, pub_key_b64)

        print("[应用 SSO] 按学校流程验证账号。", flush=True)
        payload = {
            "authModuleCode": "userAndPwd",
            "authChainCode": auth_chain_code,
            "entityId": entity_id,
            "requestType": request_type,
            "lck": lck,
            "authPara": {
                "loginName": student_id,
                "password": encrypted_password,
                "verifyCode": "",
            },
        }
        resp = self.session.post(
            f"{idp_base}/idp/authn/authExecute", json=payload, headers=headers, timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        if str(data.get("code")) != "200":
            raise WebVPNAppAuthError(data)
        if data.get("second"):
            raise RuntimeError("应用 UIS 要求第二步认证。请在学校登录页完成。")
        login_token = data.get("loginToken", "")
        if not login_token:
            raise RuntimeError("应用 UIS 未返回登录结果。")

        resp = self.session.post(
            f"{idp_base}/idp/authCenter/authnEngine", data={"loginToken": login_token},
            headers=headers, timeout=30,
        )
        resp.raise_for_status()
        html = resp.text
        match = re.search(r'locationValue\s*=\s*"([^"]*ticket=[^"]*)"', html)
        if not match:
            match = re.search(r'(https?://[^\s"\'<>]*ticket=[^\s"\'<>]*)', html)
        if not match:
            raise RuntimeError("UIS 未返回应用的 CAS 回跳地址。")
        ticket_url = html_mod.unescape(match.group(1))
        if ticket_url.startswith(entity_id + "/"):
            ticket_url = get_vpn_url(ticket_url)
        if not ticket_url.startswith(app_vpn_base + "/"):
            raise RuntimeError("UIS 返回的 CAS 回跳地址与此应用不符。")
        reply = self.get_raw(ticket_url, allow_redirects=True, timeout=45)
        reply.raise_for_status()
        if verify_policy and not reply.url.startswith(app_vpn_base + "/"):
            raise WebVPNBrowserSignIn("UIS 回跳未到达研究生应用。")
        print("[应用 SSO] 应用已接受学校登录票据。", flush=True)
        return True

    def _verify_application_policy(self, idp_base: str, headers: dict, student_id: str, chain_code: str) -> None:
        reply = self.session.post(
            f"{idp_base}/idp/authn/verifyCodeIsNeed",
            json={"lang": "zh", "loginName": student_id, "chainCode": chain_code, "authModuleCode": "userAndPwd"},
            headers=headers, timeout=20,
        )
        if not reply.ok:
            raise WebVPNBrowserSignIn("UIS 未返回账号验证要求。")
        try:
            policy = reply.json()
        except ValueError:
            raise WebVPNBrowserSignIn("UIS 未返回可读取的账号验证要求。") from None
        if isinstance(policy, dict) and isinstance(policy.get("data"), dict):
            policy = policy["data"]
        required = policy.get("result") if isinstance(policy, dict) else None
        if required is True:
            raise RuntimeError("应用 UIS 要求交互验证码。请在学校登录页完成。")
        if required is not False:
            raise WebVPNBrowserSignIn("UIS 未明确返回图形验证要求。")

    # ── IDP login steps (direct to id.fudan.edu.cn, no VPN) ──────────────

    def _get_auth_context(self) -> tuple[str, str]:
        """Step 1: hit the authenticate endpoint, extract ``lck`` from the
        redirect chain.  ``entityId`` for the WebVPN gateway is the gateway
        itself."""
        service_url = f"{config.WEBVPN_BASE}/login?cas_login=true"
        url = (
            f"{config.IDP_BASE}/idp/authCenter/authenticate"
            f"?service={quote(service_url, safe='')}"
        )
        resp = self.session.get(url, allow_redirects=False, timeout=60)

        # Follow redirects manually until ``lck=`` appears in the Location.
        location = resp.headers.get("Location", "")
        while resp.status_code in (301, 302) and "lck=" not in location:
            resp = self.session.get(location, allow_redirects=False, timeout=60)
            location = resp.headers.get("Location", "")
        if resp.status_code in (301, 302):
            location = resp.headers.get("Location", "")

        match = re.search(r"[?&]lck=([^&]+)", location)
        if not match:
            raise RuntimeError(
                f"Failed to extract lck from redirect (status={resp.status_code})"
            )
        print("    lck: OK")
        return match.group(1), config.WEBVPN_BASE

    def _query_auth_methods(self, lck: str, entity_id: str) -> tuple[str, str]:
        """Step 2: ask IDP which auth methods exist; grab the password one."""
        url = f"{config.IDP_BASE}/idp/authn/queryAuthMethods"
        resp = self.session.post(
            url,
            json={"lck": lck, "entityId": entity_id},
            headers={
                "Content-Type": "application/json",
                "Referer": f"{config.IDP_BASE}/ac/",
                "Origin": config.IDP_BASE,
            },
            timeout=60,
        )
        data = resp.json()

        # ``data["data"]`` is a list of auth methods; pick userAndPwd.
        request_type = data.get("requestType", "chain_type")
        auth_chain_code = ""
        for method in data.get("data", []):
            if method.get("moduleCode") == "userAndPwd":
                auth_chain_code = method.get("authChainCode", "")
                break
        if not auth_chain_code:
            raise RuntimeError("Failed to get authChainCode")
        print("    authChainCode: OK")
        return auth_chain_code, request_type

    def _get_public_key(self) -> str:
        """Step 3: fetch the RSA public key used to encrypt the password."""
        url = f"{config.IDP_BASE}/idp/authn/getJsPublicKey"
        resp = self.session.get(
            url,
            headers={"Referer": f"{config.IDP_BASE}/ac/"},
            timeout=60,
        )
        pub_key_b64 = resp.json().get("data", "")
        if not pub_key_b64:
            raise RuntimeError("Failed to get public key")
        print("    Got RSA public key")
        return pub_key_b64

    def _encrypt_password(self, password: str, pub_key_b64: str) -> str:
        """Step 4: RSA-encrypt the password (PKCS1_v1_5) and base64 it."""
        pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + pub_key_b64
            + "\n-----END PUBLIC KEY-----"
        )
        rsa_key = RSA.import_key(pem)
        cipher = PKCS1_v1_5.new(rsa_key)
        encrypted = cipher.encrypt(password.encode("utf-8"))
        return base64.b64encode(encrypted).decode("ascii")

    def _auth_execute(
        self, student_id: str, encrypted_password: str,
        lck: str, entity_id: str,
        auth_chain_code: str, request_type: str,
    ) -> str:
        """Step 5: submit credentials, receive a loginToken."""
        url = f"{config.IDP_BASE}/idp/authn/authExecute"
        payload = {
            "authModuleCode": "userAndPwd",
            "authChainCode": auth_chain_code,
            "entityId": entity_id,
            "requestType": request_type,
            "lck": lck,
            "authPara": {
                "loginName": student_id,
                "password": encrypted_password,
                "verifyCode": "",
            },
        }
        resp = self.session.post(
            url, json=payload,
            headers={
                "Content-Type": "application/json",
                "Referer": f"{config.IDP_BASE}/ac/",
                "Origin": config.IDP_BASE,
            },
            timeout=60,
        )
        data = resp.json()
        if str(data.get("code")) != "200":
            raise RuntimeError(f"Authentication failed (code={data.get('code')})")
        if data.get("second"):
            raise RuntimeError("WebVPN UIS requires interactive verification")
        login_token = data.get("loginToken", "")
        if not login_token:
            raise RuntimeError("No loginToken in response")
        print("    loginToken: OK")
        return login_token

    def _get_cas_ticket(self, login_token: str) -> str:
        """Step 6: exchange the loginToken for a CAS ticket URL.

        The response is an HTML page with a JS redirect carrying the ticket.
        """
        url = f"{config.IDP_BASE}/idp/authCenter/authnEngine"
        resp = self.session.post(
            url, data={"loginToken": login_token},
            headers={
                "Referer": f"{config.IDP_BASE}/ac/",
                "Origin": config.IDP_BASE,
            },
            timeout=60,
        )
        html = resp.text
        match = re.search(r'locationValue\s*=\s*"([^"]*ticket=[^"]*)"', html)
        if not match:
            match = re.search(r'(https?://[^\s"\'<>]*ticket=[^\s"\'<>]*)', html)
        if not match:
            raise RuntimeError(
                f"Failed to extract ticket URL (response length: {len(html)})"
            )
        ticket_url = html_mod.unescape(match.group(1))
        print("    Ticket extracted.")
        return ticket_url

    def _establish_session(self, ticket_url: str):
        """Step 7: follow the ticket URL to plant the WebVPN session cookie.

        CAS tickets are single-use, so this GET must complete in one shot.
        The WebVPN gateway only marks the session active *after* it finishes
        validating the ticket server-side — a client-side timeout mid-body
        leaves the cookie planted but the session unvalidated, so the next
        request bounces back to ``/login``.  We therefore require a
        *completed* 200 response (generous timeout) rather than trusting
        the cookie alone.

        We deliberately do not probe the portal root afterwards: the VPN
        gateway is load-balanced (``route`` cookie), so a portal probe can
        land on a backend that does not hold our session and 302 to
        ``/login`` even when the session is fine.  The real liveness check
        is whether a protected resource answers — that happens in
        :meth:`authenticate_grade`.
        """
        resp = self.session.get(ticket_url, allow_redirects=True, timeout=90)
        if resp.status_code != 200:
            raise RuntimeError(
                f"Failed to establish WebVPN session (status={resp.status_code})"
            )
        print("    Session established.")
