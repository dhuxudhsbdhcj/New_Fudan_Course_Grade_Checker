"""Read the authenticated graduate transcript through Fudan's browser UI."""

from urllib.parse import urlsplit
import re

from playwright.sync_api import TimeoutError as BrowserTimeout, sync_playwright

from src import config


HOST = "yzsfwapp.fudan.edu.cn"
APP_PATH = "/gsapp/sys/wdcjapp/"
ENTRY = f"https://{HOST}{APP_PATH}*default/index.do"
ROUTE = "#/xscjcx"
IDP_HOST = "id.fudan.edu.cn"
LOGIN_BUTTON = re.compile(r"^(立即登录|登\s*录|Sign in|Log in|Login)$", re.I)
GRADE_HEADERS = ("课程代码", "课程名称", "绩点", "成绩", "学分", "学习起止时间", "考试性质")


class UISSessionError(RuntimeError):
    """The identity provider rejected the current login session."""

# Read rendered results after the app finishes loading. The portal itself
# handles session state and sends the grade request using its normal client.
READ_TRANSCRIPT = """(headers) => {
    const clean = (text) => text.replace(/\\s+/g, ' ').trim();
    const visible = (element) => element.getClientRects().length &&
        getComputedStyle(element).visibility === 'visible' && element.getBoundingClientRect().width > 0;
    const readRows = (table) => [...table.querySelectorAll('tr, [role=row]')]
        .filter(visible)
        .map((row) => [...row.querySelectorAll(':scope > th, :scope > td, :scope > [role=cell], :scope > [role=columnheader], :scope > [role=gridcell]')]
            .filter(visible)
            .map((cell) => clean(cell.innerText || '')));
    const readGrades = (header, rows, region) => {
        const columns = headers.map((label) => header.indexOf(label));
        if (columns.includes(-1)) return null;
        const entries = rows.filter((row) => row.length === header.length && row[columns[0]] && row[columns[1]])
            .map((row) => columns.map((column) => row[column]));
        const empty = /暂无(?:成绩|数据)|没有(?:成绩|数据)|无符合条件的(?:成绩|数据)/.test(region.innerText);
        return entries.length || empty ? entries : null;
    };
    let grades = null;
    let gpa = null;
    for (const table of document.querySelectorAll('table, [role=table], [role=grid]')) {
        if (!visible(table)) continue;
        const rows = readRows(table);
        const gpaHeader = rows.find((row) => row.includes('所有有效课程平均绩点'));
        const gpaIndex = gpaHeader?.indexOf('所有有效课程平均绩点') ?? -1;
        if (gpaIndex >= 0) {
            gpa = rows.find((row) => row[0] === '总绩点')?.[gpaIndex] || null;
        }
        const headerRow = rows.findIndex((row) => headers.every((header) => row.includes(header)));
        if (headerRow >= 0) {
            grades = readGrades(rows[headerRow], rows.slice(headerRow + 1), table) ?? grades;
        } else if (table.matches('.jqx-grid[role=grid]')) {
            // jqxGrid renders a separate header and may include hidden copies of columns.
            const header = [...table.querySelectorAll('.jqx-grid-header [role=columnheader]')]
                .filter(visible).map((cell) => clean(cell.innerText || ''));
            grades = readGrades(header, rows, table) ?? grades;
        }
    }
    return grades === null ? false : {grades, gpa};
}"""


def _host_is(url: str, host: str) -> bool:
    target = urlsplit(url)
    return target.scheme == "https" and target.hostname == host


def _is_grade_app(url: str) -> bool:
    return _host_is(url, HOST) and urlsplit(url).path.startswith(APP_PATH)


def _read_auth_result(auth_response) -> dict:
    if auth_response is None:
        return {}
    try:
        body = auth_response.json()
    except (ValueError, BrowserError):
        return {}
    return body if isinstance(body, dict) else {}


def _describe_login_failure(page, auth_status: dict[str, int], auth_result: dict | None = None) -> str:
    auth_result = auth_result or {}
    if auth_result.get("second"):
        return "UIS 返回了第二步认证要求。请在学校登录页完成这一认证步骤。"

    if not _host_is(page.url, IDP_HOST):
        return "UIS 提交后未到达研究生成绩页。"
    prompts = (
        (
            r"密码.{0,6}(?:错误|有误|不正确|不匹配)|(?:账号|学工号|用户名|账户).{0,5}(?:不存在|错误)|incorrect password|invalid credentials",
            "UIS 提示账号或密码有误，请核对 GitHub Secrets。",
        ),
        (r"不允许进行认证|无应用访问权限|无可用认证方式", "UIS 当前网络或身份不允许完成认证。"),
        (r"选择认证方式|请选择以下认证|二次认证|二级认证|加强认证|多因素认证|安全验证|滑动图形验证码|请输入.{0,5}验证码|图形验证码.{0,5}(?:错误|失败)|captcha", "UIS 页面要求选择认证方式或完成交互验证。"),
        (r"账号.{0,6}锁定|账户.{0,6}锁定|尝试.{0,6}次数.{0,6}超|too many attempts", "UIS 提示账号被暂时锁定或尝试次数过多。"),
    )
    server_message = auth_result.get("message")
    for pattern, message in prompts:
        if (isinstance(server_message, str) and re.search(pattern, server_message, re.I)) or \
                page.get_by_text(re.compile(pattern, re.I)).filter(visible=True).count():
            return message
    details = [f"{name} HTTP {status}" for name, status in auth_status.items()]
    code = str(auth_result.get("code", ""))
    if re.fullmatch(r"-?\d{1,5}", code):
        details.append(f"UIS 结果码 {code}")
    if isinstance(server_message, str):
        categories = (
            (r"密码|凭据|password|credential", "密码"),
            (r"学工号|账号|账户|用户名|account|username", "账号"),
            (r"验证码|图形验证|captcha|verification code", "验证码"),
            (r"网络|地址|地域|异地|network|location|\bIP\b", "网络"),
            (r"会话|过期|失效|超时|session|expir|timeout", "会话"),
            (r"失败|拒绝|failed|denied", "认证失败"),
        )
        hints = [label for pattern, label in categories if re.search(pattern, server_message, re.I)]
        if hints:
            details.append(f"响应涉及 {'、'.join(hints)}")
    return "UIS 提交后未进入研究生成绩页。" + (f" 已观察到：{', '.join(details)}。" if details else "")


def _sign_in(page, *, headed: bool) -> None:
    page.goto(f"{ENTRY}{ROUTE}", wait_until="domcontentloaded", timeout=60_000)
    if _is_grade_app(page.url):
        return
    if not _host_is(page.url, IDP_HOST):
        raise RuntimeError("研究生成绩入口未跳转到复旦 UIS。")

    username = page.locator('input[autocomplete="username"]:visible')
    password = page.locator('input[autocomplete="current-password"]:visible')
    account_tab = page.get_by_text(re.compile(r"^(账号登录|账号密码登录|密码登录|Account Log[ -]?in)$", re.I)).filter(visible=True).first
    try:
        username.or_(account_tab).first.wait_for(timeout=25_000)
        if not username.is_visible():
            account_tab.click()
        username.wait_for(timeout=20_000)
        password.wait_for(timeout=20_000)
    except BrowserTimeout:
        if not headed:
            raise RuntimeError("UIS 未显示完整的账号登录表单。可用 --headed 检查页面。") from None

    auth_status = {}
    auth_response = None

    def record_auth_response(response):
        nonlocal auth_response
        if _host_is(response.url, IDP_HOST):
            endpoint = urlsplit(response.url).path.rsplit("/", 1)[-1]
            if endpoint in {"authExecute", "authnEngine"}:
                auth_status[endpoint] = response.status
            if endpoint == "authExecute":
                auth_response = response

    page.on("response", record_auth_response)
    if username.is_visible() and password.is_visible() and config.STUDENT_ID and config.PASSWORD:
        if not _host_is(page.url, IDP_HOST):
            raise RuntimeError("登录页来源发生变化，已停止提交凭据。")
        print("[UIS] 账号登录表单已就绪。", flush=True)
        policy = {}
        try:
            with page.expect_response(
                lambda reply: _host_is(reply.url, IDP_HOST)
                and urlsplit(reply.url).path.endswith("/authn/verifyCodeIsNeed"),
                timeout=3_000,
            ) as verification_check:
                username.fill(config.STUDENT_ID)
                password.focus()
            reply = verification_check.value
            if not reply.ok:
                raise RuntimeError(f"UIS 账号校验请求返回 HTTP {reply.status}。")
            data = reply.json()
            if isinstance(data, dict):
                policy = data.get("data") if isinstance(data.get("data"), dict) else data
        except BrowserTimeout:
            # Some UIS account forms only request this status when challenge
            # checking is enabled. Check the rendered prompt either way.
            pass
        except ValueError:
            if not headed:
                raise RuntimeError("UIS 的账号校验结果暂时不可读，登录表单尚未提交。") from None
        password.fill(config.PASSWORD)
        verification = page.get_by_placeholder(re.compile(r"验证码|CAPTCHA|Verification Code", re.I)).filter(visible=True)
        requires_verification = str(policy.get("result", "")).strip().lower() == "true"
        if requires_verification or verification.count():
            if not headed:
                raise RuntimeError("UIS 要求交互验证。请在本机用 --headed 完成登录后检查。")
        else:
            login = page.get_by_role("button", name=LOGIN_BUTTON).first
            if login.is_visible():
                login.click()
            else:
                login_label = page.get_by_text(LOGIN_BUTTON).filter(visible=True).first
                if login_label.is_visible():
                    login_label.click()
                else:
                    password.press("Enter")
            print("[UIS] 已操作登录表单，等待成绩页。", flush=True)

    if headed:
        print("在打开的浏览器中完成 UIS 登录或所需验证。", flush=True)
    try:
        page.wait_for_url(_is_grade_app, wait_until="domcontentloaded", timeout=180_000 if headed else 45_000)
    except BrowserTimeout:
        auth_result = _read_auth_result(auth_response)
        message = _describe_login_failure(page, auth_status, auth_result)
        server_message = auth_result.get("message")
        if str(auth_result.get("code")) == "4005" and not auth_result.get("second") and isinstance(server_message, str):
            if re.search(r"会话|\bsession\b", server_message, re.I):
                raise UISSessionError(message) from None
        raise RuntimeError(message) from None
    finally:
        page.remove_listener("response", record_auth_response)
    print("[UIS] 已进入研究生成绩应用。", flush=True)


def fetch_transcript(*, headed: bool = False) -> dict:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=not headed)
        try:
            for attempt in range(2):
                page = browser.new_page(locale="zh-CN", viewport={"width": 1440, "height": 1050})
                try:
                    _sign_in(page, headed=headed)
                    break
                except UISSessionError:
                    if headed or attempt:
                        raise
                    page.close()
                    print("[UIS] 当前登录会话失效，重新建立一次会话。", flush=True)
            if urlsplit(page.url).fragment != ROUTE[1:]:
                page.evaluate("route => { location.hash = route; }", ROUTE)
            try:
                result = page.wait_for_function(READ_TRANSCRIPT, arg=list(GRADE_HEADERS), timeout=60_000)
            except BrowserTimeout:
                raise RuntimeError("已进入研究生成绩应用，但未读到成绩表。请用 --headed --check 确认页面是否正常打开。") from None
            if not _is_grade_app(page.url):
                raise RuntimeError("成绩页来源发生变化，已停止读取。")
            return result.json_value()
        finally:
            browser.close()
