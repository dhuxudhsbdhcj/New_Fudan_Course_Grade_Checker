"""Email notifications via QQ SMTP.

A thin wrapper kept in its own module so the crawl logic doesn't carry
smtplib boilerplate.  All sender / recipient / auth defaults come from
:mod:`src.config`, matching the GitHub Actions secret names
(``QQ_EMAIL_SENDER``, ``QQ_SMTP``).
"""

import argparse
import smtplib
import ssl
from email.header import Header
from email.mime.text import MIMEText

from src import config


def send_email(
    subject: str,
    body: str,
    recipient_email: str = None,
    sender_email: str = None,
    smtp_auth_code: str = None,
) -> bool:
    """Send a plain-text email.  Returns True on success.

    Missing config is a soft-fail (prints + returns False) rather than a
    raise, so a misconfigured SMTP secret never aborts the whole crawl.
    """
    sender_email = sender_email or config.SMTP_EMAIL
    smtp_auth_code = smtp_auth_code or config.SMTP_PASSWORD
    recipient_email = recipient_email or config.RECEIVER_EMAIL

    if not sender_email or not smtp_auth_code:
        print("[-] Email skipped: QQ_EMAIL_SENDER / QQ_SMTP not configured.")
        return False
    if not recipient_email:
        print("[-] Email skipped: no recipient (need StuId or RECEIVER_EMAIL).")
        return False

    message = MIMEText(body, "plain", "utf-8")
    message["From"] = Header(f"Fudan Grade Monitor <{sender_email}>")
    message["To"] = Header(recipient_email)
    message["Subject"] = Header(subject)

    try:
        with smtplib.SMTP_SSL(
            config.SMTP_HOST, config.SMTP_PORT, context=ssl.create_default_context(), timeout=25,
        ) as smtp:
            smtp.login(sender_email, smtp_auth_code)
            smtp.sendmail(sender_email, recipient_email, message.as_string())
        print("[+] Email sent (accepted by the SMTP server).")
        return True
    except Exception as e:
        print(f"[-] Email send failed: {e}")
        return False


def test_email() -> int:
    parser = argparse.ArgumentParser(description="Send one test email using the configured QQ SMTP account.")
    parser.add_argument("--test", action="store_true", required=True)
    parser.parse_args()
    sent = send_email(
        "【测试】复旦研究生成绩监控",
        "这是一封复旦研究生成绩监控的测试邮件。收到此信说明 QQ 邮箱可以向你的复旦学邮发送通知。",
    )
    return 0 if sent else 1


if __name__ == "__main__":
    raise SystemExit(test_email())
