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

# Read rendered results after the app finishes loading. The portal itself
# handles session state and sends the grade request using its normal client.
READ_TRANSCRIPT = """(headers) => {
    const clean = (text) => text.replace(/\\s+/g, ' ').trim();
    const readRows = (table) => [...table.querySelectorAll('tr, [role=row]')]
        .filter((row) => row.getClientRects().length)
        .map((row) => [...row.querySelectorAll(':scope > th, :scope > td, :scope > [role=cell], :scope > [role=columnheader], :scope > [role=gridcell]')]
            .map((cell) => clean(cell.innerText || '')));
    let grades = null;
    let gpa = null;
    for (const table of document.querySelectorAll('table, [role=table], [role=grid]')) {
        if (!table.getClientRects().length) continue;
        const rows = readRows(table);
        const gpaHeader = rows.find((row) => row.includes('所有有效课程平均绩点'));
        const gpaIndex = gpaHeader?.indexOf('所有有效课程平均绩点') ?? -1;
        if (gpaIndex >= 0) {
            gpa = rows.find((row) => row[0] === '总绩点')?.[gpaIndex] || null;
        }
        const headerRow = rows.findIndex((row) => headers.every((header) => row.includes(header)));
        if (headerRow < 0) continue;
        const columns = headers.map((header) => rows[headerRow].indexOf(header));
        const entries = rows.slice(headerRow + 1)
            .filter((row) => row.length > Math.max(...columns) && row[columns[0]] && row[columns[1]])
            .map((row) => columns.map((column) => row[column]));
        if (entries.length || /暂无(?:成绩|数据)|没有(?:成绩|数据)|无符合条件的(?:成绩|数据)/.test(table.innerText)) {
            grades = entries;
        }
    }
    return grades === null ? false : {grades, gpa};
}"""


def _host_is(url: str, host: str) -> bool:
    target = urlsplit(url)
    return target.scheme == "https" and target.hostname == host


def _is_grade_app(url: str) -> bool:
    return _host_is(url, HOST) and urlsplit(url).path.startswith(APP_PATH)


def _sign_in(page, *, headed: bool) -> None:
    page.goto(f"{ENTRY}{ROUTE}", wait_until="domcontentloaded", timeout=60_000)
    if _is_grade_app(page.url):
        return
    if not _host_is(page.url, IDP_HOST):
        raise RuntimeError("研究生成绩入口未跳转到复旦 UIS。")

    username = page.locator('input[autocomplete="username"]:visible')
    password = page.locator('input[autocomplete="current-password"]:visible')
    account_tab = page.get_by_text(re.compile(r"^(账号登录|Account Login)$", re.I)).filter(visible=True).first
    if not username.is_visible():
        try:
            username.or_(account_tab).first.wait_for(timeout=25_000)
            if not username.is_visible() and account_tab.is_visible():
                account_tab.click()
        except BrowserTimeout:
            if not headed:
                raise RuntimeError("UIS 未显示账号登录表单。可用 --headed 检查是否需要交互验证。") from None

    if username.is_visible() and password.is_visible() and config.STUDENT_ID and config.PASSWORD:
        if not _host_is(page.url, IDP_HOST):
            raise RuntimeError("登录页来源发生变化，已停止提交凭据。")
        username.fill(config.STUDENT_ID)
        password.fill(config.PASSWORD)
        verification = page.get_by_placeholder(re.compile(r"验证码|CAPTCHA|Verification Code", re.I))
        if verification.count() and verification.first.is_visible():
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

    if headed:
        print("在打开的浏览器中完成 UIS 登录或所需验证。", flush=True)
    try:
        page.wait_for_url(_is_grade_app, wait_until="domcontentloaded", timeout=180_000 if headed else 45_000)
    except BrowserTimeout:
        raise RuntimeError("UIS 登录未完成。请检查 Secrets，或在本机用 --headed 确认登录要求。") from None


def fetch_transcript(*, headed: bool = False) -> dict:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=not headed)
        try:
            page = browser.new_page(locale="zh-CN", viewport={"width": 1440, "height": 1050})
            _sign_in(page, headed=headed)
            if urlsplit(page.url).fragment != ROUTE[1:]:
                page.evaluate("route => { location.hash = route; }", ROUTE)
            try:
                result = page.wait_for_function(READ_TRANSCRIPT, arg=GRADE_HEADERS, timeout=60_000)
            except BrowserTimeout:
                raise RuntimeError("已进入研究生成绩应用，但未读到成绩表。请用 --headed --check 确认页面是否正常打开。") from None
            if not _is_grade_app(page.url):
                raise RuntimeError("成绩页来源发生变化，已停止读取。")
            return result.json_value()
        finally:
            browser.close()
