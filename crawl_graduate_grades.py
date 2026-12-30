"""Monitor a Fudan graduate transcript and email course or GPA updates."""

import argparse
from collections import defaultdict
import json
import os
import sys

from playwright.sync_api import Error as BrowserError

from src import config
from src.emailer import send_email
from src.encrypt import load_grades, save_grades
from src.graduate_portal import fetch_transcript


SNAPSHOT_PATH = "graduate_grades_encrypted.json"
PENDING = {"", "-", "--", "—", "未出分", "未录入", "未公布", "暂无成绩"}


def snapshot(transcript: dict) -> dict:
    courses = defaultdict(list)
    for code, name, points, grade, credits, period, assessment in transcript["grades"]:
        if grade in PENDING:
            continue
        key = json.dumps([code, period, assessment], ensure_ascii=False)
        courses[key].append([name, grade, points, credits])

    return {
        "courses": {key: sorted(entries) for key, entries in courses.items()},
        "gpa": transcript["gpa"] if transcript["gpa"] not in PENDING else None,
    }


def summarize_changes(previous: dict, current: dict) -> list[str]:
    changes = []
    for key, entries in sorted(current["courses"].items()):
        code, period, assessment = json.loads(key)
        details = " · ".join(filter(None, (code, period, assessment)))
        removed = list(previous["courses"].get(key, []))
        added = []
        for entry in entries:
            if entry in removed:
                removed.remove(entry)
            else:
                added.append(entry)
        for index, (name, grade, points, credits) in enumerate(added):
            score = f"{grade}，绩点 {points or '—'}，学分 {credits or '—'}"
            if index < len(removed):
                _, old_grade, old_points, old_credits = removed[index]
                before = f"{old_grade}，绩点 {old_points or '—'}，学分 {old_credits or '—'}"
                changes.append(f"[更新] {name}（{details}）：{before} → {score}")
            else:
                changes.append(f"[新出分] {name}（{details}）：{score}")

    old_gpa, new_gpa = previous.get("gpa"), current.get("gpa")
    if new_gpa is not None and old_gpa != new_gpa:
        changes.append(f"总绩点：{old_gpa} → {new_gpa}" if old_gpa is not None else f"总绩点：{new_gpa}")
    return changes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headed", action="store_true", help="Open Chromium for interactive UIS login.")
    parser.add_argument("--check", action="store_true", help="Read the page without email or snapshot changes.")
    args = parser.parse_args()
    if not args.headed and not (config.STUDENT_ID and config.PASSWORD):
        print("[-] 请设置 StuId 和 UISPsw，或使用 --headed 完成登录。", file=sys.stderr)
        return 1
    if not args.check and not all((config.STUDENT_ID, config.PASSWORD, config.SMTP_EMAIL, config.SMTP_PASSWORD)):
        print("[-] 发信及保存快照需要已配置的四个 Secrets。", file=sys.stderr)
        return 1

    try:
        current = snapshot(fetch_transcript(headed=args.headed))
    except RuntimeError as error:
        print(f"[-] {error}", file=sys.stderr)
        return 1
    except BrowserError:
        print("[-] 浏览器操作失败。请确认已安装 Chromium，并用 --headed --check 检查页面。", file=sys.stderr)
        return 1

    count = sum(map(len, current["courses"].values()))
    if args.check:
        print(f"[+] 研究生成绩页读取成功，已出分记录 {count} 条。")
        return 0

    path = os.environ.get("GRADES_FILE", SNAPSHOT_PATH)
    previous = load_grades(path)
    # Blank GPA cells can occur while a grade is being published. Preserve
    # the most recent official value in the encrypted snapshot.
    if current["gpa"] is None:
        current["gpa"] = previous.get("gpa")
    if previous:
        changes = summarize_changes(previous, current)
        if not changes:
            print("[*] 研究生成绩和总绩点没有变化。")
            return 0
        subject = "【自动推送】复旦研究生成绩更新"
        body = "您的研究生成绩有更新。\n\n" + "\n".join(changes)
    else:
        subject = "【自动推送】复旦研究生成绩监控已启动"
        body = f"监控已初始化，当前有 {count} 条已出分记录。"
        if current["gpa"] is not None:
            body += f"\n总绩点：{current['gpa']}"

    if not send_email(subject, body):
        print("[-] 通知发送失败，本次运行可重试。", file=sys.stderr)
        return 1
    save_grades(current, path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
