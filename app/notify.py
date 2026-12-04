"""Уведомления дежурному в Telegram о критических тревогах.

Включается двумя переменными: TELEGRAM_BOT_TOKEN (токен от @BotFather) и
TELEGRAM_CHAT_ID (чат или группа дежурных). Отправка идёт в фоне и никогда
не тормозит обработку событий.
"""

import os
import threading

import requests

from .mitre import techniques_for

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
MIN_SEVERITY = int(os.getenv("TELEGRAM_MIN_SEVERITY", "7"))
PUBLIC_URL = os.getenv("PHANTOM_PUBLIC_URL", "").rstrip("/")


def enabled() -> bool:
    return bool(BOT_TOKEN and CHAT_ID)


def format_alert(alert) -> str:
    technique = next(iter(techniques_for(alert.rule_name)), None)
    lines = [
        f"🔴 Cassandra: тревога #{alert.id}, важность {alert.severity}",
        alert.rule_name or "Тревога",
        (alert.description or "")[:300],
    ]
    if technique:
        lines.append(f"MITRE {technique.id} {technique.name}")
    if PUBLIC_URL:
        lines.append(f"{PUBLIC_URL}/alerts/{alert.id}")
    return "\n".join(line for line in lines if line)


def _send(text: str) -> None:
    try:
        requests.post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
            json={"chat_id": CHAT_ID, "text": text, "disable_web_page_preview": True},
            timeout=10,
        )
    except requests.RequestException:
        pass


def alert_created(alert) -> bool:
    if not enabled() or (alert.severity or 0) < MIN_SEVERITY:
        return False
    threading.Thread(target=_send, args=(format_alert(alert),), daemon=True, name="telegram-notify").start()
    return True
