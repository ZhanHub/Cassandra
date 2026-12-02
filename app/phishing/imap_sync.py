"""Mailbox protection mode: read new letters from a personal mailbox over IMAP.

For mail whose MX belongs to someone else (Gmail, Mail.ru, Yandex, Outlook)
Phantom cannot sit in front of the mail server, so it connects to the
mailbox and scans every new letter right after delivery — the way cloud
anti-phishing services work.

Read-only by design: the folder is opened with EXAMINE and letters are
fetched with BODY.PEEK, so nothing is deleted, moved or marked as read.
Only letters that arrive after the mailbox was connected are scanned
(optionally the last N on connect).

Accounts are stored locally in data/mail/accounts.json (never in git).
"""
import imaplib
import json
import logging
import os
import re
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from email.utils import parseaddr

log = logging.getLogger("phantom.imap")

POLL_SECONDS = int(os.getenv("PHANTOM_IMAP_POLL_SECONDS", "30"))
MAX_PER_ROUND = 20
TIMEOUT = 25

PROVIDERS = {
    "gmail.com": ("imap.gmail.com", "Gmail"),
    "googlemail.com": ("imap.gmail.com", "Gmail"),
    "mail.ru": ("imap.mail.ru", "Mail.ru"),
    "inbox.ru": ("imap.mail.ru", "Mail.ru"),
    "list.ru": ("imap.mail.ru", "Mail.ru"),
    "bk.ru": ("imap.mail.ru", "Mail.ru"),
    "internet.ru": ("imap.mail.ru", "Mail.ru"),
    "yandex.ru": ("imap.yandex.ru", "Яндекс"),
    "yandex.kz": ("imap.yandex.ru", "Яндекс"),
    "ya.ru": ("imap.yandex.ru", "Яндекс"),
    "outlook.com": ("outlook.office365.com", "Outlook"),
    "hotmail.com": ("outlook.office365.com", "Outlook"),
    "live.com": ("outlook.office365.com", "Outlook"),
    "icloud.com": ("imap.mail.me.com", "iCloud"),
    "me.com": ("imap.mail.me.com", "iCloud"),
}

HELP = {
    "Gmail": "Нужен «пароль приложения»: аккаунт Google → Безопасность → Двухэтапная аутентификация → Пароли приложений.",
    "Mail.ru": "Нужен «пароль для внешних приложений»: Mail.ru → Настройки → Безопасность → Пароли для внешних приложений.",
    "Яндекс": "Нужен пароль приложения: Яндекс ID → Безопасность → Пароли приложений (тип «Почта»), и включённый IMAP в настройках почты.",
    "Outlook": "Нужен пароль приложения в настройках безопасности учётной записи Microsoft.",
    "iCloud": "Нужен пароль приложения: appleid.apple.com → Вход и безопасность → Пароли приложений.",
}

UID_RE = re.compile(rb"UID (\d+)")


def provider_for(email: str) -> tuple[str, str] | None:
    domain = email.rsplit("@", 1)[-1].lower().strip()
    return PROVIDERS.get(domain)


class AccountStore:
    def __init__(self, root: str):
        self.path = os.path.join(root, "accounts.json")
        self.root = root
        self._lock = threading.Lock()

    def _read(self) -> list[dict]:
        try:
            with open(self.path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return []

    def _write(self, items: list[dict]):
        os.makedirs(self.root, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(items, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)

    def all(self) -> list[dict]:
        with self._lock:
            return [dict(a) for a in self._read()]

    def public(self) -> list[dict]:
        """Accounts without passwords, for the web page."""
        return [{k: v for k, v in a.items() if k != "password"} for a in self.all()]

    def add(self, account: dict) -> dict:
        with self._lock:
            items = [a for a in self._read() if a["email"].lower() != account["email"].lower()]
            items.append(account)
            self._write(items)
            return account

    def update(self, account_id: str, **fields):
        with self._lock:
            items = self._read()
            for a in items:
                if a["id"] == account_id:
                    a.update(fields)
            self._write(items)

    def remove(self, account_id: str):
        with self._lock:
            self._write([a for a in self._read() if a["id"] != account_id])


def _connect(host: str, port: int, email: str, password: str) -> imaplib.IMAP4_SSL:
    conn = imaplib.IMAP4_SSL(host, port, timeout=TIMEOUT)
    conn.login(email, password.replace(" ", ""))
    status, _ = conn.select("INBOX", readonly=True)  # EXAMINE: read-only
    if status != "OK":
        raise imaplib.IMAP4.error("cannot open INBOX")
    return conn


def _uids_after(conn, last_uid: int) -> list[int]:
    status, data = conn.uid("search", None, f"UID {last_uid + 1}:*")
    if status != "OK" or not data or not data[0]:
        return []
    # "N:*" always returns the newest letter even if its UID <= N, so filter
    return sorted(u for u in (int(x) for x in data[0].split()) if u > last_uid)


def _all_uids(conn) -> list[int]:
    status, data = conn.uid("search", None, "ALL")
    if status != "OK" or not data or not data[0]:
        return []
    return sorted(int(x) for x in data[0].split())


def _fetch(conn, uid: int) -> bytes | None:
    status, data = conn.uid("fetch", str(uid), "(BODY.PEEK[])")
    if status != "OK" or not data:
        return None
    for part in data:
        if isinstance(part, tuple) and len(part) == 2 and isinstance(part[1], (bytes, bytearray)):
            return bytes(part[1])
    return None


def _friendly_error(exc: Exception, provider: str) -> str:
    text = str(exc)
    if isinstance(exc, imaplib.IMAP4.error) and ("auth" in text.lower() or "login" in text.lower()
                                                  or "credentials" in text.lower() or "invalid" in text.lower()):
        return "Неверный адрес или пароль. " + HELP.get(provider, "Используйте пароль приложения, а не обычный пароль.")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "Сервер почты не ответил вовремя (нет интернета?)."
    if isinstance(exc, (socket.gaierror, OSError)):
        return f"Нет соединения с сервером почты: {text}"
    return text[:300]


class MailboxWatcher:
    def __init__(self, store: AccountStore, receive):
        """receive(mail_from, rcpt_tos, raw, peer, source) -> (item, result)"""
        self.store = store
        self.receive = receive
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    # ----- account management (called from web requests) -----
    def connect_account(self, email: str, password: str, backfill: int = 0) -> tuple[bool, str]:
        email = email.strip().lower()
        provider = provider_for(email)
        if not provider:
            return False, "Этот почтовый сервис пока не поддерживается. Поддерживаются Gmail, Mail.ru, Яндекс, Outlook, iCloud."
        host, name = provider
        try:
            conn = _connect(host, 993, email, password)
            uids = _all_uids(conn)
            conn.logout()
        except Exception as exc:
            return False, _friendly_error(exc, name)
        backfill = max(0, min(int(backfill or 0), 20))
        last_uid = uids[-backfill - 1] if backfill and len(uids) > backfill else (0 if backfill else (uids[-1] if uids else 0))
        self.store.add({
            "id": uuid.uuid4().hex[:10], "email": email, "password": password.replace(" ", ""),
            "host": host, "port": 993, "provider": name, "enabled": True, "last_uid": last_uid,
            "added_at": _now(), "last_check": None, "last_error": None, "scanned": 0,
        })
        self.wake()
        tail = f" Сначала будут проверены последние письма: {backfill}." if backfill else ""
        return True, f"{name}: ящик {email} подключён. Проверяются новые письма каждые {POLL_SECONDS} с.{tail}"

    def wake(self):
        self._wake.set()

    # ----- background loop -----
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="phantom-imap", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def _loop(self):
        while not self._stop.is_set():
            for account in self.store.all():
                if account.get("enabled") and not self._stop.is_set():
                    self.check(account)
            self._wake.wait(timeout=POLL_SECONDS)
            self._wake.clear()

    def check(self, account: dict) -> int:
        scanned = 0
        last_uid = int(account.get("last_uid") or 0)
        try:
            conn = _connect(account["host"], account.get("port", 993), account["email"], account["password"])
            try:
                for uid in _uids_after(conn, last_uid)[:MAX_PER_ROUND]:
                    raw = _fetch(conn, uid)
                    last_uid = uid
                    if not raw:
                        continue
                    sender = _header_from(raw)
                    self.receive(sender, [account["email"]], raw, f"imap:{account['provider']}",
                                 source=f"imap:{account['email']}")
                    scanned += 1
            finally:
                try:
                    conn.logout()
                except Exception:
                    pass
            self.store.update(account["id"], last_uid=last_uid, last_check=_now(), last_error=None,
                              scanned=int(account.get("scanned") or 0) + scanned)
        except Exception as exc:
            log.warning("IMAP check failed for %s: %s", account.get("email"), exc)
            self.store.update(account["id"], last_uid=last_uid, last_check=_now(),
                              last_error=_friendly_error(exc, account.get("provider", "")))
        return scanned


def _header_from(raw: bytes) -> str:
    head = raw.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
    for line in head.splitlines():
        if line.lower().startswith(b"from:"):
            return parseaddr(line[5:].decode("utf-8", "replace"))[1]
    return ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
