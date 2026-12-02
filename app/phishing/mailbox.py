"""Phantom mail gateway: receive -> scan -> Inbox / Quarantine (like FortiMail).

Policy
  safe        -> Inbox
  suspicious  -> Inbox, subject tagged [ПОДОЗРИТЕЛЬНО], warning shown
  phishing    -> Quarantine (recipient does not get it), SIEM alert
  malware     -> Quarantine, SIEM alert (severity 9)

Every stored letter gets X-Phantom-Verdict / X-Phantom-Score headers.
If PHANTOM_RELAY_HOST is set, letters that reach the Inbox are forwarded to
the real mail server (this is how the gateway sits in front of a company
mail server: MX record -> Phantom -> real server).

Storage: each letter is kept as an .eml file in data/mail/ plus one JSON
index (data/mail/index.json). The scan itself also goes into the SIEM
database as an event, so alerts and correlation work as for any event.

Settings (environment or .env):
  PHANTOM_SMTP_ENABLED=1        start the gateway together with Phantom
  PHANTOM_SMTP_HOST=127.0.0.1   0.0.0.0 to accept mail from other computers in the LAN
  PHANTOM_SMTP_PORT=2525
  PHANTOM_RELAY_HOST=           real mail server for clean mail (optional)
  PHANTOM_RELAY_PORT=25
"""
import json
import logging
import os
import smtplib
import threading
import uuid
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser

from .message import from_eml
from .scanner import analyze
from .smtp_server import SMTPServer

log = logging.getLogger("phantom.mail")

MAIL_DIR = os.getenv("PHANTOM_MAIL_DIR", os.path.join("data", "mail"))
SUSPICIOUS_TAG = "[ПОДОЗРИТЕЛЬНО]"
QUARANTINE_VERDICTS = {"phishing", "malware"}
FOLDERS = ("inbox", "quarantine", "deleted")


class MailStore:
    """Tiny thread-safe store: one JSON index + .eml files on disk."""

    def __init__(self, root: str = MAIL_DIR):
        self.root = root
        self.index_path = os.path.join(root, "index.json")
        self._lock = threading.Lock()
        self._items: list[dict] | None = None

    def _load(self) -> list[dict]:
        if self._items is None:
            try:
                with open(self.index_path, encoding="utf-8") as fh:
                    self._items = json.load(fh)
            except (OSError, ValueError):
                self._items = []
        return self._items

    def _flush(self):
        os.makedirs(self.root, exist_ok=True)
        tmp = self.index_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._items, fh, ensure_ascii=False)
        os.replace(tmp, self.index_path)

    def save_eml(self, raw: bytes) -> str:
        os.makedirs(self.root, exist_ok=True)
        name = f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:8]}.eml"
        with open(os.path.join(self.root, name), "wb") as fh:
            fh.write(raw)
        return name

    def read_eml(self, item: dict) -> bytes | None:
        path = os.path.join(self.root, os.path.basename(item.get("eml_file") or ""))
        try:
            with open(path, "rb") as fh:
                return fh.read()
        except OSError:
            return None

    def add(self, item: dict) -> dict:
        with self._lock:
            items = self._load()
            item["id"] = (max((i["id"] for i in items), default=0) + 1)
            items.append(item)
            self._flush()
            return item

    def get(self, mail_id: int) -> dict | None:
        with self._lock:
            return next((dict(i) for i in self._load() if i["id"] == mail_id), None)

    def update(self, mail_id: int, **fields) -> dict | None:
        with self._lock:
            for item in self._load():
                if item["id"] == mail_id:
                    item.update(fields)
                    self._flush()
                    return dict(item)
        return None

    def list(self, folder: str | None = None) -> list[dict]:
        with self._lock:
            items = [dict(i) for i in self._load() if folder is None or i.get("folder") == folder]
        return sorted(items, key=lambda i: i["id"], reverse=True)

    def counts(self) -> dict:
        with self._lock:
            out = {f: 0 for f in FOLDERS}
            for item in self._load():
                out[item.get("folder", "inbox")] = out.get(item.get("folder", "inbox"), 0) + 1
            return out


store = MailStore()


def folder_for(verdict: str) -> str:
    return "quarantine" if verdict in QUARANTINE_VERDICTS else "inbox"


def display_subject(item: dict) -> str:
    subject = item.get("subject") or "(без темы)"
    return f"{SUSPICIOUS_TAG} {subject}" if item.get("verdict") == "suspicious" else subject


def _stamp(raw: bytes, verdict: str, score: int) -> bytes:
    """Prepend X-Phantom headers (headers may legally be added at the top)."""
    stamp = (f"X-Phantom-Verdict: {verdict}\r\nX-Phantom-Score: {score}\r\n"
             f"X-Phantom-Scanned: {datetime.now(timezone.utc).isoformat(timespec='seconds')}\r\n")
    return stamp.encode("ascii") + raw


def relay(item: dict) -> bool:
    """Forward a letter to the real mail server, if one is configured."""
    host = os.getenv("PHANTOM_RELAY_HOST", "").strip()
    raw = store.read_eml(item) if host else None
    if not raw:
        return False
    msg = BytesParser(policy=policy.SMTP).parsebytes(raw)
    if item.get("verdict") == "suspicious" and not str(msg.get("Subject", "")).startswith(SUSPICIOUS_TAG):
        subject = str(msg.get("Subject", ""))
        del msg["Subject"]
        msg["Subject"] = f"{SUSPICIOUS_TAG} {subject}"
    try:
        with smtplib.SMTP(host, int(os.getenv("PHANTOM_RELAY_PORT", "25")), timeout=20) as smtp:
            smtp.send_message(msg, from_addr=item.get("envelope_from") or None,
                              to_addrs=item.get("envelope_to") or None)
        return True
    except (OSError, smtplib.SMTPException) as exc:
        log.error("relay to %s failed: %s", host, exc)
        return False


def _record_in_siem(message, result, peer):
    """Store the scan as a SIEM event; returns alert ids. Never breaks mail flow."""
    try:
        from ..db import SessionLocal
        from .siem import store_check
    except Exception:
        return []
    db = SessionLocal()
    try:
        src_ip = peer if peer not in ("?", "127.0.0.1", "::1") else None
        return store_check(db, message, result, src_ip=src_ip, host="phantom-gateway")
    except Exception:
        log.exception("could not record mail in SIEM")
        return []
    finally:
        db.close()


def receive(mail_from: str, rcpt_tos: list[str], raw: bytes, peer: str = "?",
            source: str = "smtp") -> tuple[dict, dict]:
    """Scan one incoming letter, store it and file it. Returns (item, result).
    source: "smtp" (gateway) or "imap:<mailbox>" (mailbox protection mode)."""
    message = from_eml(raw)
    message.source = "smtp" if source == "smtp" else "imap"
    result = analyze(message)
    verdict, score = result["verdict"], result["score"]
    alert_ids = _record_in_siem(message, result, peer if source == "smtp" else "?")
    item = store.add({
        "received_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "peer": peer,
        "envelope_from": mail_from,
        "envelope_to": rcpt_tos,
        "from_header": (f"{message.from_name} <{message.from_addr}>" if message.from_name else message.from_addr)[:400],
        "subject": (message.subject or "")[:500],
        "verdict": verdict,
        "score": score,
        "folder": folder_for(verdict),
        "note": "",
        "eml_file": store.save_eml(_stamp(raw, verdict, score)),
        "size": len(raw),
        "attachments": len(message.attachments),
        "event_id": result.get("event_id"),
        "alert_ids": alert_ids,
        "relayed": False,
        "source": source,
        "result": result,
    })
    if source == "smtp" and item["folder"] == "inbox" and relay(item):
        item = store.update(item["id"], relayed=True)
    return item, result


def _strip_stamp(raw: bytes) -> bytes:
    """Remove the X-Phantom-* lines we prepended, so a re-scan sees the original letter."""
    while raw[:10].lower() == b"x-phantom-":
        end = raw.find(b"\n")
        if end < 0:
            break
        raw = raw[end + 1:]
    return raw


def rescan_all() -> dict:
    """Re-check every stored letter with the current engine (after an engine/model update).

    Verdict, score and evidence are replaced. A letter is moved between Inbox and
    Quarantine only if nobody touched it by hand (no admin note) and it is not deleted.
    No new SIEM events are created, so old alerts are not duplicated."""
    stats = {"total": 0, "changed": 0, "moved": 0, "errors": 0}
    for item in store.list():
        raw = store.read_eml(item)
        if raw is None:
            stats["errors"] += 1
            continue
        stats["total"] += 1
        try:
            message = from_eml(_strip_stamp(raw))
            message.source = "imap" if (item.get("source") or "").startswith("imap") else "smtp"
            result = analyze(message)
        except Exception:
            log.exception("rescan of mail #%s failed", item["id"])
            stats["errors"] += 1
            continue
        result["event_id"] = (item.get("result") or {}).get("event_id")
        fields = {"verdict": result["verdict"], "score": result["score"], "result": result,
                  "rescanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if result["verdict"] != item.get("verdict") or result["score"] != item.get("score"):
            stats["changed"] += 1
            fields["previous"] = f"{item.get('verdict')} {item.get('score')}"
        if not item.get("note") and item.get("folder") != "deleted":
            new_folder = folder_for(result["verdict"])
            if new_folder != item.get("folder"):
                fields["folder"] = new_folder
                stats["moved"] += 1
        store.update(item["id"], **fields)
    return stats


def _smtp_handler(mail_from, rcpt_tos, data, peer) -> str:
    item, _ = receive(mail_from, rcpt_tos, data, peer)
    where = "quarantine" if item["folder"] == "quarantine" else "inbox"
    return f"OK #{item['id']} verdict={item['verdict']} score={item['score']} folder={where}"


gateway: SMTPServer | None = None
watcher = None  # MailboxWatcher (IMAP mode), created in start_gateway()


def gateway_status() -> dict:
    return {
        "enabled": os.getenv("PHANTOM_SMTP_ENABLED", "1").lower() not in ("0", "false", "no"),
        "running": bool(gateway and gateway.server),
        "host": os.getenv("PHANTOM_SMTP_HOST", "127.0.0.1"),
        "port": int(os.getenv("PHANTOM_SMTP_PORT", "2525")),
        "error": gateway.error if gateway else None,
        "relay": os.getenv("PHANTOM_RELAY_HOST", "") or None,
    }


def start_gateway():
    """Start the SMTP gateway and the IMAP mailbox watcher (called on Phantom startup)."""
    global gateway, watcher
    from .imap_sync import AccountStore, MailboxWatcher
    if watcher is None:
        watcher = MailboxWatcher(AccountStore(MAIL_DIR), receive)
        watcher.start()
    status = gateway_status()
    if not status["enabled"] or gateway is not None:
        return
    gateway = SMTPServer(_smtp_handler, host=status["host"], port=status["port"])
    if gateway.start():
        print(f"[Phantom] mail gateway: SMTP {status['host']}:{status['port']}")
    else:
        print(f"[Phantom] mail gateway NOT started: {gateway.error}")


def stop_gateway():
    if gateway:
        gateway.stop()
    if watcher:
        watcher.stop()
