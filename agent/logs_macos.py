import json
import os
import re
import subprocess
from datetime import datetime

from .client import HOSTNAME

PREDICATE = (
    'process == "sshd" OR process == "sudo" OR process == "su" '
    'OR process == "loginwindow" OR process == "logind" '
    'OR process == "screensharingd" OR process == "socketfilterfw" '
    'OR (process == "opendirectoryd" AND eventMessage CONTAINS[c] "authentic") '
    'OR (eventMessage CONTAINS[c] "Failed password") '
    'OR (eventMessage CONTAINS[c] "authentication failure") '
    'OR (eventMessage CONTAINS[c] "invalid credentials") '
    'OR (eventMessage CONTAINS[c] "session opened") '
    'OR (eventMessage CONTAINS[c] "session closed") '
    'OR (eventMessage CONTAINS[c] "screen lock") '
    'OR (eventMessage CONTAINS[c] "unlock")'
)

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SSH_FROM = re.compile(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})")
SSH_USER = re.compile(r"for\s+(?:invalid user\s+)?(\S+)")
FAILURE_RE = re.compile(
    r"\b(fail(?:ed|ure)?|denied|incorrect|refused|invalid (?:user|credentials|password|login))\b",
    re.IGNORECASE,
)
AUTH_CONTEXT_RE = re.compile(
    r"\b(auth\w*|login|logon|sign[\s-]?in|password|credential|account|sshd?|sudo|su)\b",
    re.IGNORECASE,
)


def _process_name(entry: dict) -> str:
    path = entry.get("processImagePath") or ""
    return os.path.basename(path) or "macos"


def _timestamp(entry: dict) -> str | None:
    raw = entry.get("timestamp")
    if not raw:
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S.%f%z").isoformat()
    except ValueError:
        return None


def _classify(process: str, message: str) -> str:
    low = message.lower()
    failed = bool(FAILURE_RE.search(message))

    if process == "sshd":
        if "accepted" in low:
            return "login_success"
        if "failed password" in low or failed:
            return "ssh_failed"
        if "session opened" in low:
            return "session_start"
        if "session closed" in low:
            return "session_end"
        if "disconnect" in low or "connection closed" in low:
            return "ssh_disconnect"
        return "ssh_activity"

    if process in ("sudo", "su"):
        if "command=" in low:
            return "sudo_exec"
        if "session opened" in low:
            return "sudo_session"
        if "incorrect password" in low or failed:
            return "sudo_failed"
        return "sudo_session"

    if process in ("opendirectoryd", "securityd", "coreauthd", "authd"):
        if failed:
            return "auth_failed"
        if "succeeded" in low or "accepted" in low or "valid" in low:
            return "auth_success"
        return "auth_event"

    if process in ("logind", "loginwindow"):
        if "unlock" in low:
            return "screen_unlock"
        if "screen lock" in low or "locked" in low:
            return "screen_lock"
        if "session opened" in low or "login" in low:
            return "login_success"
        if "session closed" in low or "logout" in low:
            return "logout"
        return "session_event"

    if process == "tccd":
        return "privacy_access"  # доступ к камере/микрофону/файлам (TCC)

    if process == "socketfilterfw":
        return "firewall_denied" if failed else "firewall_event"

    if process == "screensharingd":
        if failed:
            return "screen_share_failed"
        return "screen_share"

    # вне auth-процессов слово "fail/error" само по себе не означает провал входа
    if failed and AUTH_CONTEXT_RE.search(message):
        return "auth_failed"
    if "unlock" in low:
        return "screen_unlock"
    if "screen lock" in low:
        return "screen_lock"
    # не удалось распознать — помечаем как неизвестное (англ., для классификатора)
    return "unknown"


def _to_event(entry: dict) -> dict | None:
    message = (entry.get("eventMessage") or "").strip()
    if not message:
        return None

    process = _process_name(entry)
    event_type = _classify(process, message)

    src_ip = None
    from_match = SSH_FROM.search(message)
    if from_match:
        src_ip = from_match.group(1)
    elif IPV4.search(message):
        src_ip = IPV4.search(message).group(0)

    user = "-"
    if process == "sshd":
        user_match = SSH_USER.search(message)
        if user_match:
            user = user_match.group(1)
    elif entry.get("userID") is not None:
        user = f"uid:{entry['userID']}"

    extra = {"process": process, "subsystem": entry.get("subsystem") or None}
    if event_type.endswith("failed"):
        extra["attempts"] = 1

    return {
        "timestamp": _timestamp(entry),
        "source": "macos",
        "host": HOSTNAME,
        "user": user,
        "src_ip": src_ip,
        "dst_ip": None,
        "event_type": event_type,
        "raw": message[:1000],
        "extra": extra,
    }


def collect(window_seconds: int) -> list[dict]:
    cmd = [
        "/usr/bin/log", "show",
        "--last", f"{window_seconds}s",
        "--predicate", PREDICATE,
        "--style", "ndjson",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []

    events = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        event = _to_event(entry)
        if event:
            events.append(event)
    return events
