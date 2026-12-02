import json
import re
import subprocess

from .client import HOSTNAME

EVENT_TYPES = {
    4624: "login_success",
    4625: "ssh_failed",
    4648: "explicit_cred_logon",
    4672: "privileged_logon",
    4740: "account_lockout",
}

PS_COMMAND = (
    "$ids=4624,4625,4648,4672,4740; "
    "Get-WinEvent -FilterHashtable @{{LogName='Security';Id=$ids;"
    "StartTime=(Get-Date).AddSeconds(-{seconds})}} -ErrorAction SilentlyContinue | "
    "ForEach-Object {{ [pscustomobject]@{{ Id=$_.Id; "
    "Time=$_.TimeCreated.ToString('o'); Msg=$_.Message }} }} | ConvertTo-Json -Compress"
)

ACCOUNT_RE = re.compile(r"Account Name:\s*(\S+)")
ADDRESS_RE = re.compile(r"Source Network Address:\s*([0-9a-fA-F:.]+)")


def _user(message: str) -> str:
    matches = ACCOUNT_RE.findall(message or "")
    return matches[-1] if matches else "-"


def _src_ip(message: str) -> str | None:
    found = ADDRESS_RE.search(message or "")
    if not found:
        return None
    value = found.group(1)
    return value if value not in ("-", "::1", "127.0.0.1") else None


def _to_event(record: dict) -> dict:
    event_id = int(record.get("Id", 0))
    message = record.get("Msg") or ""
    event_type = EVENT_TYPES.get(event_id, "windows_security")
    extra = {"event_id": event_id}
    if event_type == "ssh_failed":
        extra["attempts"] = 1
    return {
        "timestamp": record.get("Time"),
        "source": "windows",
        "host": HOSTNAME,
        "user": _user(message),
        "src_ip": _src_ip(message),
        "dst_ip": None,
        "event_type": event_type,
        "raw": message[:1000],
        "extra": extra,
    }


def collect(window_seconds: int) -> list[dict]:
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive",
        "-Command", PS_COMMAND.format(seconds=window_seconds),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []

    out = proc.stdout.strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [_to_event(record) for record in data if isinstance(record, dict)]
