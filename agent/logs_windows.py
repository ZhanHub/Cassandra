import json
import re
import subprocess

from .client import HOSTNAME

LOGS = {
    "Security": [4624, 4625, 4648, 4672, 4688, 4697, 4720, 4740, 1102, 5145],
    "System": [104, 7045],
    "Microsoft-Windows-Windows Defender/Operational": [1116, 1117],
    "Microsoft-Windows-Sysmon/Operational": [1, 3, 8, 10, 13, 22],
    "Microsoft-Windows-PowerShell/Operational": [4104],
}

PS_QUERY = (
    "Get-WinEvent -FilterHashtable @{{LogName='{log}';Id={ids};"
    "StartTime=(Get-Date).AddSeconds(-{seconds})}} -ErrorAction SilentlyContinue"
)
PS_COMMAND = (
    "@({queries}) | ForEach-Object {{ [pscustomobject]@{{ Id=$_.Id; "
    "Time=$_.TimeCreated.ToString('o'); Log=$_.LogName; Msg=$_.Message }} }} | ConvertTo-Json -Compress"
)


def _command(seconds: int) -> str:
    queries = "; ".join(
        PS_QUERY.format(log=log, ids=",".join(str(i) for i in ids), seconds=int(seconds))
        for log, ids in LOGS.items()
    )
    return PS_COMMAND.format(queries=queries)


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
    message = record.get("Msg") or ""
    extra = {"event_id": int(record.get("Id", 0)), "channel": record.get("Log") or "Security"}
    if extra["event_id"] == 4625:
        extra["attempts"] = 1
    return {
        "timestamp": record.get("Time"),
        "source": "windows",
        "host": HOSTNAME,
        "user": _user(message),
        "src_ip": _src_ip(message),
        "dst_ip": None,
        "event_type": "windows_event",
        "raw": message[:1000],
        "extra": extra,
    }


def collect(window_seconds: int) -> list[dict]:
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive",
        "-Command", _command(window_seconds),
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
