import json
import re

ALLOWED_KEYS = {"source", "host", "user", "src_ip", "dst_ip", "event_type", "raw", "extra"}

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SSH_FROM = re.compile(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})")
FOR_USER = re.compile(r"for\s+(?:invalid user\s+)?([\w.\-]+)")
USER_KV = re.compile(r"\buser[=\s]+([\w.\-]+)", re.IGNORECASE)
SYSLOG = re.compile(r"^\w{3}\s+\d+\s[\d:]+\s+(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
ATTEMPTS = re.compile(r"(\d+)\s+(?:failed|attempts|tries|неудачн)", re.IGNORECASE)
FAILURE = re.compile(r"fail|denied|invalid|incorrect|refused|unauthor|error", re.IGNORECASE)


def _classify(proc: str, message: str) -> str:
    low = message.lower()
    failed = bool(FAILURE.search(message))
    if "sshd" in proc or "ssh" in low:
        if "accepted" in low:
            return "login_success"
        if "failed password" in low or failed:
            return "ssh_failed"
        return "ssh_activity"
    if proc in ("sudo", "su") or "sudo" in low:
        return "sudo_failed" if failed else "sudo_exec"
    if "lockout" in low or "locked" in low:
        return "account_lockout"
    if "GET " in message or "POST " in message or "HTTP/" in message:
        return "web_request"
    if failed:
        return "auth_failed"
    return "log_line"


def _from_json(line: str) -> dict | None:
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    spec = {k: v for k, v in obj.items() if k in ALLOWED_KEYS}
    spec.setdefault("source", "import")
    spec.setdefault("event_type", "log_line")
    spec.setdefault("raw", line[:1000])
    return spec


def _from_syslog(line: str) -> dict:
    match = SYSLOG.match(line)
    if match:
        host, proc, message = match.group("host"), match.group("proc"), match.group("msg")
    else:
        host, proc, message = None, "import", line

    event_type = _classify(proc, message)

    src_ip = None
    from_match = SSH_FROM.search(message)
    if from_match:
        src_ip = from_match.group(1)
    elif IPV4.search(message):
        src_ip = IPV4.search(message).group(0)

    user = None
    user_match = FOR_USER.search(message) or USER_KV.search(message)
    if user_match:
        user = user_match.group(1)

    extra = {"process": proc}
    attempts_match = ATTEMPTS.search(message)
    if attempts_match:
        extra["attempts"] = int(attempts_match.group(1))
    elif event_type.endswith("failed"):
        extra["attempts"] = 1

    return {
        "source": "import",
        "host": host,
        "user": user,
        "src_ip": src_ip,
        "event_type": event_type,
        "raw": message[:1000],
        "extra": extra,
    }


def parse_logs(text: str) -> list[dict]:
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        spec = _from_json(line) if line[0] == "{" else _from_syslog(line)
        if spec:
            events.append(spec)
    return events
