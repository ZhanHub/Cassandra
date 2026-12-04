import json
import re

from .windows_events import SECURITY_SYSTEM as WIN_EVENT_IDS

ALLOWED_KEYS = {"source", "host", "user", "src_ip", "dst_ip", "event_type", "raw", "extra"}

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SSH_FROM = re.compile(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})")
FOR_USER = re.compile(r"for\s+(?:invalid user\s+)?([\w.\-]+)")
USER_KV = re.compile(r"\b(?:user|account name)[=:\s]+([\w.\-\\$]+)", re.IGNORECASE)
WIN_SRC_IP = re.compile(r"Source Network Address[:=\s]+(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
SYSLOG = re.compile(r"^\w{3}\s+\d+\s[\d:]+\s+(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
WIN_LINE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[ T][\d:]+\s+(?P<host>\S+)\s+"
    r"(?P<channel>Security|System|Application|Setup|Microsoft-[\w/-]+|Defender)\s+(?P<msg>.*)$"
)
ATTEMPTS = re.compile(r"(\d+)\s+(?:failed|attempts|tries|неудачн)", re.IGNORECASE)
EVENT_ID = re.compile(r"\bEvent\s?ID[=:\s]+(\d{3,5})\b", re.IGNORECASE)

# Признак провала — только как целые слова (не часть "failed to update" → "update").
FAILURE = re.compile(
    r"\b(fail(?:ed|ure)?|denied|invalid|incorrect|refused|unauthor\w*|rejected|bad password)\b",
    re.IGNORECASE,
)
# Контекст аутентификации: без него «failure/error» НЕ считается auth_failed.
AUTH_CONTEXT = re.compile(
    r"\b(auth\w*|login|log[\s-]?on|logon|sign[\s-]?in|password|credential|"
    r"kerberos|ntlm|pam_|account|logged|sshd?)\b",
    re.IGNORECASE,
)
# Общая ошибка системы/сервиса (НЕ безопасность): обновления, драйверы, диски и т.п.
SYSTEM_ERROR = re.compile(
    r"\b(update|upgrade|driver|disk|service|kernel|version|install|timeout|"
    r"crash|hang|patch|firmware|hardware|memory|temperature)\b",
    re.IGNORECASE,
)



def _classify(proc: str, message: str) -> str:
    low = message.lower()

    # 1. Windows Event ID — самый надёжный сигнал, проверяем первым
    eid = EVENT_ID.search(message)
    if eid and int(eid.group(1)) in WIN_EVENT_IDS:
        return WIN_EVENT_IDS[int(eid.group(1))]

    failed = bool(FAILURE.search(message))
    auth_ctx = bool(AUTH_CONTEXT.search(message))

    # 2. SSH
    if "sshd" in proc or "ssh" in low:
        if "accepted" in low:
            return "login_success"
        if "failed password" in low or (failed and auth_ctx):
            return "ssh_failed"
        return "ssh_activity"

    if proc in ("useradd", "adduser") or "new user:" in low:
        return "account_created"
    if proc in ("crontab", "cron", "crond") and ("replace" in low or "edit" in low):
        return "cron_modified"

    # 3. sudo / su
    if proc in ("sudo", "su") or re.search(r"\bsudo\b", low):
        return "sudo_failed" if failed else "sudo_exec"

    # 4. Блокировка учётной записи
    if "lockout" in low or "locked out" in low or "account locked" in low:
        return "account_lockout"

    # 5. Веб-запрос
    if "GET " in message or "POST " in message or "HTTP/" in message:
        return "web_request"

    # 6. Windows: установка службы / очистка журнала по тексту
    if "service was installed" in low or "new service" in low:
        return "service_installed"
    if "log was cleared" in low or "audit log was cleared" in low:
        return "log_cleared"
    if "malware" in low or "threat detected" in low or "virus" in low:
        return "malware_detected"

    # 7. Провал ТОЛЬКО в контексте аутентификации → auth_failed
    if failed and auth_ctx:
        return "auth_failed"

    # 8. Провал/ошибка вне безопасности (обновления, драйверы, версии) → системная ошибка
    if failed or "error" in low or SYSTEM_ERROR.search(message):
        return "system_error"

    # 9. Распознаваемые информационные события Windows/Linux
    if "logged off" in low or "logoff" in low or "logout" in low:
        return "logoff"
    if "entered the running state" in low or "entered the stopped state" in low:
        return "service_state"

    # не удалось распознать — помечаем как неизвестное (англ., для классификатора)
    return "unknown"


def _from_json(line: str) -> dict | None:
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    spec = {k: v for k, v in obj.items() if k in ALLOWED_KEYS}
    spec.setdefault("source", "import")
    spec.setdefault("event_type", "unknown")
    spec.setdefault("raw", line[:1000])
    return spec


def _from_syslog(line: str) -> dict:
    match = SYSLOG.match(line)
    win = WIN_LINE.match(line)
    if match:
        host, proc, message = match.group("host"), match.group("proc"), match.group("msg")
    elif win:
        host, proc, message = win.group("host"), win.group("channel"), win.group("msg")
    else:
        host, proc, message = None, "import", line

    event_type = _classify(proc, message)

    src_ip = None
    win_ip = WIN_SRC_IP.search(message)
    from_match = SSH_FROM.search(message)
    if win_ip:
        src_ip = win_ip.group(1)
    elif from_match:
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
