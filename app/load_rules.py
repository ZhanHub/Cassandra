import json

from .models import Rule


def _raw_contains_any(*values: str) -> dict:
    return {"any": [{"field": "raw", "op": "contains", "value": v} for v in values]}


ANY_POWERSHELL = _raw_contains_any(
    "-encodedcommand", " -enc ", "downloadstring", "downloadfile", "iex(", "iex (", "invoke-expression",
    "frombase64string", "invoke-mimikatz", "-w hidden", "-windowstyle hidden", "net.webclient",
)
ANY_LOLBIN = _raw_contains_any(
    "certutil -urlcache", "certutil.exe -urlcache", "certutil -decode", "regsvr32 /s /n /u /i:",
    "regsvr32.exe /s /n /u /i:", "mshta http", "mshta.exe http", "mshta javascript", "bitsadmin /transfer",
    "rundll32.exe javascript:", "rundll32 javascript:",
)
ANY_ADMIN_SHARE = _raw_contains_any("\\admin$", "\\c$")

DEFAULT_RULES = [
    {
        "name": "Threat Intel Match",
        "rule_type": "threat_intel",
        "description": "IP события найден в живом фиде abuse.ch",
        "severity": 9,
        "condition": {
            "kind": "match",
            "label": "threat_intel",
            "when": {"all": [{"field": "ti_hit", "op": "eq", "value": 1}]},
        },
    },
    {
        "name": "SSH Bruteforce",
        "rule_type": "bruteforce",
        "description": "Много неудачных попыток SSH с одного источника",
        "severity": 8,
        "condition": {
            "kind": "match",
            "label": "bruteforce",
            "when": {
                "all": [
                    {"field": "event_type", "op": "eq", "value": "ssh_failed"},
                    {"field": "attempts", "op": "gte", "value": 30},
                ]
            },
        },
    },
    {
        "name": "SSH Multi-Host Bruteforce",
        "rule_type": "correlation",
        "description": "Один источник перебирает SSH на нескольких хостах за короткое время",
        "severity": 8,
        "condition": {
            "kind": "correlation",
            "label": "correlation",
            "strategy": "distinct_count",
            "match": {"event_type": "ssh_failed"},
            "group_by": "host",
            "window_min": 5,
            "threshold": 3,
        },
    },
    {
        "name": "Bruteforce Success Chain",
        "rule_type": "correlation",
        "description": "Серия неудачных входов, затем успешный вход с того же источника",
        "severity": 7,
        "condition": {
            "kind": "correlation",
            "label": "correlation",
            "strategy": "sequence",
            "trigger": {"event_type": "login_success"},
            "prior": {"event_type": "ssh_failed"},
            "window_min": 3,
            "threshold": 10,
        },
    },
    {
        "name": "Suspicious Root Login",
        "rule_type": "priv_access",
        "description": "Успешный вход под root",
        "severity": 5,
        "condition": {
            "kind": "match",
            "label": "priv_access",
            "when": {
                "all": [
                    {"field": "event_type", "op": "eq", "value": "login_success"},
                    {"field": "user", "op": "eq", "value": "root"},
                ]
            },
        },
    },
    {
        "name": "Sudo Failure",
        "rule_type": "priv_access",
        "description": "Неудачная попытка выполнить команду через sudo",
        "severity": 4,
        "condition": {
            "kind": "match",
            "label": "priv_access",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "sudo_failed"}]},
        },
    },
    {
        "name": "Invalid User SSH",
        "rule_type": "bruteforce",
        "description": "Попытка входа под несуществующим пользователем",
        "severity": 5,
        "condition": {
            "kind": "match",
            "label": "bruteforce",
            "when": {
                "all": [
                    {"field": "event_type", "op": "eq", "value": "ssh_failed"},
                    {"field": "raw", "op": "contains", "value": "invalid user"},
                ]
            },
        },
    },
    {
        "name": "Account Lockout",
        "rule_type": "priv_access",
        "description": "Учётная запись заблокирована из-за множества неудачных входов",
        "severity": 5,
        "condition": {
            "kind": "match",
            "label": "priv_access",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "account_lockout"}]},
        },
    },
    {
        "name": "Suspicious Outbound Port",
        "rule_type": "network",
        "description": "Исходящее соединение на порт, типичный для C2 и бэкдоров",
        "severity": 6,
        "condition": {
            "kind": "match",
            "label": "network",
            "when": {"all": [{"field": "remote_port", "op": "in", "value": [4444, 1337, 31337, 6667, 5555, 9001]}]},
        },
    },
    {
        "name": "Windows Account Bruteforce",
        "rule_type": "correlation",
        "description": "Один источник перебирает много учётных записей Windows (EventID 4625)",
        "severity": 8,
        "condition": {
            "kind": "correlation",
            "label": "bruteforce",
            "strategy": "distinct_count",
            "match": {"event_type": "auth_failed"},
            "group_by": "user",
            "window_min": 5,
            "threshold": 5,
        },
    },
    {
        "name": "Windows Bruteforce Success",
        "rule_type": "correlation",
        "description": "Серия неудачных входов Windows, затем успешный вход с того же источника",
        "severity": 9,
        "condition": {
            "kind": "correlation",
            "label": "correlation",
            "strategy": "sequence",
            "trigger": {"event_type": "login_success"},
            "prior": {"event_type": "auth_failed"},
            "window_min": 10,
            "threshold": 5,
        },
    },
    {
        "name": "Windows Log Cleared",
        "rule_type": "defense_evasion",
        "description": "Очистка журнала аудита Windows (EventID 1102) — попытка скрыть следы",
        "severity": 8,
        "condition": {
            "kind": "match",
            "label": "defense_evasion",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "log_cleared"}]},
        },
    },
    {
        "name": "Windows Service Installed",
        "rule_type": "persistence",
        "description": "Установлена новая служба Windows (EventID 7045/4697) — возможное закрепление",
        "severity": 6,
        "condition": {
            "kind": "match",
            "label": "persistence",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "service_installed"}]},
        },
    },
    {
        "name": "Windows Defender Malware",
        "rule_type": "malware",
        "description": "Microsoft Defender обнаружил вредонос (EventID 1116/1117)",
        "severity": 9,
        "condition": {
            "kind": "match",
            "label": "malware",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "malware_detected"}]},
        },
    },
    {
        "name": "Windows New Account",
        "rule_type": "priv_access",
        "description": "Создана новая учётная запись Windows (EventID 4720)",
        "severity": 5,
        "condition": {
            "kind": "match",
            "label": "priv_access",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "account_created"}]},
        },
    },
    {
        "name": "Malware File Detected",
        "rule_type": "malware",
        "description": "Обнаружен подозрительный/вредоносный файл на хосте",
        "severity": 9,
        "condition": {
            "kind": "match",
            "label": "malware",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "malware_file"}]},
        },
    },
    {
        "name": "Web Attack Pattern",
        "rule_type": "web",
        "description": "В запросе признаки SQL-инъекции, обхода путей или XSS",
        "severity": 7,
        "condition": {
            "kind": "match",
            "label": "web",
            "when": {
                "any": [
                    {"field": "raw", "op": "contains", "value": "union select"},
                    {"field": "raw", "op": "contains", "value": "../"},
                    {"field": "raw", "op": "contains", "value": "/etc/passwd"},
                    {"field": "raw", "op": "contains", "value": "<script"},
                ]
            },
        },
    },
    {
        "name": "Outbound Fan-out",
        "rule_type": "correlation",
        "description": "Один хост за короткое время соединяется с десятками разных адресов (возможное сканирование или маяк)",
        "severity": 6,
        "condition": {
            "kind": "correlation",
            "label": "correlation",
            "strategy": "distinct_count",
            "match": {"event_type": "network_connection"},
            "group_by": "dst_ip",
            "window_min": 5,
            "threshold": 40,
        },
    },
    {
        "name": "ML Anomaly Ensemble",
        "rule_type": "ml",
        "description": "Необычное поведение, под которое нет правила. Информационная тревога для разбора",
        "severity": 3,
        "condition": {
            "kind": "match",
            "label": "ml_anomaly",
            "when": {"all": [{"field": "ml_anomaly", "op": "eq", "value": 1}]},
        },
    },
    {
        "name": "Phishing Detected",
        "rule_type": "phishing",
        "description": "Письмо или ссылка распознаны как фишинг",
        "severity": 8,
        "condition": {
            "kind": "match",
            "label": "phishing",
            "when": {"all": [{"field": "phishing_label", "op": "eq", "value": "phishing"}]},
        },
    },
    {
        "name": "Malicious Attachment",
        "rule_type": "phishing",
        "description": "Во вложении письма найден исполняемый файл, макрос или другой признак вредоноса",
        "severity": 9,
        "condition": {
            "kind": "match",
            "label": "malware",
            "when": {"all": [{"field": "phishing_verdict", "op": "eq", "value": "malware"}]},
        },
    },
    {
        "name": "Agent Silent",
        "rule_type": "availability",
        "description": "Агент на устройстве перестал выходить на связь",
        "severity": 7,
        "condition": {
            "kind": "match",
            "label": "availability",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "agent_silent"}]},
        },
    },
    {
        "name": "Service Down",
        "rule_type": "availability",
        "description": "Отслеживаемый сервис недоступен",
        "severity": 7,
        "condition": {
            "kind": "match",
            "label": "availability",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "service_down"}]},
        },
    },
    {
        "name": "TLS Certificate Expiring",
        "rule_type": "availability",
        "description": "Сертификат HTTPS скоро истечёт — сервис станет недоступен для пользователей",
        "severity": 4,
        "condition": {
            "kind": "match",
            "label": "availability",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "tls_expiring"}]},
        },
    },
    {
        "name": "Host Resource Exhaustion",
        "rule_type": "availability",
        "description": "Устройство перегружено (CPU, память или диск выше порога): сбой или майнер",
        "severity": 5,
        "condition": {
            "kind": "match",
            "label": "availability",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "resource_exhaustion"}]},
        },
    },
    {
        "name": "HTTP Flood",
        "rule_type": "correlation",
        "description": "Слишком много HTTP-запросов с одного адреса за минуту (L7 DDoS или сканер)",
        "severity": 8,
        "condition": {
            "kind": "correlation",
            "label": "dos",
            "strategy": "count",
            "match": {"event_type": "web_request"},
            "window_min": 1,
            "threshold": 120,
        },
    },
    {
        "name": "Cron Job Modified",
        "rule_type": "persistence",
        "description": "Изменено расписание cron — возможное закрепление в Linux",
        "severity": 5,
        "condition": {
            "kind": "match",
            "label": "persistence",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "cron_modified"}]},
        },
    },
    {
        "name": "LSASS Memory Access",
        "rule_type": "cred_access",
        "description": "Процесс открыл память lsass.exe — типичный признак кражи паролей (Mimikatz, procdump)",
        "severity": 9,
        "condition": {
            "kind": "match",
            "label": "cred_access",
            "when": {"all": [
                {"field": "event_type", "op": "eq", "value": "process_access"},
                {"field": "raw", "op": "contains", "value": "lsass.exe"},
            ]},
        },
    },
    {
        "name": "Remote Thread Injection",
        "rule_type": "defense_evasion",
        "description": "Создан поток в чужом процессе (Sysmon 8) — внедрение кода",
        "severity": 7,
        "condition": {
            "kind": "match",
            "label": "defense_evasion",
            "when": {"all": [{"field": "event_type", "op": "eq", "value": "remote_thread"}]},
        },
    },
    {
        "name": "Suspicious PowerShell",
        "rule_type": "execution",
        "description": "PowerShell с закодированной командой, загрузкой из сети или известными инструментами атак",
        "severity": 8,
        "condition": {
            "kind": "match",
            "label": "malware",
            "when": {"all": [
                {"field": "event_type", "op": "in", "value": ["process_create", "powershell_script"]},
                ANY_POWERSHELL,
            ]},
        },
    },
    {
        "name": "LOLBin Proxy Execution",
        "rule_type": "execution",
        "description": "Системная утилита Windows используется для загрузки или запуска чужого кода",
        "severity": 7,
        "condition": {
            "kind": "match",
            "label": "malware",
            "when": {"all": [
                {"field": "event_type", "op": "eq", "value": "process_create"},
                ANY_LOLBIN,
            ]},
        },
    },
    {
        "name": "Admin Share Access",
        "rule_type": "lateral_movement",
        "description": "Обращение к административной шаре ADMIN$/C$ — типично для PsExec и перемещения по сети",
        "severity": 6,
        "condition": {
            "kind": "match",
            "label": "lateral_movement",
            "when": {"all": [
                {"field": "event_type", "op": "eq", "value": "file_share_access"},
                ANY_ADMIN_SHARE,
            ]},
        },
    },
    {
        "name": "Registry Run Key Persistence",
        "rule_type": "persistence",
        "description": "Изменён ключ автозапуска Run/RunOnce в реестре",
        "severity": 6,
        "condition": {
            "kind": "match",
            "label": "persistence",
            "when": {"all": [
                {"field": "event_type", "op": "eq", "value": "registry_change"},
                {"field": "raw", "op": "contains", "value": "\\currentversion\\run"},
            ]},
        },
    },
    {
        "name": "RDP Logon From Internet",
        "rule_type": "bruteforce",
        "description": "Вход по RDP с публичного адреса",
        "severity": 6,
        "condition": {
            "kind": "match",
            "label": "lateral_movement",
            "when": {"all": [
                {"field": "event_type", "op": "eq", "value": "rdp_logon"},
                {"field": "is_public_ip", "op": "eq", "value": 1},
            ]},
        },
    },
]


def load_default_rules(db) -> int:
    """Добавляет недостающие правила и синхронизирует встроенные с кодом (код — источник истины)."""
    existing = {r.name: r for r in db.query(Rule).all()}
    added = 0
    for spec in DEFAULT_RULES:
        rule = existing.get(spec["name"])
        if rule is not None:
            rule.rule_type = spec["rule_type"]
            rule.description = spec["description"]
            rule.severity = spec["severity"]
            rule.condition = json.dumps(spec["condition"])
            continue
        db.add(
            Rule(
                name=spec["name"],
                rule_type=spec["rule_type"],
                description=spec["description"],
                severity=spec["severity"],
                condition=json.dumps(spec["condition"]),
                enabled=True,
            )
        )
        added += 1
    db.commit()
    return added
