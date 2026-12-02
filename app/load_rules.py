import json

from .models import Rule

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
        "description": "Ансамбль аномалий отметил событие выбросом (IF и COPOD, спор решает ECOD)",
        "severity": 7,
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
]


def load_default_rules(db) -> int:
    existing = {r.name for r in db.query(Rule).all()}
    added = 0
    for spec in DEFAULT_RULES:
        if spec["name"] in existing:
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
    if added:
        db.commit()
    return added
