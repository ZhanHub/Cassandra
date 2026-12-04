"""Привязка правил Cassandra к матрице MITRE ATT&CK (Enterprise)."""

from dataclasses import dataclass

ATTACK_URL = "https://attack.mitre.org/techniques/{path}/"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return ATTACK_URL.format(path=self.id.replace(".", "/"))


TACTICS = [
    "Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Command and Control", "Impact",
]

TACTIC_LABELS = {
    "Reconnaissance": "Разведка",
    "Initial Access": "Первичный доступ",
    "Execution": "Выполнение",
    "Persistence": "Закрепление",
    "Privilege Escalation": "Повышение привилегий",
    "Defense Evasion": "Обход защиты",
    "Credential Access": "Доступ к учётным данным",
    "Discovery": "Исследование",
    "Lateral Movement": "Перемещение по сети",
    "Command and Control": "Управление (C2)",
    "Impact": "Воздействие",
}

T = Technique

RULE_TECHNIQUES: dict[str, list[Technique]] = {
    "Threat Intel Match": [T("T1071", "Application Layer Protocol", "Command and Control")],
    "SSH Bruteforce": [T("T1110.001", "Password Guessing", "Credential Access")],
    "SSH Multi-Host Bruteforce": [T("T1110.003", "Password Spraying", "Credential Access")],
    "Bruteforce Success Chain": [
        T("T1110", "Brute Force", "Credential Access"),
        T("T1078", "Valid Accounts", "Initial Access"),
    ],
    "Suspicious Root Login": [T("T1078.003", "Local Accounts", "Privilege Escalation")],
    "Sudo Failure": [T("T1548.003", "Sudo and Sudo Caching", "Privilege Escalation")],
    "Invalid User SSH": [T("T1110.001", "Password Guessing", "Credential Access")],
    "Account Lockout": [T("T1110", "Brute Force", "Credential Access")],
    "Suspicious Outbound Port": [T("T1571", "Non-Standard Port", "Command and Control")],
    "Windows Account Bruteforce": [T("T1110.003", "Password Spraying", "Credential Access")],
    "Windows Bruteforce Success": [
        T("T1110", "Brute Force", "Credential Access"),
        T("T1078", "Valid Accounts", "Initial Access"),
    ],
    "Windows Log Cleared": [T("T1070.001", "Clear Windows Event Logs", "Defense Evasion")],
    "Windows Service Installed": [T("T1543.003", "Windows Service", "Persistence")],
    "Windows Defender Malware": [T("T1204.002", "Malicious File", "Execution")],
    "Windows New Account": [T("T1136.001", "Local Account", "Persistence")],
    "Malware File Detected": [T("T1204.002", "Malicious File", "Execution")],
    "Web Attack Pattern": [T("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "Outbound Fan-out": [T("T1046", "Network Service Discovery", "Discovery")],
    "Agent Silent": [T("T1562.001", "Disable or Modify Tools", "Defense Evasion")],
    "Service Down": [T("T1499", "Endpoint Denial of Service", "Impact")],
    "Host Resource Exhaustion": [T("T1496", "Resource Hijacking", "Impact")],
    "HTTP Flood": [T("T1499.002", "Service Exhaustion Flood", "Impact")],
    "LSASS Memory Access": [T("T1003.001", "LSASS Memory", "Credential Access")],
    "Remote Thread Injection": [T("T1055", "Process Injection", "Defense Evasion")],
    "Suspicious PowerShell": [T("T1059.001", "PowerShell", "Execution")],
    "LOLBin Proxy Execution": [T("T1218", "System Binary Proxy Execution", "Defense Evasion")],
    "Admin Share Access": [T("T1021.002", "SMB/Windows Admin Shares", "Lateral Movement")],
    "Registry Run Key Persistence": [T("T1547.001", "Registry Run Keys / Startup Folder", "Persistence")],
    "RDP Logon From Internet": [T("T1021.001", "Remote Desktop Protocol", "Lateral Movement")],
    "Cron Job Modified": [T("T1053.003", "Cron", "Persistence")],
    "Phishing Detected": [T("T1566", "Phishing", "Initial Access")],
    "Malicious Attachment": [T("T1566.001", "Spearphishing Attachment", "Initial Access")],
}


def techniques_for(rule_name: str | None) -> list[Technique]:
    return RULE_TECHNIQUES.get(rule_name or "", [])


def coverage(rule_names: set[str], fired: dict[str, int]) -> list[dict]:
    """Матрица покрытия: тактика → техники, которые ловят включённые правила."""
    by_tactic: dict[str, dict[str, dict]] = {t: {} for t in TACTICS}
    for rule, techniques in RULE_TECHNIQUES.items():
        if rule not in rule_names:
            continue
        for tech in techniques:
            cell = by_tactic.setdefault(tech.tactic, {}).setdefault(
                tech.id, {"technique": tech, "rules": [], "alerts": 0}
            )
            cell["rules"].append(rule)
            cell["alerts"] += fired.get(rule, 0)
    return [
        {
            "tactic": tactic,
            "label": TACTIC_LABELS.get(tactic, tactic),
            "cells": sorted(cells.values(), key=lambda c: c["technique"].id),
        }
        for tactic, cells in by_tactic.items()
    ]
