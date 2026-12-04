"""Классификация событий Windows по журналу (каналу) и номеру события.

Номера событий пересекаются между журналами (например, 1 — запуск процесса
в Sysmon, но совсем другое в Application), поэтому тип определяется по паре
«канал + EventID». Агенты присылают канал и номер, классифицирует сервер.
"""

SECURITY_SYSTEM = {
    4624: "login_success",
    4625: "auth_failed",
    4634: "logoff",
    4647: "logoff",
    4648: "login_success",
    4672: "priv_access",
    4688: "process_create",
    4697: "service_installed",
    4720: "account_created",
    4722: "account_change",
    4723: "password_change",
    4724: "password_change",
    4725: "account_change",
    4738: "account_change",
    4740: "account_lockout",
    4767: "account_change",
    4768: "kerberos_tgt",
    4769: "kerberos_ticket",
    4771: "auth_failed",
    5140: "file_share_access",
    5145: "file_share_access",
    5156: "network_connection",
    1102: "log_cleared",
    104: "log_cleared",
    7036: "service_state",
    7040: "service_state",
    7045: "service_installed",
    1116: "malware_detected",
    1117: "malware_detected",
}

SYSMON = {
    1: "process_create",
    3: "network_connection",
    7: "image_load",
    8: "remote_thread",
    10: "process_access",
    11: "file_create",
    12: "registry_change",
    13: "registry_change",
    14: "registry_change",
    22: "dns_query",
    25: "process_tampering",
}

BY_CHANNEL = {
    "microsoft-windows-sysmon/operational": SYSMON,
    "microsoft-windows-powershell/operational": {4103: "powershell_script", 4104: "powershell_script"},
    "microsoft-windows-terminalservices-remoteconnectionmanager/operational": {1149: "rdp_logon"},
}


def classify(channel: str | None, event_id: int) -> str:
    table = BY_CHANNEL.get((channel or "").strip().lower())
    if table is not None:
        return table.get(event_id, "windows_event")
    return SECURITY_SYSTEM.get(event_id, "windows_event")
