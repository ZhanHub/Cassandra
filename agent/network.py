import ipaddress
import re
import subprocess
import sys

try:
    import psutil
except ImportError:
    psutil = None

from .client import HOSTNAME, local_user

LSOF_CONN = re.compile(r"(\S+?):(\d+)->(\S+?):(\d+)")


def _is_routable(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not parsed.is_loopback


def _event(process: str, local_ip: str | None, remote_ip: str, remote_port) -> dict:
    return {
        "source": "netwatch",
        "host": HOSTNAME,
        "user": local_user(),
        "src_ip": local_ip,
        "dst_ip": remote_ip,
        "event_type": "network_connection",
        "raw": f"{process} {local_ip}->{remote_ip}:{remote_port}",
        "extra": {"process": process, "remote_port": str(remote_port)},
    }


def _collect_lsof() -> list[dict]:
    cmd = ["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []

    events = []
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        match = LSOF_CONN.search(line)
        if not match:
            continue
        local_ip, _local_port, remote_ip, remote_port = match.groups()
        if not _is_routable(remote_ip):
            continue
        events.append(_event(parts[0], local_ip, remote_ip, remote_port))
    return events


def _process_name(pid: int | None) -> str:
    if not pid or psutil is None:
        return "-"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "-"


def _collect_psutil() -> list[dict]:
    if psutil is None:
        return []
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.AccessDenied, PermissionError):
        return []

    events = []
    for conn in connections:
        if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr:
            continue
        if not _is_routable(conn.raddr.ip):
            continue
        local_ip = conn.laddr.ip if conn.laddr else None
        events.append(_event(_process_name(conn.pid), local_ip, conn.raddr.ip, conn.raddr.port))
    return events


def collect() -> list[dict]:
    if sys.platform == "darwin":
        return _collect_lsof()
    return _collect_psutil()


def dedup_key(event: dict) -> str:
    return f"{event['extra']['process']}|{event['dst_ip']}:{event['extra']['remote_port']}"
