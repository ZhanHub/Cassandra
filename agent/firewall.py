"""Применение списка блокировок на firewall устройства (только с флагом --enforce-blocks).

Linux — отдельная таблица nftables `phantom` (не трогает чужие правила),
Windows — правила `Cassandra-Block-In/Out` в Windows Defender Firewall.
Каждый адрес проверяется как IP до передачи в системную команду; адрес сервера
Cassandra не блокируется никогда, чтобы агент не отрезал себя от управления.
"""

import ipaddress
import shutil
import socket
import subprocess
import sys
from urllib.parse import urlparse

RULE_PREFIX = "Cassandra-Block"


def _valid(ips: list[str], server: str) -> tuple[list[str], list[str]]:
    protected = set()
    host = urlparse(server).hostname
    if host:
        try:
            protected = {info[4][0] for info in socket.getaddrinfo(host, None)}
        except socket.gaierror:
            pass
    v4, v6 = [], []
    for raw in ips:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if not addr.is_global or str(addr) in protected:
            continue
        (v4 if addr.version == 4 else v6).append(str(addr))
    return sorted(set(v4)), sorted(set(v6))


def _run(cmd: list[str], stdin: str | None = None) -> bool:
    try:
        proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[agent] firewall: {exc}", file=sys.stderr)
        return False
    if proc.returncode != 0:
        print(f"[agent] firewall: {proc.stderr.strip()[:300]}", file=sys.stderr)
    return proc.returncode == 0


def _nft_script(v4: list[str], v6: list[str]) -> str:
    def elements(items):
        return f"elements = {{ {', '.join(items)} }}" if items else ""
    return "\n".join([
        "table inet phantom",
        "delete table inet phantom",
        "table inet phantom {",
        f"  set blocked4 {{ type ipv4_addr; {elements(v4)} }}",
        f"  set blocked6 {{ type ipv6_addr; {elements(v6)} }}",
        "  chain input { type filter hook input priority -10; policy accept;",
        "    ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }",
        "  chain output { type filter hook output priority -10; policy accept;",
        "    ip daddr @blocked4 drop; ip6 daddr @blocked6 drop; }",
        "}",
    ]) + "\n"


def _apply_linux(v4: list[str], v6: list[str]) -> bool:
    if not shutil.which("nft"):
        print("[agent] firewall: nftables не найден", file=sys.stderr)
        return False
    return _run(["nft", "-f", "-"], stdin=_nft_script(v4, v6))


def _apply_windows(ips: list[str]) -> bool:
    for direction in ("in", "out"):
        name = f"{RULE_PREFIX}-{direction.capitalize()}"
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
        if ips and not _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}",
                             f"dir={direction}", "action=block", f"remoteip={','.join(ips)}"]):
            return False
    return True


def apply(ips: list[str], server: str) -> int:
    v4, v6 = _valid(ips, server)
    if sys.platform.startswith("linux"):
        ok = _apply_linux(v4, v6)
    elif sys.platform.startswith("win"):
        ok = _apply_windows(v4 + v6)
    else:
        print("[agent] firewall: применение блокировок поддерживается на Linux и Windows", file=sys.stderr)
        return 0
    return len(v4) + len(v6) if ok else 0
