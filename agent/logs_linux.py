"""Журналы аутентификации Linux: journald, а без него — /var/log/auth.log или /var/log/secure.

Агент отправляет сырые строки, а разбирает их сервер тем же парсером, что и импорт
логов: одна логика классификации на всех платформах.
"""

import os
import shutil
import subprocess

IDENTIFIERS = ["sshd", "sshd-session", "sudo", "su", "useradd", "adduser", "usermod", "passwd",
               "crontab", "CRON", "systemd-logind", "login"]
FALLBACK_FILES = ["/var/log/auth.log", "/var/log/secure"]
TAIL_LINES = 2000


def _journal(window_seconds: int) -> list[str] | None:
    if not shutil.which("journalctl"):
        return None
    cmd = ["journalctl", "--no-pager", "-q", "-o", "short", f"--since=-{int(window_seconds)}s"]
    for ident in IDENTIFIERS:
        cmd += ["-t", ident]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return [line for line in proc.stdout.splitlines() if line.strip()]


def _tail_file() -> list[str]:
    for path in FALLBACK_FILES:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return [line.rstrip("\n") for line in fh.readlines()[-TAIL_LINES:] if line.strip()]
    return []


def collect_lines(window_seconds: int) -> list[str]:
    lines = _journal(window_seconds)
    return lines if lines is not None else _tail_file()
