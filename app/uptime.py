"""Мониторинг доступности сервисов: сайты (HTTP/HTTPS) и TCP-порты.

Каждый сервис проверяется по расписанию. Два провала подряд — сервис «упал»,
поднимается тревога; при восстановлении фиксируется событие. Для HTTPS
отслеживается срок действия сертификата: истекающий сертификат — частая
причина «внезапной» недоступности.
"""

import os
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from sqlalchemy.orm import Session

from . import models
from .db import SessionLocal
from .pipeline import process_event
from .timeutil import utcnow

INTERVAL = int(os.getenv("PHANTOM_UPTIME_INTERVAL", "60"))
TIMEOUT = 10
FAILURES_TO_DOWN = 2
CERT_WARN_DAYS = 14
HISTORY_DAYS = 7
SLOW_MS = 3000

_started = False


def _cert_expiry(host: str, port: int) -> datetime | None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                not_after = tls.getpeercert().get("notAfter")
    except (OSError, ssl.SSLError, ValueError):
        return None
    if not not_after:
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc).replace(tzinfo=None)


def _split_tcp(target: str) -> tuple[str, int]:
    host, _, port = target.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("ожидается формат host:port")
    return host.strip("[]"), int(port)


def probe(kind: str, target: str) -> dict:
    """Одна проверка. Возвращает ok, задержку, ошибку и срок сертификата."""
    started = time.monotonic()
    result = {"ok": False, "latency_ms": None, "error": None, "cert_expires": None}
    try:
        if kind == "tcp":
            host, port = _split_tcp(target)
            with socket.create_connection((host, port), timeout=TIMEOUT):
                pass
            result["ok"] = True
        else:
            response = requests.get(target, timeout=TIMEOUT, allow_redirects=True,
                                    headers={"User-Agent": "Cassandra-Uptime/1.0"})
            result["ok"] = response.status_code < 400
            result["latency_ms"] = int(response.elapsed.total_seconds() * 1000)
            if not result["ok"]:
                result["error"] = f"HTTP {response.status_code}"
            parsed = urlparse(target)
            if parsed.scheme == "https" and parsed.hostname:
                result["cert_expires"] = _cert_expiry(parsed.hostname, parsed.port or 443)
    except (requests.RequestException, OSError, ValueError) as exc:
        result["error"] = str(exc)[:300]
    if result["latency_ms"] is None:
        result["latency_ms"] = int((time.monotonic() - started) * 1000)
    return result


def validate_target(kind: str, target: str) -> str | None:
    if kind == "tcp":
        try:
            _split_tcp(target)
        except ValueError as exc:
            return str(exc)
        return None
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "адрес сайта должен начинаться с http:// или https://"
    return None


def _emit(db: Session, monitor: models.Monitor, event_type: str, raw: str) -> None:
    host = urlparse(monitor.target).hostname if monitor.kind == "http" else monitor.target.rpartition(":")[0]
    process_event(db, models.Event(
        source="phantom-uptime", host=(host or monitor.name)[:100], event_type=event_type, raw=raw,
        extra={"monitor_id": monitor.id, "target": monitor.target}, severity=1,
    ))


def apply_result(db: Session, monitor: models.Monitor, result: dict) -> None:
    previous = monitor.status
    monitor.last_checked = utcnow()
    monitor.last_latency_ms = result["latency_ms"]
    monitor.last_error = result["error"]
    if result["cert_expires"]:
        monitor.cert_expires = result["cert_expires"]
    monitor.failures = 0 if result["ok"] else (monitor.failures or 0) + 1

    if result["ok"]:
        monitor.status = "slow" if (result["latency_ms"] or 0) > SLOW_MS else "up"
    elif monitor.failures >= FAILURES_TO_DOWN:
        monitor.status = "down"
    db.add(models.MonitorCheck(monitor_id=monitor.id, checked_at=utcnow(), ok=result["ok"], latency_ms=result["latency_ms"]))
    db.commit()

    if monitor.status == "down" and previous != "down":
        _emit(db, monitor, "service_down", f"Сервис {monitor.name} ({monitor.target}) недоступен: {result['error']}")
    elif monitor.status in ("up", "slow") and previous == "down":
        _emit(db, monitor, "service_recovered", f"Сервис {monitor.name} снова доступен")

    _warn_certificate(db, monitor)


def _warn_certificate(db: Session, monitor: models.Monitor) -> None:
    expires = monitor.cert_expires
    if not expires:
        return
    left = expires - utcnow()
    expiring = left < timedelta(days=CERT_WARN_DAYS)
    if expiring and not monitor.cert_warned:
        monitor.cert_warned = True
        db.commit()
        _emit(db, monitor, "tls_expiring", f"Сертификат {monitor.target} истекает через {max(left.days, 0)} дн.")
    elif not expiring and monitor.cert_warned:
        monitor.cert_warned = False
        db.commit()


def check(db: Session, monitor: models.Monitor) -> dict:
    result = probe(monitor.kind, monitor.target)
    apply_result(db, monitor, result)
    return result


def uptime_percent(db: Session, monitor_id: int, hours: int = 24) -> float | None:
    since = utcnow() - timedelta(hours=hours)
    rows = (
        db.query(models.MonitorCheck.ok)
        .filter(models.MonitorCheck.monitor_id == monitor_id, models.MonitorCheck.checked_at >= since)
        .all()
    )
    if not rows:
        return None
    return round(100 * sum(1 for (ok,) in rows if ok) / len(rows), 2)


def _purge(db: Session) -> None:
    cutoff = utcnow() - timedelta(days=HISTORY_DAYS)
    db.query(models.MonitorCheck).filter(models.MonitorCheck.checked_at < cutoff).delete()
    db.commit()


def _loop() -> None:
    while True:
        db = SessionLocal()
        try:
            for monitor in db.query(models.Monitor).filter(models.Monitor.enabled.is_(True)).all():
                try:
                    check(db, monitor)
                except Exception:
                    db.rollback()
            _purge(db)
        except Exception:
            db.rollback()
        finally:
            db.close()
        time.sleep(INTERVAL)


def start_monitoring() -> None:
    global _started
    if _started or INTERVAL <= 0:
        return
    _started = True
    threading.Thread(target=_loop, daemon=True, name="uptime-monitor").start()
