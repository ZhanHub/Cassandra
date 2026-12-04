"""Агенты на устройствах: выдача токенов, приём пульса (heartbeat), контроль «молчания».

Агент раз в интервал присылает пульс с метриками устройства. Если пульса нет
дольше порога — это тревога: злоумышленник часто первым делом отключает средства
защиты (MITRE T1562.001). Перегрузка CPU/RAM/диска тоже поднимает тревогу —
так агент отвечает за устойчивость конкретного устройства.
"""

import hashlib
import hmac
import os
import secrets
import threading
import time
from datetime import timedelta

from sqlalchemy.orm import Session

from . import models
from .db import SessionLocal
from .pipeline import process_event
from .timeutil import utcnow

TOKEN_PREFIX = "phk_"
SILENT_AFTER = timedelta(seconds=int(os.getenv("PHANTOM_AGENT_SILENT_AFTER", "180")))
WATCH_INTERVAL = int(os.getenv("PHANTOM_AGENT_WATCH_INTERVAL", "30"))
RESOURCE_LIMIT = float(os.getenv("PHANTOM_RESOURCE_LIMIT", "95"))
RESOURCE_KEYS = {"cpu_percent": "CPU", "memory_percent": "RAM", "disk_percent": "диск"}
METRIC_KEYS = set(RESOURCE_KEYS) | {"uptime_s", "process_count", "boot_time"}

_started = False


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_agent(db: Session, name: str) -> tuple[models.Agent, str]:
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    agent = models.Agent(name=name.strip()[:100] or "agent", token_hash=_hash(token), token_hint=token[:10], status="new")
    db.add(agent)
    db.commit()
    db.refresh(agent)
    return agent, token


def authenticate(db: Session, token: str | None) -> models.Agent | None:
    if not token or not token.startswith(TOKEN_PREFIX):
        return None
    digest = _hash(token)
    agent = db.query(models.Agent).filter(models.Agent.token_hash == digest).first()
    if agent is None or agent.revoked or not hmac.compare_digest(agent.token_hash, digest):
        return None
    return agent


def _clean_metrics(raw: dict | None) -> dict:
    out = {}
    for key, value in (raw or {}).items():
        if key in METRIC_KEYS and isinstance(value, (int, float)):
            out[key] = round(float(value), 1)
    return out


def _emit(db: Session, agent: models.Agent, event_type: str, raw: str, extra: dict | None = None) -> None:
    process_event(db, models.Event(
        source="cassandra-agent-watch",
        host=agent.hostname or agent.name,
        src_ip=agent.last_ip,
        event_type=event_type,
        raw=raw,
        extra={"agent_id": agent.id, **(extra or {})},
        severity=1,
    ))


def heartbeat(db: Session, agent: models.Agent, payload: dict, client_ip: str | None) -> None:
    was_silent = agent.status == "silent"
    agent.hostname = str(payload.get("hostname") or agent.hostname or "")[:100] or None
    agent.os = str(payload.get("os") or agent.os or "")[:100] or None
    agent.version = str(payload.get("version") or agent.version or "")[:20] or None
    agent.last_ip = client_ip or agent.last_ip
    agent.last_seen = utcnow()
    agent.metrics = _clean_metrics(payload.get("metrics"))
    agent.status = "online"
    db.commit()

    if was_silent:
        _emit(db, agent, "agent_recovered", f"Агент {agent.name} снова на связи")
    overloaded = {
        label: agent.metrics[key]
        for key, label in RESOURCE_KEYS.items()
        if agent.metrics.get(key, 0) >= RESOURCE_LIMIT
    }
    if overloaded:
        details = ", ".join(f"{label} {value:.0f}%" for label, value in overloaded.items())
        _emit(db, agent, "resource_exhaustion", f"Перегрузка устройства {agent.name}: {details}", {"metrics": agent.metrics})


def mark_silent(db: Session) -> int:
    threshold = utcnow() - SILENT_AFTER
    agents = (
        db.query(models.Agent)
        .filter(models.Agent.status == "online", models.Agent.revoked.is_(False), models.Agent.last_seen < threshold)
        .all()
    )
    for agent in agents:
        agent.status = "silent"
        db.commit()
        _emit(db, agent, "agent_silent",
              f"Агент {agent.name} не выходит на связь дольше {int(SILENT_AFTER.total_seconds())} с: "
              f"устройство выключено, потеряло сеть или защиту отключили")
    return len(agents)


def is_online(agent: models.Agent) -> bool:
    return bool(agent.last_seen) and agent.status == "online" and utcnow() - agent.last_seen < SILENT_AFTER


def _loop() -> None:
    while True:
        time.sleep(WATCH_INTERVAL)
        db = SessionLocal()
        try:
            mark_silent(db)
        except Exception:
            db.rollback()
        finally:
            db.close()


def start_watchdog() -> None:
    global _started
    if _started or WATCH_INTERVAL <= 0:
        return
    _started = True
    threading.Thread(target=_loop, daemon=True, name="agent-watchdog").start()
