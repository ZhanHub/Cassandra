from sqlalchemy import JSON, Boolean, Column, DateTime, Index, Integer, String, Text
from sqlalchemy.sql import func

from .db import Base


class Event(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    source = Column(String(50))
    host = Column(String(100))
    user = Column(String(100))

    src_ip = Column(String(45), index=True)
    dst_ip = Column(String(45))

    event_type = Column(String(100), index=True)
    raw = Column(Text)
    extra = Column(JSON, nullable=True)

    severity = Column(Integer, default=1)

    __table_args__ = (
        Index("ix_events_src_ip_ts", "src_ip", "timestamp"),
        Index("ix_events_host_ts", "host", "timestamp"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    rule_name = Column(String(100))
    ml_label = Column(String(50), nullable=True)

    description = Column(Text, nullable=True)
    severity = Column(Integer, default=1)
    status = Column(String(20), default="open")

    events_ids = Column(JSON, nullable=True)

    __table_args__ = (Index("ix_alerts_rule_status_created", "rule_name", "status", "created_at"),)


class Rule(Base):
    __tablename__ = "rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False)
    rule_type = Column(String(50), nullable=True)
    description = Column(Text, nullable=True)
    condition = Column(Text, nullable=True)
    severity = Column(Integer, default=1)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class FileQuarantine(Base):
    """Файл, помещённый в карантин по решению аналитика (реальное действие).

    Файл физически переносится в защищённую папку карантина с правами 000,
    оригинал удаляется. Действие обратимо — файл можно восстановить.
    """

    __tablename__ = "file_quarantine"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, index=True, nullable=True)
    host = Column(String(100), nullable=True)

    original_path = Column(Text)
    quarantine_path = Column(Text, nullable=True)
    sha256 = Column(String(64), nullable=True)
    size = Column(Integer, nullable=True)

    # quarantined → в карантине; restored → восстановлен; error → не удалось
    status = Column(String(20), default="quarantined")
    note = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    restored_at = Column(DateTime(timezone=True), nullable=True)


class Agent(Base):
    """Устройство с установленным агентом. Токен хранится только в виде хеша."""

    __tablename__ = "agents"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    token_hint = Column(String(12))

    hostname = Column(String(100), nullable=True)
    os = Column(String(100), nullable=True)
    version = Column(String(20), nullable=True)
    last_ip = Column(String(45), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    metrics = Column(JSON, nullable=True)

    status = Column(String(20), default="new")
    revoked = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Monitor(Base):
    """Проверяемый сервис: сайт (HTTP/HTTPS) или TCP-порт."""

    __tablename__ = "monitors"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    kind = Column(String(10), default="http")
    target = Column(String(500), nullable=False)
    enabled = Column(Boolean, default=True)

    status = Column(String(20), default="unknown")
    last_checked = Column(DateTime(timezone=True), nullable=True)
    last_latency_ms = Column(Integer, nullable=True)
    last_error = Column(Text, nullable=True)
    cert_expires = Column(DateTime(timezone=True), nullable=True)
    cert_warned = Column(Boolean, default=False)
    failures = Column(Integer, default=0)

    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MonitorCheck(Base):
    __tablename__ = "monitor_checks"

    id = Column(Integer, primary_key=True, index=True)
    monitor_id = Column(Integer, index=True)
    checked_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    ok = Column(Boolean, default=False)
    latency_ms = Column(Integer, nullable=True)


class IPBlock(Base):
    """Блокировка IP: временная, с причиной, источником решения и уровнем эскалации."""

    __tablename__ = "ip_blocks"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String(45), index=True, nullable=False)
    reason = Column(Text)
    alert_id = Column(Integer, nullable=True)
    source = Column(String(20), default="auto")
    mode = Column(String(20), default="enforce")
    level = Column(Integer, default=1)

    active = Column(Boolean, default=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=True)
    lifted_at = Column(DateTime(timezone=True), nullable=True)
    lifted_by = Column(String(80), nullable=True)


class AuditLog(Base):
    """Журнал действий в консоли: кто, что и над чем сделал."""

    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    username = Column(String(80))
    ip = Column(String(45))
    action = Column(String(50), index=True)
    target = Column(String(255))
