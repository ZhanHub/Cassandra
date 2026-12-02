from sqlalchemy import JSON, Boolean, Column, DateTime, Integer, String, Text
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
