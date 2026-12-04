import ipaddress
import math
from datetime import datetime, timedelta

from sqlalchemy import func

from .. import models
from ..threat_intel import intel

FORMAT = 2

FEATURE_NAMES = [
    "failed_attempts",
    "hour_sin",
    "hour_cos",
    "is_weekend",
    "is_public_ip",
    "threat_intel_hit",
    "raw_length_log",
    "privileged_user",
    "is_failed_type",
    "src_events_5m",
    "src_failed_15m",
    "src_distinct_dst_5m",
    "src_distinct_host_5m",
    "host_events_5m",
]

NOISE_LOCAL = {
    "screen_unlock", "screen_lock", "screen_share",
    "session_event", "session_start", "session_end",
    "privacy_access", "service_state",
}

RULE_CONFIRMED_SEVERITY = 6

PRIVILEGED_USERS = {"root", "admin", "administrator", "postgres", "sudo"}
FAILED_TYPES = {"ssh_failed", "auth_failed", "sudo_failed", "login_failed", "account_lockout"}

SHORT_WINDOW = timedelta(minutes=5)
LONG_WINDOW = timedelta(minutes=15)


def _failed_attempts(event) -> int:
    extra = event.extra if isinstance(event.extra, dict) else {}
    try:
        return int(extra.get("attempts", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _is_public_ip(ip: str | None) -> int:
    if not ip:
        return 0
    try:
        return int(not ipaddress.ip_address(ip).is_private)
    except ValueError:
        return 0


def _behavioral(db, event, ts: datetime) -> dict:
    """Поведенческие признаки по сущности в окне времени.

    Считаются строго point-in-time (только события с timestamp <= текущего),
    поэтому одинаковы при обучении и при онлайн-скоринге и не дают утечки
    из будущего. Если события нет в БД (например, dry-run), всё обнуляется.
    """
    zero = {
        "src_events_5m": 0.0,
        "src_failed_15m": 0.0,
        "src_distinct_dst_5m": 0.0,
        "src_distinct_host_5m": 0.0,
        "host_events_5m": 0.0,
    }
    if db is None:
        return zero

    Event = models.Event
    short_start = ts - SHORT_WINDOW
    long_start = ts - LONG_WINDOW
    out = dict(zero)

    if event.src_ip:
        base = db.query(Event).filter(
            Event.src_ip == event.src_ip,
            Event.timestamp >= short_start,
            Event.timestamp <= ts,
        )
        out["src_events_5m"] = float(base.with_entities(func.count(Event.id)).scalar() or 0)
        out["src_distinct_dst_5m"] = float(
            base.with_entities(func.count(func.distinct(Event.dst_ip))).scalar() or 0
        )
        out["src_distinct_host_5m"] = float(
            base.with_entities(func.count(func.distinct(Event.host))).scalar() or 0
        )
        out["src_failed_15m"] = float(
            db.query(func.count(Event.id))
            .filter(
                Event.src_ip == event.src_ip,
                Event.event_type.in_(FAILED_TYPES),
                Event.timestamp >= long_start,
                Event.timestamp <= ts,
            )
            .scalar()
            or 0
        )

    if event.host:
        out["host_events_5m"] = float(
            db.query(func.count(Event.id))
            .filter(
                Event.host == event.host,
                Event.timestamp >= short_start,
                Event.timestamp <= ts,
            )
            .scalar()
            or 0
        )

    return out


def vectorize(db, event) -> list[float]:
    ts = event.timestamp or datetime.utcnow()
    user = (event.user or "").lower()
    ti_hit = 1 if (intel.lookup_ip(event.src_ip) or intel.lookup_ip(event.dst_ip)) else 0
    hour = ts.hour
    beh = _behavioral(db, event, ts)

    return [
        float(_failed_attempts(event)),
        math.sin(2 * math.pi * hour / 24),
        math.cos(2 * math.pi * hour / 24),
        float(ts.weekday() >= 5),
        float(_is_public_ip(event.src_ip)),
        float(ti_hit),
        math.log1p(len(event.raw or "")),
        float(user in PRIVILEGED_USERS),
        float((event.event_type or "") in FAILED_TYPES),
        beh["src_events_5m"],
        beh["src_failed_15m"],
        beh["src_distinct_dst_5m"],
        beh["src_distinct_host_5m"],
        beh["host_events_5m"],
    ]
