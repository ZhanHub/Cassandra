import hashlib
import ipaddress
from datetime import datetime

from ..threat_intel import intel

FEATURE_NAMES = [
    "failed_attempts",
    "hour_of_day",
    "day_of_week",
    "is_public_ip",
    "threat_intel_hit",
    "raw_length",
    "event_type_hash",
    "has_src_ip",
    "has_dst_ip",
    "privileged_user",
]

PRIVILEGED_USERS = {"root", "admin", "administrator", "postgres", "sudo"}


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


def _event_type_hash(event_type: str | None) -> float:
    if not event_type:
        return 0.0
    digest = hashlib.sha1(event_type.encode()).hexdigest()
    return (int(digest[:8], 16) % 1000) / 1000.0


def vectorize(event) -> list[float]:
    ts = event.timestamp or datetime.utcnow()
    user = (event.user or "").lower()
    ti_hit = 1 if (intel.lookup_ip(event.src_ip) or intel.lookup_ip(event.dst_ip)) else 0

    return [
        float(_failed_attempts(event)),
        float(ts.hour),
        float(ts.weekday()),
        float(_is_public_ip(event.src_ip)),
        float(ti_hit),
        float(len(event.raw or "")),
        _event_type_hash(event.event_type),
        float(bool(event.src_ip)),
        float(bool(event.dst_ip)),
        float(user in PRIVILEGED_USERS),
    ]
