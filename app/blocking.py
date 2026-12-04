"""Блокировка IP-адресов атакующих с защитой от ложных блокировок.

Принципы:
- автоматически блокируются только детекты высокой уверенности (ML — никогда);
- адреса из белого списка, частные сети, собственные агенты и критичная
  инфраструктура (DNS, CDN) не блокируются ни при каких условиях;
- блокировка временная, при повторах срок растёт (15 мин → 1 ч → 24 ч → 7 дней);
- предохранитель: слишком много блокировок за минуту — автоблок приостанавливается;
- режим по умолчанию «suggest»: система предлагает, человек подтверждает.
"""

import ipaddress
import os
from datetime import timedelta

from sqlalchemy.orm import Session

from . import models
from .threat_intel import intel
from .timeutil import utcnow

MODES = ("off", "suggest", "enforce")
MODE = os.getenv("PHANTOM_AUTOBLOCK", "suggest").strip().lower()
if MODE not in MODES:
    MODE = "suggest"

ESCALATION = [timedelta(minutes=15), timedelta(hours=1), timedelta(hours=24), timedelta(days=7)]
MANUAL_TTL = timedelta(hours=24)
REPEAT_WINDOW = timedelta(days=7)
MAX_BLOCKS_PER_MINUTE = int(os.getenv("PHANTOM_AUTOBLOCK_MAX_PER_MINUTE", "20"))

AUTO_BLOCK_RULES = {
    "Threat Intel Match",
    "SSH Bruteforce",
    "SSH Multi-Host Bruteforce",
    "Bruteforce Success Chain",
    "Windows Account Bruteforce",
    "Windows Bruteforce Success",
    "Web Attack Pattern",
    "HTTP Flood",
}

CRITICAL_INFRASTRUCTURE = [
    "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "77.88.8.8/32",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]


def _networks(specs) -> list:
    nets = []
    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        try:
            nets.append(ipaddress.ip_network(spec, strict=False))
        except ValueError:
            continue
    return nets


ALLOWLIST = _networks(CRITICAL_INFRASTRUCTURE + os.getenv("PHANTOM_BLOCK_ALLOWLIST", "").split(","))


def protection_reason(db: Session, ip: str) -> str | None:
    """Почему этот адрес нельзя блокировать (None — можно)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "некорректный IP-адрес"
    if not addr.is_global:
        return "частный, локальный или служебный адрес"
    if any(addr in net for net in ALLOWLIST):
        return "адрес в белом списке (DNS/CDN/доверенная сеть)"
    own = db.query(models.Agent.id).filter(models.Agent.last_ip == ip, models.Agent.revoked.is_(False)).first()
    if own:
        return "адрес принадлежит собственному агенту Cassandra"
    return None


def expire(db: Session) -> int:
    now = utcnow()
    rows = (
        db.query(models.IPBlock)
        .filter(models.IPBlock.active.is_(True), models.IPBlock.expires_at.isnot(None), models.IPBlock.expires_at <= now)
        .all()
    )
    for row in rows:
        row.active = False
        row.lifted_at = now
        row.lifted_by = "ttl"
    if rows:
        db.commit()
    return len(rows)


def active_for(db: Session, ip: str) -> models.IPBlock | None:
    return (
        db.query(models.IPBlock)
        .filter(models.IPBlock.ip == ip, models.IPBlock.active.is_(True))
        .first()
    )


def _pending_suggestion(db: Session, ip: str) -> models.IPBlock | None:
    return (
        db.query(models.IPBlock)
        .filter(models.IPBlock.ip == ip, models.IPBlock.mode == "suggested", models.IPBlock.lifted_at.is_(None))
        .first()
    )


def _level(db: Session, ip: str) -> int:
    since = utcnow() - REPEAT_WINDOW
    previous = (
        db.query(models.IPBlock)
        .filter(models.IPBlock.ip == ip, models.IPBlock.mode == "enforce", models.IPBlock.created_at >= since)
        .count()
    )
    return previous + 1


def _breaker_tripped(db: Session) -> bool:
    since = utcnow() - timedelta(minutes=1)
    recent = (
        db.query(models.IPBlock)
        .filter(models.IPBlock.source == "auto", models.IPBlock.mode == "enforce", models.IPBlock.created_at >= since)
        .count()
    )
    return recent >= MAX_BLOCKS_PER_MINUTE


def _enforce(db: Session, ip: str, reason: str, alert_id: int | None, source: str, ttl: timedelta | None = None):
    level = _level(db, ip)
    ttl = ttl or ESCALATION[min(level, len(ESCALATION)) - 1]
    now = utcnow()
    block = models.IPBlock(
        ip=ip, reason=reason, alert_id=alert_id, source=source, mode="enforce",
        level=level, active=True, created_at=now, expires_at=now + ttl,
    )
    db.add(block)
    db.commit()
    db.refresh(block)
    return block


def target_ip(detection: dict, event: models.Event, threat_intel: dict | None) -> str | None:
    """Чей адрес блокировать: для C2 — внешний узел из фида, для атак — источник."""
    if detection["rule_name"] == "Threat Intel Match" and threat_intel:
        if threat_intel.get("ip"):
            return threat_intel["ip"]
        listed = [ip for ip in (event.dst_ip, event.src_ip) if ip and intel.lookup_ip(ip)]
        return listed[0] if listed else event.dst_ip or event.src_ip
    return event.src_ip


def eligible(detection: dict, threat_intel: dict | None) -> bool:
    if detection["rule_name"] not in AUTO_BLOCK_RULES:
        return False
    if detection["rule_name"] == "Threat Intel Match":
        return bool(threat_intel) and threat_intel.get("category") == "botnet_c2"
    return detection.get("severity", 0) >= 7


def handle_detection(db: Session, detection: dict, event: models.Event, alert_id: int | None,
                     threat_intel: dict | None = None) -> models.IPBlock | None:
    if MODE == "off" or not eligible(detection, threat_intel):
        return None
    ip = target_ip(detection, event, threat_intel)
    if not ip or protection_reason(db, ip) or active_for(db, ip):
        return None
    reason = f"{detection['rule_name']}: {detection.get('description', '')}"[:500]
    if MODE == "suggest" or _breaker_tripped(db):
        if _pending_suggestion(db, ip):
            return None
        suggestion = models.IPBlock(
            ip=ip, reason=reason, alert_id=alert_id, source="auto", mode="suggested",
            active=False, created_at=utcnow(),
        )
        db.add(suggestion)
        db.commit()
        return suggestion
    return _enforce(db, ip, reason, alert_id, source="auto")


def block_manually(db: Session, ip: str, reason: str, alert_id: int | None, actor: str) -> tuple[models.IPBlock | None, str | None]:
    protected = protection_reason(db, ip)
    if protected:
        return None, protected
    existing = active_for(db, ip)
    if existing:
        return existing, None
    suggestion = _pending_suggestion(db, ip)
    if suggestion:
        suggestion.lifted_at = utcnow()
        suggestion.lifted_by = actor
    block = _enforce(db, ip, reason or "ручная блокировка аналитиком", alert_id, source="manual", ttl=MANUAL_TTL)
    return block, None


def lift(db: Session, block: models.IPBlock, actor: str) -> None:
    block.active = False
    block.lifted_at = utcnow()
    block.lifted_by = actor
    db.commit()


def active_blocks(db: Session) -> list[models.IPBlock]:
    expire(db)
    return (
        db.query(models.IPBlock)
        .filter(models.IPBlock.active.is_(True))
        .order_by(models.IPBlock.created_at.desc())
        .all()
    )
