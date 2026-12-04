from sqlalchemy.orm import Session

from . import models
from .timeutil import utcnow


def record(db: Session, username: str | None, ip: str | None, action: str, target: str = "") -> None:
    db.add(models.AuditLog(
        created_at=utcnow(), username=(username or "—")[:80], ip=(ip or "")[:45],
        action=action[:50], target=str(target)[:255],
    ))
    db.commit()


def recent(db: Session, limit: int = 200) -> list[models.AuditLog]:
    return db.query(models.AuditLog).order_by(models.AuditLog.id.desc()).limit(limit).all()
