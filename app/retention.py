"""Хранение событий: фоновые события старше срока удаляются, база не растёт бесконечно.

Удаляются только события без срабатываний (важность ниже 4). Всё, что стало
доказательством тревоги, остаётся. PHANTOM_RETENTION_DAYS=0 выключает очистку.
"""

import os
import threading
import time
from datetime import timedelta

from sqlalchemy.orm import Session

from . import models
from .db import SessionLocal
from .timeutil import utcnow

RETENTION_DAYS = int(os.getenv("PHANTOM_RETENTION_DAYS", "0"))
EVIDENCE_SEVERITY = 4
INTERVAL = 6 * 3600

_started = False


def purge(db: Session, days: int = RETENTION_DAYS) -> int:
    if days <= 0:
        return 0
    cutoff = utcnow() - timedelta(days=days)
    removed = (
        db.query(models.Event)
        .filter(models.Event.timestamp < cutoff)
        .filter((models.Event.severity < EVIDENCE_SEVERITY) | models.Event.severity.is_(None))
        .delete(synchronize_session=False)
    )
    db.commit()
    return removed


def _loop() -> None:
    while True:
        db = SessionLocal()
        try:
            purge(db)
        except Exception:
            db.rollback()
        finally:
            db.close()
        time.sleep(INTERVAL)


def start() -> None:
    global _started
    if _started or RETENTION_DAYS <= 0:
        return
    _started = True
    threading.Thread(target=_loop, daemon=True, name="retention").start()
