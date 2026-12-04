"""Единый конвейер обработки события.

Любая точка входа (HTTP /ingest, импорт логов, фишинг-консоль, встроенный
локальный сборщик телеметрии) сохраняет событие и прогоняет его через анализ
одинаково. Это гарантирует, что детект и тревоги создаются по одной логике.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from . import blocking, models, notify
from .windows_events import classify as classify_windows
from .ml.detector import analyze


def _normalize_ts(event: models.Event) -> None:
    """Хранить время единообразно в UTC (naive). Aware-время (например, +05 от
    macOS-логов или агента) приводим к UTC, иначе SQLite теряет смещение и время
    потом сдвигается повторно при показе в Алматы."""
    ts = event.timestamp
    if ts is not None and ts.tzinfo is not None:
        event.timestamp = ts.astimezone(timezone.utc).replace(tzinfo=None)


DEDUP_WINDOW = timedelta(minutes=10)
DEDUP_SCAN_LIMIT = 25
MAX_EVENTS_PER_ALERT = 500
NO_DEDUP_LABELS = {"phishing"}


def _entity(event: Optional[models.Event]) -> Optional[str]:
    if event is None:
        return None
    return event.src_ip or event.dst_ip or event.host or event.user


def _open_duplicate(db: Session, det: dict, event: models.Event) -> Optional[models.Alert]:
    """Открытая тревога того же правила по той же сущности за последние минуты.

    Без этого серия из сотен однотипных событий (перебор пароля, скан портов)
    порождала сотни одинаковых тревог и топила аналитика в шуме.
    """
    entity = _entity(event)
    if entity is None or det.get("ml_label") in NO_DEDUP_LABELS:
        return None
    since = datetime.now(timezone.utc).replace(tzinfo=None) - DEDUP_WINDOW
    candidates = (
        db.query(models.Alert)
        .filter(models.Alert.rule_name == det["rule_name"])
        .filter(models.Alert.status == "open")
        .filter(models.Alert.created_at >= since)
        .order_by(models.Alert.id.desc())
        .limit(DEDUP_SCAN_LIMIT)
        .all()
    )
    for alert in candidates:
        ids = alert.events_ids if isinstance(alert.events_ids, list) else []
        if ids and _entity(db.get(models.Event, ids[0])) == entity:
            return alert
    return None


def _merge(alert: models.Alert, det: dict, event_ids: List[int]) -> None:
    current = alert.events_ids if isinstance(alert.events_ids, list) else []
    merged = current + [i for i in event_ids if i not in current]
    alert.events_ids = merged[:MAX_EVENTS_PER_ALERT]
    alert.severity = max(alert.severity or 1, det["severity"])
    alert.description = det["description"]


def _normalize_type(event: models.Event) -> None:
    """Агенты Windows присылают канал и номер события, тип определяет сервер."""
    extra = event.extra if isinstance(event.extra, dict) else {}
    if event.event_type == "windows_event" and extra.get("event_id"):
        try:
            event.event_type = classify_windows(extra.get("channel"), int(extra["event_id"]))
        except (TypeError, ValueError):
            pass


def process_event(db: Session, event: models.Event) -> Tuple[dict, List[int]]:
    """Сохраняет событие, прогоняет через детект, создаёт тревоги."""
    _normalize_ts(event)
    _normalize_type(event)
    db.add(event)
    db.commit()
    db.refresh(event)

    result = analyze(db, event)
    event.severity = result["severity"]
    db.commit()

    created: List[int] = []
    for det in result["detections"]:
        alert_id = _record_alert(db, det, event, created)
        blocking.handle_detection(db, det, event, alert_id, result.get("threat_intel"))

    return result, created


def _record_alert(db: Session, det: dict, event: models.Event, created: List[int]) -> int:
    event_ids = det.get("events_ids") or [event.id]
    duplicate = _open_duplicate(db, det, event)
    if duplicate is not None:
        _merge(duplicate, det, event_ids)
        db.commit()
        return duplicate.id
    alert = models.Alert(
        rule_name=det["rule_name"],
        ml_label=det.get("ml_label"),
        description=det["description"],
        severity=det["severity"],
        status="open",
        events_ids=event_ids,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    created.append(alert.id)
    notify.alert_created(alert)
    return alert.id
