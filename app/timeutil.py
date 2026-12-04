"""Единое время проекта — Алматы (UTC+5, без перехода на летнее время)."""

from datetime import datetime, timedelta, timezone

ALMATY = timezone(timedelta(hours=5), name="Asia/Almaty")


def now_almaty() -> datetime:
    """Текущее время в Алматы (aware)."""
    return datetime.now(ALMATY)


def to_almaty(value: datetime | None) -> datetime | None:
    """Приводит datetime к Алматы. Naive-время считаем UTC (так его пишет БД)."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(ALMATY)


def fmt_almaty(value, with_seconds: bool = True) -> str:
    """Форматирует время для интерфейса: 25.06.2026 14:05:30 (+05)."""
    dt = to_almaty(value) if isinstance(value, datetime) else None
    if dt is None:
        return "—"
    pattern = "%d.%m.%Y %H:%M:%S" if with_seconds else "%d.%m.%Y %H:%M"
    return dt.strftime(pattern)


def utcnow() -> datetime:
    """Текущее время UTC без tzinfo — в таком виде время хранится в БД."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
