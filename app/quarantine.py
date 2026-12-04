"""Карантин файлов — реальное действие реагирования (по решению аналитика).

Файл физически переносится в защищённую папку карантина, ему выставляются права
000 (никто не может его запустить/прочитать), оригинал исчезает с прежнего места.
Действие обратимо: restore_file() возвращает файл назад. Автоматического удаления
нет специально — деструктивное действие всегда инициирует человек.
"""

import hashlib
import os
import shutil
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from . import models

QUARANTINE_DIR = os.getenv("PHANTOM_QUARANTINE_DIR", "data/quarantine")
QUARANTINE_ROOTS = [
    os.path.realpath(os.path.expanduser(p))
    for p in os.getenv("PHANTOM_QUARANTINE_ROOTS", "data/demo_targets").split(os.pathsep)
    if p.strip()
]


def _inside_allowed_root(path: str) -> bool:
    """Путь приходит из события (его может прислать кто угодно через /ingest), поэтому
    действовать разрешено только внутри явно разрешённых каталогов, без symlink-обходов."""
    real = os.path.realpath(path)
    return any(os.path.commonpath([real, root]) == root for root in QUARANTINE_ROOTS)


def _resolve(file_path: str) -> str | None:
    abspath = os.path.abspath(os.path.expanduser(file_path))
    if os.path.islink(abspath) or not _inside_allowed_root(abspath):
        return None
    return abspath


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def target_from_events(events) -> str | None:
    """Достаёт путь к подозрительному файлу из связанных событий."""
    for e in events or []:
        extra = e.extra if isinstance(e.extra, dict) else {}
        path = extra.get("file_path") or extra.get("path")
        if path and isinstance(path, str) and path.strip():
            return path.strip()
    return None


def get_for_alert(db: Session, alert_id: int) -> "models.FileQuarantine | None":
    return (
        db.query(models.FileQuarantine)
        .filter(models.FileQuarantine.alert_id == alert_id)
        .order_by(models.FileQuarantine.id.desc())
        .first()
    )


def quarantine_file(db: Session, alert_id: int | None, file_path: str, host: str | None = None):
    """Помещает файл в карантин. Возвращает запись FileQuarantine (в т.ч. при ошибке)."""
    record = models.FileQuarantine(
        alert_id=alert_id,
        host=host,
        original_path=file_path,
        status="quarantined",
    )

    abspath = _resolve(file_path)
    if abspath is None:
        record.status = "error"
        record.note = "Путь вне разрешённых каталогов карантина (PHANTOM_QUARANTINE_ROOTS) — действие отклонено."
        db.add(record)
        db.commit()
        db.refresh(record)
        return record
    if not os.path.isfile(abspath):
        record.status = "error"
        record.note = "Файл не найден на диске (возможно, уже удалён или это удалённый хост)."
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    try:
        record.sha256 = _sha256(abspath)
        record.size = os.path.getsize(abspath)

        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        base = os.path.basename(abspath)
        digest = (record.sha256 or "nohash")[:12]
        dest = os.path.join(QUARANTINE_DIR, f"{digest}__{base}.quarantine")

        shutil.move(abspath, dest)
        os.chmod(dest, 0o000)  # запрет любого доступа/запуска

        record.quarantine_path = dest
        record.note = "Файл изолирован: перемещён в карантин, права 000, запуск невозможен."
    except OSError as exc:
        record.status = "error"
        record.note = f"Не удалось изолировать файл: {exc}"

    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def restore_file(db: Session, record: "models.FileQuarantine") -> bool:
    """Возвращает файл из карантина на исходное место."""
    if record.status != "quarantined" or not record.quarantine_path:
        return False
    if not os.path.isfile(record.quarantine_path):
        record.status = "error"
        record.note = "Файл в карантине отсутствует, восстановить нечего."
        db.commit()
        return False

    try:
        dest = _resolve(record.original_path)
        if dest is None:
            record.note = "Исходный путь вне разрешённых каталогов — восстановление отклонено."
            db.commit()
            return False
        if os.path.exists(dest):
            record.note = "На исходном месте уже есть файл — восстановление отклонено, чтобы не перезаписать его."
            db.commit()
            return False
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        os.chmod(record.quarantine_path, 0o600)
        shutil.move(record.quarantine_path, dest)
        record.status = "restored"
        record.restored_at = datetime.now(timezone.utc)
        record.note = "Файл восстановлен аналитиком на исходное место."
        db.commit()
        return True
    except OSError as exc:
        record.note = f"Не удалось восстановить файл: {exc}"
        db.commit()
        return False
