import os

from app import models, quarantine

from .conftest import ALLOWED_ROOT


def _write(path: str, content: str = "payload") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(content)
    return path


def test_quarantine_outside_allowed_root_is_refused(db, tmp_path):
    victim = _write(str(tmp_path / "victim.txt"))
    record = quarantine.quarantine_file(db, None, victim)
    assert record.status == "error"
    assert os.path.exists(victim)


def test_quarantine_symlink_escape_is_refused(db, tmp_path):
    victim = _write(str(tmp_path / "secret.txt"))
    link = os.path.join(ALLOWED_ROOT, "link.txt")
    os.makedirs(ALLOWED_ROOT, exist_ok=True)
    if os.path.lexists(link):
        os.remove(link)
    os.symlink(victim, link)
    record = quarantine.quarantine_file(db, None, link)
    assert record.status == "error"
    assert os.path.exists(victim)


def test_quarantine_and_restore_inside_allowed_root(db):
    target = _write(os.path.join(ALLOWED_ROOT, "dropper.bin"), "evil")
    record = quarantine.quarantine_file(db, None, target)
    assert record.status == "quarantined"
    assert not os.path.exists(target)
    assert oct(os.stat(record.quarantine_path).st_mode)[-3:] == "000"
    assert quarantine.restore_file(db, record)
    assert open(target).read() == "evil"


def test_restore_never_overwrites_existing_file(db):
    target = _write(os.path.join(ALLOWED_ROOT, "dup.bin"), "original")
    record = quarantine.quarantine_file(db, None, target)
    _write(target, "attacker")
    assert not quarantine.restore_file(db, record)
    assert open(target).read() == "attacker"


def test_target_from_events_reads_file_path():
    event = models.Event(extra={"file_path": " /tmp/x "})
    assert quarantine.target_from_events([event]) == "/tmp/x"
