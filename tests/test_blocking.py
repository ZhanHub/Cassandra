import pytest

from app import blocking, models
from app.pipeline import process_event

from .conftest import make_event

ATTACKER = "45.155.205.10"


@pytest.fixture
def enforce(monkeypatch):
    monkeypatch.setattr(blocking, "MODE", "enforce")


def _brute(db, ip=ATTACKER):
    process_event(db, make_event(event_type="ssh_failed", src_ip=ip, extra={"attempts": 60}))


@pytest.mark.parametrize("ip, reason", [
    ("10.1.2.3", "частный"),
    ("127.0.0.1", "частный"),
    ("8.8.8.8", "белом списке"),
    ("104.16.1.1", "белом списке"),
    ("not-an-ip", "некорректный"),
])
def test_protected_addresses_are_never_blocked(db, ip, reason):
    assert reason in blocking.protection_reason(db, ip)


def test_own_agent_address_is_protected(db):
    db.add(models.Agent(name="a", token_hash="x" * 64, last_ip="93.184.216.34"))
    db.commit()
    assert "агент" in blocking.protection_reason(db, "93.184.216.34")


def test_suggest_mode_only_proposes(db, monkeypatch):
    monkeypatch.setattr(blocking, "MODE", "suggest")
    _brute(db)
    rows = db.query(models.IPBlock).all()
    assert len(rows) == 1 and rows[0].mode == "suggested" and not rows[0].active


def test_enforce_mode_blocks_bruteforce(db, enforce):
    _brute(db)
    block = blocking.active_for(db, ATTACKER)
    assert block is not None and block.level == 1
    assert (block.expires_at - block.created_at).total_seconds() == 15 * 60


def test_ml_anomaly_never_blocks(db, enforce):
    detection = {"rule_name": "ML Anomaly Ensemble", "severity": 9, "description": ""}
    event = make_event(src_ip=ATTACKER)
    assert blocking.handle_detection(db, detection, event, None) is None


def test_url_host_intel_does_not_block_but_c2_does(db, enforce):
    event = make_event(dst_ip=ATTACKER)
    detection = {"rule_name": "Threat Intel Match", "severity": 9, "description": ""}
    assert blocking.handle_detection(db, detection, event, None, {"category": "malware_host", "ip": ATTACKER}) is None
    block = blocking.handle_detection(db, detection, event, None, {"category": "botnet_c2", "ip": ATTACKER})
    assert block.ip == ATTACKER


def test_repeat_offender_gets_longer_block(db, enforce):
    for expected_minutes in (15, 60):
        _brute(db)
        block = blocking.active_for(db, ATTACKER)
        assert (block.expires_at - block.created_at).total_seconds() == expected_minutes * 60
        blocking.lift(db, block, "test")
        db.query(models.Alert).update({"status": "closed"})
        db.commit()


def test_circuit_breaker_downgrades_to_suggestions(db, enforce, monkeypatch):
    monkeypatch.setattr(blocking, "MAX_BLOCKS_PER_MINUTE", 2)
    for i in range(4):
        _brute(db, ip=f"45.155.205.{20 + i}")
    assert db.query(models.IPBlock).filter_by(mode="enforce").count() == 2
    assert db.query(models.IPBlock).filter_by(mode="suggested").count() == 2


def test_expired_blocks_are_lifted(db, enforce):
    _brute(db)
    block = blocking.active_for(db, ATTACKER)
    block.expires_at = block.created_at
    db.commit()
    assert blocking.active_blocks(db) == []


def test_manual_block_refuses_protected(auth_client, db):
    auth_client.post("/blocks", data={"ip": "1.1.1.1"})
    assert db.query(models.IPBlock).count() == 0
    auth_client.post("/blocks", data={"ip": ATTACKER, "reason": "test"})
    assert blocking.active_for(db, ATTACKER).source == "manual"
