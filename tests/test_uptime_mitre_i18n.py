from datetime import timedelta

from app import i18n, mitre, models, uptime
from app.load_rules import DEFAULT_RULES
from app.timeutil import utcnow


def _monitor(db):
    monitor = models.Monitor(name="site", kind="http", target="https://example.org")
    db.add(monitor)
    db.commit()
    return monitor


def _result(ok, cert=None):
    return {"ok": ok, "latency_ms": 50, "error": None if ok else "timeout", "cert_expires": cert}


def test_service_goes_down_after_two_failures_and_recovers(db):
    monitor = _monitor(db)
    uptime.apply_result(db, monitor, _result(True))
    uptime.apply_result(db, monitor, _result(False))
    assert monitor.status == "up"
    uptime.apply_result(db, monitor, _result(False))
    assert monitor.status == "down"
    assert db.query(models.Alert).filter_by(rule_name="Service Down").count() == 1
    uptime.apply_result(db, monitor, _result(True))
    assert monitor.status == "up"
    assert uptime.uptime_percent(db, monitor.id) == 50.0


def test_certificate_warning_fires_once(db):
    monitor = _monitor(db)
    soon = utcnow() + timedelta(days=3)
    for _ in range(3):
        uptime.apply_result(db, monitor, _result(True, soon))
    assert db.query(models.Event).filter_by(event_type="tls_expiring").count() == 1


def test_target_validation():
    assert uptime.validate_target("http", "ftp://x") is not None
    assert uptime.validate_target("http", "https://example.org") is None
    assert uptime.validate_target("tcp", "db.local:5432") is None
    assert uptime.validate_target("tcp", "db.local") is not None


def test_tcp_probe_reports_closed_port():
    result = uptime.probe("tcp", "127.0.0.1:1")
    assert not result["ok"] and result["error"]


def test_every_security_rule_is_mapped_to_mitre():
    unmapped = {r["name"] for r in DEFAULT_RULES} - set(mitre.RULE_TECHNIQUES) - {
        "ML Anomaly Ensemble", "TLS Certificate Expiring",
    }
    assert unmapped == set()


def test_mitre_technique_ids_are_well_formed():
    for techniques in mitre.RULE_TECHNIQUES.values():
        for tech in techniques:
            assert tech.id.startswith("T") and tech.tactic in mitre.TACTICS
            assert tech.url.startswith("https://attack.mitre.org/techniques/T")


def test_translation_falls_back_to_russian():
    i18n.set_language("kk")
    assert i18n.t("Тревоги") == "Дабылдар"
    assert i18n.t("Строка без перевода") == "Строка без перевода"
    i18n.set_language("xx")
    assert i18n.t("Тревоги") == "Тревоги"


def test_language_switch_and_all_pages_render(auth_client):
    response = auth_client.get("/lang/kk", headers={"referer": "http://testserver/alerts"}, follow_redirects=False)
    assert response.headers["location"] == "/alerts"
    for path in ["/dashboard", "/events", "/alerts", "/agents", "/uptime", "/blocks", "/mitre", "/rules",
                 "/ml", "/import", "/recommendations", "/mail", "/phishing"]:
        page = auth_client.get(path)
        assert page.status_code == 200, path
    assert "Дабылдар" in auth_client.get("/alerts").text


def test_language_switch_ignores_foreign_referer(client):
    response = client.get("/lang/kk", headers={"referer": "https://evil.example/x"}, follow_redirects=False)
    assert response.headers["location"] == "/dashboard"


def test_telegram_message_and_switch(monkeypatch, db):
    from app import notify
    alert = models.Alert(id=7, rule_name="LSASS Memory Access", severity=9, description="mimikatz on WS-1")
    text = notify.format_alert(alert)
    assert "#7" in text and "T1003.001" in text
    sent = []
    monkeypatch.setattr(notify, "BOT_TOKEN", "t")
    monkeypatch.setattr(notify, "CHAT_ID", "c")
    monkeypatch.setattr(notify, "_send", lambda message: sent.append(message))
    monkeypatch.setattr(notify.threading, "Thread", lambda target, args, **kw: type("T", (), {"start": lambda self: target(*args)})())
    assert notify.alert_created(alert)
    alert.severity = 3
    assert not notify.alert_created(alert)
    assert len(sent) == 1


def test_retention_keeps_alert_evidence(db):
    from app import retention
    old = utcnow() - timedelta(days=200)
    db.add_all([
        models.Event(source="x", event_type="noise", severity=1, timestamp=old),
        models.Event(source="x", event_type="ssh_failed", severity=8, timestamp=old),
        models.Event(source="x", event_type="fresh", severity=1, timestamp=utcnow()),
    ])
    db.commit()
    assert retention.purge(db, days=90) == 1
    assert {e.event_type for e in db.query(models.Event).all()} == {"ssh_failed", "fresh"}
