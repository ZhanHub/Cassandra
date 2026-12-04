import time

from app import auth

from .conftest import ADMIN_PASSWORD


def test_password_hash_roundtrip():
    stored = auth.hash_password("correct horse")
    assert stored.startswith("pbkdf2_sha256$")
    assert auth.verify_password("correct horse", stored)
    assert not auth.verify_password("wrong", stored)


def test_session_rejects_tampering():
    token = auth.create_session(1, "hash")
    assert auth.parse_session(token) is not None
    user_id, issued, tag, signature = token.split(":")
    assert auth.parse_session(f"2:{issued}:{tag}:{signature}") is None
    assert auth.parse_session("1:9999999999:abc") is None
    assert auth.parse_session("garbage") is None


def test_session_expires(monkeypatch):
    token = auth.create_session(1, "hash")
    monkeypatch.setattr(time, "time", lambda: 10**10)
    assert auth.parse_session(token) is None


def test_password_change_invalidates_session(auth_client, db):
    from app import models
    assert auth_client.get("/api/events").status_code == 200
    user = db.query(models.User).filter_by(username="admin").one()
    user.password_hash = auth.hash_password("new-password")
    db.commit()
    assert auth_client.get("/api/events").status_code == 401


def test_default_secret_is_never_used():
    assert auth.SECRET not in auth.DEFAULT_SECRETS
    assert len(auth.SECRET) >= 32


def test_unauthenticated_api_is_blocked(client):
    assert client.get("/api/events").status_code == 401
    assert client.get("/alerts", headers={"accept": "text/html"}, follow_redirects=False).status_code == 307


def test_login_bruteforce_is_throttled(client):
    for _ in range(auth.LOGIN_MAX_FAILURES):
        assert client.post("/login", data={"username": "admin", "password": "bad"}).status_code == 401
    locked = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert locked.status_code == 429


def test_unknown_user_gets_same_error(client):
    response = client.post("/login", data={"username": "nobody", "password": "x"})
    assert response.status_code == 401


def test_cross_origin_post_is_rejected(auth_client):
    response = auth_client.post("/alerts/1/toggle", headers={"origin": "https://evil.example"})
    assert response.status_code == 403


def test_session_cookie_flags(client):
    response = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD}, follow_redirects=False)
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie


def test_security_headers(client):
    response = client.get("/login")
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_ingest_rejects_external_without_key(external_client):
    response = external_client.post("/ingest", json={"source": "x", "event_type": "t"})
    assert response.status_code == 401


def test_ingest_requires_key_when_configured(client, monkeypatch):
    from app import main
    monkeypatch.setattr(main, "INGEST_KEY", "secret-key")
    assert client.post("/ingest", json={"source": "x", "event_type": "t"}).status_code == 401
    ok = client.post("/ingest", json={"source": "x", "event_type": "t"}, headers={"x-api-key": "secret-key"})
    assert ok.status_code == 200


def test_ingest_validates_fields(client):
    bad_ip = client.post("/ingest", json={"source": "x", "event_type": "t", "src_ip": "<script>"})
    assert bad_ip.status_code == 422
    too_long = client.post("/ingest", json={"source": "x", "event_type": "t", "host": "h" * 500})
    assert too_long.status_code == 422


def test_page_size_is_capped(auth_client):
    for i in range(3):
        auth_client.post("/ingest", json={"source": "x", "event_type": "t"})
    body = auth_client.get("/api/events?limit=1000000").json()
    assert body["pages"] >= 1
    assert len(body["items"]) <= 200


def test_sample_reader_blocks_traversal(auth_client):
    response = auth_client.get("/import?sample=../.env")
    assert "SMTP_PASS" not in response.text


def test_stored_xss_is_escaped_in_dashboard_js(auth_client):
    page = auth_client.get("/dashboard").text
    assert "esc(e.host)" in page
    assert "${e.host || ''}" not in page


def test_audit_log_records_security_actions(client, db):
    from app import models
    client.post("/login", data={"username": "admin", "password": "wrong"})
    client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    client.post("/blocks", data={"ip": "45.155.205.77", "reason": "test"})
    actions = [r.action for r in db.query(models.AuditLog).order_by(models.AuditLog.id).all()]
    assert actions == ["login_failed", "login", "ip_block"]
    assert client.get("/audit").status_code == 200


def test_alert_filters_and_bulk_close(auth_client, db):
    from app import models
    for ip in ("45.155.205.1", "45.155.205.2"):
        auth_client.post("/ingest", json={"source": "x", "event_type": "ssh_failed", "src_ip": ip, "extra": {"attempts": 50}})
    auth_client.post("/ingest", json={"source": "x", "event_type": "login_success", "user": "root"})
    page = auth_client.get("/alerts?status=open&severity=high")
    assert page.status_code == 200 and "SSH Bruteforce" in page.text
    auth_client.post("/alerts/close", data={"severity": "high", "rule": "SSH Bruteforce"})
    open_rules = {a.rule_name for a in db.query(models.Alert).filter_by(status="open").all()}
    assert "SSH Bruteforce" not in open_rules and "Suspicious Root Login" in open_rules
