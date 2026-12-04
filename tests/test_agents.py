from datetime import timedelta

from app import agents, models
from app.timeutil import utcnow


def _agent(db):
    return agents.create_agent(db, "web-1")


def test_token_is_stored_only_as_hash(db):
    agent, token = _agent(db)
    assert token.startswith("phk_")
    assert token not in (agent.token_hash, agent.token_hint)
    assert agents.authenticate(db, token).id == agent.id
    assert agents.authenticate(db, token + "x") is None
    assert agents.authenticate(db, None) is None


def test_revoked_token_is_rejected(db):
    agent, token = _agent(db)
    agent.revoked = True
    db.commit()
    assert agents.authenticate(db, token) is None


def test_heartbeat_requires_agent_token(client, db):
    assert client.post("/agent/heartbeat", json={}).status_code == 401
    _, token = _agent(db)
    response = client.post("/agent/heartbeat", headers={"x-api-key": token}, json={
        "hostname": "web-1", "os": "Linux", "version": "2.0", "metrics": {"cpu_percent": 12, "evil": "x"},
    })
    assert response.status_code == 200
    db.expire_all()
    stored = db.query(models.Agent).one()
    assert stored.status == "online"
    assert stored.metrics == {"cpu_percent": 12.0}


def test_agent_token_authorizes_ingest_from_internet(external_client, db):
    _, token = _agent(db)
    response = external_client.post("/ingest", headers={"x-api-key": token}, json={"source": "a", "event_type": "t"})
    assert response.status_code == 200
    bad = external_client.post("/ingest", headers={"x-api-key": "phk_forged"}, json={"source": "a", "event_type": "t"})
    assert bad.status_code == 401


def test_silent_agent_raises_alert_and_recovers(db):
    agent, _ = _agent(db)
    agents.heartbeat(db, agent, {"hostname": "web-1"}, "10.0.0.7")
    agent.last_seen = utcnow() - agents.SILENT_AFTER - timedelta(seconds=5)
    db.commit()
    assert agents.mark_silent(db) == 1
    assert db.query(models.Alert).filter_by(rule_name="Agent Silent").count() == 1
    agents.heartbeat(db, agent, {"hostname": "web-1"}, "10.0.0.7")
    assert agent.status == "online"
    assert db.query(models.Event).filter_by(event_type="agent_recovered").count() == 1


def test_resource_exhaustion_alert(db):
    agent, _ = _agent(db)
    agents.heartbeat(db, agent, {"metrics": {"cpu_percent": 99, "disk_percent": 40}}, "10.0.0.8")
    alert = db.query(models.Alert).filter_by(rule_name="Host Resource Exhaustion").one()
    assert "CPU 99%" in alert.description


def test_ingest_lines_parses_linux_auth_log(client, db):
    _, token = _agent(db)
    lines = [f"Dec 10 06:55:{i:02d} srv sshd[1]: Failed password for root from 198.51.100.9 port 22 ssh2" for i in range(3)]
    lines.append("Dec 10 06:56:00 srv useradd[9]: new user: name=backdoor, UID=1001")
    body = client.post("/ingest/lines", headers={"x-api-key": token}, json={"host": "srv", "lines": lines}).json()
    assert body["events"] == 4
    types = {e.event_type for e in db.query(models.Event).all()}
    assert {"ssh_failed", "account_created"} <= types


def test_blocklist_endpoint_needs_agent(client, db):
    assert client.get("/agent/blocklist").status_code == 401
    _, token = _agent(db)
    assert client.get("/agent/blocklist", headers={"authorization": f"Bearer {token}"}).json()["blocks"] == []
