import json

from agent import firewall, logs_linux, logs_windows
from agent.client import Client


class FakeResponse:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self.ok = status < 400
        self._payload = payload or {}

    def json(self):
        return self._payload


def test_firewall_filters_invalid_private_and_server_addresses():
    v4, v6 = firewall._valid(["45.155.205.10", "10.0.0.1", "127.0.0.1", "; rm -rf /", "2001:4860::1", "45.155.205.10"],
                             "http://127.0.0.1:8000")
    assert v4 == ["45.155.205.10"]
    assert v6 == ["2001:4860::1"]


def test_nft_script_is_isolated_table():
    script = firewall._nft_script(["45.155.205.10"], [])
    assert "table inet phantom" in script
    assert "elements = { 45.155.205.10 }" in script
    assert "flush ruleset" not in script


def test_windows_agent_sends_channel_and_server_classifies(client):
    event = logs_windows._to_event({"Id": 4625, "Time": "2026-01-01T00:00:00", "Log": "Security",
                                     "Msg": "Source Network Address: 203.0.113.4"})
    assert event["src_ip"] == "203.0.113.4"
    assert event["extra"] == {"event_id": 4625, "channel": "Security", "attempts": 1}
    for log in ("Windows Defender/Operational", "Sysmon/Operational", "PowerShell/Operational"):
        assert log in logs_windows._command(60)
    sysmon = logs_windows._to_event({"Id": 10, "Log": "Microsoft-Windows-Sysmon/Operational",
                                     "Msg": "TargetImage: C:\\Windows\\system32\\lsass.exe"})
    sysmon["timestamp"] = None
    body = client.post("/ingest", json=sysmon).json()
    assert "LSASS Memory Access" in body["detections"]


def test_linux_falls_back_to_auth_log(monkeypatch, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Dec 10 06:55:46 srv sshd[1]: Failed password for root from 1.2.3.4 port 22\n")
    monkeypatch.setattr(logs_linux, "_journal", lambda window: None)
    monkeypatch.setattr(logs_linux, "FALLBACK_FILES", [str(log)])
    assert logs_linux.collect_lines(60) == ["Dec 10 06:55:46 srv sshd[1]: Failed password for root from 1.2.3.4 port 22"]


def test_client_queues_when_server_is_down_and_flushes_later(tmp_path):
    client = Client(server="http://phantom.test", token="phk_x", queue_dir=str(tmp_path))
    calls = []
    client.session.post = lambda url, json, timeout: (_ for _ in ()).throw(__import__("requests").ConnectionError())
    assert client.send_events([{"source": "a", "event_type": "t"}]) == 0
    assert client.send_lines(["line"]) == 0
    stored = [json.loads(line) for line in client.queue_path.read_text().splitlines()]
    assert [item["kind"] for item in stored] == ["event", "lines"]

    client.session.post = lambda url, json, timeout: calls.append(url) or FakeResponse(200)
    assert client.flush_queue() == 2
    assert calls == ["http://phantom.test/ingest", "http://phantom.test/ingest/lines"]
    assert not client.queue_path.exists()


def test_client_sends_token_header(tmp_path):
    client = Client(server="http://phantom.test/", token="phk_secret", queue_dir=str(tmp_path))
    assert client.server == "http://phantom.test"
    assert client.session.headers["X-API-Key"] == "phk_secret"
