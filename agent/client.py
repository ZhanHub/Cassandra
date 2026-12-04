import json
import os
import platform
import socket
import sys
import threading
from pathlib import Path

import requests

VERSION = "2.0.0"
HOSTNAME = socket.gethostname()
HTTP_TIMEOUT = 10
QUEUE_LIMIT = 20_000


def local_user() -> str:
    return os.getenv("USER") or os.getenv("USERNAME") or "-"


def _default_server() -> str:
    legacy = os.getenv("PHANTOM_INGEST_URL", "")
    if legacy.endswith("/ingest"):
        return legacy[: -len("/ingest")]
    return os.getenv("PHANTOM_SERVER", "http://127.0.0.1:8000")


class Client:
    """Связь агента с сервером. Если сервер недоступен, события копятся в локальной
    очереди на диске и досылаются при восстановлении связи (store-and-forward)."""

    def __init__(self, server: str | None = None, token: str | None = None, queue_dir: str | None = None):
        self.server = (server or _default_server()).rstrip("/")
        self.token = token or os.getenv("PHANTOM_AGENT_TOKEN") or os.getenv("PHANTOM_INGEST_KEY", "")
        base = Path(queue_dir or os.getenv("PHANTOM_AGENT_STATE", Path.home() / ".cassandra-agent"))
        self.queue_path = base / "queue.jsonl"
        self._lock = threading.Lock()
        self.session = requests.Session()
        if self.token:
            self.session.headers["X-API-Key"] = self.token

    def _post(self, path: str, payload: dict) -> bool:
        try:
            response = self.session.post(f"{self.server}{path}", json=payload, timeout=HTTP_TIMEOUT)
        except requests.RequestException as exc:
            print(f"[agent] {path}: сервер недоступен ({exc.__class__.__name__})", file=sys.stderr)
            return False
        if response.status_code in (401, 403):
            print(f"[agent] {path}: доступ запрещён ({response.status_code}) — проверьте токен", file=sys.stderr)
            return False
        return response.ok

    def _enqueue(self, kind: str, payload: dict) -> None:
        with self._lock:
            self.queue_path.parent.mkdir(parents=True, exist_ok=True)
            lines = self.queue_path.read_text(encoding="utf-8").splitlines() if self.queue_path.exists() else []
            lines.append(json.dumps({"kind": kind, "payload": payload}, ensure_ascii=False))
            self.queue_path.write_text("\n".join(lines[-QUEUE_LIMIT:]) + "\n", encoding="utf-8")

    def flush_queue(self) -> int:
        with self._lock:
            if not self.queue_path.exists():
                return 0
            pending = [json.loads(line) for line in self.queue_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            remaining = []
            delivered = 0
            for item in pending:
                path = "/ingest/lines" if item["kind"] == "lines" else "/ingest"
                if remaining or not self._post(path, item["payload"]):
                    remaining.append(item)
                else:
                    delivered += 1
            if remaining:
                self.queue_path.write_text("\n".join(json.dumps(i, ensure_ascii=False) for i in remaining) + "\n", encoding="utf-8")
            else:
                self.queue_path.unlink()
            return delivered

    def send_events(self, events: list[dict], dry_run: bool = False) -> int:
        sent = 0
        for event in events:
            if dry_run:
                print(json.dumps(event, ensure_ascii=False))
                sent += 1
            elif self._post("/ingest", event):
                sent += 1
            else:
                self._enqueue("event", event)
        return sent

    def send_lines(self, lines: list[str], dry_run: bool = False) -> int:
        if not lines:
            return 0
        payload = {"source": f"{platform.system().lower()}-logs", "host": HOSTNAME, "lines": lines}
        if dry_run:
            print("\n".join(lines))
            return len(lines)
        if self._post("/ingest/lines", payload):
            return len(lines)
        self._enqueue("lines", payload)
        return 0

    def heartbeat(self, metrics: dict) -> bool:
        return self._post("/agent/heartbeat", {
            "hostname": HOSTNAME,
            "os": f"{platform.system()} {platform.release()}",
            "version": VERSION,
            "metrics": metrics,
        })

    def blocklist(self) -> list[str] | None:
        try:
            response = self.session.get(f"{self.server}/agent/blocklist", timeout=HTTP_TIMEOUT)
        except requests.RequestException:
            return None
        if not response.ok:
            return None
        return [item["ip"] for item in response.json().get("blocks", [])]

