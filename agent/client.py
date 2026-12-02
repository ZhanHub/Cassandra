import json
import os
import socket
import sys

import requests

INGEST_URL = os.getenv("PHANTOM_INGEST_URL", "http://127.0.0.1:8000/ingest")
HOSTNAME = socket.gethostname()
HTTP_TIMEOUT = 5


def local_user() -> str:
    return os.getenv("USER") or os.getenv("USERNAME") or "-"


def post_events(events: list[dict], dry_run: bool = False) -> int:
    sent = 0
    for event in events:
        if dry_run:
            print(json.dumps(event, ensure_ascii=False))
            sent += 1
            continue
        try:
            if requests.post(INGEST_URL, json=event, timeout=HTTP_TIMEOUT).ok:
                sent += 1
        except requests.RequestException as exc:
            print(f"ingest error: {exc}", file=sys.stderr)
    return sent
