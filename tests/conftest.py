import os
import sys
import tempfile

import pytest

_TMP = tempfile.mkdtemp(prefix="phantom-tests-")
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_TMP}/test.db",
    "PHANTOM_SECRET_FILE": f"{_TMP}/secret",
    "PHANTOM_MODEL_PATH": f"{_TMP}/models.joblib",
    "PHANTOM_PHISHING_DIR": f"{_TMP}/no-phishing-model",
    "PHANTOM_INTEL_CACHE": f"{_TMP}/intel.json",
    "PHANTOM_QUARANTINE_DIR": f"{_TMP}/quarantine",
    "PHANTOM_QUARANTINE_ROOTS": f"{_TMP}/allowed",
    "PHANTOM_LOCAL_AGENT": "0",
    "MAIL_POLL_INTERVAL": "0",
    "PHANTOM_ADMIN_USER": "admin",
    "PHANTOM_ADMIN_PASSWORD": "Str0ng-Test-Pass",
    "PHANTOM_INGEST_KEY": "",
    "PHANTOM_UPTIME_INTERVAL": "0",
    "PHANTOM_AGENT_WATCH_INTERVAL": "0",
})
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402

from app import main, models  # noqa: E402
from app.db import Base, SessionLocal, engine  # noqa: E402
from app.load_rules import load_default_rules  # noqa: E402

ADMIN_PASSWORD = os.environ["PHANTOM_ADMIN_PASSWORD"]
ALLOWED_ROOT = os.environ["PHANTOM_QUARANTINE_ROOTS"]


@pytest.fixture(autouse=True)
def clean_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        load_default_rules(db)
        main._seed_admin(db)
    finally:
        db.close()
    from app.auth import login_throttle
    login_throttle._failures.clear()
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _from_address(app, host: str):
    async def wrapped(scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = dict(scope, client=(host, 50000))
        await app(scope, receive, send)
    return wrapped


@pytest.fixture
def client():
    return TestClient(_from_address(main.app, "127.0.0.1"))


@pytest.fixture
def auth_client(client):
    response = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD}, follow_redirects=False)
    assert response.status_code == 303
    return client


@pytest.fixture
def external_client():
    return TestClient(_from_address(main.app, "8.8.8.8"))


def make_event(**fields) -> models.Event:
    defaults = {"source": "test", "event_type": "unknown", "severity": 1}
    defaults.update(fields)
    return models.Event(**defaults)
