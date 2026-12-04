import hmac
from contextlib import asynccontextmanager
import ipaddress
import json
import os
import secrets
import sys
import threading
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlencode, urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from . import agents as agent_service, audit, blocking, i18n, mitre, models, quarantine as qmod, retention, uptime
from .auth import (
    COOKIE_NAME,
    SESSION_TTL,
    create_session,
    hash_password,
    login_throttle,
    parse_session,
    session_matches,
    verify_or_burn,
)
from .collector import start_collector
from .db import Base, SessionLocal, engine, ensure_indexes, get_db
from .load_rules import load_default_rules
from .log_import import parse_logs
from .ml.engine import engine as ml_engine
from .pipeline import process_event as _process_event
from .recommendations import recommend
from .threat_intel import intel
from .timeutil import fmt_almaty

MACHINE_PATHS = {"/ingest", "/ingest/lines", "/agent/heartbeat", "/agent/blocklist"}
PUBLIC_PATHS = {"/login", "/healthz", "/lang/ru", "/lang/kk"} | MACHINE_PATHS
MAX_LINES_PER_BATCH = 5000
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
INGEST_KEY = os.getenv("PHANTOM_INGEST_KEY", "").strip()
COOKIE_SECURE = os.getenv("PHANTOM_COOKIE_SECURE", "0").strip().lower() in ("1", "true", "yes", "on")
MAX_PAGE_SIZE = 200
MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_EVENTS = 20_000
MAX_TRAIN_EVENTS = 50_000

SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' data: https://cdnjs.cloudflare.com https://fonts.gstatic.com https://cdn.jsdelivr.net; "
        "img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
}

Base.metadata.create_all(bind=engine)
ensure_indexes()

templates = Jinja2Templates(directory="app/templates")
templates.env.filters["almaty"] = fmt_almaty
templates.env.filters["almaty_short"] = lambda v: fmt_almaty(v, with_seconds=False)
templates.env.globals["techniques_for"] = mitre.techniques_for
templates.env.globals["t"] = i18n.t
templates.env.globals["lang"] = i18n.current_language
templates.env.globals["langs"] = i18n.LANGS

RECENT_WINDOW = timedelta(days=7)


class EventIn(BaseModel):
    timestamp: Optional[datetime] = None
    source: str = Field(min_length=1, max_length=50)
    host: Optional[str] = Field(default=None, max_length=100)
    user: Optional[str] = Field(default=None, max_length=100)
    src_ip: Optional[str] = Field(default=None, max_length=45)
    dst_ip: Optional[str] = Field(default=None, max_length=45)
    event_type: str = Field(min_length=1, max_length=100)
    raw: Optional[str] = Field(default=None, max_length=20_000)
    extra: Optional[dict] = None

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _valid_ip(cls, value: Optional[str]) -> Optional[str]:
        if value is None or value == "":
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise ValueError("must be a valid IPv4/IPv6 address") from exc

    @field_validator("extra")
    @classmethod
    def _small_extra(cls, value: Optional[dict]) -> Optional[dict]:
        if value is not None and len(repr(value)) > 20_000:
            raise ValueError("extra is too large")
        return value


def _clamp_page(page: int, limit: int) -> tuple[int, int]:
    return max(page, 1), min(max(limit, 1), MAX_PAGE_SIZE)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _is_internal_client(request: Request) -> bool:
    try:
        addr = ipaddress.ip_address(_client_ip(request))
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private


def _refresh_intel() -> None:
    try:
        intel.refresh()
    except Exception:
        pass


def _startup() -> None:
    _security_warnings()
    db = SessionLocal()
    try:
        load_default_rules(db)
        _seed_admin(db)
    finally:
        db.close()
    threading.Thread(target=_refresh_intel, name="phantom-intel", daemon=True).start()
    start_collector()
    agent_service.start_watchdog()
    uptime.start_monitoring()
    retention.start()


@asynccontextmanager
async def lifespan(application: FastAPI):
    await run_in_threadpool(_startup)
    await application.router.startup()
    yield
    await application.router.shutdown()


app = FastAPI(title="Cassandra", lifespan=lifespan)


def _security_warnings() -> None:
    if not INGEST_KEY:
        print("[Cassandra] ВНИМАНИЕ: PHANTOM_INGEST_KEY не задан — /ingest принимает события только "
              "из локальной/частной сети. Для реального развёртывания задайте PHANTOM_INGEST_KEY.", file=sys.stderr)


def _seed_admin(db: Session) -> None:
    username = os.getenv("PHANTOM_ADMIN_USER", "").strip() or "admin"
    if db.query(models.User).filter(models.User.username == username).first():
        return
    password = os.getenv("PHANTOM_ADMIN_PASSWORD", "").strip()
    if not password:
        password = secrets.token_urlsafe(12)
        print(f"[Cassandra] создан администратор '{username}' со случайным паролем: {password}\n"
              f"[Cassandra] сохраните его или задайте PHANTOM_ADMIN_PASSWORD до первого запуска.", file=sys.stderr)
    db.add(models.User(username=username, password_hash=hash_password(password)))
    db.commit()


def _current_username(request: Request, db: Session) -> str:
    parsed = parse_session(request.cookies.get(COOKIE_NAME))
    user = db.get(models.User, parsed[0]) if parsed else None
    return user.username if user else "unknown"


def _audit(request: Request, db: Session, action: str, target="") -> None:
    audit.record(db, _current_username(request, db), _client_ip(request), action, target)


def _authenticated(token: str | None) -> bool:
    parsed = parse_session(token)
    if parsed is None:
        return False
    user_id, tag = parsed
    db = SessionLocal()
    try:
        user = db.get(models.User, user_id)
        return user is not None and session_matches(tag, user.password_hash)
    finally:
        db.close()


def _same_origin(request: Request) -> bool:
    """Защита от CSRF: изменяющие запросы из браузера должны идти с того же origin."""
    origin = request.headers.get("origin") or request.headers.get("referer")
    if not origin:
        return True
    return urlparse(origin).netloc == request.headers.get("host", "")


@app.middleware("http")
async def auth_gate(request: Request, call_next):
    i18n.set_language(request.cookies.get(i18n.COOKIE))
    response = await _gate(request, call_next)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if COOKIE_SECURE:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


async def _gate(request: Request, call_next):
    path = request.url.path
    if request.method in UNSAFE_METHODS and path not in MACHINE_PATHS and not _same_origin(request):
        return JSONResponse({"detail": "cross-origin request rejected"}, status_code=403)
    if path in PUBLIC_PATHS:
        return await call_next(request)
    if not _authenticated(request.cookies.get(COOKIE_NAME)):
        if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
            return RedirectResponse(url="/login")
        return JSONResponse({"detail": "unauthenticated"}, status_code=401)
    return await call_next(request)


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "hide_chrome": True})


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    throttle_key = f"{_client_ip(request)}|{username.strip().lower()}"
    wait = login_throttle.retry_after(throttle_key)
    if wait:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "hide_chrome": True,
             "error": f"Слишком много неудачных попыток. Повторите через {wait} с."},
            status_code=429,
        )
    user = db.query(models.User).filter(models.User.username == username).first()
    if not verify_or_burn(password, user.password_hash if user else None):
        login_throttle.fail(throttle_key)
        audit.record(db, username.strip(), _client_ip(request), "login_failed")
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "hide_chrome": True, "error": "Неверный логин или пароль"},
            status_code=401,
        )
    login_throttle.reset(throttle_key)
    audit.record(db, user.username, _client_ip(request), "login")
    response = RedirectResponse(url="/dashboard", status_code=303)
    response.set_cookie(
        COOKIE_NAME,
        create_session(user.id, user.password_hash),
        httponly=True,
        samesite="strict",
        secure=COOKIE_SECURE,
        max_age=SESSION_TTL,
    )
    return response


@app.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.get("/lang/{code}")
def switch_language(code: str, request: Request):
    referer = request.headers.get("referer", "")
    parsed = urlparse(referer)
    target = parsed.path if parsed.netloc == request.headers.get("host", "") and parsed.path.startswith("/") else "/dashboard"
    response = RedirectResponse(url=target, status_code=303)
    response.set_cookie(i18n.COOKIE, i18n.set_language(code), max_age=365 * 24 * 3600, samesite="lax")
    return response


@app.post("/logout")
@app.get("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(COOKIE_NAME)
    return response


@app.get("/", response_class=HTMLResponse)
def index():
    return RedirectResponse(url="/dashboard")


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    return templates.TemplateResponse("dashboard.html", {"request": request})


def _severity_bucket(severity: int | None) -> str:
    value = severity or 1
    if value >= 7:
        return "high"
    if value >= 4:
        return "medium"
    return "low"


def _hourly(timestamps, now: datetime, hours: int = 24) -> list[int]:
    buckets = [0] * hours
    for (ts,) in timestamps:
        if ts is None:
            continue
        if ts.tzinfo is not None:
            ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
        age = int((now - ts).total_seconds() // 3600)
        if 0 <= age < hours:
            buckets[hours - 1 - age] += 1
    return buckets


@app.get("/api/dashboard_stats")
def dashboard_stats(db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    day_ago = now - timedelta(hours=24)

    total_events = db.query(func.count(models.Event.id)).scalar() or 0
    events_24h = db.query(func.count(models.Event.id)).filter(models.Event.timestamp >= day_ago).scalar() or 0
    last_minute = db.query(func.count(models.Event.id)).filter(models.Event.timestamp >= now - timedelta(seconds=60)).scalar() or 0

    open_by_severity = {"high": 0, "medium": 0, "low": 0}
    for (severity,) in db.query(models.Alert.severity).filter(models.Alert.status == "open").all():
        open_by_severity[_severity_bucket(severity)] += 1

    event_times = db.query(models.Event.timestamp).filter(models.Event.timestamp >= day_ago).all()
    alert_times = db.query(models.Alert.created_at).filter(models.Alert.created_at >= day_ago).all()
    labels = [fmt_almaty(now - timedelta(hours=23 - i), with_seconds=False)[-5:-3] + ":00" for i in range(24)]

    type_count = (
        db.query(models.Event.event_type, func.count(models.Event.id))
        .filter(models.Event.timestamp >= day_ago)
        .group_by(models.Event.event_type)
        .order_by(func.count(models.Event.id).desc())
        .limit(6)
        .all()
    )
    ip_count = (
        db.query(models.Event.src_ip, func.count(models.Event.id))
        .filter(models.Event.timestamp >= day_ago, models.Event.src_ip.isnot(None))
        .group_by(models.Event.src_ip)
        .order_by(func.count(models.Event.id).desc())
        .limit(6)
        .all()
    )

    agents = db.query(models.Agent).filter(models.Agent.revoked.is_(False)).all()
    monitors = db.query(models.Monitor).filter(models.Monitor.enabled.is_(True)).all()
    recent_alerts = db.query(models.Alert).order_by(models.Alert.id.desc()).limit(8).all()
    latest = db.query(models.Event).order_by(models.Event.timestamp.desc()).limit(10).all()

    return {
        "total_events": total_events,
        "events_24h": events_24h,
        "eps": round(last_minute / 60, 2),
        "open_alerts": open_by_severity["high"] + open_by_severity["medium"],
        "onboarding": {
            "agent": len(agents) > 0,
            "service": len(monitors) > 0,
            "demo": db.query(models.Event.id).filter(models.Event.source == "import").first() is not None,
        },
        "open_by_severity": open_by_severity,
        "timeline": {"labels": labels, "events": _hourly(event_times, now), "alerts": _hourly(alert_times, now)},
        "agents": {"total": len(agents), "online": sum(1 for a in agents if agent_service.is_online(a))},
        "services": {"total": len(monitors), "up": sum(1 for m in monitors if m.status in ("up", "slow")),
                     "down": sum(1 for m in monitors if m.status == "down")},
        "blocks": {
            "active": len(blocking.active_blocks(db)),
            "suggested": db.query(func.count(models.IPBlock.id))
            .filter(models.IPBlock.mode == "suggested", models.IPBlock.lifted_at.is_(None)).scalar() or 0,
        },
        "top_event_types": [{"event_type": t or "unknown", "count": c} for t, c in type_count],
        "top_src_ips": [{"src_ip": ip, "count": c} for ip, c in ip_count],
        "recent_alerts": [
            {
                "id": a.id,
                "created_at": fmt_almaty(a.created_at, with_seconds=False),
                "rule": a.rule_name or a.ml_label or "ML",
                "severity": a.severity or 1,
                "status": a.status,
                "technique": next((t.id for t in mitre.techniques_for(a.rule_name)), None),
            }
            for a in recent_alerts
        ],
        "latest_events": [
            {
                "id": e.id,
                "timestamp": fmt_almaty(e.timestamp),
                "source": e.source,
                "host": e.host,
                "src_ip": e.src_ip,
                "event_type": e.event_type,
                "severity": e.severity,
            }
            for e in latest
        ],
    }


@app.get("/api/events")
def api_events(limit: int = 20, page: int = 1, db: Session = Depends(get_db)):
    page, limit = _clamp_page(page, limit)
    query = db.query(models.Event).order_by(models.Event.timestamp.desc())
    total = query.count()
    events = query.offset((page - 1) * limit).limit(limit).all()
    return {
        "items": [
            {
                "id": e.id,
                "timestamp": fmt_almaty(e.timestamp),
                "source": e.source,
                "host": e.host,
                "user": e.user,
                "src_ip": e.src_ip,
                "dst_ip": e.dst_ip,
                "event_type": e.event_type,
                "severity": e.severity,
            }
            for e in events
        ],
        "total": total,
        "page": page,
        "pages": (total + limit - 1) // limit if total else 1,
    }


@app.get("/events", response_class=HTMLResponse)
def events_page(request: Request, page: int = 1, limit: int = 20, db: Session = Depends(get_db)):
    page, limit = _clamp_page(page, limit)
    query = db.query(models.Event).order_by(models.Event.timestamp.desc())
    total = query.count()
    events = query.offset((page - 1) * limit).limit(limit).all()
    pages = (total + limit - 1) // limit if total else 1
    return templates.TemplateResponse(
        "events.html",
        {"request": request, "events": events, "page": page, "pages": pages, "has_more": page * limit < total},
    )


@app.get("/events/{event_id}", response_class=HTMLResponse)
def event_detail(event_id: int, request: Request, db: Session = Depends(get_db)):
    event = db.query(models.Event).filter(models.Event.id == event_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return templates.TemplateResponse("event_detail.html", {"request": request, "event": event})


SEVERITY_RANGES = {"important": (4, 100), "high": (7, 100), "medium": (4, 6), "low": (0, 3)}


def _filtered_alerts(db: Session, status: str, severity: str, rule: str):
    query = db.query(models.Alert)
    if status in ("open", "closed"):
        query = query.filter(models.Alert.status == status)
    if severity in SEVERITY_RANGES:
        low, high = SEVERITY_RANGES[severity]
        query = query.filter(models.Alert.severity >= low, models.Alert.severity <= high)
    if rule:
        query = query.filter(models.Alert.rule_name == rule)
    return query


@app.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, page: int = 1, limit: int = 25, status: str = "open", severity: str = "important",
                rule: str = "", db: Session = Depends(get_db)):
    page, limit = _clamp_page(page, limit)
    query = _filtered_alerts(db, status, severity, rule).order_by(models.Alert.created_at.desc())
    total = query.count()
    alerts = query.offset((page - 1) * limit).limit(limit).all()
    pages = (total + limit - 1) // limit if total else 1
    rules = [name for (name,) in db.query(models.Alert.rule_name).distinct().order_by(models.Alert.rule_name).all() if name]
    filters = {"status": status, "severity": severity, "rule": rule}
    return templates.TemplateResponse("alerts.html", {
        "request": request, "alerts": alerts, "page": page, "pages": pages, "total": total,
        "filters": filters, "rules": rules, "query": urlencode(filters) + "&",
    })


@app.post("/alerts/close")
def alerts_close_filtered(request: Request, status: str = Form("open"), severity: str = Form(""), rule: str = Form(""),
                          db: Session = Depends(get_db)):
    query = _filtered_alerts(db, "open", severity, rule)
    count = query.update({models.Alert.status: "closed"}, synchronize_session=False)
    db.commit()
    _audit(request, db, "alerts_close_bulk", f"{count} rule={rule or '*'} severity={severity or '*'}")
    return RedirectResponse(url="/alerts?" + urlencode({"status": status, "severity": severity, "rule": rule}), status_code=303)


@app.get("/alerts/{alert_id}", response_class=HTMLResponse)
def alert_detail(alert_id: int, request: Request, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    event_ids = alert.events_ids if isinstance(alert.events_ids, list) else []
    events = (
        db.query(models.Event).filter(models.Event.id.in_(event_ids)).all() if event_ids else []
    )
    advice = recommend(alert, events)

    quarantine = qmod.get_for_alert(db, alert.id)
    quarantine_target = qmod.target_from_events(events) if quarantine is None else None
    block_ip = next((e.src_ip for e in events if e.src_ip), None)
    block_active = blocking.active_for(db, block_ip) if block_ip else None

    return templates.TemplateResponse(
        "alert_detail.html",
        {
            "request": request,
            "alert": alert,
            "events": events,
            "advice": advice,
            "quarantine": quarantine,
            "quarantine_target": quarantine_target,
            "block_ip": block_ip,
            "block_active": block_active,
            "block_protected": None if block_active or not block_ip else blocking.protection_reason(db, block_ip),
        },
    )


@app.post("/alerts/{alert_id}/quarantine")
def alert_quarantine(alert_id: int, request: Request, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if qmod.get_for_alert(db, alert_id) is None:
        event_ids = alert.events_ids if isinstance(alert.events_ids, list) else []
        events = (
            db.query(models.Event).filter(models.Event.id.in_(event_ids)).all() if event_ids else []
        )
        target = qmod.target_from_events(events)
        if target:
            host = next((e.host for e in events if e.host), None)
            record = qmod.quarantine_file(db, alert_id, target, host)
            _audit(request, db, "file_quarantine", f"{target} ({record.status})")
    return RedirectResponse(url=f"/alerts/{alert_id}", status_code=303)


@app.post("/quarantine/{qid}/restore")
def quarantine_restore(qid: int, request: Request, db: Session = Depends(get_db)):
    record = db.query(models.FileQuarantine).filter(models.FileQuarantine.id == qid).first()
    if not record:
        raise HTTPException(status_code=404, detail="Quarantine record not found")
    qmod.restore_file(db, record)
    _audit(request, db, "file_restore", record.original_path)
    target = f"/alerts/{record.alert_id}" if record.alert_id else "/alerts"
    return RedirectResponse(url=target, status_code=303)


@app.post("/alerts/{alert_id}/toggle")
def toggle_alert(alert_id: int, request: Request, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "closed" if alert.status == "open" else "open"
    db.commit()
    _audit(request, db, f"alert_{alert.status}", f"#{alert_id}")
    return RedirectResponse(url=f"/alerts/{alert_id}", status_code=303)


def _alert_events(db: Session, alert: models.Alert):
    ids = alert.events_ids if isinstance(alert.events_ids, list) else []
    return db.query(models.Event).filter(models.Event.id.in_(ids)).all() if ids else []


@app.get("/api/recent_alerts")
def api_recent_alerts(after_id: int = 0, db: Session = Depends(get_db)):
    """Новые тревоги для всплывающих уведомлений (toast) в реальном времени."""
    rows = (
        db.query(models.Alert)
        .filter(models.Alert.id > after_id, models.Alert.severity >= 4)
        .order_by(models.Alert.id.desc())
        .limit(8)
        .all()
    )
    items = []
    for a in rows:
        advice = recommend(a, _alert_events(db, a))
        items.append({
            "id": a.id,
            "severity": a.severity or 1,
            "title": advice["headline"],
            "action": advice["did"],
            "created_at": fmt_almaty(a.created_at),
        })
    max_id = (
        db.query(func.max(models.Alert.id)).scalar() or 0
    )
    return {"items": items, "max_id": max_id}


@app.get("/recommendations", response_class=HTMLResponse)
def recommendations_page(request: Request, page: int = 1, limit: int = 25, db: Session = Depends(get_db)):
    page, limit = _clamp_page(page, limit)
    query = db.query(models.Alert).order_by(models.Alert.created_at.desc())
    total = query.count()
    alerts = query.offset((page - 1) * limit).limit(limit).all()
    rows = []
    for a in alerts:
        advice = recommend(a, _alert_events(db, a))
        rows.append({"alert": a, "advice": advice})
    pages = (total + limit - 1) // limit if total else 1
    return templates.TemplateResponse(
        "recommendations.html",
        {"request": request, "rows": rows, "page": page, "pages": pages},
    )


@app.get("/rules", response_class=HTMLResponse)
def rules_page(request: Request, db: Session = Depends(get_db)):
    rules = db.query(models.Rule).order_by(models.Rule.id).all()
    return templates.TemplateResponse("rules.html", {"request": request, "rules": rules})


@app.get("/rules/{rule_id}", response_class=HTMLResponse)
def rule_detail(rule_id: int, request: Request, db: Session = Depends(get_db)):
    rule = db.query(models.Rule).filter(models.Rule.id == rule_id).first()
    status = 200 if rule else 404
    return templates.TemplateResponse(
        "rule_detail.html", {"request": request, "rule": rule}, status_code=status
    )


EVALUATION_REPORT = os.getenv("PHANTOM_EVALUATION_REPORT", "reports/evaluation.json")
EVALUATION_ORDER = ["Cassandra (IF+COPOD+ECOD)", "IsolationForest", "COPOD", "ECOD", "HBOS", "LOF", "KNN"]


def _evaluation() -> dict | None:
    """Результаты scripts/evaluate.py: ложные тревоги на отложенной норме и обнаружение атак."""
    try:
        with open(EVALUATION_REPORT, "r", encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError):
        return None
    rate = report.get("detection_rate", {})
    rows = [
        {
            "name": name,
            "fpr": report.get("false_positive_rate", {}).get(name),
            "ml": rate.get(name),
            "combined": rate.get(f"rules+{name}"),
            "main": name.startswith("Cassandra"),
        }
        for name in EVALUATION_ORDER
        if name in report.get("false_positive_rate", {})
    ]
    return {
        "rows": rows,
        "rules": rate.get("rules"),
        "rules_before": report.get("rules_detection_without_sigma"),
        "scenarios": report.get("attack_scenarios"),
        "benign": report.get("benign", {}),
        "generated_at": report.get("generated_at", "")[:16].replace("T", " "),
    }


def _ml_context(request: Request, db: Session, **extra) -> dict:
    recent_ml_alerts = (
        db.query(models.Alert)
        .filter(models.Alert.ml_label == "ml_anomaly")
        .order_by(models.Alert.created_at.desc())
        .limit(15)
        .all()
    )
    ctx = {
        "request": request,
        "models_info": ml_engine.models_info(),
        "engine": ml_engine.summary(),
        "intel": intel.summary(),
        "recent_ml_alerts": recent_ml_alerts,
        "evaluation": _evaluation(),
    }
    ctx.update(extra)
    return ctx


@app.get("/ml", response_class=HTMLResponse)
def ml_page(request: Request, db: Session = Depends(get_db)):
    return templates.TemplateResponse("ml.html", _ml_context(request, db))


@app.post("/ml/train", response_class=HTMLResponse)
def ml_train(request: Request, limit: int = Form(20000), contamination: float = Form(0.02), db: Session = Depends(get_db)):
    _audit(request, db, "ml_train", f"limit={limit} contamination={contamination}")
    from .ml.train import build_matrix

    contamination = min(max(contamination, 0.001), 0.2)
    matrix = build_matrix(db, min(max(limit, 1), MAX_TRAIN_EVENTS))
    result = ml_engine.train(matrix, contamination=contamination)
    if result.get("trained"):
        m = result["metrics"]
        info = (
            f"Ансамбль переобучен (v{result['version']}) на {result['n_samples']} событиях. "
            f"Порог {m['threshold']}, калибровка на норме {m['val_flag_rate']}, "
            f"чувствительность к явным атакам {m['synthetic_recall']}."
        )
        return templates.TemplateResponse("ml.html", _ml_context(request, db, train_info=info))
    return templates.TemplateResponse(
        "ml.html", _ml_context(request, db, train_error=result.get("reason", "обучение не выполнено"))
    )


SAMPLES_DIR = os.getenv("PHANTOM_SAMPLES_DIR", "samples")


def _list_samples() -> list[str]:
    if not os.path.isdir(SAMPLES_DIR):
        return []
    return sorted(f for f in os.listdir(SAMPLES_DIR) if not f.startswith("."))


def _read_sample(name: str) -> str:
    if not name or name not in _list_samples():
        return ""
    path = os.path.join(SAMPLES_DIR, name)
    if not os.path.isfile(path) or os.path.islink(path):
        return ""
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return fh.read()


@app.get("/import", response_class=HTMLResponse)
def import_page(request: Request, sample: str = ""):
    return templates.TemplateResponse(
        "import.html",
        {"request": request, "samples": _list_samples(), "text": _read_sample(sample)},
    )


@app.post("/import", response_class=HTMLResponse)
async def import_logs(
    request: Request,
    text: str = Form(""),
    file: UploadFile | None = File(None),
    db: Session = Depends(get_db),
):
    content = text or ""
    if file is not None:
        data = await file.read(MAX_IMPORT_BYTES + 1)
        content = f"{content}\n{data.decode('utf-8', 'ignore')}"
    if len(content.encode("utf-8", "ignore")) > MAX_IMPORT_BYTES:
        return templates.TemplateResponse(
            "import.html",
            {"request": request, "samples": _list_samples(), "text": "",
             "error": f"Слишком большой объём: максимум {MAX_IMPORT_BYTES // (1024 * 1024)} МБ за один импорт."},
            status_code=413,
        )

    specs = parse_logs(content)[:MAX_IMPORT_EVENTS]
    by_rule: dict[str, int] = {}
    by_type: dict[str, int] = {}
    alert_total = 0
    for spec in specs:
        event = models.Event(severity=1, **spec)
        result, created = _process_event(db, event)
        alert_total += len(created)
        by_type[event.event_type] = by_type.get(event.event_type, 0) + 1
        for det in result["detections"]:
            by_rule[det["rule_name"]] = by_rule.get(det["rule_name"], 0) + 1

    summary = {
        "events": len(specs),
        "alerts": alert_total,
        "by_rule": sorted(by_rule.items(), key=lambda x: x[1], reverse=True),
        "by_type": sorted(by_type.items(), key=lambda x: x[1], reverse=True),
    }
    return templates.TemplateResponse(
        "import.html",
        {"request": request, "samples": _list_samples(), "text": "", "summary": summary},
    )


@app.post("/api/threat_intel/refresh")
def threat_intel_refresh():
    return intel.refresh(force=True)


def _presented_key(request: Request) -> str:
    key = request.headers.get("x-api-key", "")
    auth_header = request.headers.get("authorization", "")
    if not key and auth_header.lower().startswith("bearer "):
        key = auth_header[7:]
    return key.strip()


def _authorize_ingest(request: Request, db: Session) -> Optional[models.Agent]:
    """Кто прислал событие: агент по своему токену, общий ключ или внутренняя сеть."""
    key = _presented_key(request)
    agent = agent_service.authenticate(db, key)
    if agent is not None:
        return agent
    if key and INGEST_KEY and hmac.compare_digest(key, INGEST_KEY):
        return None
    if key:
        raise HTTPException(status_code=401, detail="invalid API key or agent token")
    if INGEST_KEY or not _is_internal_client(request):
        raise HTTPException(status_code=401, detail="missing X-API-Key or agent token")
    return None


def _require_agent(request: Request, db: Session) -> models.Agent:
    agent = agent_service.authenticate(db, _presented_key(request))
    if agent is None:
        raise HTTPException(status_code=401, detail="valid agent token required")
    return agent


@app.post("/ingest")
def ingest_event(evt: EventIn, request: Request, db: Session = Depends(get_db)):
    agent = _authorize_ingest(request, db)

    fields = dict(
        source=evt.source,
        host=evt.host or (agent.hostname if agent else None),
        user=evt.user,
        src_ip=evt.src_ip,
        dst_ip=evt.dst_ip,
        event_type=evt.event_type,
        raw=evt.raw,
        extra=evt.extra,
        severity=1,
    )
    if evt.timestamp:
        fields["timestamp"] = evt.timestamp

    event = models.Event(**fields)
    result, created = _process_event(db, event)

    return JSONResponse(
        {
            "status": "ok",
            "event_id": event.id,
            "severity": event.severity,
            "detections": [d["rule_name"] for d in result["detections"]],
            "ml": result["ml"],
            "phishing": result.get("phishing"),
            "alert_ids": created,
        }
    )


class LinesIn(BaseModel):
    source: str = Field(default="agent-logs", max_length=50)
    host: Optional[str] = Field(default=None, max_length=100)
    lines: list[str] = Field(max_length=MAX_LINES_PER_BATCH)


@app.post("/ingest/lines")
def ingest_lines(batch: LinesIn, request: Request, db: Session = Depends(get_db)):
    """Сырые строки системного журнала (Linux journald/auth.log): разбор на сервере тем же парсером, что и импорт."""
    agent = _authorize_ingest(request, db)
    host = batch.host or (agent.hostname if agent else None)
    alerts = 0
    specs = parse_logs("\n".join(line[:2000] for line in batch.lines))
    for spec in specs:
        spec["source"] = batch.source
        spec["host"] = spec.get("host") or host
        _, created = _process_event(db, models.Event(severity=1, **spec))
        alerts += len(created)
    return {"status": "ok", "events": len(specs), "alerts": alerts}


class HeartbeatIn(BaseModel):
    hostname: Optional[str] = Field(default=None, max_length=100)
    os: Optional[str] = Field(default=None, max_length=100)
    version: Optional[str] = Field(default=None, max_length=20)
    metrics: Optional[dict] = None


@app.post("/agent/heartbeat")
def agent_heartbeat(beat: HeartbeatIn, request: Request, db: Session = Depends(get_db)):
    agent = _require_agent(request, db)
    agent_service.heartbeat(db, agent, beat.model_dump(), _client_ip(request))
    return {"status": "ok", "agent": agent.name, "blocklist_version": len(blocking.active_blocks(db))}


@app.get("/agent/blocklist")
def agent_blocklist(request: Request, db: Session = Depends(get_db)):
    _require_agent(request, db)
    return {
        "mode": blocking.MODE,
        "blocks": [
            {"ip": b.ip, "expires_at": b.expires_at.isoformat() if b.expires_at else None}
            for b in blocking.active_blocks(db)
        ],
    }


def _base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


@app.get("/agents", response_class=HTMLResponse)
def agents_page(request: Request, db: Session = Depends(get_db)):
    rows = db.query(models.Agent).order_by(models.Agent.created_at.desc()).all()
    return templates.TemplateResponse("agents.html", {
        "request": request,
        "agents": [{"agent": a, "online": agent_service.is_online(a)} for a in rows],
        "server_url": _base_url(request),
        "silent_after": int(agent_service.SILENT_AFTER.total_seconds()),
    })


@app.post("/agents", response_class=HTMLResponse)
def agents_create(request: Request, name: str = Form(...), db: Session = Depends(get_db)):
    agent, token = agent_service.create_agent(db, name)
    _audit(request, db, "agent_create", agent.name)
    rows = db.query(models.Agent).order_by(models.Agent.created_at.desc()).all()
    return templates.TemplateResponse("agents.html", {
        "request": request,
        "agents": [{"agent": a, "online": agent_service.is_online(a)} for a in rows],
        "server_url": _base_url(request),
        "silent_after": int(agent_service.SILENT_AFTER.total_seconds()),
        "new_agent": agent,
        "new_token": token,
    })


@app.post("/agents/{agent_id}/revoke")
def agents_revoke(agent_id: int, request: Request, db: Session = Depends(get_db)):
    agent = db.get(models.Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    agent.revoked = True
    agent.status = "revoked"
    db.commit()
    _audit(request, db, "agent_revoke", agent.name)
    return RedirectResponse(url="/agents", status_code=303)


@app.get("/uptime", response_class=HTMLResponse)
def uptime_page(request: Request, db: Session = Depends(get_db), error: str = ""):
    monitors = db.query(models.Monitor).order_by(models.Monitor.id).all()
    rows = [{"monitor": m, "uptime": uptime.uptime_percent(db, m.id)} for m in monitors]
    return templates.TemplateResponse("uptime.html", {"request": request, "rows": rows, "error": error})


@app.post("/uptime")
def uptime_create(name: str = Form(...), kind: str = Form("http"), target: str = Form(...), db: Session = Depends(get_db)):
    kind = "tcp" if kind == "tcp" else "http"
    target = target.strip()
    problem = uptime.validate_target(kind, target)
    if problem:
        return RedirectResponse(url=f"/uptime?error={problem}", status_code=303)
    monitor = models.Monitor(name=name.strip()[:100] or target, kind=kind, target=target[:500])
    db.add(monitor)
    db.commit()
    uptime.check(db, monitor)
    return RedirectResponse(url="/uptime", status_code=303)


@app.post("/uptime/{monitor_id}/check")
def uptime_check_now(monitor_id: int, db: Session = Depends(get_db)):
    monitor = db.get(models.Monitor, monitor_id)
    if monitor is None:
        raise HTTPException(status_code=404, detail="Monitor not found")
    uptime.check(db, monitor)
    return RedirectResponse(url="/uptime", status_code=303)


@app.post("/uptime/{monitor_id}/delete")
def uptime_delete(monitor_id: int, db: Session = Depends(get_db)):
    monitor = db.get(models.Monitor, monitor_id)
    if monitor is not None:
        db.query(models.MonitorCheck).filter(models.MonitorCheck.monitor_id == monitor_id).delete()
        db.delete(monitor)
        db.commit()
    return RedirectResponse(url="/uptime", status_code=303)


@app.get("/blocks", response_class=HTMLResponse)
def blocks_page(request: Request, db: Session = Depends(get_db), error: str = ""):
    active = blocking.active_blocks(db)
    suggested = (
        db.query(models.IPBlock)
        .filter(models.IPBlock.mode == "suggested", models.IPBlock.lifted_at.is_(None))
        .order_by(models.IPBlock.created_at.desc())
        .limit(100)
        .all()
    )
    history = (
        db.query(models.IPBlock)
        .filter(models.IPBlock.active.is_(False), models.IPBlock.mode == "enforce")
        .order_by(models.IPBlock.created_at.desc())
        .limit(50)
        .all()
    )
    return templates.TemplateResponse("blocks.html", {
        "request": request, "active": active, "suggested": suggested, "history": history,
        "mode": blocking.MODE, "error": error,
    })


@app.post("/blocks")
def blocks_create(request: Request, ip: str = Form(...), reason: str = Form(""), alert_id: int = Form(0),
                  db: Session = Depends(get_db)):
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return RedirectResponse(url="/blocks?error=Некорректный IP-адрес", status_code=303)
    block, refused = blocking.block_manually(db, ip, reason.strip()[:500], alert_id or None, _current_username(request, db))
    if refused:
        return RedirectResponse(url=f"/blocks?error={ip}: блокировка запрещена — {refused}", status_code=303)
    _audit(request, db, "ip_block", ip)
    return RedirectResponse(url="/blocks", status_code=303)


@app.post("/blocks/{block_id}/lift")
def blocks_lift(block_id: int, request: Request, db: Session = Depends(get_db)):
    block = db.get(models.IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=404, detail="Block not found")
    blocking.lift(db, block, _current_username(request, db))
    _audit(request, db, "ip_unblock", block.ip)
    return RedirectResponse(url="/blocks", status_code=303)


@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, db: Session = Depends(get_db)):
    return templates.TemplateResponse("audit.html", {"request": request, "rows": audit.recent(db)})


@app.get("/mitre", response_class=HTMLResponse)
def mitre_page(request: Request, db: Session = Depends(get_db)):
    enabled = {name for (name,) in db.query(models.Rule.name).filter(models.Rule.enabled.is_(True)).all()}
    fired = dict(db.query(models.Alert.rule_name, func.count(models.Alert.id)).group_by(models.Alert.rule_name).all())
    matrix = mitre.coverage(enabled, fired)
    covered = sum(len(column["cells"]) for column in matrix)
    return templates.TemplateResponse("mitre.html", {
        "request": request, "matrix": matrix, "covered": covered, "tactics": sum(1 for c in matrix if c["cells"]),
    })


from .phishing import routes as phishing_routes  # noqa: E402

app.include_router(phishing_routes.router)
phishing_routes.templates.env.globals.update(templates.env.globals)
phishing_routes.templates.env.filters.update(templates.env.filters)
