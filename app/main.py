import os
import threading
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import models
from .auth import COOKIE_NAME, SESSION_TTL, create_session, hash_password, read_session, verify_password
from .db import Base, SessionLocal, engine, get_db
from .load_rules import load_default_rules
from .log_import import parse_logs
from .ml.detector import analyze
from .ml.engine import engine as ml_engine
from .threat_intel import intel

PUBLIC_PATHS = ("/login", "/ingest", "/static")

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Phantom")
templates = Jinja2Templates(directory="app/templates")

RECENT_WINDOW = timedelta(days=7)


class EventIn(BaseModel):
    timestamp: Optional[datetime] = None
    source: str
    host: Optional[str] = None
    user: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    event_type: str
    raw: Optional[str] = None
    extra: Optional[dict] = None


@app.on_event("startup")
def on_startup():
    db = SessionLocal()
    try:
        load_default_rules(db)
        _seed_admin(db)
    finally:
        db.close()
    # Download threat-intel feeds in the background: a slow or missing internet
    # connection must never block the web console from starting.
    def _refresh_intel():
        try:
            intel.refresh()
        except Exception:
            pass

    threading.Thread(target=_refresh_intel, name="phantom-intel", daemon=True).start()


def _seed_admin(db: Session) -> None:
    username = os.getenv("PHANTOM_ADMIN_USER", "admin")
    if db.query(models.User).filter(models.User.username == username).first():
        return
    password = os.getenv("PHANTOM_ADMIN_PASSWORD", "phantom")
    db.add(models.User(username=username, password_hash=hash_password(password)))
    db.commit()


@app.middleware("http")
async def auth_gate(request: Request, call_next):
    path = request.url.path
    if path.startswith(PUBLIC_PATHS):
        return await call_next(request)
    if read_session(request.cookies.get(COOKIE_NAME)) is None:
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
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "hide_chrome": True, "error": "Неверный логин или пароль"},
            status_code=401,
        )
    response = RedirectResponse(url="/dashboard", status_code=303)
    response.set_cookie(
        COOKIE_NAME, create_session(user.id), httponly=True, samesite="lax", max_age=SESSION_TTL
    )
    return response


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


@app.get("/api/dashboard_stats")
def dashboard_stats(db: Session = Depends(get_db)):
    now = datetime.utcnow()
    window_start = now - RECENT_WINDOW

    total_events = db.query(func.count(models.Event.id)).scalar() or 0
    open_alerts = (
        db.query(func.count(models.Alert.id)).filter(models.Alert.status == "open").scalar() or 0
    )

    last_minute_events = (
        db.query(func.count(models.Event.id))
        .filter(models.Event.timestamp >= now - timedelta(seconds=60))
        .scalar()
        or 0
    )
    eps = round(last_minute_events / 60, 3)

    recent = (
        db.query(models.Event)
        .filter(models.Event.timestamp >= window_start)
        .order_by(models.Event.timestamp.desc())
        .limit(5000)
        .all()
    )

    severity = {"low": 0, "medium": 0, "high": 0}
    type_count: dict[str, int] = {}
    ip_count: dict[str, int] = {}
    for e in recent:
        if e.severity >= 7:
            severity["high"] += 1
        elif e.severity >= 4:
            severity["medium"] += 1
        else:
            severity["low"] += 1
        if e.event_type:
            type_count[e.event_type] = type_count.get(e.event_type, 0) + 1
        if e.src_ip:
            ip_count[e.src_ip] = ip_count.get(e.src_ip, 0) + 1

    top_event_types = [
        {"event_type": t, "count": c}
        for t, c in sorted(type_count.items(), key=lambda x: x[1], reverse=True)[:5]
    ]
    top_src_ips = [
        {"src_ip": ip, "count": c}
        for ip, c in sorted(ip_count.items(), key=lambda x: x[1], reverse=True)[:5]
    ]
    latest_events = [
        {
            "id": e.id,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "source": e.source,
            "host": e.host,
            "event_type": e.event_type,
            "severity": e.severity,
        }
        for e in recent[:10]
    ]

    return {
        "total_events": total_events,
        "open_alerts": open_alerts,
        "last_minute_events": last_minute_events,
        "eps": eps,
        "severity": severity,
        "top_event_types": top_event_types,
        "top_src_ips": top_src_ips,
        "latest_events": latest_events,
    }


@app.get("/api/events")
def api_events(limit: int = 20, page: int = 1, db: Session = Depends(get_db)):
    page = max(page, 1)
    limit = max(limit, 1)
    query = db.query(models.Event).order_by(models.Event.timestamp.desc())
    total = query.count()
    events = query.offset((page - 1) * limit).limit(limit).all()
    return {
        "items": [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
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
    page = max(page, 1)
    limit = max(limit, 1)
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


@app.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, page: int = 1, limit: int = 20, db: Session = Depends(get_db)):
    page = max(page, 1)
    limit = max(limit, 1)
    query = db.query(models.Alert).order_by(models.Alert.created_at.desc())
    total = query.count()
    alerts = query.offset((page - 1) * limit).limit(limit).all()
    pages = (total + limit - 1) // limit if total else 1
    return templates.TemplateResponse(
        "alerts.html",
        {"request": request, "alerts": alerts, "page": page, "pages": pages, "has_more": page * limit < total},
    )


@app.get("/alerts/{alert_id}", response_class=HTMLResponse)
def alert_detail(alert_id: int, request: Request, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    event_ids = alert.events_ids if isinstance(alert.events_ids, list) else []
    events = (
        db.query(models.Event).filter(models.Event.id.in_(event_ids)).all() if event_ids else []
    )
    return templates.TemplateResponse(
        "alert_detail.html", {"request": request, "alert": alert, "events": events}
    )


@app.post("/alerts/{alert_id}/toggle")
def toggle_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "closed" if alert.status == "open" else "open"
    db.commit()
    return RedirectResponse(url=f"/alerts/{alert_id}", status_code=303)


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


@app.get("/ml", response_class=HTMLResponse)
def ml_page(request: Request, db: Session = Depends(get_db)):
    recent_ml_alerts = (
        db.query(models.Alert)
        .filter(models.Alert.ml_label == "ml_anomaly")
        .order_by(models.Alert.created_at.desc())
        .limit(15)
        .all()
    )
    return templates.TemplateResponse(
        "ml.html",
        {
            "request": request,
            "models_info": ml_engine.models_info(),
            "engine": ml_engine.summary(),
            "intel": intel.summary(),
            "recent_ml_alerts": recent_ml_alerts,
        },
    )


SAMPLES_DIR = os.getenv("PHANTOM_SAMPLES_DIR", "samples")


def _list_samples() -> list[str]:
    if not os.path.isdir(SAMPLES_DIR):
        return []
    return sorted(f for f in os.listdir(SAMPLES_DIR) if not f.startswith("."))


def _read_sample(name: str) -> str:
    if not name or "/" in name or ".." in name:
        return ""
    path = os.path.join(SAMPLES_DIR, name)
    if not os.path.isfile(path):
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
        content = f"{content}\n{(await file.read()).decode('utf-8', 'ignore')}"

    specs = parse_logs(content)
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


def _process_event(db: Session, event: models.Event) -> tuple[dict, List[int]]:
    db.add(event)
    db.commit()
    db.refresh(event)

    result = analyze(db, event)
    event.severity = result["severity"]
    db.commit()

    created: List[int] = []
    for det in result["detections"]:
        alert = models.Alert(
            rule_name=det["rule_name"],
            ml_label=det.get("ml_label"),
            description=det["description"],
            severity=det["severity"],
            status="open",
            events_ids=det.get("events_ids") or [event.id],
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        created.append(alert.id)

    return result, created


@app.post("/ingest")
def ingest_event(evt: EventIn, db: Session = Depends(get_db)):
    fields = dict(
        source=evt.source,
        host=evt.host,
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


# Phishing module (pages, .eml upload, demo letters) lives in app/phishing/routes.py
from .phishing.routes import router as phishing_router  # noqa: E402

app.include_router(phishing_router)
