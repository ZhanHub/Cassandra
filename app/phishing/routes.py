"""Web pages of the phishing module: /phishing (form, .eml upload, demo letters)."""
import os

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from ..db import get_db
from .evidence import LAYERS
from .message import Message, from_eml, from_form
from .model import classifier
from . import learned_weights
from .scanner import analyze
from .siem import store_check

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

SAMPLES_DIR = os.getenv("PHANTOM_EMAIL_SAMPLES", os.path.join("samples", "emails"))
MAX_EML_BYTES = 25 * 1024 * 1024


def _samples() -> list[str]:
    if not os.path.isdir(SAMPLES_DIR):
        return []
    return sorted(f for f in os.listdir(SAMPLES_DIR) if f.lower().endswith(".eml"))


def _groups(result: dict) -> list[dict]:
    """Evidence grouped by layer, strongest layer first."""
    groups: dict[str, list] = {}
    for item in result.get("evidence", []):
        groups.setdefault(item["layer"], []).append(item)
    out = [{"layer": k, "name": LAYERS.get(k, k), "entries": v,
            "total": sum(max(i["weight"], 0) for i in v)} for k, v in groups.items()]
    return sorted(out, key=lambda g: -g["total"])


def _context(request: Request, **extra) -> dict:
    ctx = {
        "request": request,
        "metrics": classifier.metrics(),
        "learned": learned_weights.learned.info(),
        "model_installed": classifier.installed,
        "model_available": classifier.available,
        "samples": _samples(),
        "layers": LAYERS,
    }
    ctx.update(extra)
    return ctx


def _store(db: Session, message: Message, result: dict) -> list[int]:
    """Save the check as a SIEM event so rules/alerts/correlation see it."""
    return store_check(db, message, result)


def _render(request: Request, db: Session, message: Message, submitted: dict | None = None, store: bool = True):
    result = analyze(message)
    alert_ids = _store(db, message, result) if store else []
    return templates.TemplateResponse(
        "phishing.html",
        _context(request, scan=result, groups=_groups(result), submitted=submitted, alert_ids=alert_ids),
    )


@router.get("/phishing", response_class=HTMLResponse)
def phishing_page(request: Request):
    return templates.TemplateResponse("phishing.html", _context(request))


@router.post("/phishing", response_class=HTMLResponse)
def phishing_form(
    request: Request,
    subject: str = Form(""),
    sender: str = Form(""),
    body: str = Form(""),
    url: str = Form(""),
    db: Session = Depends(get_db),
):
    message = from_form(subject=subject, sender=sender, body=body, url=url)
    submitted = {"subject": subject, "sender": sender, "body": body, "url": url}
    return _render(request, db, message, submitted=submitted)


@router.post("/phishing/upload", response_class=HTMLResponse)
async def phishing_upload(request: Request, file: UploadFile = File(...), db: Session = Depends(get_db)):
    raw = await file.read(MAX_EML_BYTES + 1)
    if not raw or len(raw) > MAX_EML_BYTES:
        return templates.TemplateResponse(
            "phishing.html", _context(request, error="Файл пустой или больше 25 МБ."), status_code=400)
    try:
        message = from_eml(raw)
    except Exception:
        return templates.TemplateResponse(
            "phishing.html", _context(request, error="Не удалось разобрать файл. Нужен файл письма .eml."),
            status_code=400)
    return _render(request, db, message, submitted={"filename": file.filename})


@router.post("/phishing/sample", response_class=HTMLResponse)
def phishing_sample(request: Request, name: str = Form(...), db: Session = Depends(get_db)):
    if name not in _samples():
        return templates.TemplateResponse(
            "phishing.html", _context(request, error="Такого демо-письма нет."), status_code=404)
    with open(os.path.join(SAMPLES_DIR, name), "rb") as fh:
        message = from_eml(fh.read())
    return _render(request, db, message, submitted={"filename": name})


@router.post("/api/phishing/scan")
async def api_scan(request: Request, file: UploadFile | None = File(None), db: Session = Depends(get_db)):
    """JSON API: POST an .eml file (multipart field 'file')."""
    if file is None:
        return JSONResponse({"detail": "send an .eml file in field 'file'"}, status_code=400)
    raw = await file.read(MAX_EML_BYTES + 1)
    if len(raw) > MAX_EML_BYTES:
        return JSONResponse({"detail": "file too large"}, status_code=413)
    message = from_eml(raw)
    result = analyze(message)
    result["alert_ids"] = _store(db, message, result)
    return JSONResponse(result)


# ---------------------------------------------------------------------------
# Mail gateway pages: /mail (Inbox, Quarantine), /mail/{id}
# ---------------------------------------------------------------------------
from fastapi import HTTPException  # noqa: E402
from fastapi.responses import RedirectResponse, Response  # noqa: E402

from . import mailbox  # noqa: E402

FOLDER_TITLES = {"inbox": "Входящие", "quarantine": "Карантин", "deleted": "Удалённые"}

router.add_event_handler("startup", mailbox.start_gateway)
router.add_event_handler("shutdown", mailbox.stop_gateway)


def _local_time(value: str | None) -> str:
    """ISO UTC string -> 'YYYY-MM-DD HH:MM:SS' in the computer's local time."""
    from datetime import datetime
    try:
        return datetime.fromisoformat(value).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return value or ""


def _mail_or_404(mail_id: int) -> dict:
    item = mailbox.store.get(mail_id)
    if not item:
        raise HTTPException(status_code=404, detail="Письмо не найдено")
    return item


@router.get("/mail", response_class=HTMLResponse)
def mail_list(request: Request, folder: str = "inbox"):
    return _render_mail_list(request, folder)


def _render_mail_list(request: Request, folder: str = "inbox", flash: dict | None = None, form_email: str = ""):
    if folder not in FOLDER_TITLES:
        folder = "inbox"
    items = mailbox.store.list(folder)
    for item in items:
        item["display_subject"] = mailbox.display_subject(item)
        item["received_local"] = _local_time(item.get("received_at"))
    return templates.TemplateResponse("mail_list.html", {
        "request": request, "folder": folder, "folder_title": FOLDER_TITLES[folder], "items": items,
        "counts": mailbox.store.counts(), "gateway": mailbox.gateway_status(), "titles": FOLDER_TITLES,
        "accounts": _accounts(), "flash": flash, "form_email": form_email,
    })


@router.get("/mail/{mail_id}", response_class=HTMLResponse)
def mail_detail(request: Request, mail_id: int):
    item = _mail_or_404(mail_id)
    result = item.get("result") or {}
    raw = mailbox.store.read_eml(item)
    text, headers = "", []
    if raw:
        try:
            message = from_eml(raw)
            text = message.text or ""
            if not text and message.html:
                from .message import html_to_text
                text = html_to_text(message.html)
            from email import policy as _policy
            from email.parser import BytesParser as _BytesParser
            parsed = _BytesParser(policy=_policy.default).parsebytes(raw, headersonly=True)
            headers = []
            for key, value in list(parsed.items())[:80]:
                try:
                    headers.append(f"{key}: {value}")
                except Exception:
                    headers.append(f"{key}: (не удалось декодировать)")
        except Exception:
            text = "(не удалось разобрать письмо)"
    item["display_subject"] = mailbox.display_subject(item)
    item["received_local"] = _local_time(item.get("received_at"))
    return templates.TemplateResponse("mail_detail.html", {
        "request": request, "item": item, "scan": result, "groups": _groups(result),
        "alert_ids": item.get("alert_ids") or [], "submitted": None,
        "body_text": text[:20000], "headers": headers, "titles": FOLDER_TITLES,
    })


def _move(mail_id: int, folder: str, note: str):
    item = _mail_or_404(mail_id)
    updated = mailbox.store.update(mail_id, folder=folder, note=note)
    if folder == "inbox" and item.get("folder") == "quarantine" and mailbox.relay(updated):
        mailbox.store.update(mail_id, relayed=True)
    return RedirectResponse(url=f"/mail/{mail_id}", status_code=303)


@router.post("/mail/{mail_id}/release")
def mail_release(mail_id: int):
    return _move(mail_id, "inbox", "Выпущено из карантина администратором")


@router.post("/mail/{mail_id}/quarantine")
def mail_report(mail_id: int):
    return _move(mail_id, "quarantine", "Перемещено в карантин: пользователь сообщил о фишинге")


@router.post("/mail/{mail_id}/delete")
def mail_delete(mail_id: int):
    return _move(mail_id, "deleted", "Удалено администратором (файл сохранён для расследования)")


@router.get("/mail/{mail_id}/download")
def mail_download(mail_id: int):
    item = _mail_or_404(mail_id)
    raw = mailbox.store.read_eml(item)
    if raw is None:
        raise HTTPException(status_code=404, detail="Файл письма не найден")
    name = f"phantom-mail-{mail_id}-{item.get('verdict', 'unknown')}.eml"
    return Response(content=raw, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---------------------------------------------------------------------------
# Mailbox protection (IMAP): connect / disconnect / check now
# ---------------------------------------------------------------------------
def _accounts() -> list[dict]:
    from .imap_sync import AccountStore
    items = AccountStore(mailbox.MAIL_DIR).public()
    for a in items:
        a["last_check_local"] = _local_time(a.get("last_check")) if a.get("last_check") else "ещё не было"
    return items


@router.post("/mail/accounts", response_class=HTMLResponse)
def mail_account_add(request: Request, email: str = Form(...), password: str = Form(...), backfill: int = Form(0)):
    if mailbox.watcher is None:
        ok, text = False, "Проверка ящиков не запущена. Перезапустите Phantom."
    else:
        ok, text = mailbox.watcher.connect_account(email, password, backfill)
    return _render_mail_list(request, folder="inbox", flash={"ok": ok, "text": text},
                             form_email="" if ok else email)


@router.post("/mail/accounts/{account_id}/delete")
def mail_account_delete(account_id: str):
    from .imap_sync import AccountStore
    AccountStore(mailbox.MAIL_DIR).remove(account_id)
    return RedirectResponse(url="/mail", status_code=303)


@router.post("/mail/rescan", response_class=HTMLResponse)
def mail_rescan(request: Request, folder: str = Form("inbox")):
    stats = mailbox.rescan_all()
    text = (f"Перепроверено писем: {stats['total']}. Оценка изменилась у {stats['changed']}, "
            f"перемещено между «Входящими» и «Карантином»: {stats['moved']}.")
    if stats["errors"]:
        text += f" Не удалось проверить: {stats['errors']}."
    return _render_mail_list(request, folder, flash={"ok": True, "text": text})


@router.post("/mail/accounts/check")
def mail_accounts_check():
    if mailbox.watcher is not None:
        mailbox.watcher.wake()
    return RedirectResponse(url="/mail", status_code=303)
