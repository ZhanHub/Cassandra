"""Write a phishing check into the SIEM as an event (rules -> alerts)."""
from sqlalchemy.orm import Session

from .. import models
from .message import Message


def store_check(db: Session, message: Message, result: dict, src_ip: str | None = None,
                host: str = "phantom-mail") -> list[int]:
    from .. import main as core  # imported lazily: app.main imports the phishing router

    compact = {k: result[k] for k in ("verdict", "score", "label", "risk", "reasons", "evidence",
                                       "urls", "domains", "ti_hits")}
    compact["attachments"] = [{k: a[k] for k in ("filename", "type", "size", "sha256", "risk")}
                              for a in result["attachments"]]
    event = models.Event(
        source="phishing",
        host=host,
        user=message.from_addr or message.from_name or None,
        src_ip=src_ip,
        event_type="email",
        raw=message.visible_text[:4000],
        extra={"subject": message.subject, "sender": message.from_addr, "reply_to": message.reply_to,
               "input": message.source, "phishing": compact},
        severity=1,
    )
    _, created = core._process_event(db, event)
    result["event_id"] = event.id
    return created
