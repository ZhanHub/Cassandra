"""Phishing engine: runs all layers on one Message and builds the verdict.

    message (eml / form / SMTP gateway)
        -> sender.check       headers, display name, lookalike domains, SPF/DKIM/DMARC
        -> links.check        real domain, lookalikes, href/text mismatch, threat intel
        -> text.check         ru/kk/en social-engineering patterns
        -> attachments.check  static malware analysis
        -> ML classifier      optional, if a model is installed
        -> evidence.combine   0-100 score + verdict
"""
from datetime import datetime, timezone

from ..threat_intel import intel
from . import attachments as attachments_layer
from . import domains
from . import links as links_layer
from . import sender as sender_layer
from . import text as text_layer
from .evidence import VERDICTS, Evidence, combine
from .message import Message, from_form
from .model import classifier
from . import learned_weights as learned



def _ml(message: Message) -> tuple[dict | None, list[Evidence]]:
    try:
        result = classifier.predict(message.visible_text)
    except Exception:
        result = None
    if not result:
        return None, []
    score = result["score"]
    if result["label"] != "phishing":
        return result, []
    thr = float(result.get("threshold") or 0.5)
    weight = round(20 + 40 * max(0.0, min(1.0, (score - thr) / max(1e-6, 1.0 - thr))))
    return result, [Evidence("ml", "ML-модель считает письмо фишингом", weight,
                             f"Вероятность {score:.0%} (модель: {result.get('model', 'классификатор')}).", "")]


def analyze(message: Message) -> dict:
    evidence: list[Evidence] = []

    evidence += sender_layer.check(message)

    # Links to the sender's own domain are trusted only if the sender is authenticated
    # (DMARC pass) and is not a free mailbox or a look-alike of a known brand.
    sender_reg = domains.registered_domain(message.from_domain) if message.from_domain else ""
    authenticated = message.auth_results.get("dmarc") == "pass"
    trusted = set()
    if (authenticated and sender_reg and sender_reg not in domains.FREE_MAIL
            and not domains.impersonated_brand(message.from_domain)):
        trusted.add(sender_reg)
    link_infos, link_ev = links_layer.check(message.links, intel, trusted=trusted)
    evidence += link_ev

    from_official = domains.is_official(message.from_domain) and message.auth_results.get("dmarc") == "pass"
    text_ev, text_found = text_layer.check(message.visible_text, from_official=from_official)
    evidence += text_ev

    att_infos, att_ev = attachments_layer.check(message.attachments, intel)
    evidence += att_ev

    ml, ml_ev = _ml(message)
    # Text-only ML is weaker evidence when every link points to an official/trusted
    # domain and no other layer found anything: halve it to avoid false alarms
    # on ordinary letters from universities, banks and government services.
    other_positive = any(e.weight > 0 for e in evidence)
    links_official = bool(link_infos) and all(u.get("official") for u in link_infos)
    if ml_ev and not other_positive and links_official:
        ml_ev[0].weight = round(ml_ev[0].weight * 0.5)
        ml_ev[0].tags.append("halved")
        ml_ev[0].detail += (" Вес снижен: все ссылки ведут на официальные домены или на домен "
                            "подтверждённого отправителя, других признаков нет.")
    if ml_ev and trusted:
        # sender authenticated (DMARC pass, not free mail, not a look-alike):
        # calibrate.py learns a separate ML weight for this case
        ml_ev[0].tags.append("auth_sender")
    evidence += ml_ev
    learned.apply(evidence, ml)

    if message.source == "form":
        evidence.append(Evidence("sender", "Проверка без заголовков письма", 0,
                                 "Загрузите письмо файлом .eml — тогда Phantom проверит отправителя, SPF/DKIM/DMARC и вложения.",
                                 ""))

    score, verdict = combine(evidence)
    evidence.sort(key=lambda e: (not e.critical, -e.weight))

    reasons = [f"{e.title}: {e.detail}" if e.detail else e.title for e in evidence if e.weight > 0]
    return {
        "verdict": verdict,
        "verdict_label": VERDICTS[verdict]["label"],
        "verdict_css": VERDICTS[verdict]["css"],
        "score": score,
        # fields kept for the SIEM rule engine and older code
        "label": "phishing" if verdict in ("phishing", "malware") else "clean",
        "risk": score,
        "reasons": reasons or ["явных признаков фишинга не найдено"],
        "evidence": [e.to_dict() for e in evidence],
        "message": {
            "subject": message.subject,
            "from_name": message.from_name,
            "from_addr": message.from_addr,
            "reply_to": message.reply_to,
            "return_path": message.return_path,
            "to": message.to,
            "date": message.date,
            "auth": message.auth_results,
            "source": message.source,
            "has_headers": message.has_headers,
        },
        "urls": link_infos,
        "domains": sorted({u["domain"] for u in link_infos if u.get("domain")}),
        "attachments": att_infos,
        "text_signals": text_found,
        "ml": ml,
        "ml_available": classifier.available,
        "ti_hits": [u["url"] for u in link_infos if u.get("intel")],
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def scan(subject: str = "", body: str = "", sender: str = "", url: str | None = None) -> dict:
    """Backwards-compatible entry point (old form / API)."""
    return analyze(from_form(subject=subject, sender=sender, body=body, url=url or ""))


def scan_event(event) -> dict | None:
    """Called by the SIEM detector for every event with event_type == 'email'."""
    if (event.event_type or "").lower() != "email":
        return None
    extra = event.extra if isinstance(event.extra, dict) else {}
    precomputed = extra.get("phishing")
    if isinstance(precomputed, dict) and "verdict" in precomputed:
        return precomputed
    return scan(
        subject=extra.get("subject", ""),
        body=event.raw or extra.get("body", ""),
        sender=extra.get("sender") or event.user or "",
        url=extra.get("url"),
    )
