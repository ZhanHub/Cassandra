import ipaddress
import json
from datetime import timedelta

from sqlalchemy import func

from . import models


def _to_number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _op(op: str, left, right) -> bool:
    if op == "eq":
        return left == right
    if op == "neq":
        return left != right
    if op in ("gt", "gte", "lt", "lte"):
        a, b = _to_number(left), _to_number(right)
        if a is None or b is None:
            return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
    if op == "contains":
        return str(right).lower() in str(left or "").lower()
    if op == "startswith":
        return str(left or "").lower().startswith(str(right).lower())
    if op == "in":
        return left in right if isinstance(right, list) else False
    if op == "truthy":
        return bool(left)
    return False


def build_context(event, ml: dict, ti: dict | None, ph: dict | None) -> dict:
    extra = event.extra if isinstance(event.extra, dict) else {}
    try:
        attempts = int(extra.get("attempts", 0) or 0)
    except (TypeError, ValueError):
        attempts = 0

    try:
        remote_port = int(extra.get("remote_port")) if extra.get("remote_port") else None
    except (TypeError, ValueError):
        remote_port = None

    is_public = 0
    if event.src_ip:
        try:
            is_public = int(not ipaddress.ip_address(event.src_ip).is_private)
        except ValueError:
            is_public = 0

    return {
        "event_type": event.event_type,
        "user": (event.user or "").lower(),
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "host": event.host,
        "source": event.source,
        "severity": event.severity,
        "raw": event.raw,
        "attempts": attempts,
        "remote_port": remote_port,
        "is_public_ip": is_public,
        "ti_hit": 1 if ti else 0,
        "ml_votes": ml.get("votes", 0),
        "ml_score": ml.get("score", 0.0),
        "ml_anomaly": 1 if ml.get("is_anomaly") else 0,
        "phishing_label": (ph or {}).get("label"),
        "phishing_risk": (ph or {}).get("risk", 0),
        "phishing_verdict": (ph or {}).get("verdict"),
    }


def _match(when: dict, ctx: dict) -> bool:
    """Условие правила: группы all/any, вложенные произвольно, и сравнения полей."""
    if "field" in when:
        return _op(when.get("op", "eq"), ctx.get(when["field"]), when.get("value"))
    if "any" in when:
        return any(_match(c, ctx) for c in when["any"])
    return all(_match(c, ctx) for c in when.get("all", []))


def _correlation(spec: dict, db, event) -> dict | None:
    if not event.src_ip or not event.timestamp:
        return None
    window_start = event.timestamp - timedelta(minutes=spec.get("window_min", 5))
    Event = models.Event

    if spec["strategy"] == "distinct_count":
        match = spec.get("match", {})
        if match.get("event_type") and event.event_type != match["event_type"]:
            return None
        rows = (
            db.query(Event)
            .filter(Event.src_ip == event.src_ip)
            .filter(Event.event_type == match.get("event_type"))
            .filter(Event.timestamp >= window_start, Event.timestamp <= event.timestamp)
            .all()
        )
        group_by = spec.get("group_by", "host")
        groups = {getattr(r, group_by) for r in rows if getattr(r, group_by)}
        if len(groups) >= spec.get("threshold", 3):
            return {
                "count": len(groups),
                "events": [r.id for r in rows],
                "detail": f"{len(groups)} различных {group_by} с {event.src_ip} за {spec.get('window_min', 5)} мин",
            }
        return None

    if spec["strategy"] == "count":
        match = spec.get("match", {})
        if match.get("event_type") and event.event_type != match["event_type"]:
            return None
        rows = (
            db.query(Event.id)
            .filter(Event.src_ip == event.src_ip)
            .filter(Event.event_type == event.event_type)
            .filter(Event.timestamp >= window_start, Event.timestamp <= event.timestamp)
            .order_by(Event.id.desc())
            .limit(spec.get("threshold", 100) + 1)
            .all()
        )
        if len(rows) >= spec.get("threshold", 100):
            return {
                "count": len(rows),
                "events": [event.id],
                "detail": f"{len(rows)}+ запросов {event.event_type} с {event.src_ip} за {spec.get('window_min', 1)} мин",
            }
        return None

    if spec["strategy"] == "sequence":
        trigger = spec.get("trigger", {})
        if event.event_type != trigger.get("event_type"):
            return None
        prior = spec.get("prior", {})
        count = (
            db.query(func.count(Event.id))
            .filter(Event.src_ip == event.src_ip)
            .filter(Event.event_type == prior.get("event_type"))
            .filter(Event.timestamp >= window_start, Event.timestamp <= event.timestamp)
            .scalar()
            or 0
        )
        if count >= spec.get("threshold", 10):
            return {
                "count": count,
                "events": [event.id],
                "detail": f"{count} событий {prior.get('event_type')}, затем {trigger.get('event_type')} с {event.src_ip}",
            }
        return None

    return None


def _describe(rule, ctx: dict, ti: dict | None, ml: dict, ph: dict | None, extra: str | None) -> str:
    if rule.rule_type == "threat_intel" and ti:
        target = ctx.get("src_ip") or ctx.get("dst_ip")
        return f"{target}: {ti['detail']} [{ti['feed']}]"
    if rule.rule_type == "availability" and ctx.get("raw"):
        return str(ctx["raw"])[:500]
    if rule.rule_type == "ml":
        return "Найдено системой ИИ: поведение события отклонилось от обычного для этой сети."
    if rule.rule_type == "correlation":
        base = "Обнаружено корреляцией событий"
        return f"{base}: {extra}" if extra else f"{base}."
    if rule.rule_type == "phishing" and ph:
        top = "; ".join(ph.get("reasons", [])[:3]) or "признаки поддельного письма"
        return f"Распознан фишинг. Признаки: {top}"
    if extra:
        return f"{rule.description}. {extra}"
    return rule.description or rule.name


def evaluate(db, event, ml: dict, ti: dict | None, ph: dict | None = None) -> list[dict]:
    ctx = build_context(event, ml, ti, ph)
    fired = []
    rules = db.query(models.Rule).filter(models.Rule.enabled.is_(True)).order_by(models.Rule.id).all()

    for rule in rules:
        try:
            spec = json.loads(rule.condition) if rule.condition else {}
        except (ValueError, TypeError):
            continue

        kind = spec.get("kind")
        extra_detail = None
        events_ids = [event.id]

        if kind == "match":
            if not _match(spec.get("when", {}), ctx):
                continue
        elif kind == "correlation":
            hit = _correlation(spec, db, event)
            if not hit:
                continue
            extra_detail = hit["detail"]
            events_ids = hit["events"] or [event.id]
        else:
            continue

        fired.append({
            "rule_name": rule.name,
            "ml_label": spec.get("label") or rule.rule_type,
            "severity": rule.severity,
            "description": _describe(rule, ctx, ti, ml, ph, extra_detail),
            "events_ids": events_ids,
        })

    return fired
