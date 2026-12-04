from ..phishing.scanner import scan_event
from ..rule_engine import evaluate
from ..threat_intel import intel
from .engine import engine
from .features import NOISE_LOCAL, vectorize


def _skipped(reason: str) -> dict:
    return {
        "trained": engine.is_trained,
        "is_anomaly": False,
        "votes": 0,
        "score": 0.0,
        "models": {},
        "decider": reason,
    }


def analyze(db, event) -> dict:
    ti = intel.lookup_ip(event.src_ip) or intel.lookup_ip(event.dst_ip)
    ph = scan_event(event)

    ml_skipped = _skipped("пропущен: сработало правило")

    detections = evaluate(db, event, ml_skipped, ti, ph)
    if detections:
        ml = ml_skipped
    elif event.event_type in NOISE_LOCAL:
        ml = _skipped("пропущен: шумное событие")
    else:
        ml = engine.score(vectorize(db, event))
        detections = evaluate(db, event, ml, ti, ph)

    severity = max((d["severity"] for d in detections), default=1)
    return {"severity": severity, "detections": detections, "ml": ml, "threat_intel": ti, "phishing": ph}
