"""Evidence weights learned from real mail (app.phishing.calibrate).

The engine's checks start with hand-picked weights. calibrate.py measures on
real letters how often each check fires on normal mail and on phishing and
fits the weights of the noisy-OR score to that data. This module loads the
result (model_data/evidence_weights.json) and applies it; if the file does not
exist, the hand-picked weights are used unchanged.

Critical evidence (malware in attachments) and threat-intel hits are never
changed: they are decisive by definition and too rare to learn from.
"""
import json
import os

from .textmodel import MODEL_DIR

PATH = os.path.join(MODEL_DIR, "evidence_weights.json")
FIXED_LAYERS = {"intel"}
ML_KEY = "ml: ML-модель считает письмо фишингом"


def key_of(e) -> str:
    return f"{e.layer}: {e.title}"


def ml_bin(score: float, bins: list) -> int | None:
    """bins: list of [lower_bound, weight] sorted by lower bound."""
    weight = None
    for lower, w in bins:
        if score >= lower:
            weight = w
    return weight


class Learned:
    def __init__(self, path: str = PATH):
        self.path = path
        self.data = {}
        self.mtime = None
        self.disabled = False  # calibrate.py measures the hand-picked weights
        self.reload()

    def reload(self):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            self.data, self.mtime = {}, None
            return
        if mtime == self.mtime:
            return
        try:
            with open(self.path, encoding="utf-8") as fh:
                self.data = json.load(fh)
            self.mtime = mtime
        except (OSError, ValueError):
            self.data = {}

    @property
    def active(self) -> bool:
        return bool(self.data.get("weights") or self.data.get("ml_bins"))

    def apply(self, evidence: list, ml: dict | None):
        if self.disabled:
            return
        self.reload()
        if not self.active:
            return
        weights = self.data.get("weights", {})
        bins = self.data.get("ml_bins") or []
        for e in evidence:
            if e.critical or e.layer in FIXED_LAYERS or e.weight <= 0:
                continue
            if e.layer == "ml" and bins and ml:
                use = bins
                if "auth_sender" in e.tags and self.data.get("ml_bins_auth"):
                    use = self.data["ml_bins_auth"]
                w = ml_bin(float(ml.get("score", 0)), use)
                if w is None:
                    continue
                if "halved" in e.tags:
                    w = w / 2
                e.weight = int(round(w))
                if "auth_sender" in e.tags:
                    e.detail += " Отправитель подтверждён (DMARC): вес ML для таких писем выучен отдельно."
                continue
            k = key_of(e)
            if k in weights:
                e.weight = int(round(weights[k]))

    def info(self) -> dict:
        self.reload()
        return {k: v for k, v in self.data.items() if k not in ("weights", "ml_bins")} if self.active else {}


learned = Learned()


def apply(evidence, ml):
    learned.apply(evidence, ml)
