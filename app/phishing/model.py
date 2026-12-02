"""ML layer of the phishing engine.

Primary: offline TF-IDF + logistic regression (app/phishing/textmodel.py,
weights in app/phishing/model_data/) — works on any Windows laptop without
internet or heavy libraries.

Optional: the first multilingual MiniLM model (folder phishing_ai_model/,
needs `pip install -r requirements-phishing.txt`). If it is installed, both
models run and the stronger signal is used; the page shows both.
"""
import json
import os
import re
import threading

from .textmodel import TextModel

MINILM_DIR = os.getenv("PHANTOM_PHISHING_DIR", "phishing_ai_model")
DEFAULT_ENCODER = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
_HTML = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")


class MiniLMModel:
    def __init__(self, model_dir: str = MINILM_DIR):
        self.model_dir = model_dir
        self._encoder = None
        self._classifier = None
        self._loaded = False
        self._lock = threading.Lock()

    @property
    def installed(self) -> bool:
        return os.path.exists(os.path.join(self.model_dir, "phishing_classifier.joblib"))

    def _load(self) -> None:
        if self._loaded or not self.installed:
            return
        with self._lock:
            if self._loaded:
                return
            self._loaded = True
            try:
                import joblib
                from sentence_transformers import SentenceTransformer
                self._classifier = joblib.load(os.path.join(self.model_dir, "phishing_classifier.joblib"))
                self._encoder = SentenceTransformer(DEFAULT_ENCODER)
            except Exception:
                self._encoder = self._classifier = None

    @property
    def available(self) -> bool:
        self._load()
        return self._encoder is not None and self._classifier is not None

    def predict(self, text: str) -> dict | None:
        if not text or not self.available:
            return None
        clean = _WS.sub(" ", _HTML.sub(" ", str(text))).strip()[:3000]
        score = float(self._classifier.predict_proba(self._encoder.encode([clean]))[0][1])
        return {"label": "phishing" if score >= 0.5 else "clean", "score": round(score, 4),
                "model": "MiniLM + LogReg (v5)"}


class Classifier:
    def __init__(self):
        self.text = TextModel()
        self.minilm = MiniLMModel()

    @property
    def installed(self) -> bool:
        return self.text.ready or self.minilm.installed

    @property
    def available(self) -> bool:
        return self.text.ready or self.minilm.available

    def metrics(self) -> dict:
        return self.text.config if self.text.ready else {}

    def predict(self, text: str) -> dict | None:
        results = [r for r in (self.text.predict(text), self.minilm.predict(text)) if r]
        if not results:
            return None
        best = max(results, key=lambda r: r["score"])
        best = dict(best)
        best["all"] = results
        return best


classifier = Classifier()
