import os
from datetime import datetime, timezone

import joblib
import numpy as np
from pyod.models.copod import COPOD
from pyod.models.ecod import ECOD
from pyod.models.iforest import IForest

from .features import FEATURE_NAMES

MODEL_PATH = os.getenv("PHANTOM_MODEL_PATH", "app/ml/phantom_models.joblib")
MIN_SAMPLES = 50
DEFAULT_CONTAMINATION = 0.02
VOTE_THRESHOLD = 3

DETECTOR_LABELS = {
    "iforest": "Isolation Forest",
    "copod": "COPOD",
    "ecod": "ECOD",
}


def _build_detectors(contamination: float) -> dict:
    return {
        "iforest": IForest(contamination=contamination, n_estimators=200, random_state=42),
        "copod": COPOD(contamination=contamination),
        "ecod": ECOD(contamination=contamination),
    }


class MLEngine:
    def __init__(self, path: str = MODEL_PATH):
        self.path = path
        self.bundle: dict | None = None
        self.load()

    @property
    def is_trained(self) -> bool:
        return self.bundle is not None

    def load(self) -> None:
        if os.path.exists(self.path):
            try:
                self.bundle = joblib.load(self.path)
            except Exception:
                self.bundle = None

    def train(self, matrix, contamination: float = DEFAULT_CONTAMINATION) -> dict:
        X = np.asarray(matrix, dtype=float)
        if X.ndim != 2 or X.shape[0] < MIN_SAMPLES:
            return {
                "trained": False,
                "reason": f"need >= {MIN_SAMPLES} events, got {X.shape[0] if X.ndim == 2 else 0}",
            }

        detectors = _build_detectors(contamination)
        stats = {}
        vote_matrix = np.zeros(X.shape[0], dtype=int)
        for key, det in detectors.items():
            det.fit(X)
            labels = det.labels_
            vote_matrix += labels
            stats[key] = {"outlier_rate": round(float(labels.mean()), 4)}

        agreement = float((vote_matrix >= VOTE_THRESHOLD).mean())
        self.bundle = {
            "version": datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "n_samples": int(X.shape[0]),
            "contamination": contamination,
            "feature_names": FEATURE_NAMES,
            "detectors": detectors,
            "stats": stats,
            "agreement": round(agreement, 4),
        }
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        joblib.dump(self.bundle, self.path)
        return {
            "trained": True,
            "version": self.bundle["version"],
            "n_samples": self.bundle["n_samples"],
            "stats": stats,
            "agreement": agreement,
        }

    def score(self, vector) -> dict:
        if not self.is_trained:
            return {"trained": False, "is_anomaly": False, "votes": 0, "score": 0.0, "models": {}, "decider": None}

        X = np.asarray([vector], dtype=float)
        models = {}
        flags = {}
        probas = []
        for key, det in self.bundle["detectors"].items():
            flag = int(det.predict(X)[0])
            proba = float(det.predict_proba(X)[0][1])
            flags[key] = flag
            probas.append(proba)
            models[key] = {"label": DETECTOR_LABELS[key], "flag": bool(flag), "proba": round(proba, 4)}

        if flags["iforest"] == flags["copod"]:
            is_anomaly = bool(flags["iforest"])
            decider = "IF и COPOD согласны"
        else:
            is_anomaly = bool(flags["ecod"])
            decider = "спор IF/COPOD разрешил ECOD"

        return {
            "trained": True,
            "is_anomaly": is_anomaly,
            "votes": sum(flags.values()),
            "score": round(float(np.mean(probas)), 4),
            "models": models,
            "decider": decider,
        }

    def models_info(self) -> list[dict]:
        if not self.is_trained:
            return [
                {"name": label, "version": "—", "status": "untrained", "metric": "—", "last_train": "—"}
                for label in DETECTOR_LABELS.values()
            ]
        out = []
        for key, label in DETECTOR_LABELS.items():
            rate = self.bundle["stats"].get(key, {}).get("outlier_rate", 0.0)
            out.append({
                "name": label,
                "version": self.bundle["version"],
                "status": "ready",
                "metric": f"outliers {rate * 100:.1f}%",
                "last_train": self.bundle["trained_at"][:19].replace("T", " "),
            })
        return out

    def summary(self) -> dict:
        if not self.is_trained:
            return {"trained": False, "n_samples": 0, "version": None, "feature_count": len(FEATURE_NAMES)}
        return {
            "trained": True,
            "version": self.bundle["version"],
            "trained_at": self.bundle["trained_at"],
            "n_samples": self.bundle["n_samples"],
            "feature_count": len(self.bundle["feature_names"]),
            "agreement": self.bundle.get("agreement"),
            "contamination": self.bundle.get("contamination"),
        }


engine = MLEngine()
