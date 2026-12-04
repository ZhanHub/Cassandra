import os
from datetime import datetime, timezone

import joblib
import numpy as np
from pyod.models.copod import COPOD
from pyod.models.ecod import ECOD
from pyod.models.iforest import IForest
from sklearn.preprocessing import RobustScaler

from .features import FEATURE_NAMES, FORMAT

MODEL_PATH = os.getenv("PHANTOM_MODEL_PATH", "app/ml/phantom_models.joblib")
MIN_SAMPLES = 50
DEFAULT_CONTAMINATION = 0.02
VAL_FRACTION = 0.2
RANDOM_STATE = 42

DETECTOR_LABELS = {
    "iforest": "Isolation Forest",
    "copod": "COPOD",
    "ecod": "ECOD",
}

# Эталонные «явные» аномалии для проверки чувствительности модели после обучения.
# Индексы соответствуют FEATURE_NAMES. База — спокойное событие, в него внесены
# признаки конкретных атак (перебор, веер исходящих, контакт с C2 и т.д.).
_FN = {name: i for i, name in enumerate(FEATURE_NAMES)}


def _synthetic_attacks() -> np.ndarray:
    base = [0.0] * len(FEATURE_NAMES)
    base[_FN["raw_length_log"]] = np.log1p(120)
    attacks = []

    brute = list(base)
    brute[_FN["failed_attempts"]] = 200
    brute[_FN["is_failed_type"]] = 1
    brute[_FN["src_failed_15m"]] = 300
    brute[_FN["src_events_5m"]] = 300
    brute[_FN["is_public_ip"]] = 1
    attacks.append(brute)

    fanout = list(base)
    fanout[_FN["src_events_5m"]] = 400
    fanout[_FN["src_distinct_dst_5m"]] = 120
    fanout[_FN["src_distinct_host_5m"]] = 40
    attacks.append(fanout)

    c2 = list(base)
    c2[_FN["threat_intel_hit"]] = 1
    c2[_FN["is_public_ip"]] = 1
    c2[_FN["privileged_user"]] = 1
    attacks.append(c2)

    lateral = list(base)
    lateral[_FN["src_distinct_host_5m"]] = 60
    lateral[_FN["src_events_5m"]] = 200
    lateral[_FN["privileged_user"]] = 1
    attacks.append(lateral)

    return np.asarray(attacks, dtype=float)


def _build_detectors(contamination: float) -> dict:
    return {
        "iforest": IForest(contamination=contamination, n_estimators=200, random_state=RANDOM_STATE),
        "copod": COPOD(contamination=contamination),
        "ecod": ECOD(contamination=contamination),
    }


class MLEngine:
    def __init__(self, path: str = MODEL_PATH):
        self.path = path
        self.bundle: dict | None = None
        self._mtime: float | None = None
        self.load()

    @property
    def is_trained(self) -> bool:
        return self.bundle is not None

    def load(self) -> None:
        if not os.path.exists(self.path):
            self.bundle = None
            return
        try:
            mtime = os.path.getmtime(self.path)
            bundle = joblib.load(self.path)
            if bundle.get("format") != FORMAT or bundle.get("feature_names") != FEATURE_NAMES:
                self.bundle = None
                return
            self.bundle = bundle
            self._mtime = mtime
        except Exception:
            self.bundle = None

    def maybe_reload(self) -> None:
        """Подхватить модель, переобученную в другом процессе (CLI), без рестарта."""
        if not os.path.exists(self.path):
            return
        if os.path.getmtime(self.path) != self._mtime:
            self.load()

    def _combined_scores(self, detectors: dict, norm: dict, X) -> np.ndarray:
        z = [
            (det.decision_function(X) - norm[key]["mean"]) / norm[key]["std"]
            for key, det in detectors.items()
        ]
        return np.mean(z, axis=0)

    def train(self, matrix, contamination: float = DEFAULT_CONTAMINATION) -> dict:
        X = np.asarray(matrix, dtype=float)
        if X.ndim != 2 or X.shape[0] < MIN_SAMPLES:
            return {
                "trained": False,
                "reason": f"need >= {MIN_SAMPLES} events, got {X.shape[0] if X.ndim == 2 else 0}",
            }

        rng = np.random.default_rng(RANDOM_STATE)
        idx = rng.permutation(X.shape[0])
        split = max(int(X.shape[0] * (1 - VAL_FRACTION)), MIN_SAMPLES)
        X_train, X_val = X[idx[:split]], X[idx[split:]]

        scaler = RobustScaler().fit(X_train)
        X_train_s = scaler.transform(X_train)

        detectors = _build_detectors(contamination)
        norm = {}
        stats = {}
        z_train = []
        for key, det in detectors.items():
            det.fit(X_train_s)
            scores = np.asarray(det.decision_scores_, dtype=float)
            mean, std = float(scores.mean()), float(scores.std() or 1.0)
            norm[key] = {"mean": mean, "std": std}
            z_train.append((scores - mean) / std)
            stats[key] = {"outlier_rate": round(float(det.labels_.mean()), 4)}

        combined_train = np.mean(z_train, axis=0)
        threshold = float(np.quantile(combined_train, 1 - contamination))

        metrics = self._evaluate(scaler, detectors, norm, threshold, X_val, contamination)

        self.bundle = {
            "format": FORMAT,
            "version": datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "n_samples": int(X.shape[0]),
            "contamination": contamination,
            "feature_names": FEATURE_NAMES,
            "scaler": scaler,
            "detectors": detectors,
            "norm": norm,
            "threshold": round(threshold, 6),
            "stats": stats,
            "metrics": metrics,
        }
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        joblib.dump(self.bundle, self.path)
        self._mtime = os.path.getmtime(self.path)
        return {
            "trained": True,
            "version": self.bundle["version"],
            "n_samples": self.bundle["n_samples"],
            "stats": stats,
            "metrics": metrics,
        }

    def _evaluate(self, scaler, detectors, norm, threshold, X_val, contamination) -> dict:
        """Честная проверка без выдуманных меток: калибровка на отложенной выборке
        (доля помеченных должна быть близка к contamination) и чувствительность —
        доля заведомо вредоносных синтетических событий, которые модель ловит."""
        val_flag_rate = None
        if X_val.shape[0] >= 10:
            combined_val = self._combined_scores(detectors, norm, scaler.transform(X_val))
            val_flag_rate = round(float((combined_val >= threshold).mean()), 4)

        attacks = _synthetic_attacks()
        combined_atk = self._combined_scores(detectors, norm, scaler.transform(attacks))
        synthetic_recall = round(float((combined_atk >= threshold).mean()), 4)

        return {
            "val_flag_rate": val_flag_rate,
            "target_contamination": contamination,
            "synthetic_recall": synthetic_recall,
            "threshold": round(float(threshold), 4),
        }

    def score(self, vector) -> dict:
        self.maybe_reload()
        if not self.is_trained:
            return {"trained": False, "is_anomaly": False, "votes": 0, "score": 0.0, "models": {}, "decider": None}

        detectors = self.bundle["detectors"]
        norm = self.bundle["norm"]
        threshold = self.bundle["threshold"]
        X = self.bundle["scaler"].transform(np.asarray([vector], dtype=float))

        models = {}
        flags = {}
        z_scores = []
        for key, det in detectors.items():
            raw = float(det.decision_function(X)[0])
            z = (raw - norm[key]["mean"]) / norm[key]["std"]
            flag = int(det.predict(X)[0])
            z_scores.append(z)
            flags[key] = flag
            models[key] = {"label": DETECTOR_LABELS[key], "flag": bool(flag), "score": round(z, 4)}

        combined = float(np.mean(z_scores))
        is_anomaly = combined >= threshold
        sign = "≥" if is_anomaly else "<"
        return {
            "trained": True,
            "is_anomaly": is_anomaly,
            "votes": sum(flags.values()),
            "score": round(combined, 4),
            "models": models,
            "decider": f"ансамбль: средний z-скор {combined:.2f} {sign} порог {threshold:.2f}",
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
                "metric": f"доля выбросов {rate * 100:.1f}%",
                "last_train": self.bundle["trained_at"][:19].replace("T", " "),
            })
        return out

    def summary(self) -> dict:
        if not self.is_trained:
            return {"trained": False, "n_samples": 0, "version": None, "feature_count": len(FEATURE_NAMES), "metrics": None}
        return {
            "trained": True,
            "version": self.bundle["version"],
            "trained_at": self.bundle["trained_at"],
            "n_samples": self.bundle["n_samples"],
            "feature_count": len(self.bundle["feature_names"]),
            "contamination": self.bundle.get("contamination"),
            "threshold": self.bundle.get("threshold"),
            "metrics": self.bundle.get("metrics"),
        }


engine = MLEngine()
