"""Оценка обнаружения на открытых размеченных данных.

Методика:
- норма: собственные события Cassandra из основной БД, разбитые по времени: старые 70% —
  обучение временного ансамбля, новые 30% — отложенная проверка ложных срабатываний;
- атаки: EVTX-ATTACK-SAMPLES (249 записанных атак Windows, размечены тактикой MITRE)
  и LogHub OpenSSH (реальный перебор паролей SSH из интернета);
- метрика по атакам — доля сценариев, в которых поднята хотя бы одна тревога
  (метки в датасете стоят на файл, внутри файла есть и фоновые события);
- метрика по норме — доля событий отложенной выборки, помеченных аномалией.

Запуск: python -m scripts.evaluate [--benign 6000] [--out reports]
"""

import argparse
import ipaddress
import json
import os
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from pyod.models.copod import COPOD
from pyod.models.ecod import ECOD
from pyod.models.hbos import HBOS
from pyod.models.iforest import IForest
from pyod.models.knn import KNN
from pyod.models.lof import LOF
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import RobustScaler
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import models
from app.db import Base, SessionLocal
from app.load_rules import load_default_rules
from app.log_import import parse_logs
from app.ml.features import NOISE_LOCAL, RULE_CONFIRMED_SEVERITY, vectorize
from app.rule_engine import evaluate
from app.threat_intel import intel
from app.windows_events import classify as classify_windows

EVTX_CSV = Path("datasets/evtx-attack-samples/evtx_data.csv")
LOGHUB_SSH = Path("datasets/loghub/OpenSSH_2k.log")
CONTAMINATION = 0.02
SEED = 42
SYSLOG_TS = re.compile(r"^(\w{3}\s+\d+\s[\d:]+)")
ML_SKIPPED = {"is_anomaly": False, "votes": 0, "score": 0.0}

CANDIDATES = {
    "IsolationForest": lambda: IForest(contamination=CONTAMINATION, n_estimators=200, random_state=SEED),
    "COPOD": lambda: COPOD(contamination=CONTAMINATION),
    "ECOD": lambda: ECOD(contamination=CONTAMINATION),
    "HBOS": lambda: HBOS(contamination=CONTAMINATION),
    "LOF": lambda: LOF(contamination=CONTAMINATION, n_neighbors=35),
    "KNN": lambda: KNN(contamination=CONTAMINATION, n_neighbors=10),
}
SIGMA_RULES = {
    "LSASS Memory Access", "Remote Thread Injection", "Suspicious PowerShell", "LOLBin Proxy Execution",
    "Admin Share Access", "Registry Run Key Persistence", "RDP Logon From Internet",
}
ENSEMBLES = {
    "Cassandra (IF+COPOD+ECOD)": ["IsolationForest", "COPOD", "ECOD"],
    "IF+ECOD": ["IsolationForest", "ECOD"],
    "IF+ECOD+LOF": ["IsolationForest", "ECOD", "LOF"],
    "IF+HBOS+KNN": ["IsolationForest", "HBOS", "KNN"],
}


def _ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _text(value) -> str:
    return "" if pd.isna(value) else str(value)


def evtx_scenarios() -> dict[str, dict]:
    df = pd.read_csv(EVTX_CSV, low_memory=False)
    scenarios: dict[str, dict] = {}
    for row in df.itertuples(index=False):
        row = row._asdict()
        event_type = classify_windows(_text(row.get("Channel")), int(row.get("EventID") or 0))
        raw = " ".join(filter(None, [
            f"EventID {row.get('EventID')}", _text(row.get("Image")), _text(row.get("TargetImage")),
            _text(row.get("CommandLine")), _text(row.get("ServiceName")), _text(row.get("TargetUserName")),
        ]))[:1000]
        port = _text(row.get("DestinationPort")).split(".")[0]
        spec = {
            "source": "evtx-attack-samples",
            "host": _text(row.get("Computer"))[:100] or None,
            "user": (_text(row.get("TargetUserName")) or _text(row.get("SubjectUserName")))[:100] or None,
            "src_ip": _ip(row.get("IpAddress")) or _ip(row.get("SourceIp")),
            "dst_ip": _ip(row.get("DestinationIp")),
            "event_type": event_type,
            "raw": raw,
            "extra": {"event_id": int(row.get("EventID") or 0), "remote_port": port or None},
            "timestamp": pd.to_datetime(row.get("SystemTime"), errors="coerce"),
        }
        name = row["EVTX_FileName"]
        scenario = scenarios.setdefault(name, {"tactic": row["EVTX_Tactic"], "events": []})
        scenario["events"].append(spec)
    return scenarios


def loghub_scenario() -> dict[str, dict]:
    if not LOGHUB_SSH.exists():
        return {}
    lines = LOGHUB_SSH.read_text(encoding="utf-8", errors="replace").splitlines()
    events = []
    for line, spec in zip(lines, parse_logs("\n".join(lines))):
        match = SYSLOG_TS.match(line)
        spec["timestamp"] = datetime.strptime(f"2017 {match.group(1)}", "%Y %b %d %H:%M:%S") if match else None
        events.append(spec)
    return {"loghub_OpenSSH_2k": {"tactic": "Credential Access", "events": events}}


def benign_split(limit: int) -> tuple[np.ndarray, np.ndarray]:
    db = SessionLocal()
    try:
        rows = (
            db.query(models.Event)
            .filter(models.Event.event_type.notin_(NOISE_LOCAL))
            .filter((models.Event.severity < RULE_CONFIRMED_SEVERITY) | models.Event.severity.is_(None))
            .order_by(models.Event.timestamp.desc())
            .limit(limit)
            .all()
        )
        rows.reverse()
        matrix = np.asarray([vectorize(db, e) for e in rows], dtype=float)
    finally:
        db.close()
    cut = int(len(matrix) * 0.7)
    return matrix[:cut], matrix[cut:]


def replay(scenarios: dict[str, dict]) -> tuple[dict[str, set], dict[str, np.ndarray]]:
    """Прогоняет атаки через движок правил в отдельной БД, считает признаки как в проде."""
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    load_default_rules(db)
    fired, vectors = {}, {}
    for name, scenario in scenarios.items():
        rules, rows = set(), []
        for spec in sorted(scenario["events"], key=lambda s: s["timestamp"] or datetime.min):
            ts = spec.pop("timestamp")
            event = models.Event(severity=1, **spec)
            if ts is not None and not pd.isna(ts):
                event.timestamp = ts.to_pydatetime().replace(tzinfo=None) if hasattr(ts, "to_pydatetime") else ts
            db.add(event)
            db.commit()
            ti = intel.lookup_ip(event.src_ip) or intel.lookup_ip(event.dst_ip)
            detections = evaluate(db, event, ML_SKIPPED, ti, None)
            rules |= {d["rule_name"] for d in detections}
            if not detections and event.event_type not in NOISE_LOCAL:
                rows.append(vectorize(db, event))
        fired[name] = rules
        vectors[name] = np.asarray(rows, dtype=float)
    db.close()
    return fired, vectors


def fit_detectors(train: np.ndarray) -> tuple[RobustScaler, dict]:
    scaler = RobustScaler().fit(train)
    X = scaler.transform(train)
    fitted = {}
    for name, build in CANDIDATES.items():
        det = build().fit(X)
        scores = np.asarray(det.decision_scores_, dtype=float)
        fitted[name] = {"det": det, "mean": scores.mean(), "std": scores.std() or 1.0}
    return scaler, fitted


def _z(entry: dict, X: np.ndarray) -> np.ndarray:
    return (entry["det"].decision_function(X) - entry["mean"]) / entry["std"]


def ensemble_threshold(fitted: dict, members: list[str], X_train: np.ndarray) -> float:
    combined = np.mean([_z(fitted[m], X_train) for m in members], axis=0)
    return float(np.quantile(combined, 1 - CONTAMINATION))


def flags(fitted: dict, scaler, X: np.ndarray, thresholds: dict) -> dict[str, np.ndarray]:
    if len(X) == 0:
        return {name: np.zeros(0, dtype=bool) for name in list(CANDIDATES) + list(ENSEMBLES)}
    Xs = scaler.transform(X)
    out = {name: fitted[name]["det"].predict(Xs).astype(bool) for name in CANDIDATES}
    for name, members in ENSEMBLES.items():
        out[name] = np.mean([_z(fitted[m], Xs) for m in members], axis=0) >= thresholds[name]
    return out


def scores(fitted: dict, scaler, X: np.ndarray, members: list[str]) -> np.ndarray:
    return np.mean([_z(fitted[m], scaler.transform(X)) for m in members], axis=0)


def run(benign_limit: int, out_dir: Path) -> dict:
    intel.refresh()
    train, holdout = benign_split(benign_limit)
    scenarios = {**evtx_scenarios(), **loghub_scenario()}
    fired, attack_vectors = replay(scenarios)

    scaler, fitted = fit_detectors(train)
    thresholds = {name: ensemble_threshold(fitted, members, scaler.transform(train)) for name, members in ENSEMBLES.items()}
    detectors = list(CANDIDATES) + list(ENSEMBLES)

    holdout_flags = flags(fitted, scaler, holdout, thresholds)
    fpr = {name: round(float(holdout_flags[name].mean()), 4) for name in detectors}

    per_tactic = defaultdict(lambda: defaultdict(int))
    for name, scenario in scenarios.items():
        tactic = scenario["tactic"]
        per_tactic[tactic]["scenarios"] += 1
        ml = flags(fitted, scaler, attack_vectors[name], thresholds)
        rule_hit = bool(fired[name])
        per_tactic[tactic]["rules"] += rule_hit
        for det in detectors:
            hit = bool(ml[det].any())
            per_tactic[tactic][det] += hit
            per_tactic[tactic][f"rules+{det}"] += rule_hit or hit

    totals = defaultdict(int)
    for stats in per_tactic.values():
        for key, value in stats.items():
            totals[key] += value

    attack_matrix = np.vstack([v for v in attack_vectors.values() if len(v)]) if any(len(v) for v in attack_vectors.values()) else np.zeros((0, train.shape[1]))
    auc = {}
    if len(attack_matrix):
        y = np.r_[np.zeros(len(holdout)), np.ones(len(attack_matrix))]
        X = np.vstack([holdout, attack_matrix])
        for name in CANDIDATES:
            auc[name] = round(float(roc_auc_score(y, scores(fitted, scaler, X, [name]))), 4)
        for name, members in ENSEMBLES.items():
            auc[name] = round(float(roc_auc_score(y, scores(fitted, scaler, X, members))), 4)

    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "benign": {"train": int(len(train)), "holdout": int(len(holdout))},
        "attack_scenarios": len(scenarios),
        "attack_events_scored_by_ml": int(len(attack_matrix)),
        "contamination": CONTAMINATION,
        "false_positive_rate": fpr,
        "event_auc_noisy_labels": auc,
        "detection_rate": {k: round(v / totals["scenarios"], 4) for k, v in totals.items() if k != "scenarios"},
        "per_tactic": {t: dict(v) for t, v in sorted(per_tactic.items())},
        "rules_fired": sorted({r for rules in fired.values() for r in rules}),
        "rules_detection_without_sigma": round(
            sum(1 for rules in fired.values() if rules - SIGMA_RULES) / len(scenarios), 4),
        "scenario_rules": {name: sorted(rules) for name, rules in fired.items()},
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "evaluation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "evaluation.md").write_text(render_markdown(report, detectors), encoding="utf-8")
    return report


def render_markdown(report: dict, detectors: list[str]) -> str:
    rate = report["detection_rate"]
    lines = [
        "# Оценка обнаружения Cassandra",
        "",
        f"Сгенерировано: {report['generated_at']}. Норма: {report['benign']['train']} событий на обучение, "
        f"{report['benign']['holdout']} на проверку. Атаки: {report['attack_scenarios']} сценариев "
        f"(EVTX-ATTACK-SAMPLES + LogHub OpenSSH).",
        "",
        "## Модели: ложные срабатывания на норме и обнаружение атак",
        "",
        "| Детектор | Ложные срабатывания | Сценариев пойман только ML | Правила + ML | AUC (шумные метки) |",
        "|---|---|---|---|---|",
    ]
    for det in detectors:
        lines.append(
            f"| {det} | {report['false_positive_rate'][det] * 100:.1f}% | {rate.get(det, 0) * 100:.1f}% | "
            f"{rate.get(f'rules+{det}', 0) * 100:.1f}% | {report['event_auc_noisy_labels'].get(det, '—')} |"
        )
    lines += [
        "",
        f"Только правила: {rate.get('rules', 0) * 100:.1f}% сценариев "
        f"(без новых Sigma-правил было бы {report['rules_detection_without_sigma'] * 100:.1f}%).",
        "",
        "**Как читать ML-колонки.** Норма — события из собственной среды Cassandra, атаки — записи "
        "лабораторной Windows-сети. Часть срабатываний ML объясняется сменой среды, а не атакой; "
        "AUC на уровне событий около 0.6 показывает, что поведенческие признаки слабо отделяют атаку "
        "от непривычной нормы. Надёжная цифра для ML — доля ложных срабатываний на отложенной норме. "
        "Для честной оценки чувствительности нужна норма из той же Windows-среды.",
        "",
        "## По тактикам MITRE ATT&CK",
        "",
        "| Тактика | Сценариев | Правила | Cassandra ML | Правила + Cassandra ML |",
        "|---|---|---|---|---|",
    ]
    main = "Cassandra (IF+COPOD+ECOD)"
    for tactic, stats in report["per_tactic"].items():
        n = stats["scenarios"]
        lines.append(
            f"| {tactic} | {n} | {stats.get('rules', 0)} | {stats.get(main, 0)} | {stats.get(f'rules+{main}', 0)} |"
        )
    lines += ["", "Сработавшие правила: " + ", ".join(report["rules_fired"]), ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Cassandra detection on labeled public datasets")
    parser.add_argument("--benign", type=int, default=6000)
    parser.add_argument("--out", default="reports")
    args = parser.parse_args()
    if not EVTX_CSV.exists():
        raise SystemExit("нет датасета: git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES "
                         "datasets/evtx-attack-samples")
    report = run(args.benign, Path(args.out))
    print(Path(args.out, "evaluation.md").read_text(encoding="utf-8"))
    print(json.dumps(report["detection_rate"], ensure_ascii=False))


if __name__ == "__main__":
    os.environ.setdefault("PHANTOM_LOCAL_AGENT", "0")
    main()
