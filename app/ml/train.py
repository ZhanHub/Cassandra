import argparse

from ..db import SessionLocal
from ..models import Event
from ..threat_intel import intel
from .engine import DEFAULT_CONTAMINATION, engine
from .features import NOISE_LOCAL, RULE_CONFIRMED_SEVERITY, vectorize


def build_matrix(db, limit: int) -> list[list[float]]:
    """Обучающая выборка = ровно та популяция, которую ансамбль скорит в проде.

    Шумные локальные события ML не скорит, а события, уже подтверждённые правилами
    высокой важности, до ML не доходят (правила — префильтр). Если оставить их в
    обучении, модель запоминает атаки как «норму» и теряет чувствительность.
    """
    events = (
        db.query(Event)
        .filter(Event.event_type.notin_(NOISE_LOCAL))
        .filter((Event.severity < RULE_CONFIRMED_SEVERITY) | Event.severity.is_(None))
        .order_by(Event.timestamp.desc())
        .limit(limit)
        .all()
    )
    return [vectorize(db, e) for e in events]


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the Cassandra anomaly detection ensemble")
    parser.add_argument("--limit", type=int, default=20000, help="max events to train on")
    parser.add_argument("--contamination", type=float, default=DEFAULT_CONTAMINATION)
    args = parser.parse_args()

    intel.refresh()

    db = SessionLocal()
    try:
        matrix = build_matrix(db, args.limit)
    finally:
        db.close()

    result = engine.train(matrix, contamination=args.contamination)
    if not result.get("trained"):
        print(f"Training skipped: {result.get('reason')}")
        return

    m = result["metrics"]
    print(f"Trained ensemble v{result['version']} on {result['n_samples']} events")
    for name, stat in result["stats"].items():
        print(f"  {name:8s} outlier_rate={stat['outlier_rate']:.3f}")
    print(f"  threshold={m['threshold']:.3f}")
    print(f"  val_flag_rate={m['val_flag_rate']}  (цель ~ {m['target_contamination']})")
    print(f"  synthetic_recall={m['synthetic_recall']}  (доля явных атак, пойманных моделью)")


if __name__ == "__main__":
    main()
