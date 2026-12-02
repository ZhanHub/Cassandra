import argparse

from ..db import SessionLocal
from ..models import Event
from ..threat_intel import intel
from .engine import DEFAULT_CONTAMINATION, engine
from .features import vectorize


def build_matrix(db, limit: int) -> list[list[float]]:
    events = (
        db.query(Event)
        .order_by(Event.timestamp.desc())
        .limit(limit)
        .all()
    )
    return [vectorize(e) for e in events]


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the Phantom anomaly detection ensemble")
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

    print(f"Trained ensemble v{result['version']} on {result['n_samples']} events")
    for name, stat in result["stats"].items():
        print(f"  {name:8s} outlier_rate={stat['outlier_rate']:.3f}")
    print(f"  ensemble agreement={result['agreement']:.3f}")


if __name__ == "__main__":
    main()
