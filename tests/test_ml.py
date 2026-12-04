import numpy as np

from app.ml.engine import MLEngine
from app.ml.features import FEATURE_NAMES, vectorize

from .conftest import make_event


def _normal_matrix(n=400, seed=0):
    rng = np.random.default_rng(seed)
    rows = np.zeros((n, len(FEATURE_NAMES)))
    hours = rng.integers(8, 19, n)
    rows[:, FEATURE_NAMES.index("hour_sin")] = np.sin(2 * np.pi * hours / 24)
    rows[:, FEATURE_NAMES.index("hour_cos")] = np.cos(2 * np.pi * hours / 24)
    rows[:, FEATURE_NAMES.index("raw_length_log")] = np.log1p(rng.integers(60, 200, n))
    rows[:, FEATURE_NAMES.index("src_events_5m")] = rng.integers(1, 6, n)
    rows[:, FEATURE_NAMES.index("host_events_5m")] = rng.integers(1, 10, n)
    rows[:, FEATURE_NAMES.index("src_distinct_dst_5m")] = rng.integers(1, 3, n)
    return rows


def test_engine_refuses_too_little_data(tmp_path):
    engine = MLEngine(str(tmp_path / "m.joblib"))
    assert not engine.train(_normal_matrix(10))["trained"]


def test_engine_calibrates_and_catches_attacks(tmp_path):
    engine = MLEngine(str(tmp_path / "m.joblib"))
    result = engine.train(_normal_matrix(), contamination=0.02)
    assert result["trained"]
    assert result["metrics"]["synthetic_recall"] >= 0.75
    assert result["metrics"]["val_flag_rate"] <= 0.1

    brute = np.zeros(len(FEATURE_NAMES))
    brute[FEATURE_NAMES.index("failed_attempts")] = 300
    brute[FEATURE_NAMES.index("src_failed_15m")] = 300
    brute[FEATURE_NAMES.index("src_events_5m")] = 300
    assert engine.score(brute)["is_anomaly"]
    assert not engine.score(_normal_matrix(1, seed=7)[0])["is_anomaly"]


def test_engine_persists_and_reloads(tmp_path):
    path = str(tmp_path / "m.joblib")
    MLEngine(path).train(_normal_matrix())
    assert MLEngine(path).is_trained


def test_untrained_engine_never_flags(tmp_path):
    assert not MLEngine(str(tmp_path / "none.joblib")).score([0.0] * len(FEATURE_NAMES))["is_anomaly"]


def test_vectorize_shape_and_behaviour(db):
    from app.pipeline import process_event
    for _ in range(5):
        process_event(db, make_event(event_type="auth_failed", src_ip="203.0.113.90", user="root"))
    event = make_event(event_type="auth_failed", src_ip="203.0.113.90", user="root")
    process_event(db, event)
    vector = vectorize(db, event)
    assert len(vector) == len(FEATURE_NAMES)
    assert vector[FEATURE_NAMES.index("privileged_user")] == 1.0
    assert vector[FEATURE_NAMES.index("src_failed_15m")] >= 6
    assert vector[FEATURE_NAMES.index("is_public_ip")] == 0.0


def test_training_set_excludes_noise_and_confirmed_attacks(db):
    from app.ml.train import build_matrix
    from app.pipeline import process_event
    process_event(db, make_event(event_type="screen_lock"))
    process_event(db, make_event(event_type="ssh_failed", src_ip="203.0.113.91", extra={"attempts": 80}))
    process_event(db, make_event(event_type="network_connection", dst_ip="93.184.216.34"))
    assert len(build_matrix(db, 100)) == 1
