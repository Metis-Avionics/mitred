import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from quaternion_ekf import (  # noqa: E402
    QuaternionESKF, benchmark, canonical_bytes, canonical_sign, canonicalise,
    euler_kinematics, geodesic_deg, qexp, qmat, qmul, run_trial,
)


def test_double_cover_canonicalises_identically():
    rng = np.random.default_rng(1)
    for _ in range(50):
        q = qexp(rng.normal(size=3))
        assert canonical_bytes(q) == canonical_bytes(-q)
        assert canonical_sign(q)[0] >= 0


def test_canonicalisation_recovers_entity_across_frames():
    rng = np.random.default_rng(2)
    v = rng.normal(size=3)
    for _ in range(20):
        qf = qexp(rng.normal(size=3) * 2)
        local = qmat(qf).T @ v
        assert np.linalg.norm(canonicalise(local, qf) - v) < 1e-12


def test_euler_kinematics_singular_at_gimbal():
    near = np.linalg.norm(euler_kinematics(0.3, math.pi / 2 - 1e-4))
    away = np.linalg.norm(euler_kinematics(0.3, 0.3))
    assert near > 1000 * away


def test_eskf_tracks_through_gimbal_region():
    t = run_trial(3)
    assert t["min_abs_cos_pitch"] < 0.05  # trajectory passes gimbal point (principal pitch folds)
    assert t["quat_rmse_deg"] < 1.0
    assert t["quat_max_deg"] < 5.0


def test_eskf_beats_euler_near_gimbal():
    out = benchmark(n_seeds=10)
    assert out["quat_rmse_deg_mean"] < out["euler_rmse_deg_mean"]
    assert out["quat_diverged_trials_gt10deg"] == 0


def test_determinism_same_seed_identical():
    a, b = run_trial(11), run_trial(11)
    assert canonical_bytes(a["final_canonical_q"]) == canonical_bytes(b["final_canonical_q"])
    assert a["quat_rmse_deg"] == b["quat_rmse_deg"]


def test_bias_estimated():
    t = run_trial(5)
    assert np.linalg.norm(t["bias_err"]) < 0.01


def test_geodesic_double_cover_zero():
    q = qexp(np.array([0.4, -0.2, 0.9]))
    assert geodesic_deg(q, -q) < 1e-9
    assert geodesic_deg(q, qmul(q, qexp(np.array([math.radians(30), 0, 0])))) - 30 < 1e-6
