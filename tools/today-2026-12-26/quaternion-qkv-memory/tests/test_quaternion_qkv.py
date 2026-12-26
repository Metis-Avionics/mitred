import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import quaternion_qkv as qq


class TestQuaternionQKV(unittest.TestCase):
    def test_rotate_blocks_orthogonal(self):
        rng = np.random.default_rng(0)
        X = rng.normal(size=(50, 64))
        q = qq.q_from_axis_angle([1, -2, 0.5], 1.3)
        Y = qq.rotate_blocks(X, q)
        np.testing.assert_allclose(np.linalg.norm(Y, axis=1),
                                   np.linalg.norm(X, axis=1), atol=1e-10)
        np.testing.assert_allclose(qq.rotate_blocks(Y, qq.qconj(q)), X,
                                   atol=1e-10)

    def test_anchor_estimate_exact_noiseless(self):
        rng = np.random.default_rng(1)
        X = rng.normal(size=(16, 64))
        q = qq.q_from_axis_angle([0.3, 1, -1], -0.9)
        Y = qq.rotate_blocks(X, q)
        q_est, resid = qq.estimate_q_from_anchors(X, Y)
        self.assertLess(resid, 1e-10)
        err = np.linalg.norm(qq.q_log_rotvec(
            qq.qmul(q_est, qq.qconj(qq.canonical_sign(q)))))
        self.assertLess(err, 1e-8)

    def test_kv_canonical_beats_plain_under_drift(self):
        r = qq.bench_kv_drift()
        v = r["variants"]
        self.assertGreater(v["quaternion_canonical"]["output_cosine"],
                           v["plain_drifted_cache"]["output_cosine"] + 0.3)
        strong = qq.bench_kv_drift(drift_angle=2.6, seed=8)["variants"]
        self.assertGreater(strong["quaternion_canonical"]["top1"],
                           strong["plain_drifted_cache"]["top1"] + 0.5)
        # constrained model generalises from 16 anchors; full overfits
        self.assertLess(r["heldout_residual_quaternion"],
                        r["heldout_residual_full_procrustes"] / 10)
        self.assertGreater(v["quaternion_canonical"]["output_cosine"], 0.99)
        self.assertLess(r["q_angle_error_rad"], 0.01)

    def test_general_drift_refused(self):
        r = qq.bench_general_drift_refusal()
        self.assertTrue(r["quaternion_refused"])
        self.assertTrue(r["full_accepted"])

    def test_rope_relative_invariance_both(self):
        r = qq.bench_rope_relative()
        self.assertLess(r["rope"]["max_shift_deviation"], 1e-9)
        self.assertLess(r["quat_rope"]["max_shift_deviation"], 1e-9)

    def test_ekf_quaternion_beats_static_and_euler_near_90(self):
        r = qq.bench_ekf_feed()
        self.assertLess(r["quaternion_ekf"]["mean_rad"],
                        r["static_frame"]["mean_rad"] / 10)
        self.assertLess(r["quaternion_ekf"]["mean_near_pitch90_rad"],
                        r["euler_ekf"]["mean_near_pitch90_rad"])

    def test_sign_canonicalisation(self):
        q = qq.q_from_axis_angle([1, 0, 0], 4.0)  # w < 0
        self.assertLess(q[0], 0)
        self.assertGreaterEqual(qq.canonical_sign(q)[0], 0)
        np.testing.assert_allclose(qq.canonical_sign(q),
                                   qq.canonical_sign(-q))


if __name__ == "__main__":
    unittest.main()
