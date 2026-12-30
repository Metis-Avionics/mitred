"""Tests for the residual-gated alignment extension. Run:
python3 -m unittest test_gated_alignment -v   (numpy; extension scope)
"""
import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent))
from gated_alignment import (  # noqa: E402
    AlignmentRefused, anchor_residual_rms, gated_eskf_canonicalisation,
    gated_triad_alignment)
from rotation_canonical import quat_to_matrix  # noqa: E402


def make_fixture(sigma=0.2, k=20, seed=3, shuffle=False, n=400):
    rng = np.random.default_rng(seed)
    canon = rng.normal(size=(n, 7))
    q_true = rng.normal(size=4); q_true /= np.linalg.norm(q_true)
    R7 = np.eye(7); R7[:3, :3] = quat_to_matrix(q_true)
    source = canon @ R7.T
    r = np.random.default_rng(100 + seed)
    idx = r.choice(n, size=k, replace=False)
    ns = source[idx] + r.normal(scale=sigma, size=(k, 7))
    nt = canon[idx] + r.normal(scale=sigma, size=(k, 7))
    if shuffle:
        nt = nt[r.permutation(k)]
    return ns, nt, canon, source


class TestGate(unittest.TestCase):
    def test_admits_honest_anchors_sigma_0p2(self):
        ns, nt, _, _ = make_fixture(sigma=0.2)
        q, R7, res = gated_triad_alignment(ns, nt)
        self.assertLessEqual(res, 0.85)
        self.assertAlmostEqual(float(np.linalg.det(R7[:3, :3])), 1.0, places=9)

    def test_admits_honest_anchors_sigma_0p4(self):
        ns, nt, _, _ = make_fixture(sigma=0.4, seed=5)
        _, _, res = gated_triad_alignment(ns, nt)
        self.assertLessEqual(res, 0.85)

    def test_refuses_shuffled_anchors(self):
        ns, nt, _, _ = make_fixture(sigma=0.4, shuffle=True)
        with self.assertRaises(AlignmentRefused):
            gated_triad_alignment(ns, nt)

    def test_refuses_gross_noise(self):
        ns, nt, _, _ = make_fixture(sigma=2.0, seed=7)
        with self.assertRaises(AlignmentRefused):
            gated_triad_alignment(ns, nt)

    def test_residual_matches_manual(self):
        ns, nt, _, _ = make_fixture(sigma=0.2)
        q, R7, res = gated_triad_alignment(ns, nt)
        self.assertAlmostEqual(res, anchor_residual_rms(ns, nt, R7), places=12)


class TestWiring(unittest.TestCase):
    def test_eskf_output_emitted_when_gate_admits(self):
        ns, nt, _, _ = make_fixture(sigma=0.2)
        out = gated_eskf_canonicalisation(3, ns, nt, [0.3, -0.5, 0.8])
        self.assertLessEqual(out["residual"], out["thresh"])
        self.assertEqual(len(out["canonical_vec"]), 3)
        self.assertTrue(out["canonical_bytes"].startswith("["))

    def test_eskf_output_withheld_when_gate_refuses(self):
        ns, nt, _, _ = make_fixture(sigma=0.4, shuffle=True)
        with self.assertRaises(AlignmentRefused):
            gated_eskf_canonicalisation(3, ns, nt, [0.3, -0.5, 0.8])


if __name__ == "__main__":
    unittest.main()
