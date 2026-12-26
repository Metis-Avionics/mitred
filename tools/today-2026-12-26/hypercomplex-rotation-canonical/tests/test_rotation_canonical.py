import sys, unittest
import numpy as np
sys.path.insert(0, "src")
from rotation_canonical import *

rng = np.random.default_rng(7)


class TestGimbalAndDoubleCover(unittest.TestCase):
    def test_euler_singular_at_90_quaternion_smooth(self):
        self.assertGreater(euler_jacobian_condition(0.3, np.radians(89.9), 0), 1000)
        self.assertLess(euler_jacobian_condition(0.3, 0.0, 0), 2)
        # quaternion steps through pitch 90 are uniform
        prev = quat_canonical([np.cos(np.radians(44)), 0, np.sin(np.radians(44)), 0])
        for deg in (89, 90, 91):
            q = quat_continuous([np.cos(np.radians(deg / 2)), 0,
                                 np.sin(np.radians(deg / 2)), 0], prev)
            self.assertAlmostEqual(np.linalg.norm(q - prev), 0.008727, places=5)
            prev = q

    def test_sign_hemisphere_double_cover(self):
        q = quat_canonical(rng.normal(size=4))
        np.testing.assert_allclose(quat_canonical(-q), q)
        np.testing.assert_allclose(quat_to_matrix(q), quat_to_matrix(-q))

    def test_quaternion_composition_is_matrix_composition(self):
        a, b = (quat_canonical(rng.normal(size=4)) for _ in range(2))
        np.testing.assert_allclose(
            quat_to_matrix(quat_multiply(a, b)),
            quat_to_matrix(a) @ quat_to_matrix(b), atol=1e-12)

    def test_matrix_quat_roundtrip(self):
        q = quat_canonical(rng.normal(size=4))
        np.testing.assert_allclose(matrix_to_quat(quat_to_matrix(q)), q, atol=1e-10)


class TestFrameAlignment(unittest.TestCase):
    def setUp(self):
        self.canon = rng.normal(size=(200, 7))
        self.q = quat_canonical(rng.normal(size=4))
        R7 = np.eye(7); R7[:3, :3] = quat_to_matrix(self.q)
        self.source = apply_rotation(self.canon, R7)

    def test_triad_alignment_exact_from_3_anchors(self):
        q, R7 = align_triad_quaternion(self.source[:3], self.canon[:3])
        np.testing.assert_allclose(self.source @ R7.T, self.canon, atol=1e-10)
        # non-triad facets untouched
        np.testing.assert_allclose((self.source @ R7.T)[:, 3:], self.canon[:, 3:])

    def test_full_alignment_refuses_too_few_anchors(self):
        with self.assertRaises(DegenerateAnchors):
            align_full(self.source[:3], self.canon[:3])

    def test_degenerate_anchors_refuse(self):
        flat = np.tile(self.canon[0], (10, 1))
        with self.assertRaises(DegenerateAnchors):
            align_full(flat, flat)

    def test_reflection_never_canonicalised(self):
        mirrored = self.canon.copy(); mirrored[:, 0] *= -1
        R = align_full(mirrored[:50], self.canon[:50])
        self.assertAlmostEqual(np.linalg.det(R), 1.0, places=10)

    def test_chained_quaternion_alignment_path_independent(self):
        # agent A frame -> B frame -> canonical equals direct composition
        qa = quat_canonical(rng.normal(size=4))
        qb = quat_canonical(rng.normal(size=4))
        chained = quat_to_matrix(qb) @ quat_to_matrix(qa)
        direct = quat_to_matrix(quat_multiply(qb, qa))
        np.testing.assert_allclose(chained, direct, atol=1e-12)


class TestOctonionAttempt(unittest.TestCase):
    def test_norm_multiplicative_and_left_orthogonal(self):
        a, b = rng.normal(size=8), rng.normal(size=8)
        self.assertAlmostEqual(np.linalg.norm(oct_multiply(a, b)),
                               np.linalg.norm(a) * np.linalg.norm(b), places=10)
        L = oct_left_matrix(a / np.linalg.norm(a))
        np.testing.assert_allclose(L @ L.T, np.eye(8), atol=1e-12)

    def test_octonion_alignment_recovers_own_transform(self):
        X = rng.normal(size=(100, 8))
        a = rng.normal(size=8); a /= np.linalg.norm(a)
        Y = X @ oct_left_matrix(a).T
        _, L = fit_octonion_alignment(Y, X)
        self.assertLess(np.sqrt(np.mean((Y @ L.T - X) ** 2)), 1e-4)

    def test_octonion_composition_path_dependent(self):
        a = rng.normal(size=8); a /= np.linalg.norm(a)
        b = rng.normal(size=8); b /= np.linalg.norm(b)
        chained = oct_left_matrix(b) @ oct_left_matrix(a)
        direct = oct_left_matrix(oct_multiply(b, a))
        self.assertGreater(np.linalg.norm(chained - direct), 0.5)


class TestCliffordEquivalence(unittest.TestCase):
    def test_rotor_is_quaternion(self):
        # even-subalgebra rotor (s, e12, e23, e31) maps to a unit quaternion
        # whose matrix is a proper rotation: same SO(3), no extra power
        r = rng.normal(size=4); r /= np.linalg.norm(r)
        q = clifford_rotor_to_quat(r)
        R = quat_to_matrix(q)
        np.testing.assert_allclose(R @ R.T, np.eye(3), atol=1e-12)
        self.assertAlmostEqual(np.linalg.det(R), 1.0, places=12)


if __name__ == "__main__":
    unittest.main()
