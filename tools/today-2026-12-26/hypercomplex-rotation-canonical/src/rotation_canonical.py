"""Rotation-based canonicalisation of facet frames.

Refinement of the quaternion/octonion idea: the algebra is not storage.
Each source (agent, tier, embedding model) presents the
graph/vector/relational triad in its own oriented frame.  Canonicalisation
is aligning that frame to a reference frame defined by shared anchor
records, via orthogonal Procrustes (Kabsch).  A unit quaternion parameterises
the SO(3) triad alignment singularity-free (no gimbal lock); sign-hemisphere
canonicalisation resolves the q / -q double cover.  Identity, lineage and
the remaining facets stay plain schema slots.

Octonion left-multiplication is tested as the 7-facet generalisation and
shown to fail composition: L_a L_b != L_{ab}, so chained canonicalisation
is path-dependent.
"""
import numpy as np

FACETS = ["graph", "vector", "relational", "temporal",
          "provenance", "quality", "authority"]
TRIAD = [0, 1, 2]  # graph, vector, relational


# ---------- quaternion / SO(3) ----------
def quat_normalise(q):
    q = np.asarray(q, float)
    n = np.linalg.norm(q)
    if n == 0:
        raise ValueError("zero quaternion has no rotation")
    return q / n


def quat_canonical(q):
    """Sign-hemisphere representative of the double cover {q, -q}.

    w > 0, or w == 0 and first non-zero of (x, y, z) positive.
    Discontinuity at w == 0 is topological, not a bug: track continuity
    against the previous frame when streaming (see quat_continuous).
    """
    q = quat_normalise(q)
    if q[0] < 0 or (q[0] == 0 and next((c for c in q[1:] if c != 0), 0) < 0):
        q = -q
    return q


def quat_continuous(q, previous):
    q = quat_normalise(q)
    return -q if np.dot(q, previous) < 0 else q


def quat_to_matrix(q):
    w, x, y, z = quat_normalise(q)
    return np.array([
        [1 - 2 * (y * y + z * z), 2 * (x * y - z * w), 2 * (x * z + y * w)],
        [2 * (x * y + z * w), 1 - 2 * (x * x + z * z), 2 * (y * z - x * w)],
        [2 * (x * z - y * w), 2 * (y * z + x * w), 1 - 2 * (x * x + y * y)],
    ])


def matrix_to_quat(R):
    t = np.trace(R)
    if t > 0:
        s = np.sqrt(t + 1.0) * 2
        q = np.array([s / 4, (R[2, 1] - R[1, 2]) / s,
                      (R[0, 2] - R[2, 0]) / s, (R[1, 0] - R[0, 1]) / s])
    else:
        i = int(np.argmax(np.diag(R)))
        if i == 0:
            s = np.sqrt(1.0 + R[0, 0] - R[1, 1] - R[2, 2]) * 2
            q = np.array([(R[2, 1] - R[1, 2]) / s, s / 4,
                          (R[0, 1] + R[1, 0]) / s, (R[0, 2] + R[2, 0]) / s])
        elif i == 1:
            s = np.sqrt(1.0 + R[1, 1] - R[0, 0] - R[2, 2]) * 2
            q = np.array([(R[0, 2] - R[2, 0]) / s, (R[0, 1] + R[1, 0]) / s,
                          s / 4, (R[1, 2] + R[2, 1]) / s])
        else:
            s = np.sqrt(1.0 + R[2, 2] - R[0, 0] - R[1, 1]) * 2
            q = np.array([(R[1, 0] - R[0, 1]) / s, (R[0, 2] + R[2, 0]) / s,
                          (R[1, 2] + R[2, 1]) / s, s / 4])
    return quat_canonical(q)


def quat_multiply(a, b):
    aw, ax, ay, az = a
    bw, bx, by, bz = b
    return np.array([
        aw * bw - ax * bx - ay * by - az * bz,
        aw * bx + ax * bw + ay * bz - az * by,
        aw * by - ax * bz + ay * bw + az * bx,
        aw * bz + ax * by - ay * bx + az * bw,
    ])


def euler_xyz_to_matrix(roll, pitch, yaw):
    cx, sx = np.cos(roll), np.sin(roll)
    cy, sy = np.cos(pitch), np.sin(pitch)
    cz, sz = np.cos(yaw), np.sin(yaw)
    Rx = np.array([[1, 0, 0], [0, cx, -sx], [0, sx, cx]])
    Ry = np.array([[cy, 0, sy], [0, 1, 0], [-sy, 0, cy]])
    Rz = np.array([[cz, -sz, 0], [sz, cz, 0], [0, 0, 1]])
    return Rz @ Ry @ Rx


def euler_jacobian_condition(roll, pitch, yaw, eps=1e-6):
    """Condition number of dR/d(angles): diverges at pitch = +/-90 deg."""
    base = np.array([roll, pitch, yaw], float)
    cols = []
    for i in range(3):
        d = np.zeros(3); d[i] = eps
        cols.append(((euler_xyz_to_matrix(*(base + d))
                      - euler_xyz_to_matrix(*(base - d))) / (2 * eps)).ravel())
    s = np.linalg.svd(np.array(cols).T, compute_uv=False)
    return float(s[0] / s[-1]) if s[-1] > 0 else float("inf")


# ---------- Procrustes frame alignment ----------
class DegenerateAnchors(ValueError):
    pass


def procrustes_rotation(source, target):
    """R minimising ||source @ R.T - target||, R in SO(n), det forced +1.

    Refuses degenerate anchor sets (rank < n-? ): anchors must span the
    frame or the canonical basis is unidentifiable -- fail closed.
    """
    source = np.asarray(source, float); target = np.asarray(target, float)
    if source.shape != target.shape or source.ndim != 2:
        raise ValueError("anchor shapes must match (k, n)")
    k, n = source.shape
    if k < n:
        raise DegenerateAnchors(f"{k} anchors cannot span {n}-d frame")
    # rotation about origin, no translation term: span of raw anchors
    sv = np.linalg.svd(source, compute_uv=False)
    if sv[-1] <= 1e-9 * (sv[0] if sv[0] else 1.0):
        raise DegenerateAnchors("anchors do not span the frame")
    H = source.T @ target
    U, _, Vt = np.linalg.svd(H)
    D = np.diag([1.0] * (n - 1) + [np.sign(np.linalg.det(Vt.T @ U.T))])
    return Vt.T @ D @ U.T


def align_triad_quaternion(source_records, target_records):
    """Estimate source->canonical triad alignment; return (q, R7).

    Only graph/vector/relational rotate; other facets pass through plain.
    """
    R3 = procrustes_rotation(source_records[:, TRIAD],
                             target_records[:, TRIAD])
    q = matrix_to_quat(R3)
    R7 = np.eye(7); R7[np.ix_(TRIAD, TRIAD)] = quat_to_matrix(q)
    return q, R7


def align_full(source_records, target_records):
    return procrustes_rotation(source_records, target_records)


def apply_rotation(records, R):
    return records @ R.T


# ---------- octonion left-multiplication (the 7-facet attempt) ----------
# Fano triads, cyclic: (1,2,3)(1,4,5)(1,6,7)(2,4,6)(2,5,7)(3,4,7)(3,5,6)
_TRIADS = [(1, 2, 3), (1, 4, 5), (1, 6, 7), (2, 4, 6),
           (2, 5, 7), (3, 4, 7), (3, 5, 6)]


def _quat_conj(q):
    return np.array([q[0], -q[1], -q[2], -q[3]])


def oct_multiply(a, b):
    """Cayley-Dickson doubling of quaternions: (p,q)(r,s) =
    (pr - conj(s)q, sp + q conj(r)).  Norm-multiplicative, alternative,
    non-associative -- all test-proven."""
    p, q = a[:4], a[4:]
    r, s = b[:4], b[4:]
    return np.concatenate([
        quat_multiply(p, r) - quat_multiply(_quat_conj(s), q),
        quat_multiply(s, p) + quat_multiply(q, _quat_conj(r)),
    ])


def oct_left_matrix(a):
    """Matrix L_a with L_a @ x == a * x. Orthogonal iff |a| == 1."""
    return np.array([oct_multiply(a, e) for e in np.eye(8)]).T


def fit_octonion_alignment(source8, target8):
    """Best unit-octonion left-multiplication aligning source8 to target8.

    L_a is linear in a, so this is a quadratic programme on the unit
    sphere; solved by deterministic multi-start SLSQP (scipy).
    """
    from scipy.optimize import minimize
    basis = [oct_left_matrix(e) for e in np.eye(8)]

    def loss(a):
        L = sum(ai * Bi for ai, Bi in zip(a, basis))
        d = source8 @ L.T - target8
        return float(np.sum(d * d))

    best = None
    starts = [np.eye(8)[0]] + [np.eye(8)[i] for i in range(1, 8)]
    for s in starts:
        r = minimize(loss, s, method="SLSQP",
                     constraints=[{"type": "eq",
                                   "fun": lambda a: np.dot(a, a) - 1.0}])
        if best is None or r.fun < best.fun:
            best = r
    a = best.x / np.linalg.norm(best.x)
    return a, oct_left_matrix(a)


# ---------- Clifford rotor note ----------
def clifford_rotor_to_quat(rotor_even):
    """Cl(3,0) even subalgebra {1, e12, e23, e31} is isomorphic to H.

    A Clifford rotor for the triad IS a quaternion with relabelled basis;
    it inherits every quaternion property and adds none for SO(3).
    Input order (scalar, e12, e23, e31) -> quaternion (w, z, x, y) up to
    the conventional sign mapping; rotation matrix identical in effect.
    """
    s, e12, e23, e31 = rotor_even
    return quat_canonical(np.array([s, -e23, -e31, -e12]))
