"""Quaternion error-state EKF for mitred 3D frame canonicalisation.

Idea refined from Leo's quaternion version: quaternions are not the storage /
canonical identity layer (plain canonical envelope wins there). They are the
*orientation* layer: each entity / hypergraph neighbourhood carries a local
3D facet frame (graph, vector, relational axes); observations arrive in that
local frame and must be rotated into one canonical frame before dedupe,
coupling measurement and EKF fusion. Representing that frame orientation as
Euler angles hits gimbal lock at pitch = +/-90 deg (roll/yaw degenerate,
kinematics Jacobian singular). A unit quaternion has no such singularity;
its only redundancy is the double cover q ~ -q, removed by hemisphere
canonicalisation (w >= 0, deterministic tie-break).

Filter: error-state EKF (ESKF). Nominal state = unit quaternion + gyro bias;
error state = 3-vector rotation error + bias error, 6x6 covariance. This
keeps covariance minimal (no singular 4x4 quaternion covariance) and is the
standard construction (Solà, "Quaternion kinematics for the error-state
Kalman filter").

Measurements, mitred-shaped:
  - angular rate of frame drift ("gyro"): coupling structure rotating as
    evidence arrives;
  - vector observations: known canonical reference directions (facet axes)
    observed in the local frame -- hypergraph coupling vectors to anchor
    entities whose canonical direction is known.

Euler EKF baseline: same trajectory, same noise, same measurements,
state = (roll, pitch, yaw, bias), numeric measurement Jacobian (fair: no
handicapping the baseline with a bad analytic Jacobian).
"""
from __future__ import annotations

import hashlib
import json
import math

import numpy as np

# ---------------------------------------------------------------- quaternions
# scalar-first (w, x, y, z), unit norm, rotation local -> canonical frame.


def qmul(a, b):
    aw, ax, ay, az = a
    bw, bx, by, bz = b
    return np.array([
        aw * bw - ax * bx - ay * by - az * bz,
        aw * bx + ax * bw + ay * bz - az * by,
        aw * by - ax * bz + ay * bw + az * bx,
        aw * bz + ax * by - ay * bx + az * bw,
    ])


def qconj(q):
    return np.array([q[0], -q[1], -q[2], -q[3]])


def qnorm(q):
    return q / np.linalg.norm(q)


def qexp(rotvec):
    """Rotation vector (axis * angle) -> unit quaternion."""
    theta = np.linalg.norm(rotvec)
    if theta < 1e-12:
        return qnorm(np.array([1.0, 0.5 * rotvec[0], 0.5 * rotvec[1], 0.5 * rotvec[2]]))
    axis = rotvec / theta
    return np.concatenate([[math.cos(theta / 2)], math.sin(theta / 2) * axis])


def qlog(q):
    q = canonical_sign(qnorm(q))
    v = q[1:]
    s = np.linalg.norm(v)
    if s < 1e-12:
        return 2.0 * v
    return 2.0 * math.atan2(s, q[0]) * v / s


def canonical_sign(q):
    """Double-cover canonicalisation: q and -q are the same rotation.
    Force w > 0; on the w == 0 equator force first nonzero vector
    component positive. Deterministic, so canonical bytes are stable."""
    q = np.asarray(q, dtype=float)
    if q[0] < 0 or (q[0] == 0 and next((c for c in q[1:] if c != 0), 0) < 0):
        q = -q
    return q


def canonical_bytes(q, ndigits=12):
    return json.dumps([round(float(c), ndigits) for c in canonical_sign(qnorm(q))]).encode()


def qmat(q):
    w, x, y, z = qnorm(q)
    return np.array([
        [1 - 2 * (y * y + z * z), 2 * (x * y - z * w), 2 * (x * z + y * w)],
        [2 * (x * y + z * w), 1 - 2 * (x * x + z * z), 2 * (y * z - x * w)],
        [2 * (x * z - y * w), 2 * (y * z + x * w), 1 - 2 * (x * x + y * y)],
    ])


def skew(v):
    return np.array([[0, -v[2], v[1]], [v[2], 0, -v[0]], [-v[1], v[0], 0]], dtype=float)


def geodesic_deg(qa, qb):
    dq = qmul(qconj(qnorm(qa)), qnorm(qb))
    return math.degrees(np.linalg.norm(qlog(dq)))


# --------------------------------------------------------------------- Euler
# ZYX convention: yaw psi about z, pitch theta about y, roll phi about x.


def euler_mat(phi, theta, psi):
    cx, sx = math.cos(phi), math.sin(phi)
    cy, sy = math.cos(theta), math.sin(theta)
    cz, sz = math.cos(psi), math.sin(psi)
    rz = np.array([[cz, -sz, 0], [sz, cz, 0], [0, 0, 1]])
    ry = np.array([[cy, 0, sy], [0, 1, 0], [-sy, 0, cy]])
    rx = np.array([[1, 0, 0], [0, cx, -sx], [0, sx, cx]])
    return rz @ ry @ rx


def mat_to_quat(R):
    t = np.trace(R)
    if t > 0:
        s = math.sqrt(t + 1) * 2
        q = np.array([s / 4, (R[2, 1] - R[1, 2]) / s, (R[0, 2] - R[2, 0]) / s,
                      (R[1, 0] - R[0, 1]) / s])
    else:
        i = int(np.argmax(np.diag(R)))
        if i == 0:
            s = math.sqrt(1 + R[0, 0] - R[1, 1] - R[2, 2]) * 2
            q = np.array([(R[2, 1] - R[1, 2]) / s, s / 4, (R[0, 1] + R[1, 0]) / s,
                          (R[0, 2] + R[2, 0]) / s])
        elif i == 1:
            s = math.sqrt(1 + R[1, 1] - R[0, 0] - R[2, 2]) * 2
            q = np.array([(R[0, 2] - R[2, 0]) / s, (R[0, 1] + R[1, 0]) / s, s / 4,
                          (R[1, 2] + R[2, 1]) / s])
        else:
            s = math.sqrt(1 + R[2, 2] - R[0, 0] - R[1, 1]) * 2
            q = np.array([(R[1, 0] - R[0, 1]) / s, (R[0, 2] + R[2, 0]) / s,
                          (R[1, 2] + R[2, 1]) / s, s / 4])
    return canonical_sign(qnorm(q))


def euler_kinematics(phi, theta):
    """Maps body angular rate -> Euler rates. Singular at theta = +/-90:
    tan/sec blow up -- this is gimbal lock in the filter, not just display."""
    ct = math.cos(theta)
    if abs(ct) < 1e-9:
        ct = math.copysign(1e-9, ct if ct != 0 else 1.0)
    sf, cf = math.sin(phi), math.cos(phi)
    tt = math.sin(theta) / ct
    return np.array([
        [1, sf * tt, cf * tt],
        [0, cf, -sf],
        [0, sf / ct, cf / ct],
    ])


# ---------------------------------------------------------------------- ESKF


class QuaternionESKF:
    def __init__(self, q0, bias0=None, p0=1e-2):
        self.q = qnorm(np.asarray(q0, dtype=float))
        self.bias = np.zeros(3) if bias0 is None else np.asarray(bias0, float).copy()
        self.P = np.eye(6) * p0

    def predict(self, gyro, dt, gyro_noise=2e-4, bias_rw=1e-8):
        w = np.asarray(gyro, float) - self.bias
        self.q = qnorm(qmul(self.q, qexp(w * dt)))
        F = np.eye(6)
        F[:3, :3] = np.eye(3) - skew(w) * dt
        F[:3, 3:] = -np.eye(3) * dt
        Q = np.diag([gyro_noise * dt] * 3 + [bias_rw * dt] * 3)
        self.P = F @ self.P @ F.T + Q

    def update_vector(self, ref_canonical, obs_local, noise=1e-4):
        """obs_local = R(q)^T ref + noise. H = [skew(z_pred), 0]."""
        z = qmat(self.q).T @ np.asarray(ref_canonical, float)
        H = np.zeros((3, 6))
        H[:3, :3] = skew(z)
        self._update(H, np.asarray(obs_local, float) - z, noise)

    def _update(self, H, innov, noise):
        R = np.eye(3) * noise
        S = H @ self.P @ H.T + R
        K = self.P @ H.T @ np.linalg.inv(S)
        dx = K @ innov
        I = np.eye(6)
        self.P = (I - K @ H) @ self.P @ (I - K @ H).T + K @ R @ K.T  # Joseph
        dtheta, dbias = dx[:3], dx[3:]
        self.q = qnorm(qmul(self.q, qexp(dtheta)))
        self.bias = self.bias + dbias
        G = np.eye(6)
        G[:3, :3] = np.eye(3) - 0.5 * skew(dtheta)  # covariance reset
        self.P = G @ self.P @ G.T

    @property
    def canonical_q(self):
        return canonical_sign(self.q)


class EulerEKF:
    def __init__(self, euler0, bias0=None, p0=1e-2):
        self.x = np.concatenate([np.asarray(euler0, float),
                                 np.zeros(3) if bias0 is None else bias0])
        self.P = np.eye(6) * p0

    @property
    def q(self):
        return mat_to_quat(euler_mat(*self.x[:3]))

    def predict(self, gyro, dt, gyro_noise=2e-4, bias_rw=1e-8):
        phi, theta, _ = self.x[:3]
        E = euler_kinematics(phi, theta)
        w = np.asarray(gyro, float) - self.x[3:]
        rates = E @ w
        # Jacobian of rates wrt (phi, theta) numeric, wrt bias = -E
        F = np.eye(6)
        eps = 1e-6
        for j in range(2):
            xp = self.x.copy(); xp[j] += eps
            rp = euler_kinematics(xp[0], xp[1]) @ w
            F[:3, j] = (rp - rates) / eps * dt
        F[:3, 3:] = -E * dt
        self.x[:3] = self.x[:3] + rates * dt
        Q = np.diag([gyro_noise * dt] * 3 + [bias_rw * dt] * 3)
        self.P = F @ self.P @ F.T + Q

    def update_vector(self, ref_canonical, obs_local, noise=1e-4):
        def h(x):
            return euler_mat(*x[:3]).T @ np.asarray(ref_canonical, float)
        z = h(self.x)
        H = np.zeros((3, 6))
        eps = 1e-6
        for j in range(3):
            xp = self.x.copy(); xp[j] += eps
            H[:, j] = (h(xp) - z) / eps
        R = np.eye(3) * noise
        S = H @ self.P @ H.T + R
        K = self.P @ H.T @ np.linalg.inv(S)
        innov = np.asarray(obs_local, float) - z
        self.x = self.x + K @ innov
        I = np.eye(6)
        self.P = (I - K @ H) @ self.P @ (I - K @ H).T + K @ R @ K.T


# ------------------------------------------------------------------ benchmark

REFS = [np.array([0.0, 0.0, 1.0]), np.array([1.0, 0.0, 0.0])]  # canonical anchors


def true_quat(t):
    """Orientation trajectory: ZYX with pitch sweeping 0.2 -> 0.2+0.45t rad,
    crossing the +90 deg gimbal point at ~3.1 s and continuing past it,
    roll/yaw oscillating. Defined as orientation (not rates) so the
    gimbal crossing is exact, not approximate."""
    psi = 0.4 * math.sin(0.5 * t)
    theta = 0.2 + 0.45 * t
    phi = 0.3 * math.cos(0.7 * t)
    return qmul(qexp(np.array([0, 0, psi])),
                qmul(qexp(np.array([0, theta, 0])), qexp(np.array([phi, 0, 0]))))


def run_trial(seed, seconds=12.0, dt=0.02, gyro_sd=0.01, vec_sd=0.01,
              bias_true=np.array([0.01, -0.008, 0.006])):
    rng = np.random.default_rng(seed)
    steps = int(seconds / dt)
    q_true = true_quat(0.0)
    # both filters start from the same perturbed orientation
    q_init = qnorm(qmul(q_true, qexp(np.array([0.05, -0.04, 0.03]))))
    R_init = qmat(q_init)
    theta0 = math.asin(max(-1, min(1, -R_init[2, 0])))
    phi0 = math.atan2(R_init[2, 1], R_init[2, 2])
    psi0 = math.atan2(R_init[1, 0], R_init[0, 0])
    eskf = QuaternionESKF(q_init)
    eekf = EulerEKF([phi0, theta0, psi0])
    errs_q, errs_e, cond_e = [], [], []
    pitch_true, cos_pitch = [], []
    for k in range(steps):
        t = k * dt
        q_next = true_quat(t + dt)
        w = qlog(qmul(qconj(q_true), q_next)) / dt  # exact body rate
        gyro = w + bias_true + rng.normal(0, gyro_sd, 3)
        q_true = q_next
        obs = [qmat(q_true).T @ r + rng.normal(0, vec_sd, 3) for r in REFS]
        eskf.predict(gyro, dt)
        eekf.predict(gyro, dt)
        for r, o in zip(REFS, obs):
            eskf.update_vector(r, o, noise=vec_sd ** 2)
            eekf.update_vector(r, o, noise=vec_sd ** 2)
        errs_q.append(geodesic_deg(eskf.q, q_true))
        errs_e.append(geodesic_deg(eekf.q, q_true))
        cond_e.append(np.linalg.cond(eekf.P))
        pitch_true.append(math.degrees(math.asin(max(-1, min(1, -qmat(q_true)[2, 0])))))
        cos_pitch.append(abs(math.cos(math.radians(pitch_true[-1]))))
    return {
        "seed": seed,
        "quat_rmse_deg": float(np.sqrt(np.mean(np.square(errs_q)))),
        "euler_rmse_deg": float(np.sqrt(np.mean(np.square(errs_e)))),
        "quat_max_deg": float(np.max(errs_q)),
        "euler_max_deg": float(np.max(errs_e)),
        "euler_P_cond_max": float(np.max(cond_e)),
        "quat_P_cond_max": float(np.linalg.cond(eskf.P)),
        "pitch_range_deg_principal_folded": [float(np.min(pitch_true)), float(np.max(pitch_true))],
        "min_abs_cos_pitch": float(np.min(cos_pitch)),
        "final_canonical_q": [float(c) for c in eskf.canonical_q],
        "bias_err": [float(c) for c in (eskf.bias - bias_true)],
    }


def canonicalise(local_vec, q_frame):
    """Rotate a local-frame observation into the canonical frame."""
    return qmat(q_frame) @ np.asarray(local_vec, float)


def benchmark(n_seeds=20):
    trials = [run_trial(s) for s in range(n_seeds)]
    # determinism: same seed twice -> identical canonical bytes / hash
    a, b = run_trial(7), run_trial(7)
    det_hash_a = hashlib.sha256(canonical_bytes(a["final_canonical_q"])).hexdigest()
    det_hash_b = hashlib.sha256(canonical_bytes(b["final_canonical_q"])).hexdigest()
    # double cover: q and -q canonicalise identically
    q = np.array(trials[0]["final_canonical_q"])
    double_cover_same = canonical_bytes(q) == canonical_bytes(-q)
    # canonicalisation identity: same entity seen from two rotated local
    # frames canonicalises to the same vector (exact, noiseless)
    rng = np.random.default_rng(0)
    v_can = rng.normal(size=3); v_can /= np.linalg.norm(v_can)
    recs = []
    for _ in range(5):
        qf = qexp(rng.normal(size=3))
        local = qmat(qf).T @ v_can
        recs.append(canonicalise(local, qf))
    canon_spread = float(max(np.linalg.norm(r - v_can) for r in recs))
    # Euler coordinate sensitivity near gimbal point: 0.1 deg physical
    # perturbation -> roll/yaw coordinate jump, vs quaternion geodesic 0.1
    def euler_of(q):
        R = qmat(q)
        return np.array([math.atan2(R[2, 1], R[2, 2]),
                         math.asin(max(-1, min(1, -R[2, 0]))),
                         math.atan2(R[1, 0], R[0, 0])])
    q_gimbal = qexp(np.array([0.3, math.pi / 2 - 0.001, 0.2]))  # near pitch 90
    # compose ZYX properly:
    q_gimbal = qmul(qexp(np.array([0, 0, 0.2])),
                    qmul(qexp(np.array([0, math.pi / 2 - 0.01, 0])),
                         qexp(np.array([0.3, 0, 0]))))
    q_pert = qnorm(qmul(qexp(np.array([math.radians(0.1), 0, 0])), q_gimbal))  # canonical-frame perturbation
    euler_jump = float(np.degrees(np.max(np.abs(euler_of(q_pert) - euler_of(q_gimbal)))))
    quat_jump = geodesic_deg(q_pert, q_gimbal)
    return {
        "n_seeds": n_seeds,
        "quat_rmse_deg_mean": float(np.mean([t["quat_rmse_deg"] for t in trials])),
        "euler_rmse_deg_mean": float(np.mean([t["euler_rmse_deg"] for t in trials])),
        "quat_max_deg_worst": float(np.max([t["quat_max_deg"] for t in trials])),
        "euler_max_deg_worst": float(np.max([t["euler_max_deg"] for t in trials])),
        "euler_diverged_trials_gt10deg": int(sum(t["euler_max_deg"] > 10 for t in trials)),
        "quat_diverged_trials_gt10deg": int(sum(t["quat_max_deg"] > 10 for t in trials)),
        "euler_P_cond_max_worst": float(np.max([t["euler_P_cond_max"] for t in trials])),
        "pitch_range_deg_principal_folded_example": trials[0]["pitch_range_deg_principal_folded"],
        "min_abs_cos_pitch_example": trials[0]["min_abs_cos_pitch"],
        "determinism_hash_equal": det_hash_a == det_hash_b,
        "double_cover_canonical_same": bool(double_cover_same),
        "canonicalisation_spread_exact": canon_spread,
        "gimbal_euler_coord_jump_deg_for_0p1deg_physical": euler_jump,
        "gimbal_quat_geodesic_deg": quat_jump,
        "bias_err_example": trials[0]["bias_err"],
        "trials": trials,
    }


if __name__ == "__main__":
    out = benchmark()
    summary = {k: v for k, v in out.items() if k != "trials"}
    print(json.dumps(summary, indent=2))
    with open("evidence/run.json", "w") as f:
        json.dump(out, f, indent=2)
