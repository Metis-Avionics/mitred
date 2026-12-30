"""Lane A strengthened validation — STDLIB ONLY (no numpy/scipy).

Independent re-implementation (pure python) of the three claims in the
2026-12-26 packs, at larger scale / higher noise / more trials than the
original fixtures:

 (a) Quaternion triad frame alignment (Horn quaternion Procrustes):
     N=2000 records (original: 400), anchor noise sigma up to 0.6
     (original max 0.2), plus a shuffled-anchor negative control that
     must produce a large residual and be REFUSED by the residual gate.
 (b) Quaternion error-state EKF vs BOTH incumbents — Euler-angle EKF
     and a plain Mahony-style complementary filter — over 30 trials
     (original: 20) on a 24 s trajectory (original: 12 s) whose pitch
     sweeps through the +90 deg gimbal point repeatedly. RMSE
     distributions (mean/median/p90/max), not just means.
 (c) Octonion chained-alignment downgrade re-test: composition gap
     ||L_b L_a - L_{ba}|| over 200 random unit-octonion pairs, vs the
     quaternion composition gap (must be ~0).

Extension under test (same gate the numpy extension module ships):
 residual-gated alignment — refuse (fail closed, raise Refused) when
 the RMS anchor residual after fitting exceeds THRESH.

Run: python3 validate_lane_a.py [--trials 30]
Writes validation_results.json next to this file, prints it, and exits
non-zero if any check fails.
"""
from __future__ import annotations

import json
import math
import random
import sys
from pathlib import Path

THRESH = 0.85  # per-coordinate RMS anchor-residual gate. Calibration on this
# fixture (anchors ~N(0,1) per coordinate): honest anchors give residual
# ~sqrt(2)*sigma (0.28 @ sigma=0.2, 0.54 @ 0.4, 0.81 @ 0.6); shuffled
# anchors give ~1.24. 0.85 sits between the sigma<=0.6 honest band and the
# shuffled band. In production this must be set from the declared anchor
# noise, not copied — see README limits.


class Refused(Exception):
    pass


# ------------------------------------------------------------------ quaternions
def qmul(a, b):
    aw, ax, ay, az = a; bw, bx, by, bz = b
    return (aw*bw-ax*bx-ay*by-az*bz, aw*bx+ax*bw+ay*bz-az*by,
            aw*by-ax*bz+ay*bw+az*bx, aw*bz+ax*by-ay*bx+az*bw)


def qconj(q): return (q[0], -q[1], -q[2], -q[3])


def qnorm(q):
    n = math.sqrt(sum(x * x for x in q))
    if n == 0: raise ValueError("zero quaternion")
    return tuple(x / n for x in q)


def qexp(rv):
    th = math.sqrt(sum(x * x for x in rv))
    if th < 1e-12: return qnorm((1.0, 0.5 * rv[0], 0.5 * rv[1], 0.5 * rv[2]))
    s = math.sin(th / 2) / th
    return (math.cos(th / 2), s * rv[0], s * rv[1], s * rv[2])


def qlog(q):
    q = qnorm(q)
    if q[0] < 0: q = tuple(-x for x in q)
    v = q[1:]; s = math.sqrt(sum(x * x for x in v))
    if s < 1e-12: return tuple(2 * x for x in v)
    f = 2 * math.atan2(s, q[0]) / s
    return tuple(f * x for x in v)


def qmat(q):
    w, x, y, z = qnorm(q)
    return ((1-2*(y*y+z*z), 2*(x*y-z*w), 2*(x*z+y*w)),
            (2*(x*y+z*w), 1-2*(x*x+z*z), 2*(y*z-x*w)),
            (2*(x*z-y*w), 2*(y*z+x*w), 1-2*(x*x+y*y)))


def geodesic_deg(a, b):
    return math.degrees(math.sqrt(sum(x * x for x in qlog(qmul(qconj(qnorm(a)), qnorm(b))))))


def mv(R, v): return tuple(sum(R[i][j] * v[j] for j in range(len(v))) for i in range(len(R)))
def mtv(R, v): return tuple(sum(R[j][i] * v[j] for j in range(len(v))) for i in range(len(R)))
def cross(a, b): return (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0])
def skew(v): return ((0, -v[2], v[1]), (v[2], 0, -v[0]), (-v[1], v[0], 0))


# ------------------------------------------------------- small dense matrices
def mm(A, B):
    return [[sum(A[i][k] * B[k][j] for k in range(len(B))) for j in range(len(B[0]))]
            for i in range(len(A))]


def mt(A): return [list(r) for r in zip(*A)]
def madd(A, B): return [[a + b for a, b in zip(ra, rb)] for ra, rb in zip(A, B)]
def msub(A, B): return [[a - b for a, b in zip(ra, rb)] for ra, rb in zip(A, B)]
def eye(n): return [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]


def minv(A):
    n = len(A)
    M = [row[:] + e for row, e in zip(A, eye(n))]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(M[r][c]))
        if abs(M[p][c]) < 1e-14: raise ValueError("singular matrix")
        M[c], M[p] = M[p], M[c]
        d = M[c][c]; M[c] = [x / d for x in M[c]]
        for r in range(n):
            if r != c and M[r][c] != 0.0:
                f = M[r][c]; M[r] = [x - f * y for x, y in zip(M[r], M[c])]
    return [row[n:] for row in M]


def jacobi_eig_sym(A, sweeps=100):
    """Eigen-decomposition of a small symmetric matrix (cyclic Jacobi)."""
    n = len(A); a = [row[:] for row in A]; V = eye(n)
    for _ in range(sweeps):
        off = math.sqrt(sum(a[i][j] ** 2 for i in range(n) for j in range(n) if i != j))
        if off < 1e-14: break
        for p in range(n - 1):
            for q in range(p + 1, n):
                if abs(a[p][q]) < 1e-15: continue
                theta = 0.5 * math.atan2(2 * a[p][q], a[q][q] - a[p][p]) if a[p][p] != a[q][q] else math.pi / 4
                c, s = math.cos(theta), math.sin(theta)
                for k in range(n):
                    akp, akq = a[k][p], a[k][q]
                    a[k][p] = c * akp - s * akq; a[k][q] = s * akp + c * akq
                for k in range(n):
                    apk, aqk = a[p][k], a[q][k]
                    a[p][k] = c * apk - s * aqk; a[q][k] = s * apk + c * aqk
                for k in range(n):
                    vkp, vkq = V[k][p], V[k][q]
                    V[k][p] = c * vkp - s * vkq; V[k][q] = s * vkp + c * vkq
    return [a[i][i] for i in range(n)], V  # V columns are eigenvectors


# ------------------------------------------------- (a) frame alignment (Horn)
def horn_quaternion(src, tgt):
    """Unit quaternion minimising sum |R(q) s_i - t_i|^2 (Horn 1987)."""
    M = [[0.0] * 3 for _ in range(3)]
    for s, t in zip(src, tgt):
        for i in range(3):
            for j in range(3):
                M[i][j] += s[i] * t[j]
    (Sxx, Sxy, Sxz), (Syx, Syy, Syz), (Szx, Szy, Szz) = M
    N = [[Sxx+Syy+Szz, Syz-Szy, Szx-Sxz, Sxy-Syx],
         [Syz-Szy, Sxx-Syy-Szz, Sxy+Syx, Szx+Sxz],
         [Szx-Sxz, Sxy+Syx, -Sxx+Syy-Szz, Syz+Szy],
         [Sxy-Syx, Szx+Sxz, Syz+Szy, -Sxx-Syy+Szz]]
    vals, V = jacobi_eig_sym(N)
    k = max(range(4), key=lambda i: vals[i])
    return qnorm(tuple(V[r][k] for r in range(4)))


def align_residual(src, tgt, q):
    """Per-coordinate RMS residual after alignment."""
    R = qmat(q)
    se = sum(sum((a - b) ** 2 for a, b in zip(mv(R, s), t)) for s, t in zip(src, tgt))
    return math.sqrt(se / (len(src) * 3))


def gated_align(src, tgt, thresh=THRESH):
    """EXTENSION: residual-gated alignment. Fail closed on bad anchors."""
    if len(src) < 3:
        raise Refused(f"{len(src)} anchors cannot span a 3-d frame")
    q = horn_quaternion(src, tgt)
    res = align_residual(src, tgt, q)
    if res > thresh:
        raise Refused(f"anchor residual {res:.4f} > gate {thresh}")
    return q, res


def scenario_alignment():
    rng = random.Random(20261230)
    N = 2000
    canon = [[rng.gauss(0, 1) for _ in range(7)] for _ in range(N)]
    q_true = qnorm(tuple(rng.gauss(0, 1) for _ in range(4)))
    R = qmat(q_true)
    source = []
    for rec in canon:
        rot = mv(R, rec[:3])
        source.append(list(rot) + rec[3:])
    def rmse_all(aligned):
        return math.sqrt(sum(sum((a - b) ** 2 for a, b in zip(x, y))
                             for x, y in zip(aligned, canon)) / (N * 7))
    def mrr(aligned, queries=50):
        def normed(rows): return [[x / math.sqrt(sum(v * v for v in r)) for x in r] for r in rows]
        A, C = normed(aligned), normed(canon)
        tot = 0.0
        for i in range(queries):
            sims = sorted(((sum(a * b for a, b in zip(C[i], A[j])), j) for j in range(N)), reverse=True)
            rank = [j for _, j in sims].index(i) + 1
            tot += 1.0 / rank
        return tot / queries
    out = {}
    for k, sigma in ((20, 0.4), (20, 0.6), (50, 0.6), (10, 0.4)):
        rms_q, rms_p, mrr_q, mrr_p, resids = [], [], [], [], []
        for rep in range(10):
            r = random.Random(5000 + rep)
            idx = r.sample(range(N), k)
            ns = [[source[i][j] + r.gauss(0, sigma) for j in range(7)] for i in idx]
            nt = [[canon[i][j] + r.gauss(0, sigma) for j in range(7)] for i in idx]
            q, res = gated_align([x[:3] for x in ns], [x[:3] for x in nt], thresh=10.0)
            resids.append(res)
            Rq = qmat(q)
            aligned = [list(mv(Rq, rec[:3])) + rec[3:] for rec in source]
            rms_q.append(rmse_all(aligned)); rms_p.append(rmse_all(source))
            mrr_q.append(mrr(aligned)); mrr_p.append(mrr(source))
        out[f"k={k},sigma={sigma}"] = {
            "quat_rmse_mean": round(sum(rms_q) / len(rms_q), 4),
            "plain_rmse_mean": round(sum(rms_p) / len(rms_p), 4),
            "quat_mrr_mean": round(sum(mrr_q) / len(mrr_q), 4),
            "plain_mrr_mean": round(sum(mrr_p) / len(mrr_p), 4),
            "anchor_residual_mean": round(sum(resids) / len(resids), 4)}
    # shuffled-anchor negative control: correspondence destroyed
    r = random.Random(99)
    idx = r.sample(range(N), 20)
    ns = [[source[i][j] + r.gauss(0, 0.4) for j in range(7)] for i in idx]
    nt = [[canon[i][j] + r.gauss(0, 0.4) for j in range(7)] for i in idx]
    shuffled_tgt = nt[:]; r.shuffle(shuffled_tgt)
    q_s, _ = gated_align([x[:3] for x in ns], [x[:3] for x in shuffled_tgt], thresh=10.0)
    res_shuffled = align_residual([x[:3] for x in ns], [x[:3] for x in shuffled_tgt], q_s)
    refused = False
    try:
        gated_align([x[:3] for x in ns], [x[:3] for x in shuffled_tgt])
    except Refused:
        refused = True
    good_refused = False
    r2 = random.Random(7); idx2 = r2.sample(range(N), 20)
    gs = [[source[i][j] + r2.gauss(0, 0.2) for j in range(7)] for i in idx2]
    gt = [[canon[i][j] + r2.gauss(0, 0.2) for j in range(7)] for i in idx2]
    try:
        _, res_good = gated_align([x[:3] for x in gs], [x[:3] for x in gt])
    except Refused:
        good_refused, res_good = True, None
    out["shuffled_anchor_control"] = {
        "residual_shuffled": round(res_shuffled, 4),
        "residual_good_sigma0.2": (round(res_good, 4) if res_good is not None else None),
        "gate_refuses_shuffled": refused,
        "gate_refuses_good": good_refused,
        "gate_thresh": THRESH}
    return out


# ------------------------------------------------------------------ (b) filters
REFS = [(0.0, 0.0, 1.0), (1.0, 0.0, 0.0)]
BIAS = (0.01, -0.008, 0.006)


def true_quat(t):
    psi = 0.4 * math.sin(0.5 * t); theta = 0.2 + 0.45 * t; phi = 0.3 * math.cos(0.7 * t)
    return qmul(qexp((0, 0, psi)), qmul(qexp((0, theta, 0)), qexp((phi, 0, 0))))


def euler_mat(phi, theta, psi):
    cx, sx, cy, sy, cz, sz = (math.cos(phi), math.sin(phi), math.cos(theta),
                              math.sin(theta), math.cos(psi), math.sin(psi))
    rz = [[cz, -sz, 0], [sz, cz, 0], [0, 0, 1]]; ry = [[cy, 0, sy], [0, 1, 0], [-sy, 0, cy]]
    rx = [[1, 0, 0], [0, cx, -sx], [0, sx, cx]]
    return mm(mm(rz, ry), rx)


def mat_to_euler(R):
    return (math.atan2(R[2][1], R[2][2]),
            math.asin(max(-1, min(1, -R[2][0]))),
            math.atan2(R[1][0], R[0][0]))


def quat_to_euler_q(R):
    return R  # placeholder, unused


class ESKF:
    def __init__(self, q0):
        self.q = qnorm(q0); self.bias = [0.0, 0.0, 0.0]
        self.P = [[1e-2 if i == j else 0.0 for j in range(6)] for i in range(6)]

    def predict(self, gyro, dt, gn=2e-4, brw=1e-8):
        w = [gyro[i] - self.bias[i] for i in range(3)]
        self.q = qnorm(qmul(self.q, qexp(tuple(x * dt for x in w))))
        F = eye(6); S = [list(r) for r in skew(w)]
        for i in range(3):
            for j in range(3): F[i][j] = (1.0 if i == j else 0.0) - S[i][j] * dt
            F[i][3 + i] = -dt
        Q = [[(gn * dt if i < 3 else brw * dt) if i == j else 0.0 for j in range(6)] for i in range(6)]
        self.P = madd(mm(mm(F, self.P), mt(F)), Q)

    def update(self, ref, obs, noise=1e-4):
        z = mtv(qmat(self.q), ref)
        H = [[0.0] * 6 for _ in range(3)]
        S = skew(z)
        for i in range(3):
            for j in range(3): H[i][j] = S[i][j]
        self._upd(H, [obs[i] - z[i] for i in range(3)], noise)

    def _upd(self, H, innov, noise):
        R = [[noise if i == j else 0.0 for j in range(3)] for i in range(3)]
        S = madd(mm(mm(H, self.P), mt(H)), R)
        K = mm(mm(self.P, mt(H)), minv(S))
        dx = [sum(K[i][j] * innov[j] for j in range(3)) for i in range(6)]
        IKH = msub(eye(6), mm(K, H))
        self.P = madd(mm(mm(IKH, self.P), mt(IKH)), mm(mm(K, R), mt(K)))
        dth, db = dx[:3], dx[3:]
        self.q = qnorm(qmul(self.q, qexp(tuple(dth))))
        self.bias = [self.bias[i] + db[i] for i in range(3)]
        G = eye(6); Sg = skew(dth)
        for i in range(3):
            for j in range(3): G[i][j] = (1.0 if i == j else 0.0) - 0.5 * Sg[i][j]
        self.P = mm(mm(G, self.P), mt(G))


def euler_kinematics(phi, theta):
    ct = math.cos(theta)
    if abs(ct) < 1e-9: ct = math.copysign(1e-9, ct if ct != 0 else 1.0)
    sf, cf, tt = math.sin(phi), math.cos(phi), math.sin(theta) / ct
    return [[1, sf * tt, cf * tt], [0, cf, -sf], [0, sf / ct, cf / ct]]


class EulerEKF:
    def __init__(self, e0):
        self.x = list(e0) + [0.0, 0.0, 0.0]
        self.P = [[1e-2 if i == j else 0.0 for j in range(6)] for i in range(6)]

    @property
    def q(self):
        R = euler_mat(*self.x[:3])
        # matrix -> quaternion via trace method on rows
        t = R[0][0] + R[1][1] + R[2][2]
        if t > 0:
            s = math.sqrt(t + 1) * 2
            q = (s / 4, (R[2][1] - R[1][2]) / s, (R[0][2] - R[2][0]) / s, (R[1][0] - R[0][1]) / s)
        else:
            i = max(range(3), key=lambda i: R[i][i])
            if i == 0:
                s = math.sqrt(1 + R[0][0] - R[1][1] - R[2][2]) * 2
                q = ((R[2][1] - R[1][2]) / s, s / 4, (R[0][1] + R[1][0]) / s, (R[0][2] + R[2][0]) / s)
            elif i == 1:
                s = math.sqrt(1 + R[1][1] - R[0][0] - R[2][2]) * 2
                q = ((R[0][2] - R[2][0]) / s, (R[0][1] + R[1][0]) / s, s / 4, (R[1][2] + R[2][1]) / s)
            else:
                s = math.sqrt(1 + R[2][2] - R[0][0] - R[1][1]) * 2
                q = ((R[1][0] - R[0][1]) / s, (R[0][2] + R[2][0]) / s, (R[1][2] + R[2][1]) / s, s / 4)
        return qnorm(q)

    def predict(self, gyro, dt, gn=2e-4, brw=1e-8):
        phi, theta = self.x[0], self.x[1]
        E = euler_kinematics(phi, theta)
        w = [gyro[i] - self.x[3 + i] for i in range(3)]
        rates = [sum(E[i][j] * w[j] for j in range(3)) for i in range(3)]
        F = eye(6); eps = 1e-6
        for j in range(2):
            xp = self.x[:]; xp[j] += eps
            rp = [sum(euler_kinematics(xp[0], xp[1])[i][k] * w[k] for k in range(3)) for i in range(3)]
            for i in range(3): F[i][j] = (rp[i] - rates[i]) / eps * dt
        for i in range(3):
            for j in range(3): F[i][3 + j] = -E[i][j] * dt
        for i in range(3): self.x[i] += rates[i] * dt
        Q = [[(gn * dt if i < 3 else brw * dt) if i == j else 0.0 for j in range(6)] for i in range(6)]
        self.P = madd(mm(mm(F, self.P), mt(F)), Q)

    def update(self, ref, obs, noise=1e-4):
        def h(x): return mtv(euler_mat(*x[:3]), ref)
        z = h(self.x); eps = 1e-6
        H = [[0.0] * 6 for _ in range(3)]
        for j in range(3):
            xp = self.x[:]; xp[j] += eps
            hp = h(xp)
            for i in range(3): H[i][j] = (hp[i] - z[i]) / eps
        R = [[noise if i == j else 0.0 for j in range(3)] for i in range(3)]
        S = madd(mm(mm(H, self.P), mt(H)), R)
        K = mm(mm(self.P, mt(H)), minv(S))
        innov = [obs[i] - z[i] for i in range(3)]
        dx = [sum(K[i][j] * innov[j] for j in range(6 - 3)) for i in range(6)]
        self.x = [self.x[i] + dx[i] for i in range(6)]
        IKH = msub(eye(6), mm(K, H))
        self.P = madd(mm(mm(IKH, self.P), mt(IKH)), mm(mm(K, R), mt(K)))


class Complementary:
    """Plain incumbent: gyro integration + proportional vector correction
    (Mahony-style, no bias estimation, no covariance). kp=2.0, sign
    verified empirically: correction = -kp * sum cross(z_pred, obs)."""
    def __init__(self, q0, kp=2.0):
        self.q = qnorm(q0); self.kp = kp

    def step(self, gyro, obs_list, dt):
        corr = [0.0, 0.0, 0.0]
        R = qmat(self.q)
        for ref, o in obs_list:
            z = mtv(R, ref); c = cross(z, o)
            for i in range(3): corr[i] -= self.kp * c[i]
        w = [gyro[i] + corr[i] for i in range(3)]
        self.q = qnorm(qmul(self.q, qexp(tuple(x * dt for x in w))))


def run_filters(n_trials=30, seconds=24.0, dt=0.04, gyro_sd=0.01, vec_sd=0.01):
    rows = {"eskf": [], "euler": [], "comp": [], "eskf_max": [], "euler_max": [], "comp_max": []}
    min_cos = 1.0
    for seed in range(n_trials):
        rng = random.Random(1000 + seed)
        qt = true_quat(0.0)
        q_init = qnorm(qmul(qt, qexp((0.05, -0.04, 0.03))))
        e0 = mat_to_euler(qmat(q_init))
        eskf, eekf, comp = ESKF(q_init), EulerEKF(e0), Complementary(q_init)
        eq, ee, ec = [], [], []
        for k in range(int(seconds / dt)):
            t = k * dt; qn = true_quat(t + dt)
            w = tuple(x / dt for x in qlog(qmul(qconj(qt), qn)))
            gyro = tuple(w[i] + BIAS[i] + rng.gauss(0, gyro_sd) for i in range(3))
            qt = qn
            obs = [tuple(x + rng.gauss(0, vec_sd) for x in mtv(qmat(qt), r)) for r in REFS]
            eskf.predict(gyro, dt); eekf.predict(gyro, dt)
            for r, o in zip(REFS, obs):
                eskf.update(r, o, noise=vec_sd ** 2); eekf.update(r, o, noise=vec_sd ** 2)
            comp.step(gyro, list(zip(REFS, obs)), dt)
            eq.append(geodesic_deg(eskf.q, qt)); ee.append(geodesic_deg(eekf.q, qt))
            ec.append(geodesic_deg(comp.q, qt))
            R = qmat(qt)
            pitch = math.asin(max(-1, min(1, -R[2][0])))
            min_cos = min(min_cos, abs(math.cos(pitch)))
        for key, errs in (("eskf", eq), ("euler", ee), ("comp", ec)):
            rows[key].append(math.sqrt(sum(e * e for e in errs) / len(errs)))
            rows[key + "_max"].append(max(errs))
    def dist(v):
        s = sorted(v)
        return {"mean": round(sum(v) / len(v), 4), "median": round(s[len(s) // 2], 4),
                "p90": round(s[int(0.9 * (len(s) - 1))], 4), "max": round(s[-1], 4),
                "min": round(s[0], 4)}
    return {"n_trials": n_trials, "seconds": seconds, "dt": dt, "min_abs_cos_pitch": round(min_cos, 5),
            "eskf_rmse_deg": dist(rows["eskf"]), "euler_rmse_deg": dist(rows["euler"]),
            "comp_rmse_deg": dist(rows["comp"]),
            "eskf_worst_max_deg": round(max(rows["eskf_max"]), 3),
            "euler_worst_max_deg": round(max(rows["euler_max"]), 3),
            "comp_worst_max_deg": round(max(rows["comp_max"]), 3),
            "euler_trials_max_gt10deg": sum(1 for x in rows["euler_max"] if x > 10),
            "eskf_trials_max_gt10deg": sum(1 for x in rows["eskf_max"] if x > 10),
            "comp_trials_max_gt10deg": sum(1 for x in rows["comp_max"] if x > 10)}


# ---------------------------------------------------------------- (c) octonions
def _qm(a, b):
    aw, ax, ay, az = a; bw, bx, by, bz = b
    return (aw*bw-ax*bx-ay*by-az*bz, aw*bx+ax*bw+ay*bz-az*by,
            aw*by-ax*bz+ay*bw+az*bx, aw*bz+ax*by-ay*bx+az*bw)


def _qc(q): return (q[0], -q[1], -q[2], -q[3])


def omul(a, b):
    p, q, r, s = a[:4], a[4:], b[:4], b[4:]
    lo = tuple(x - y for x, y in zip(_qm(p, r), _qm(_qc(s), q)))
    hi = tuple(x + y for x, y in zip(_qm(s, p), _qm(q, _qc(r))))
    return lo + hi


def o_left_matrix(a):
    cols = []
    for i in range(8):
        e = tuple(1.0 if k == i else 0.0 for k in range(8))
        cols.append(omul(a, e))
    return [[cols[j][i] for j in range(8)] for i in range(8)]  # rows


def scenario_octonion(n=200):
    rng = random.Random(4242)
    gaps_o, gaps_q = [], []
    for _ in range(n):
        a = [rng.gauss(0, 1) for _ in range(8)]; na = math.sqrt(sum(x * x for x in a))
        a = tuple(x / na for x in a)
        b = [rng.gauss(0, 1) for _ in range(8)]; nb = math.sqrt(sum(x * x for x in b))
        b = tuple(x / nb for x in b)
        chained = mm(o_left_matrix(b), o_left_matrix(a))
        direct = o_left_matrix(omul(b, a))
        gaps_o.append(math.sqrt(sum((chained[i][j] - direct[i][j]) ** 2
                                    for i in range(8) for j in range(8))))
        qa = qnorm(tuple(rng.gauss(0, 1) for _ in range(4)))
        qb = qnorm(tuple(rng.gauss(0, 1) for _ in range(4)))
        R1, R2, R12 = qmat(qa), qmat(qb), qmat(qmul(qb, qa))
        prod = [[sum(R2[i][k] * R1[k][j] for k in range(3)) for j in range(3)] for i in range(3)]
        gaps_q.append(math.sqrt(sum((prod[i][j] - R12[i][j]) ** 2 for i in range(3) for j in range(3))))
    so = sorted(gaps_o)
    return {"n_pairs": n,
            "octonion_composition_gap": {"mean": round(sum(gaps_o) / n, 4), "median": round(so[n // 2], 4),
                                         "min": round(so[0], 4), "max": round(so[-1], 4)},
            "quaternion_composition_gap_max": max(gaps_q),
            "frac_octonion_gap_gt0.5": round(sum(1 for g in gaps_o if g > 0.5) / n, 3)}


def main():
    trials = 30
    if "--trials" in sys.argv:
        trials = int(sys.argv[sys.argv.index("--trials") + 1])
    out = {"alignment": scenario_alignment(),
           "filters": run_filters(n_trials=trials),
           "octonion": scenario_octonion()}
    a, f, o = out["alignment"], out["filters"], out["octonion"]
    checks = {
        "align_beats_plain_all_scenarios": all(
            v["quat_mrr_mean"] > v["plain_mrr_mean"] and v["quat_rmse_mean"] < v["plain_rmse_mean"]
            for kk, v in a.items() if kk.startswith("k=")),
        "align_mrr_ge_0.9_at_sigma0.6_k50": a["k=50,sigma=0.6"]["quat_mrr_mean"] >= 0.9,
        "gate_refuses_shuffled": a["shuffled_anchor_control"]["gate_refuses_shuffled"] is True,
        "gate_admits_good_sigma0.2": a["shuffled_anchor_control"]["gate_refuses_good"] is False,
        "eskf_mean_rmse_lt_euler": f["eskf_rmse_deg"]["mean"] < f["euler_rmse_deg"]["mean"],
        "eskf_mean_rmse_lt_comp": f["eskf_rmse_deg"]["mean"] < f["comp_rmse_deg"]["mean"],
        "eskf_no_divergence": f["eskf_trials_max_gt10deg"] == 0,
        "trajectory_crosses_gimbal": f["min_abs_cos_pitch"] < 0.05,
        "octonion_gap_median_gt0.5": o["octonion_composition_gap"]["median"] > 0.5,
        "quaternion_gap_zero": o["quaternion_composition_gap_max"] < 1e-9,
    }
    out["checks"] = checks
    out["all_checks_pass"] = all(checks.values())
    Path(__file__).with_name("validation_results.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))
    print("ALL CHECKS PASS" if out["all_checks_pass"] else "SOME CHECKS FAILED", file=sys.stderr)
    return 0 if out["all_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
