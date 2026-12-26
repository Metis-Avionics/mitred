"""Quaternion-canonical QKV memory benchmark (synthetic, deterministic).

Question: does a quaternion canonical frame earn efficacy in AI model
memory (attention Q/K/V), or is it decoration?

Mechanisms tested, each against a plain baseline:
  1. KV-cache frame drift / model swap: cached K,V arrive in a rotated
     frame; queries are canonical. Canonicalise the cache once with an
     anchor-estimated quaternion vs leave it (plain) vs full Procrustes.
  2. RoPE-style relative rotation: position as quaternion left-multiply
     per 4-d block; QK dot must depend only on relative position.
  3. Cost: canonicalising a KV cache (quaternion blocks vs dense matrix
     vs plain copy), and descriptor memory (quaternion vs matrix).
  4. EKF feed: error-state quaternion EKF tracking a drifting frame
     through pitch=90deg, vs Euler-angle EKF (gimbal singularity) and
     vs a static (never-updated) frame. The EKF estimate is what feeds
     canonicalisation in (1) when drift moves over time.

Honesty rules: synthetic fixture, assumed drift model; residual gate
refuses quaternion canonicalisation when drift is not quaternion-shaped
(general orthogonal drift), falling back to full Procrustes or plain.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np

rng_global = np.random.default_rng(20261226)


# ---------------------------------------------------------------- quats
def qmul(a, b):
    """Hamilton product, arrays (...,4), w first."""
    aw, ax, ay, az = np.moveaxis(a, -1, 0)
    bw, bx, by, bz = np.moveaxis(b, -1, 0)
    return np.stack([
        aw * bw - ax * bx - ay * by - az * bz,
        aw * bx + ax * bw + ay * bz - az * by,
        aw * by - ax * bz + ay * bw + az * bx,
        aw * bz + ax * by - ay * bx + az * bw,
    ], axis=-1)


def qconj(q):
    out = q.copy()
    out[..., 1:] *= -1
    return out


def qnorm(q):
    return q / np.linalg.norm(q, axis=-1, keepdims=True)


def q_from_axis_angle(axis, angle):
    axis = np.asarray(axis, float)
    axis = axis / np.linalg.norm(axis)
    return np.concatenate([[np.cos(angle / 2)], axis * np.sin(angle / 2)])


def q_exp_rotvec(rv):
    """Rotation vector (3,) -> unit quaternion."""
    th = np.linalg.norm(rv)
    if th < 1e-12:
        return qnorm(np.concatenate([[1.0], rv / 2]))
    return q_from_axis_angle(rv / th, th)


def q_log_rotvec(q):
    q = qnorm(q)
    if q[0] < 0:
        q = -q
    v = q[1:]
    s = np.linalg.norm(v)
    if s < 1e-12:
        return 2 * v
    return 2 * np.arctan2(s, q[0]) * v / s


def rotate_blocks(X, q):
    """Left-multiply each 4-d block of X (...,d) by unit quaternion q.

    This is an orthogonal map on R^d (block-diagonal, 3 dof shared).
    Sign-hemisphere canonical: q and -q give the same rotation of
    vectors only under conjugation; left-multiply distinguishes them,
    so canonicalise the descriptor sign (w>=0) before storing.
    """
    d = X.shape[-1]
    assert d % 4 == 0
    b = X.reshape(X.shape[:-1] + (d // 4, 4))
    w, x, y, z = q
    bw, bx, by, bz = b[..., 0], b[..., 1], b[..., 2], b[..., 3]
    out = np.stack([
        w * bw - x * bx - y * by - z * bz,
        w * bx + x * bw + y * bz - z * by,
        w * by - x * bz + y * bw + z * bx,
        w * bz + x * by - y * bx + z * bw,
    ], axis=-1)
    return out.reshape(X.shape)


def canonical_sign(q):
    return q if q[0] >= 0 else -q


def estimate_q_from_anchors(X, Y):
    """Anchors: X canonical (n,d), Y = rotate_blocks(X, q_true) + noise.

    Per anchor block, q_est_block = y_block * conj(x_block)/|x_block|^2
    (exact if noiseless and |x| preserved). Sign-align to first, average,
    renormalise. Returns (q_est, residual_rmse_after_canonicalising_Y).
    """
    n, d = X.shape
    xb = X.reshape(n, d // 4, 4)
    yb = Y.reshape(n, d // 4, 4)
    denom = np.sum(xb * xb, axis=-1, keepdims=True)
    denom = np.where(denom < 1e-12, np.inf, denom)
    cand = qmul(yb, qconj(xb)) / denom
    cand = cand.reshape(-1, 4)
    cand = cand[np.isfinite(cand).all(axis=1)]
    ref = cand[0]
    cand = np.where((cand @ ref)[:, None] < 0, -cand, cand)
    q_est = canonical_sign(qnorm(cand.mean(axis=0)))
    resid = float(np.sqrt(np.mean((rotate_blocks(Y, qconj(q_est)) - X) ** 2)))
    return q_est, resid


def procrustes(X, Y):
    """Full orthogonal R minimising |Y R - X|; returns (R, residual)."""
    U, _, Vt = np.linalg.svd(Y.T @ X)
    R = U @ Vt
    if np.linalg.det(R) < 0:
        U[:, -1] *= -1
        R = U @ Vt
    resid = float(np.sqrt(np.mean((Y @ R - X) ** 2)))
    return R, resid


# ------------------------------------------------------------- attention
def attention(Q, K, V):
    d = Q.shape[-1]
    logits = Q @ K.T / np.sqrt(d)
    logits = logits - logits.max(axis=-1, keepdims=True)
    w = np.exp(logits)
    w /= w.sum(axis=-1, keepdims=True)
    return w @ V, w


def retrieval_metrics(Q, K, targets):
    logits = Q @ K.T
    order = np.argsort(-logits, axis=1)
    ranks = np.array([int(np.where(order[i] == targets[i])[0][0]) + 1
                      for i in range(len(Q))])
    return float(np.mean(ranks == 1)), float(np.mean(1.0 / ranks))


def bench_kv_drift(seed=7, n_tokens=512, d=64, n_queries=128,
                   drift_angle=1.8, anchor_noise=0.01, n_anchors=16):
    rng = np.random.default_rng(seed)
    centres = rng.normal(size=(32, d))
    centres /= np.linalg.norm(centres, axis=1, keepdims=True)
    K = centres[rng.integers(0, 32, n_tokens)] + 0.35 * rng.normal(size=(n_tokens, d))
    K /= np.linalg.norm(K, axis=1, keepdims=True)
    V = rng.normal(size=(n_tokens, d))
    targets = rng.integers(0, n_tokens, n_queries)
    Q = 8.0 * (K[targets] + 0.05 * rng.normal(size=(n_queries, d)))

    q_true = q_from_axis_angle(rng.normal(size=3), drift_angle)
    K_drift = rotate_blocks(K, q_true)
    V_drift = rotate_blocks(V, q_true)

    # anchors: shared known records seen in both frames
    idx = rng.choice(n_tokens, n_anchors, replace=False)
    X = K[idx]
    Y = K_drift[idx] + anchor_noise * rng.normal(size=(n_anchors, d))
    q_est, resid = estimate_q_from_anchors(X, Y)
    R, resid_full = procrustes(X, Y)
    vidx = rng.choice(n_tokens, 64, replace=False)
    resid_heldout_q = float(np.sqrt(np.mean(
        (rotate_blocks(K_drift[vidx], qconj(q_est)) - K[vidx]) ** 2)))
    resid_heldout_full = float(np.sqrt(np.mean(
        (K_drift[vidx] @ R - K[vidx]) ** 2)))

    out_true, w_true = attention(Q, K, V)
    results = {}
    variants = {
        "plain_drifted_cache": (K_drift, V_drift),
        "quaternion_canonical": (rotate_blocks(K_drift, qconj(q_est)),
                                 rotate_blocks(V_drift, qconj(q_est))),
        "full_procrustes": (K_drift @ R, V_drift @ R),
        "oracle_no_drift": (K, V),
    }
    for name, (Kc, Vc) in variants.items():
        out, w = attention(Q, Kc, Vc)
        top1, mrr = retrieval_metrics(Q, Kc, targets)
        cos = float(np.mean(np.sum(out * out_true, 1) /
                            (np.linalg.norm(out, axis=1) *
                             np.linalg.norm(out_true, axis=1))))
        kl = float(np.mean(np.sum(w_true * np.log((w_true + 1e-12) /
                                                  (w + 1e-12)), 1)))
        results[name] = {"top1": top1, "mrr": mrr,
                         "output_cosine": cos, "attention_kl": kl}
    angle_err = float(np.linalg.norm(q_log_rotvec(
        qmul(q_est, qconj(canonical_sign(q_true))))))
    return {"drift_angle_rad": drift_angle, "anchor_noise": anchor_noise,
            "n_anchors": n_anchors, "q_angle_error_rad": angle_err,
            "anchor_residual_quaternion": resid,
            "anchor_residual_full_procrustes": resid_full,
            "heldout_residual_quaternion": resid_heldout_q,
            "heldout_residual_full_procrustes": resid_heldout_full,
            "variants": results}


def bench_general_drift_refusal(seed=11, d=64, n_anchors=64):
    """Drift is a general orthogonal map: quaternion must refuse via
    residual gate; full Procrustes is the honest fallback."""
    rng = np.random.default_rng(seed)
    A = rng.normal(size=(d, d))
    Qr, _ = np.linalg.qr(A)
    X = rng.normal(size=(n_anchors, d))
    Y = X @ Qr.T
    _, resid_q = estimate_q_from_anchors(X, Y)
    _, resid_full = procrustes(X, Y)
    gate = 0.05
    return {"residual_quaternion": resid_q, "residual_full": resid_full,
            "gate": gate, "quaternion_refused": bool(resid_q > gate),
            "full_accepted": bool(resid_full <= gate)}


# ------------------------------------------------------------------ RoPE
def rope_rotate(X, pos, base=10000.0):
    """Standard RoPE on 2-d pairs."""
    d = X.shape[-1]
    freqs = base ** (-np.arange(0, d, 2) / d)
    ang = np.outer(pos, freqs)
    cos, sin = np.cos(ang), np.sin(ang)
    x0, x1 = X[..., 0::2], X[..., 1::2]
    out = np.empty_like(X)
    out[..., 0::2] = x0 * cos - x1 * sin
    out[..., 1::2] = x0 * sin + x1 * cos
    return out


def quat_rope_rotate(X, pos, base=10000.0):
    """Position as quaternion left-multiply per 4-d block.

    Block j rotates about a fixed axis with frequency base^(-4j/d):
    a 3-dof-per-block generalisation of RoPE's 1-dof-per-pair.
    Relative property: <R_m q, R_n k> depends only on (m-n) because
    left-multiply is orthogonal and q_m^{-1} q_n = q_{n-m} when the
    axis is fixed per block.
    """
    d = X.shape[-1]
    nb = d // 4
    freqs = base ** (-4 * np.arange(nb) / d)
    out = np.empty_like(X)
    axes = np.tile(np.array([1.0, 1.0, 1.0]) / np.sqrt(3), (nb, 1))
    for j in range(nb):
        ang = pos * freqs[j]
        q = np.concatenate([np.cos(ang / 2)[:, None],
                            np.sin(ang / 2)[:, None] * axes[j]], axis=1)
        out[:, 4 * j:4 * j + 4] = qmul(q, X[:, 4 * j:4 * j + 4])
    return out


def bench_rope_relative(seed=3, d=64):
    rng = np.random.default_rng(seed)
    q = rng.normal(size=(1, d))
    k = rng.normal(size=(1, d))
    errs = {}
    for name, fn in [("rope", rope_rotate), ("quat_rope", quat_rope_rotate)]:
        dots = []
        for shift in (0, 10, 100, 1000):
            qq = fn(q, np.array([5 + shift]))
            kk = fn(k, np.array([9 + shift]))
            dots.append(float((qq @ kk.T).item()))
        errs[name] = {"dots": dots,
                      "max_shift_deviation": float(max(dots) - min(dots))}
    return errs


# ------------------------------------------------------------------ cost
def bench_cost(sizes=(1024, 8192, 32768), d=64, heads=8, reps=7):
    rng = np.random.default_rng(5)
    q = q_from_axis_angle([1, 2, 3], 0.7)
    R, _ = np.linalg.qr(rng.normal(size=(d, d)))
    rows = {}
    for n in sizes:
        cache = rng.normal(size=(heads, n, d)).astype(np.float32)
        timings = {}
        for name, fn in [
            ("plain_copy", lambda c: c.copy()),
            ("quaternion_blocks", lambda c: rotate_blocks(
                c, qconj(q).astype(np.float32))),
            ("dense_matrix", lambda c: (c @ R.T.astype(np.float32))),
        ]:
            ts = []
            for _ in range(reps):
                t0 = time.perf_counter()
                fn(cache)
                ts.append(time.perf_counter() - t0)
            timings[name] = float(np.median(ts) * 1000)
        rows[str(n)] = {
            "ms_median": timings,
            "cache_bytes_fp32_kv": int(2 * heads * n * d * 4),
            "descriptor_bytes_quaternion_per_head": 16,
            "descriptor_bytes_matrix_per_head": int(d * d * 4),
        }
    return rows


# ------------------------------------------------------------------- EKF
def _measure(q, basis):
    """Rotated basis vectors (conjugation: vector rotation)."""
    return np.stack([qmul(qmul(q, np.concatenate([[0.0], b])), qconj(q))[1:]
                     for b in basis])


def bench_ekf_feed(steps=240, dt=0.05, meas_noise=0.01, seed=9,
                   meas_every=1, gyro_noise=0.02):
    """Frame pitch sweeps through 90deg (gimbal point).

    True orientation q_t: yaw drift + pitch ramp 60->120deg.
    Measurements: rotated basis triad + noise (anchor records).
    Estimators: error-state quaternion EKF (state q + omega, numeric
    Jacobian), Euler-angle EKF (roll,pitch,yaw + rates), static frame.
    Metric: orientation error (rad) mean/max, esp. near pitch=90.
    """
    rng = np.random.default_rng(seed)
    basis = np.eye(3)
    pitches = np.linspace(np.radians(60), np.radians(120), steps)
    yaws = np.linspace(0, np.radians(40), steps)
    q_true = []
    for p, y in zip(pitches, yaws):
        q_true.append(qmul(q_from_axis_angle([0, 0, 1], y),
                           q_from_axis_angle([0, 1, 0], p)))
    q_true = np.array(q_true)
    meas = np.array([_measure(q, basis).ravel() for q in q_true])
    meas = meas + meas_noise * rng.normal(size=meas.shape)
    gyro = np.zeros((steps, 3))
    for t in range(1, steps):
        gyro[t] = q_log_rotvec(qmul(qconj(q_true[t - 1]), q_true[t])) / dt
    gyro[0] = gyro[1]
    gyro = gyro + gyro_noise * rng.normal(size=gyro.shape)

    # --- error-state quaternion EKF: state (q, omega), error 6-d
    q_est = q_true[0].copy()
    omega = np.zeros(3)
    P = np.eye(6) * 1e-4
    Qn = np.diag([1e-8] * 3 + [1e-6] * 3)
    Rn = np.eye(9) * meas_noise ** 2
    errs_q = []
    for t in range(steps):
        # predict (gyro input; omega state is a bias correction)
        q_est = qnorm(qmul(q_est, q_exp_rotvec((gyro[t] + omega) * dt)))
        F = np.eye(6)
        F[:3, 3:] = np.eye(3) * dt
        P = F @ P @ F.T + Qn
        if t % meas_every:
            errs_q.append(np.linalg.norm(q_log_rotvec(
                qmul(q_est, qconj(q_true[t])))))
            continue
        # update, numeric Jacobian wrt error state (dtheta, domega)
        def h(dth):
            return _measure(qnorm(qmul(q_est, q_exp_rotvec(dth))),
                            basis).ravel()
        H = np.zeros((9, 6))
        eps = 1e-6
        h0 = h(np.zeros(3))
        for i in range(3):
            e = np.zeros(3); e[i] = eps
            H[:, i] = (h(e) - h0) / eps
        S = H @ P @ H.T + Rn
        K = P @ H.T @ np.linalg.inv(S)
        innov = meas[t] - h0
        dx = K @ innov
        q_est = qnorm(qmul(q_est, q_exp_rotvec(dx[:3])))
        omega = omega + dx[3:]
        P = (np.eye(6) - K @ H) @ P
        errs_q.append(np.linalg.norm(q_log_rotvec(
            qmul(q_est, qconj(q_true[t])))))

    # --- Euler EKF: state (roll,pitch,yaw, rates), ZYX convention
    def euler_q(e):
        r, p, y = e
        return qmul(q_from_axis_angle([0, 0, 1], y),
                    qmul(q_from_axis_angle([0, 1, 0], p),
                         q_from_axis_angle([1, 0, 0], r)))
    # True body angular velocity per step (gyro input both estimators get).
    x = np.array([0.0, pitches[0], 0.0, 0, 0, 0])
    P = np.eye(6) * 1e-4
    errs_e = []
    for t in range(steps):
        # Euler-rate mapping E(roll,pitch) @ omega_body: sec(pitch) and
        # tan(pitch) terms are the gimbal singularity at pitch=90deg.
        r_, p_ = x[0], x[1]
        E = np.array([
            [1, np.sin(r_) * np.tan(p_), np.cos(r_) * np.tan(p_)],
            [0, np.cos(r_), -np.sin(r_)],
            [0, np.sin(r_) / np.cos(p_), np.cos(r_) / np.cos(p_)],
        ])
        x = x + np.concatenate([E @ gyro[t], np.zeros(3)]) * dt
        F = np.eye(6); F[:3, 3:] = np.eye(3) * dt
        P = F @ P @ F.T + Qn
        def he(xx):
            return _measure(euler_q(xx[:3]), basis).ravel()
        H = np.zeros((9, 6)); h0 = he(x)
        for i in range(3):
            e = np.zeros(6); e[i] = eps
            H[:, i] = (he(x + e) - h0) / eps
        if t % meas_every == 0:
            S = H @ P @ H.T + Rn
            K = P @ H.T @ np.linalg.inv(S)
            x = x + K @ (meas[t] - h0)
            P = (np.eye(6) - K @ H) @ P
        errs_e.append(np.linalg.norm(q_log_rotvec(
            qmul(euler_q(x[:3]), qconj(q_true[t])))))

    errs_s = [np.linalg.norm(q_log_rotvec(qmul(q_true[0], qconj(q))))
              for q in q_true]
    near = np.abs(pitches - np.pi / 2) < np.radians(5)
    def summ(e):
        e = np.array(e)
        return {"mean_rad": float(e.mean()), "max_rad": float(e.max()),
                "mean_near_pitch90_rad": float(e[near].mean())}
    return {"quaternion_ekf": summ(errs_q), "euler_ekf": summ(errs_e),
            "static_frame": summ(errs_s), "meas_noise": meas_noise,
            "steps": steps, "meas_every": meas_every,
            "gyro_noise": gyro_noise}


def bench_query_fold(n_queries=128, d=64, heads=8, reps=50):
    """Fold canonicalisation into Q + output instead of rewriting cache:
    Q.(R K) = (R^T Q).K and sum w (R V) = R (sum w V), R orthogonal.
    Cost is O(queries), independent of cache length."""
    rng = np.random.default_rng(4)
    Q = rng.normal(size=(heads, n_queries, d)).astype(np.float32)
    out = rng.normal(size=(heads, n_queries, d)).astype(np.float32)
    q = q_from_axis_angle([1, 2, 3], 0.7).astype(np.float32)
    ts = []
    for _ in range(reps):
        t0 = time.perf_counter()
        rotate_blocks(Q, q)
        rotate_blocks(out, qconj(q))
        ts.append(time.perf_counter() - t0)
    return {"n_queries": n_queries, "heads": heads, "d": d,
            "ms_median_q_and_output_fold": float(np.median(ts) * 1000)}


def main():
    evidence = {
        "kv_drift": bench_kv_drift(),
        "kv_drift_strong": bench_kv_drift(drift_angle=2.6, seed=8),
        "kv_drift_many_anchors": bench_kv_drift(n_anchors=256),
        "general_drift_refusal": bench_general_drift_refusal(),
        "rope_relative": bench_rope_relative(),
        "cost": bench_cost(),
        "query_fold": bench_query_fold(),
        "ekf_feed_dense_anchors": bench_ekf_feed(),
        "ekf_feed_sparse_anchors": bench_ekf_feed(meas_every=20),
    }
    out = Path(__file__).resolve().parent.parent / "evidence" / "run.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(evidence, indent=2))
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
