import json, sys
import numpy as np
sys.path.insert(0, "src")
from rotation_canonical import *

rng = np.random.default_rng(20261226)
out = {}

# --- gimbal lock: Euler Jacobian condition vs pitch; quaternion smooth ---
out["gimbal"] = {
    "euler_condition_pitch_deg": {
        str(d): round(euler_jacobian_condition(0.3, np.radians(d), -0.2), 2)
        for d in (0, 45, 80, 89, 89.9, 90)},
    "note": "condition -> inf at pitch 90deg (roll/yaw axes align); "
            "quaternion composition has no singular parameterisation",
}
# quaternion path through the same region: successive small rotations,
# canonical sign tracked continuously, step sizes stay uniform
q = quat_canonical(np.array([np.cos(np.radians(44)), 0,
                             np.sin(np.radians(44)), 0]))
steps = []
prev = q
for deg in range(89, 92):
    qn = quat_continuous(
        np.array([np.cos(np.radians(deg / 2)), 0,
                  np.sin(np.radians(deg / 2)), 0]), prev)
    steps.append(round(float(np.linalg.norm(qn - prev)), 6)); prev = qn
out["gimbal"]["quat_step_norms_through_90deg"] = steps

# --- scenario A: true drift is SO(3) triad rotation (source frame) ---
N = 400
canon = rng.normal(size=(N, 7))
q_true = quat_canonical(rng.normal(size=4))
R7_true = np.eye(7); R7_true[:3, :3] = quat_to_matrix(q_true)
source = apply_rotation(canon, R7_true)  # source presents rotated triad

def rmse(a, b): return float(np.sqrt(np.mean((a - b) ** 2)))

def retrieval_mrr(aligned, canon, queries=50):
    # cross-source: query is canonical record i, candidates aligned records
    a = aligned / np.linalg.norm(aligned, axis=1, keepdims=True)
    c = canon / np.linalg.norm(canon, axis=1, keepdims=True)
    sims = c[:queries] @ a.T
    ranks = []
    for i in range(queries):
        order = np.argsort(-sims[i])
        ranks.append(1.0 / (int(np.where(order == i)[0][0]) + 1))
    return float(np.mean(ranks))

rows = {}
for k in (3, 5, 10, 20, 50):
    for sigma in (0.0, 0.05, 0.2):
        reps = {"plain": [], "quat_triad": [], "full_so7": []}
        mrr = {"plain": [], "quat_triad": [], "full_so7": []}
        for rep in range(20):
            r = np.random.default_rng(1000 + rep)
            idx = r.choice(N, size=k, replace=False)
            noisy_t = canon[idx] + r.normal(scale=sigma, size=(k, 7))
            noisy_s = source[idx] + r.normal(scale=sigma, size=(k, 7))
            _, Rq = align_triad_quaternion(noisy_s, noisy_t)
            try:
                Rf = align_full(noisy_s, noisy_t)
            except DegenerateAnchors:
                Rf = np.eye(7)
            for name, R in (("plain", np.eye(7)), ("quat_triad", Rq),
                            ("full_so7", Rf)):
                # align_* returns R with source @ R.T ~= target
                al = source @ R.T if name != "plain" else source
                reps[name].append(rmse(al, canon))
                mrr[name].append(retrieval_mrr(al, canon))
        rows[f"k={k},sigma={sigma}"] = {
            name: {"rmse": round(float(np.mean(v)), 4),
                   "mrr": round(float(np.mean(mrr[name])), 4)}
            for name, v in reps.items()}
out["scenario_A_triad_drift"] = rows

# --- scenario B: true drift is full SO(7); triad method insufficient ---
A = rng.normal(size=(7, 7)); Q, _ = np.linalg.qr(A)
if np.linalg.det(Q) < 0: Q[:, 0] *= -1
sourceB = apply_rotation(canon, Q)
idx = rng.choice(N, size=50, replace=False)
_, Rq = align_triad_quaternion(sourceB[idx], canon[idx])
Rf = align_full(sourceB[idx], canon[idx])
out["scenario_B_full_so7_drift"] = {
    "plain_rmse": round(rmse(sourceB, canon), 4),
    "quat_triad_rmse": round(rmse(sourceB @ Rq.T, canon), 4),
    "full_so7_rmse": round(rmse(sourceB @ Rf.T, canon), 6),
}

# --- scenario C: octonion left-mult alignment + composition failure ---
canon8 = np.hstack([np.ones((N, 1)), canon])  # authority scalar + 7 facets
a_true = rng.normal(size=8); a_true /= np.linalg.norm(a_true)
source8 = canon8 @ oct_left_matrix(a_true).T
idx = rng.choice(N, size=50, replace=False)
a_fit, L_fit = fit_octonion_alignment(source8[idx], canon8[idx])
Rf8 = align_full(source8[idx], canon8[idx])
# composition: align source->mid by a, mid->canon by b; chained L vs L_{ba}
b = rng.normal(size=8); b /= np.linalg.norm(b)
chained = oct_left_matrix(b) @ oct_left_matrix(a_true)
direct = oct_left_matrix(oct_multiply(b, a_true))
out["scenario_C_octonion"] = {
    "oct_fit_rmse": round(rmse(source8 @ L_fit.T, canon8), 6),
    "full_so8_rmse": round(rmse(source8 @ Rf8.T, canon8), 6),
    "composition_gap_LbLa_vs_Lba": round(float(np.linalg.norm(chained - direct)), 4),
    "quat_composition_gap": round(float(np.linalg.norm(
        quat_to_matrix(quat_multiply(q_true, q_true))
        - quat_to_matrix(q_true) @ quat_to_matrix(q_true))), 12),
}

# --- embedding-space analogue: rotated 32-d model swap ---
E = rng.normal(size=(N, 32))
A = rng.normal(size=(32, 32)); Q32, _ = np.linalg.qr(A)
if np.linalg.det(Q32) < 0: Q32[:, 0] *= -1
E_src = E @ Q32.T
idx = rng.choice(N, size=100, replace=False)
R32 = align_full(E_src[idx], E[idx])
out["embedding_32d_procrustes"] = {
    "plain_rmse": round(rmse(E_src, E), 4),
    "aligned_rmse": round(rmse(E_src @ R32.T, E), 6),
}

print(json.dumps(out, indent=2))
with open("evidence/benchmark.json", "w") as f:
    json.dump(out, f, indent=2)
