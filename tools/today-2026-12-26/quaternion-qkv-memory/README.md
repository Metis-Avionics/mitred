# Quaternion canonical frame for QKV / AI model memory — 2026-12-26

Plain verdict: **efficacy is real but conditional.** A quaternion canonical
frame earns its place as a *constrained alignment descriptor* for KV-cache
frame drift / session handover / model swap **when the drift is
rotation-shaped and anchors are scarce**, and as the EKF orientation state
feeding that canonicalisation. It does **not** earn replacing RoPE, and it
must refuse (residual gate) when drift is general — which real
cross-model representation drift may well be. Synthetic fixture, local
only, nothing pushed.

## 1. KV-cache drift / model swap (512 tokens, d=64, clustered keys)

Cache K,V arrive rotated by a shared quaternion (drift 1.8 rad); queries
canonical. 16 anchor records seen in both frames, anchor noise 0.01.

| Variant | top1 | MRR | output cosine | attention KL |
|---|---|---|---|---|
| Plain drifted cache | 1.000 | 1.000 | **0.618** | 0.0072 |
| Quaternion canonical | 1.000 | 1.000 | **1.000** | ~0 |
| Full Procrustes (16 anchors) | 0.188 | 0.271 | 0.224 | 0.0138 |
| Oracle no drift | 1.000 | 1.000 | 1.000 | 0 |

- Addressing survives moderate drift; the **value frame** is what corrupts
  output (cosine 0.618). At strong drift (2.6 rad) plain addressing also
  collapses: top1 0.016 vs quaternion 1.000, output cosine 0.259 vs 1.000.
- **Constrained beats general when anchors are scarce:** 16 anchors in
  64-d, full Procrustes overfits — in-sample residual *lower* (0.0034 vs
  0.0101) but held-out residual 0.154 vs quaternion 0.0006. The gate must
  be held-out residual, never in-sample. With 256 anchors full Procrustes
  recovers (output cosine 0.9995); quaternion still 1.000.
- Quaternion estimate error 0.0098 rad from 16 noisy anchors.

## 2. General drift: refuse, don't force

Drift = general orthogonal map: quaternion residual 1.426 vs gate 0.05 →
**refused**; full Procrustes residual 0.0004 → accepted. This is the
honest boundary: if a real model swap's representation drift is not
quaternion-shaped, canonicalisation is full Procrustes with enough
anchors, or plain. Unproven on real model activations — that measurement
is the January gate before any claim.

## 3. RoPE-style relative rotation: exact, no gain shown

Position as quaternion left-multiply per 4-d block (fixed axis, RoPE-like
frequencies): QK dot depends only on relative position, max shift
deviation 3.9e-14 (RoPE 8.5e-14) across shifts 0–1000. The relative
property holds exactly, but nothing here shows benefit over RoPE's 2-d
pairs; extra per-block dof is unproven. **Don't replace RoPE on this.**

## 4. Cost: don't rewrite the cache, fold into Q and output

Canonicalising one KV tensor (8 heads, d=64, fp32, NumPy, contention-
labelled medians): quaternion blocks ~8× cheaper than dense matrix
(32k tokens: 153 ms vs 1233 ms) but ~18× a plain copy (8.5 ms).
Descriptor: 16 bytes/head vs 16,384 for a matrix.

Better: `Q·(RK) = (RᵀQ)·K` and `Σw(RV) = R(ΣwV)`, so rotate the query
and inverse-rotate the output — O(queries), cache untouched: 128 queries
× 8 heads in 0.59 ms regardless of cache length. That is the deployable
form for KV reuse across frames.

## 5. EKF feed (frame pitch sweeps 60°→120°, through gimbal point)

Error-state quaternion EKF vs Euler-angle EKF vs static frame, gyro
noise 0.02, anchor-triad measurement noise 0.01, 240 steps:

| Estimator | mean err | near pitch 90° | max |
|---|---|---|---|
| Quaternion EKF (dense anchors) | 0.0045 rad | 0.0040 | 0.0094 |
| Euler EKF (dense) | 0.0049 | 0.0051 | 0.0108 |
| Quaternion EKF (anchors /20 steps) | 0.0135 | 0.0073 | 0.0248 |
| Euler EKF (sparse) | 0.0105 | 0.0075 | 0.0208 |
| Static frame | 0.625 | 0.627 | 1.240 |

Tracking vs static is the huge win (~140×); quaternion vs Euler is
**marginal** in this fixture — full-triad measurements rescue Euler even
at the singularity, and sparse-anchor Euler mean error is actually lower.
Quaternion EKF is the right state representation (no singular rate
mapping, sign-hemisphere canonical descriptor for living.toml), but
don't sell a gimbal-lock catastrophe the measurements don't show.

## Build / discard

- **Build:** anchor-estimated quaternion canonical descriptor (16 B/head)
  stored with anchor hash + held-out residual in living.toml sync;
  query/output fold at attention time; residual gate → full Procrustes
  (many anchors) or plain; EKF orientation state feeding re-estimation
  when drift moves.
- **Discard:** quaternion RoPE replacement (no gain), cache-rewrite
  canonicalisation (fold instead), quaternion forcing on general drift.
- **January gate:** measure real cross-session / cross-model KV drift
  shape on actual activations; if residual gate refuses, this lane is
  Procrustes-with-anchors and the quaternion descriptor is discarded.

## Evidence / limits

Tests **7/7 prototype-package scope** (`python3 -m unittest discover -s tests`).
Evidence `evidence/run.json`. Synthetic clustered keys, assumed shared-
quaternion drift, single head-dim 64, NumPy timings contention-labelled
and unoptimised (ratios, not absolutes), no real model, no Rust wiring,
anchor identity matching assumed solved.
