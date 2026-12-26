# Gradient boosting nominal corrections × epochs × stability — 2026-12-26

Local/research only. Nothing pushed, merged, published or submitted.
Synthetic quaternion-EKF matchgorithm fixture (train 3600 / val 1000 /
test 1400, incumbent+quaternion-EKF features); calibration state
`UNCALIBRATED_SYNTHETIC_FIXTURE`; `suppression_allowed=false`; learner
remains parked behind the corpus hard gate.

## Plain verdict

**Leo is right about the mechanism and wrong about what it buys.**
Nominal corrections over hundreds-to-thousands of epochs do map a
broad point of least resistance — a wide, flat stability plateau that
is forgiving of exactly when you stop. They do **not** find a better
optimum than aggressive boosting stopped early, and they do not keep
improving indefinitely: past the plateau every depth overfits, depth
3 catastrophically. What shrinkage buys is *stopping tolerance and
gentle failure*, not accuracy. Softmax still beats every boosting
config on this fixture.

The previous pack's GBDT (160 stumps, lr 0.15) never entered this
regime; this sweep does: lr {0.003, 0.01, 0.03, 0.1} × depth {1,2,3},
to 5000 trees, Newton leaves, λ=1 leaf shrinkage, min-leaf 20,
16-bin histograms, early stopping selected on validation only.

## Measured

Single seed, best epoch by validation NLL (test shown at that epoch):

| Config | Best epoch | lr×epoch | Val NLL | Test NLL | Test ECE | Val degradation to cap |
|---|---|---|---|---|---|---|
| d1 lr0.003 | 5000 (cap) | 15 | 0.6092 | 0.6219 | 0.027 | 0.0000 |
| d1 lr0.01 | 3000 (cap) | 30 | 0.6077 | 0.6205 | 0.033 | 0.0000 |
| d1 lr0.03 | 1000 | 30 | 0.6076 | 0.6205 | 0.034 | 0.0002 |
| d1 lr0.1 | 300 | 30 | 0.6076 | 0.6203 | 0.031 | 0.0002 |
| d2 lr0.003 | 3000 | 9 | 0.6115 | 0.6205 | 0.030 | 0.0022 |
| d2 lr0.01 | 1000 | 10 | 0.6117 | 0.6198 | 0.029 | 0.0080 |
| d2 lr0.03 | 300 | 9 | 0.6117 | 0.6200 | 0.030 | 0.0109 |
| d2 lr0.1 | 100 | 10 | 0.6126 | 0.6197 | 0.027 | 0.0134 |
| d3 lr0.003 | 2000 | 6 | 0.6128 | 0.6197 | 0.044 | 0.0093 |
| d3 lr0.01 | 500 | 5 | 0.6121 | 0.6202 | 0.042 | 0.0289 |
| d3 lr0.03 | 200 | 6 | 0.6127 | 0.6196 | 0.045 | 0.0426 |
| d3 lr0.1 | 50 | 5 | 0.6127 | 0.6210 | 0.039 | 0.0374 |
| softmax GD | ~500–3000 | — | 0.5990 | 0.6090 | 0.029 | ~0.0000 |

Multi-seed stability (5 seeds, test NLL at validation-chosen epoch):

| Regime | Best epochs | Test NLL mean±sd | ECE mean | Post-optimum val degradation |
|---|---|---|---|---|
| slow d2 lr0.003 | 3000–5000 | 0.6107±0.0068 | 0.0277 | 0.0010 |
| nominal d2 lr0.01 | 1000–2000 | 0.6109±0.0071 | 0.0288 | 0.0056 |
| stump d1 lr0.1 | 200–500 | 0.6106±0.0068 | 0.0345 | 0.0006 |
| aggressive d3 lr0.1 | 50 all seeds | 0.6119±0.0072 | 0.0299 | 0.0369 |

## What the curves say

- **Effective budget is the invariant.** Optimum sits at
  lr×epochs ≈ 30 (depth 1), ≈ 9–10 (depth 2), ≈ 5–6 (depth 3)
  regardless of lr. Halving lr doubles epochs to the same place;
  nominal corrections traverse the same path more finely, they do
  not extend it. Depth is a budget multiplier: each extra level
  roughly halves the epochs the data can support.
- **Least resistance is a plateau, and shrinkage widens it.**
  Depth-1 plateau (within 0.002 val NLL) spans 500–1500 epochs at
  lr0.03 and is still open at the 3000 cap at lr0.01; depth-2
  lr0.003 plateau 2000–4000. Aggressive depth-3 has no plateau —
  one checkpoint wide, then degradation 0.037–0.043 NLL to cap.
  Correction RMS decays ~8–14× from first to last window in every
  config (e.g. d2 lr0.003: 0.00175 → 0.00024 logit/epoch): the
  nominal corrections genuinely shrink as the fit stabilises, and
  prediction churn per checkpoint falls with them.
- **Stability of the optimum itself:** slow/nominal best-epoch
  varies 3000–5000 / 1000–2000 across seeds — but because the
  plateau is flat, test NLL sd (0.0068–0.0071) is no worse than
  aggressive's (0.0072), whose best epoch is pinned at 50 every
  seed yet fails 37× harder if you overshoot. Flat-and-uncertain
  beats sharp-and-certain for an early-stopping rule you cannot
  tune per dataset.
- **Calibration:** ECE at optimum 0.028–0.045 across configs,
  nominal/slow at the good end (0.0277–0.0288 multi-seed mean);
  overshooting depth 3 wrecks it (ECE 0.071 at cap, lr0.1).
  Temperature scaling on validation remains required before any
  probability is quoted; none of this is calibrated in the
  settled-outcome sense.
- **Softmax remains the better stage here.** Its curve flattens by
  ~500 GD epochs (val 0.5990, test 0.6090–0.6095 thereafter) and
  never overfits on this fixture — the smooth decontaminated-
  coupling feature is linear-friendly, trees spend budget
  re-deriving it in steps. Boosting's role stays residual
  correction behind softmax, not replacement.

## Recommendation for matchgorithm

Depth 2, lr 0.003–0.01, cap by effective budget (lr×epochs ≤ ~12),
early stop on validation NLL with patience spanning at least a
doubling of epochs (the plateau makes patience cheap), temperature
on validation, ECE reported beside NLL. Never depth 3 without a
hard epoch cap; never quote the aggressive optimum's precision as
stability. If compute is free, slow is the safer default — same
accuracy, 5–37× gentler failure when the stopping rule is wrong.

## Evidence and limits

- Tests **6/6 passed, prototype-package scope**. Full curves,
  churn and per-seed summaries: `evidence/run.json`
  (wall 164.7 s, ~75k trees).
- Synthetic mechanism, assumed facet/EKF features; effect sizes
  fixture-shaped. Real bar unchanged: settled corpus outcomes,
  corpus gate (≈50 vendor-settled semantic negatives) binding,
  learner parked, `UNCALIBRATED` until then.
- No row/column subsampling, no DART, λ fixed at 1 — shrinkage
  here is learning-rate shrinkage; leaf-λ and subsample
  interactions untested. No Rust wiring into
  `mitred-matchgorithm` yet.

Source: `src/boosting_epochs.py` · Tests: `tests/test_boosting_epochs.py`
