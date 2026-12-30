# Lane B validation — QKV memory / matchgorithm / boosting-epochs — 2026-12-30

Local only. Nothing pushed, merged, published or submitted.
All new work is synthetic-fixture, `UNCALIBRATED_SYNTHETIC_FIXTURE`,
`suppression_allowed=false` throughout. Learner remains parked behind
the corpus gate (≈50 vendor-settled semantic negatives); nothing here
lifts it. New script: `validate_lane_b.py` (**stdlib only** — math,
random, json, time), full numbers in `evidence.json`, wall 291.4 s.

## 1. Original suites re-run (scope-labelled, verbatim in `original_reruns.txt`)

| Pack | Result |
|---|---|
| quaternion-qkv-memory-2026-12-26 | **7/7 passed, prototype-package scope** (`unittest discover`) |
| quaternion-matchgorithm-2026-12-26 | **6/6 passed, prototype-package scope** (plain-python runner; no pytest in env) |
| boosting-epochs-stability-2026-12-26 | **6/6 passed, prototype-package scope** (plain-python runner) |

All three original claims reproduce on their own fixtures/seeds.

## 2. QKV memory — VALIDATED, EXTENDED

Harder fixture than the original: **4 heads, per-head drift angles
2.2 / 2.6 / 2.8 / 2.4 rad** (original: 1.8 rad, single shared frame),
**anchor noise 0.04** (original 0.01), **12 anchors/head**, d=64,
192 tokens, 48 queries. Held-out residual gate = **0.05** (the original
pack's gate; an initial 0.15 gate failed the shuffled control and was
corrected — see below).

| Quantity | Value |
|---|---|
| Held-out residual, true drift (per head) | 0.0042 / 0.0017 / 0.0019 / 0.0012 — all accepted |
| Held-out residual, **shuffled-anchor control** | 0.116 / 0.173 / 0.0824 / 0.2028 — **all refused** at gate 0.05 |
| Output cosine, incumbent (do nothing) | **0.3081** |
| Output cosine, quaternion canonical | **0.9998** |
| Top-1 retrieval, plain → canonical | 0.3906 → **1.000** |

The original headline (0.618 → 1.000 at 1.8 rad) not only holds, the
gap widens under harder drift: plain degrades to 0.308, canonical
restores to 0.9998. Gate honesty note: at gate 0.15 the shuffled
control was *not* refused on 2 of 4 heads (residuals 0.116, 0.0824 —
unit-norm clustered keys compress the residual scale); the gate must
be set against the key scale, and 0.05 separates cleanly here
(true ≤0.0042 vs shuffled ≥0.0824, ~20× margin).

**Cost vs incumbents:** naive full-cache rewrite touches 786,432
bytes; query/output fold touches 98,304 bytes (**8.0× fewer** in this
geometry — ratio is 2·tokens/queries, so it grows with cache length);
descriptor 16 B/head vs 16,384 B/head for a dense matrix.

**Extension — per-head residual gating (tested):** heads 0–2 shared-
quaternion drift, head 3 per-block (non-shared) drift. Per-head
held-out residuals 0.0011 / 0.0025 / 0.0034 / **0.164**. A single global
gate on the mean residual (0.0427 ≤ 0.05) accepts *all* heads including
the bad one. Output cosine: **per-head gate 0.8588 > global force-all
0.8003 > global refuse-all (= plain) 0.3415**. Per-head gating is the
right granularity; a global gate silently canonicalises a head it
should refuse.

## 3. Matchgorithm — DOWNGRADED (softmax/EKF claim); selection claim VALIDATED vs greedy

Larger fixture: n=6000 (train 3000 / val 1000 / **test 2000**),
softmax GD, temperature on validation only (fitted T=1.0 everywhere).

| Config (seed 20261230) | Test NLL | Brier | AUC | ECE |
|---|---|---|---|---|
| Incumbent | 0.5911 | 0.2031 | 0.7297 | 0.0324 |
| + quaternion-EKF features | 0.5897 | 0.2025 | 0.7316 | 0.0279 |
| + shuffled control | 0.5900 | 0.2026 | 0.7317 | 0.0215 |
| Extension: + uncertainty-weighted | **0.5878** | **0.2017** | **0.7340** | 0.0258 |

Honest reading: the EKF gain on this seed is **−0.0014 NLL**, and the
shuffled control gains **−0.0011** — the control does *not* show "no
gain", so the feature gain does not separate from the control on this
seed. Second seed (7, compact, no temperature): incumbent 0.5965,
+EKF **0.5943** (−0.0022), shuffled 0.5990 (+0.0025, correctly worse) —
there the control behaves. Net: direction is consistent across both
seeds (real features help by 0.0014–0.0022), but the effect is
**~3–4× smaller than the original fixture's −0.0057** and fails its
negative control on one of two seeds. **Downgraded**: a small,
seed-fragile synthetic effect, not a validated feature win. The
corpus gate remains the real bar, unchanged.

**Extension — uncertainty-weighted features** (`a·decontaminated
coupling` and `a` itself, a = alignment quality): −0.0019 NLL beyond
+EKF on seed 20261230 (0.5897 → 0.5878), best Brier/AUC of the four
configs. Single seed, same order of magnitude as the control noise
above — recorded as a lead, **not** a validated extension.

**Exact selection vs greedy incumbent (new comparison):** CP-SAT-shaped
exact branch-and-bound vs greedy-by-utility/cost, same +EKF
probabilities, 71 pools of 28, budget 25, max-card 10, one-per-group:
exact predicted utility **517.227 vs greedy 469.833 (+10.1%)**,
realised TP **535 vs 491 (+44)**, same 710 selected. Exact selection
beats the greedy incumbent on both its own objective and realised
outcomes at this scale. (The original pack's "selection tie" was
between *feature configs* under exact selection — a different claim,
not contradicted.)

## 4. Boosting-epochs stability — VALIDATED at new points, break found, EXTENDED

Method note: the new runs use a **stdlib histogram-stump (depth-1)
booster**, Newton leaves, λ=1, min-leaf 20, 8 bins, train 2000 / val
800 / test 800 — *not* the original numpy HistGBDT. This tests the
budget-invariance *pattern*, not the original's exact numbers.

**Budget invariance (lr×epochs = 30), val NLL:**

| Point | Status | Val NLL | Test NLL |
|---|---|---|---|
| lr 0.02 × 1500 epochs | **NEW** | 0.6097 | 0.6325 |
| lr 0.06 × 500 epochs | **NEW** | 0.6098 | 0.6325 |
| lr 0.1 × 300 (reference) | reference | 0.6099 | 0.6328 |
| lr 0.5 × 60 | break candidate | 0.6118 | 0.6338 |
| lr 1.0 × 30 | break candidate | 0.6151 | 0.6385 |

New-point spread at budget 30: **0.0001 val NLL** — invariance holds
tightly for lr ≤ 0.1, consistent with the original depth-1 budget ≈30.
**Break point found:** invariance degrades at lr 0.5 (+0.0021 val NLL
vs the lr≤0.1 cluster) and clearly at lr 1.0 (+0.0054). The break is
gentle for stumps (no divergence), but it is real: budget invariance
is a small-step property, not a universal one.

**Extension — plateau early-stop rule (tested):** on an lr 0.01 run
(checkpoints every 250 epochs), stop when the val-NLL gain over the
previous checkpoint is < 0.001 at/after epoch 1000. Rule stopped at
**epoch 1500 of a 3000 cap — 50.0% of compute saved**; stopped test
NLL **0.6300** vs oracle-best (epoch 2250) 0.6312, delta **−0.0012**,
inside the stated epsilon of 0.002. Passes on this fixture/seed.

## 5. Verdicts

| Sub-lane | Verdict |
|---|---|
| QKV canonical frame (harder drift, noisy anchors, shuffled control, cost) | **validated** |
| QKV per-head residual gating | **extended** (0.8588 vs 0.8003 global-force, 0.3415 plain) |
| Matchgorithm softmax + EKF features | **downgraded** (gain −0.0014/−0.0022 across seeds, ~3–4× smaller than original; shuffled control gained −0.0011 on seed 1) |
| Matchgorithm uncertainty-weighted feature | lead only, not validated (single seed, control-noise magnitude) |
| Exact (CP-SAT-shaped) selection vs greedy | **validated** (+10.1% predicted utility, +44 realised TP, 71 pools) |
| Boosting lr×epochs budget invariance | **validated** at two new points (spread 0.0001); **break at lr ≥ 0.5** |
| Boosting plateau early-stop | **extended** (50% compute saved, test-NLL delta −0.0012 ≤ ε=0.002) |

## 6. Limits and competitive note

- Everything is synthetic: QKV drift is *assumed* shared-quaternion
  per head; real cross-model/cross-session KV drift shape is still
  unmeasured (the original January gate). Matchgorithm labels are
  generated from the mechanism the features are designed to expose.
  All calibration is `UNCALIBRATED_SYNTHETIC_FIXTURE`; learner parked,
  corpus gate binding, `suppression_allowed=false`.
- Boosting pattern was checked with a different (stdlib, depth-1)
  booster than the original pack — pattern-level evidence only.
- Competitive note vs plain practice: standard KV-cache reuse does
  nothing about frame drift (cosine 0.308 here) or pays a full rewrite;
  the quaternion descriptor (16 B/head) + query/output fold is cheaper
  than both *when drift is rotation-shaped and the residual gate
  passes* — and the gate, per-head, is what keeps it honest when it
  isn't. For matchgorithm, plain logistic regression on incumbent
  features is within 0.003 NLL of every feature extension tested here;
  the exact-selection stage, not the feature set, is where the
  measurable win over plain greedy practice sits (+10.1% utility).
  For boosting, plain practice (tune lr, early-stop on val) already
  contains the budget-invariance fact; the contribution is the
  measured break point (lr ≥ 0.5) and a plateau rule with a stated
  epsilon, not a new optimiser.

Files: `validate_lane_b.py` · `evidence.json` · `original_reruns.txt` ·
`win_loss.jsonl`
