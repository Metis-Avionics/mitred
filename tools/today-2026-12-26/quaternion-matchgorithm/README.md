# Quaternion-EKF features × mitred-matchgorithm — 2026-12-26

Local/research only. Nothing pushed, merged, published or submitted.
Synthetic fixture; calibration state `UNCALIBRATED_SYNTHETIC_FIXTURE`;
`suppression_allowed=false` throughout. Learner remains parked behind
the corpus hard gate — this tests feature plumbing, not promotion.

## Plain verdict

**It fits, narrowly and specifically: the softmax/gradient-descent
stage benefits from EKF canonicalisation features; gradient boosting
barely extracts them; CP-SAT-shaped selection is a tie at this scale.**
The valuable feature is not the raw quaternion — it is the
*decontaminated coupling estimate* the canonical layer can hand over
(observed coupling corrected for frame misalignment), plus alignment
residual, orientation covariance trace, geodesic drift and anchor
count as uncertainty context.

## Mechanism tested

Candidates carry incumbent features (severity, observed coupling,
privilege, evidence). Observed coupling is corrupted by facet-frame
misalignment: `observed = a·true + (1−a)·noise`, where alignment
quality `a` falls with EKF residual and covariance trace. True-positive
probability depends on *true* coupling, so a model that cannot see
alignment quality systematically mis-prices coupling evidence. The
quaternion-EKF layer (previous pack: error-state EKF, RMSE 0.31° vs
Euler 1.85°, 0/20 divergences through gimbal) is what produces the
residual/covariance/drift signals and the corrected coupling.

Controls: (1) shuffled quaternion features — same dimensions, signal
destroyed; (2) orientation-irrelevant scenario — label depends on
observed coupling only, so any large gain there would be manufactured.

## Measured (held-out test, n=800; train 1200 / val 400; seed fixed)

Orientation matters:

| Config | Softmax NLL | Brier | AUC | ECE | GBDT NLL |
|---|---|---|---|---|---|
| Incumbent | 0.6219 | 0.2159 | 0.7066 | 0.0354 | 0.6308 |
| + quaternion-EKF | **0.6162** | **0.2136** | **0.7114** | **0.0250** | 0.6304 |
| + shuffled control | 0.6228 | 0.2164 | 0.7057 | 0.0465 | 0.6302 |

Orientation irrelevant: incumbent softmax NLL 0.5867, +quaternion-EKF
0.5855, shuffled 0.5887 — small residual gain, honestly not zero
(extra features fit some structure), but ~5× smaller than the
orientation-matters gain. Temperature fitted on validation only.

Exact selection (CP-SAT-shaped branch-and-bound, budget + cardinality
+ one-per-group exclusion, 28 pools of 28): realised TP incumbent 196,
+quaternion-EKF 195, shuffled 198, of 280 selected — **a tie**. Better
calibrated probabilities do not convert to better selection when the
cardinality cap binds; predicted utility is lower for the quaternion
config precisely because its probabilities are less inflated.

First-cut lesson recorded: raw residual interaction features
(`coupling × exp(−residual)`) gained only within noise (NLL −0.0027,
shuffled control nearly as good). The decontaminated-coupling feature
is what carries the signal. Feature shape matters more than feature
count — same lesson as the storage-encoding discard.

## How it should integrate (design, January)

- EKF canonicalisation at silver→gold/L5 ingest emits, per candidate:
  alignment residual, covariance trace, geodesic drift, anchor count,
  decontaminated coupling. These join the matchgorithm feature vector
  behind the existing leakage guard (they are measurement-quality
  features, not provenance/missingness — guard list unchanged).
- Softmax GD consumes them directly; temperature calibration stays
  held-out-gated, else `UNCALIBRATED`.
- CP-SAT stage: orientation uncertainty belongs as a **hard risk
  budget constraint** (Σ covariance trace of selected ≤ cap), not as
  utility — constraints are where uncertainty should bite. Unproven;
  selection tie above is why this is design, not claim.
- Mondrian conformal: high-covariance candidates are a natural
  thin-class escalation trigger to human review.
- GBDT refinement: keep, expect little from these features; stumps
  split poorly on smooth decontamination.

## Evidence and limits

- Tests **6/6 passed, prototype-package scope** (determinism,
  shuffled control, irrelevant-scenario bound, hard-constraint
  selection, suppression false). Evidence: `evidence/run.json`.
- Synthetic mechanism assumed, not measured on real coupling drift;
  effect size (−0.006 NLL) is fixture-shaped. Real bar: settled
  corpus outcomes with EKF features recorded ex ante — corpus gate
  (≈50 vendor-settled semantic negatives) unchanged and still binding.
- No Rust wiring into `mitred-matchgorithm` valley.rs yet; feature
  names above are the proposed contract.

Source: `src/quaternion_matchgorithm.py` ·
Tests: `tests/test_quaternion_matchgorithm.py`
