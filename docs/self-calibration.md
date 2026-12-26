# Self-calibration: do the Greeks calibrate themselves?

Leo's question (2026-12-18): *Lean Six Sigma, Black–Scholes–Merton,
Almgren–Chriss — do the Greeks self-calibrate?*

## Answer, verified in source first: no — not yet

Economics is largely **implemented**, not scaffold. But implemented ≠
self-calibrating. What the source actually shows:

- **`crates/mitred-economics/src/bsm.rs`** (717 lines) — a real BSM/Black-76
  pricer with contracted assumptions (lognormal loss process, quarter
  horizon, disclosed risk-free proxy), a machine-precision `normal_cdf`
  (erf series + Laplace continued fraction), zero-vol deterministic limit,
  overflow guards, proptests. It computes **delta** (Φ(d1)) and **vega**
  (S·√T·φ(d1)) analytically from asserted inputs. **Gamma, theta and rho do
  not exist** anywhere in the crate. The implied-volatility solver
  (`implied_volatility`, bisection on [1e-9, 10]) inverts *the crate's own
  premium* in `price_delay_option` — so it recovers the input σ by
  construction. That round-trip is a solver check, not calibration evidence:
  no observed premium, no settled outcome, ever enters.
- **`crates/mitred-economics/src/ac.rs`** (644 lines) — real Almgren–Chriss
  closed form, κ = √(λσ²/η), urgency coupling η_eff = η/u, preregistered
  baselines. But λ is the tenant's asserted risk appetite and η is
  constructed as `cutover_cost / exposure²`. Nothing updates either from
  what remediation actually cost or how long it took.
- **`crates/mitred-lean/`** — a full Black Belt suite, not a stub: DMAIC and
  DMADV phase-gated engines (`dmaic.rs`, `dmadv.rs`), SPC charts with
  Western Electric/Nelson rules (`spc.rs`), DOE, MSA (Gage R&R, kappa,
  bias/linearity/stability), and capability Cp/Cpk/Pp/Ppk + sigma level
  (`capability.rs`). But that sigma level is Z_bench against spec limits
  using a *supplied* SPC within-sigma baseline. There is **no DPMO anywhere**
  in the repo (grep: zero hits) and no sigma derived from the eval loop's
  own measured confusion matrix.
- **Outcome feedback elsewhere**: `mitred-eval/src/calibration.rs` scores the
  loop against resolved outcomes (Brier, log-loss, reliability bins) and
  `mitred-complexity/src/calibration.rs` produces bounded calibration
  *suggestions* with an insufficient-evidence refusal; `mitred-matchgorithm`
  gradient-descent-calibrates its blend λ against tier ordering. Real
  pieces — but none of them feed back into BSM σ, AC λ/η, or a lean sigma.
  The Greeks were functions of asserted inputs, full stop.

So: the pricing/scheduling/lean engines are built; the feedback wire from
settled outcomes into their parameters was missing. This document + the new
crate are that wire, with the evidence bar attached.

## What was built: `crates/mitred-calibrate/`

Standalone crate (own `[workspace]`, not a workspace member — integration is
a separate decision), plain data in/out, no sibling dependencies, deps
serde/serde_json only, edition 2024, `#![forbid(unsafe_code)]`.

### BSM Greeks + implied vol (`src/bsm.rs`)

Price + **delta/gamma/vega/theta/rho**, analytic, same conventions as
mitred-economics (call on lognormal loss process; S = residual loss
exposure, K = mitigation cost; delta = Φ(d1), vega = S·φ(d1)·√T; gamma =
φ(d1)/(Sσ√T), theta per year, rho per unit rate). Hand-checked canonical
case S=K=100, T=1, r=0.05, σ=0.2 (d1=0.35, d2=0.15): price 10.4505835722,
delta 0.6368306512, gamma 0.0187620173, vega 37.5240346917, theta
−6.4140275464, rho 53.2324815454 — pinned in
`greeks_match_hand_computed_values`, cross-checked against finite
differences in `greeks_agree_with_finite_differences`.

Implied volatility: Newton on vega, bracketed by bisection on [1e-9, 10],
**fail-closed** — premium at/below the zero-vol floor, at/above spot, or
above the σ-cap premium returns `NoSolution`, never a clamped σ
(`implied_vol_round_trips_and_refuses_no_solution`).

Every priced output carries `calibration_state` + `evidence_count` of the σ
that produced it. Asserted σ ⇒ `UNCALIBRATED`, 0 evidence, printed as such.

### The calibration loop (`src/state.rs`)

`ParameterState { name, value, calibration_state, evidence_count,
last_updated, lower_bound, upper_bound }` with a one-way, evidence-gated
state machine:

```
UNCALIBRATED ──(≥30 settled, bounded update)──▶ FITTED_UNVERIFIED
FITTED_UNVERIFIED ──(held-out harness beats baseline)──▶ HELD_OUT_VERIFIED
```

Spec settled here: **below 30 settled outcomes (default, raisable) the
update is refused** (`InsufficientEvidence`) and the parameter is left
bit-for-bit untouched — no bounded-but-labelled fudge on thin data. A new
fit demotes a previously verified parameter back to FITTED_UNVERIFIED (old
verification doesn't cover a new value), and an asserted value cannot be
promoted to verified (no laundering).

Settled outcomes → implied parameters, documented as **analogy with stated
limits** (there is no traded premium to invert; settled findings aren't iid
lognormal draws, selection effects and correlation break the analogy —
which is why the label stays FITTED_UNVERIFIED until held-out proof):

- implied hazard multiplier `m = p̄_obs / p̄_pred` (Beta(1,1)-smoothed
  realised rate over mean predicted), per-update factor bounded [0.25, 4];
- implied volatility scale `s = √(MSE / mean p(1−p))` — realised
  prediction-error variance over the Bernoulli variance the predictions
  imply; s > 1 means outcomes more dispersed than claimed, σ rises.
  Bounded [0.5, 2] per update, hard parameter bounds always.

Greeks then recompute from the moved σ via `price_and_greeks_calibrated`,
inheriting its state (`tests/self_calibration_loop.rs`).

### Almgren–Chriss calibration (`src/ac.rs`)

λ, η (temporary impact), γ (permanent impact) as `ParameterState`s, updated
all-or-nothing from settled remediation outcomes: η ← mean
realised/predicted disruption cost, γ ← mean realised/predicted accrual,
λ ← mean realised/predicted duration (overruns front-load future schedules;
documented heuristic, not identity — overruns have causes risk aversion
doesn't fix). Per-update factors bounded [0.5, 2], thin batches and zero
predictions refuse with nothing moved (`ac_update_direction_and_bounds`,
`ac_calibration_refuses_thin_data_and_zero_predictions`). Note γ is kept as
its own accrual-scale parameter rather than silently re-pricing upstream's
σ; wiring it into `mitred-economics::ac` is an integration choice.

### Lean Six Sigma from measured counts (`src/lean.rs`)

DPMO, defect rate and sigma level from a **measured confusion matrix**
(defects = FP+FN, opportunities = decisions × explicit
opportunities-per-unit, echoed in the report because inflating
opportunities is the classic sigma-gaming move). Both conventions always
together: `sigma_unshifted = Φ⁻¹(yield)` (the measurement) and
`sigma_with_1p5_shift_convention` (+1.5, labelled convention — 3.4 DPMO is
Z≈4.4999 measured, "6σ" only after the shift; pinned in
`sigma_level_for_known_dpmo_values`). Refusals: zero decisions, zero
opportunities, **zero defects** (yield 1 ⇒ Z infinite — report "no defects
in N", never ∞σ), all-defects. Plus classification metrics
(precision/recall/specificity/F1) and DMAIC phase completion/defect rates
from counts, zero denominators refusing (`classification_and_dmaic_metrics_from_counts`).
Phase *gating* remains mitred-lean's job; this is the measured arithmetic
feeding it.

### Falsifiability harness (`src/harness.rs`)

Fit a one-parameter logit intercept shift δ (bounded [−2, 2]) on train
settled cases; score held-out settled cases against the uncalibrated
baseline: Brier, log-loss (ε=1e-15 clip, documented), expected-loss
ranking accuracy (pairwise concordance; `None` when no comparable pair —
the monotone shift cannot change ranking, and the report shows both arms
so that limitation is visible, not hidden). Verdict `Improvement` only if
Brier **and** log-loss both strictly improve; otherwise `NoImprovement`
with the closure recorded in the report and no label earned. Thin train ⇒
`InsufficientEvidence` verdict, baseline still reported.

Labelled synthetic fixtures prove both directions
(`held_out_harness_shows_improvement_when_systematically_underpredicted`,
`held_out_harness_shows_no_improvement_and_records_closure`). They prove
harness mechanics only.

## Closures — what is NOT claimed

- **Real-data calibration: CLOSED.** No settled-outcome corpus exists yet,
  so every parameter this crate touches is UNCALIBRATED as a claim about
  the world until the harness returns Improvement on real held-out settled
  cases. Synthetic fixtures do not count.
- **The implied-parameter mapping is an analogy**, not an identity; its
  limits are stated in `src/state.rs`. It earns trust only through the
  harness, per corpus.
- **Not integrated**: the crate is standalone and not a workspace member;
  mitred-economics/mitred-lean are untouched. Wiring (σ from
  ParameterState into `price_delay_option`, γ into AC accrual, confusion
  counts from mitred-eval/complexity into `sigma_from_confusion`) is the
  follow-up decision.
- Ranking improvement is **not** claimed for a monotone calibrator.

## Verification (scoped)

`cargo test --manifest-path crates/mitred-calibrate/Cargo.toml`:
**17 tests passed, 0 failed** (16 unit + 1 integration), this crate only —
no workspace-wide claim. `cargo clippy --all-targets -- -D warnings` clean
for this crate. Named tests: Greeks hand values, finite-difference Greeks,
implied-vol roundtrip + no-solution refusals, thin-data calibration
refusal (parameter untouched), implied-parameter direction, bounded
updates, AC direction/bounds + refusals, sigma level at known DPMO
(3.4 / 6210 / 500000), zero-denominator refusals, held-out harness both
outcomes, end-to-end Greeks-from-calibrated-σ.
