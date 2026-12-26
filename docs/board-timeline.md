# Board execution timeline — Almgren-Chriss for directors

Leo directive, 2026-12-18 01:35: Almgren-Chriss repurposed so
directors/board have a timeline on when to "execute" or mitigate a
cyber risk, how long they have, and the consequences of not dealing
with it. Implementation: `crates/mitred-board` (standalone crate,
own `[workspace]`, plain data — no dependencies on sibling crates;
deps are serde/serde_json only). This document is the design and
honesty record. The artefact is board-facing: one page per material
exposure — headline, execute-by date, mitigation trajectory,
cost-of-delay curve, consequences of inaction, calibration banner,
what would change this advice — with engineering detail beneath the
decision, not instead of it. Markdown and JSON renderings of the
same section; the JSON carries the full daily trajectory and curve
where the page samples them to fit.

## Mapping

| Almgren-Chriss | Board timeline |
|---|---|
| position | exposure still open, `x` (currency) |
| trade `n_k` in step `k` | exposure mitigated in day `k` |
| temporary impact `η·n_k²` | disruption / rushed-change cost of mitigating fast |
| permanent impact `γ` | lasting disruption of the change itself, `(γ/2)·X²` |
| volatility `σ` | exploitation/threat dynamics over the exposure window |
| risk aversion `λ` | the board's stated aversion to loss variance |
| execution horizon `T` | the mitigation window, `N` days |

## Model

Over `N` one-day steps, `x_0 = X`, `x_N = 0`, `n_k = x_{k−1} − x_k`:

```
minimise  J = Σ_{k=1..N} [ η·n_k²            disruption of pace
                         + h·x_k             expected-loss accrual
                         + (λσ²/X)·x_k² ]    variance penalty
          + (γ/2)·X²                          permanent impact
```

Units are stated, not implied: `X, x, n` currency; `η, γ`
per-currency (`η = cutover/X²` is the `mitred-economics`
construction — front-loading everything into one step costs exactly
the declared cutover cost); `h` per-day hazard rate (accrual `h·x`
per day; incident probability over `t` days at full exposure
`1 − e^{−ht}`); `σ` per-√day fractional volatility of loss on open
exposure (one day's loss variance `(σx)²`); `λ` dimensionless,
pricing variance as a certainty-equivalent `λ·Var/X`. `J` is a
certainty-equivalent cost, and its components — disruption,
expected-loss accrual, variance penalty, permanent impact — are
always reported as separate lines, never one blended number
pretending to be cash.

Permanent impact `(γ/2)·X²` is schedule-independent (the classic AC
result for linear permanent impact: the terms telescope). `γ`
prices mitigating at all; it does not change the optimal pace.
Stated on the page, pinned by test.

Optimisation is a deterministic discrete solve, not a heuristic:
`J` is strictly convex in `x_1..x_{N−1}` (for `η > 0`), the
first-order conditions are the tridiagonal system
`−η·x_{k−1} + (2η + λσ²/X)·x_k − η·x_{k+1} = −h/2`, solved exactly
by the Thomas algorithm. If the unconstrained solution crosses
below zero before the horizon (hazard/volatility so high that
waiting is never optimal), an active-set rule fixes the tail at
zero — cleared early, held at zero — and re-solves shortened. The
emitted trajectory is then validated (non-increasing, non-negative,
clears by the horizon); a path that fails validation is a typed
refusal, never emitted. Trajectory points carry date offset,
calendar date, remaining exposure and %, the step's action in plain
language, and its cost components.

### Conventions vs `mitred-economics/src/ac.rs` (read-only)

Reused: the η cutover construction; preregistered baselines priced
alongside every schedule (mitigate immediately / mitigate at the
deadline), with a schedule that does not strictly beat both
reported as inconclusive shape rather than supported; typed
refusals for impossible deadlines and invalid parameters — a
schedule that cannot honour its deadline clock is refused, never
quietly rounded; the `λ = 0` linear-schedule limit (here
`λ = 0, h = 0`).

Deliberate divergences, documented because they change answers:

- **Expected-loss accrual enters the optimiser.** `ac.rs`'s closed
  form `κ = √(λσ²/η)` folds accrual into the variance term, so at
  `λ = 0` it schedules linearly no matter how fast loss accrues.
  Here `h·x_k` is its own term: a risk-neutral board still
  front-loads when waiting has an expected cost (hand case below:
  `x₁ = 49.5`, not 50). Volatility bites only through `λ`, as in AC.
- **Units are explicit.** `ac.rs`'s `σ` is currency/day and its `λ`
  carries implicit units; here `h` (per-day) and `σ` (per-√day
  fractional) are separate inputs with stated dimensions, because a
  board page must say what its numbers mean.
- **Permanent impact is modelled** (`γ`, schedule-independent)
  where `ac.rs` maps its permanent analog to accrual; accrual here
  is the `h` term, so `γ` is free to mean lasting disruption.
- No urgency-multiplier coupling: that is `ac.rs`'s matchgorithm
  seam, not duplicated. If the board timeline later needs tier
  modulation, it arrives as calibrated inputs, not a hidden knob.

## Execute-by date and cost of delay

Deferring the start by `t` days against a fixed completion window:

```
Δ(t) = X·(1 − e^{−ht})     expected loss while fully exposed
     + λσ²·X·t             variance penalty while fully exposed
     + J*(N−t) − J*(N)     compression: same work, fewer days
```

`Δ(0) = 0`; `Δ` is non-decreasing (each deferral term grows, and
`J*(N−t) ≥ J*(N)` because an `N−t`-day schedule extended with a
zero tail is feasible over `N` days at the same cost). The curve is
emitted point by point with its three components.

The **execute-by date** is the last start date with
`Δ(t) ≤ threshold` — a caller-supplied, calibration-labelled board
threshold — capped so at least one execution day remains inside the
horizon/stated deadline. Which constraint binds (cost threshold /
stated deadline / planned horizon) is printed with the date, along
with `Δ` at the execute-by date and, when it exists, the next day's
`Δ` that crosses. Sensitivity rows recompute execute-by at
`σ × 0.5 / × 1 / × 2` and `h × 2` ("what would change this
advice"); higher volatility never relaxes the date in the tested
fixture (day 6 → 3 → 1 as σ doubles twice).

**No fabricated dates.** Every date is the caller-supplied start
date plus a derived whole-day offset; the crate reads no clock. A
regulatory deadline enters only as a caller-supplied offset with a
mandatory stated basis — an unsourced deadline is refused as a
fabricated date. A horizon that does not fit inside the stated
deadline is an `ImpossibleDeadline` refusal.

## Calibration: explicit, type-enforced

The `mitred-hybrid` / `mitred-pdf` discipline, mirrored exactly
(same `CalibrationState` variants and serde shape, worst-first
combination; exact-duplicate justifications collapse to one so the
banner does not repeat itself):

- Every numeric input is a `CalibratedF64`; there is no constructor
  or deserialization path for a bare number, and `Calibrated`
  requires named evidence in constructors and in JSON alike.
- Output calibration is the worst-first combination of all inputs;
  any `Refused` input refuses the whole computation, naming the
  field. A partial timeline that silently drops a refused input
  would understate the position, so it is not offered.
- `BoardSection` has private fields, one constructor, and no
  `Deserialize`: the calibration banner is derived at construction
  and **cannot be omitted** — uncalibrated inputs produce the
  `[[uncalibrated]]` banner ("must not be quoted … as loss
  estimates"); calibrated inputs produce a banner naming the
  evidence. Every figure in the markdown carries its label (inline
  or in its column header under the banner); every figure in the
  JSON carries a `calibration` field.
- Today there is no calibration dataset for hazard, volatility,
  impact coefficients or thresholds, so in practice every board
  page this crate renders is UNCALIBRATED. That is correct, not a
  defect: the page orders the decision and shows its shape; it is
  not a loss estimate.

## Dictionary: common language, checked

Consequences and the page generally are written in the validated
dictionary's terms, referenced as `[[term-id]]` — `[[exposure]]`,
`[[expected-loss]]`, `[[calibration]]`, `[[uncalibrated]]`,
`[[residual]]`, `[[quantified-risk]]`, `[[finding]]`,
`[[candidate]]`/`[[verified]]`/`[[inconclusive]]`,
`[[fail-closed]]`, `[[attack-surface]]`, `[[provenance]]`. Term ids
were checked against `mitred-pdf` dictionary **v1.0.0** (43 terms,
read 2026-12-18); the crate pins that list
(`KNOWN_DICTIONARY_TERMS`), validates caller-supplied consequence
notes against it (unknown reference = typed refusal, the same gate
the PDF builder applies), and a test scans rendered output so no
unknown reference can ship. If the dictionary renames a term, the
pinned list must be re-checked — recorded here because the test
alone cannot catch dictionary-side drift.

Terms this artefact needs that v1.0.0 does not have are a
**proposal** (`PROPOSED_DICTIONARY_TERMS` in the crate, with draft
plain definitions in house style), not an edit to `mitred-pdf`:
`execute-by-date`, `cost-of-delay`, `mitigation-trajectory`,
`disruption-cost`, `volatility`, `hazard-rate`, `risk-aversion`.
Until adopted, the page uses these as plain words, never as
`[[...]]` references the PDF builder would correctly refuse.

## Worked scenario: payment processor, half-open failure

Leo, 2026-12-18: a payment processor shows a payment as not
received; the policy engine failed **half-open** — degraded
enforcement, inconsistent state, neither fail-closed nor cleanly
open; the bank confirms the transaction never went through. Board
question: *consequences if this cyber risk is not dealt with for a
month?* Fixture: `examples/payment_processor_scenario.rs`
(`cargo run --example payment_processor_scenario`), pinned by the
`payment_processor_half_open_scenario_one_month` test. All inputs
illustrative and UNCALIBRATED — a scenario, not a client: exposure
EUR 1,000,000, cutover EUR 400,000 (η = 4e-7), γ = 1e-7,
h = 0.001/day, σ = 0.03/√day, λ = 2, 30-day window from
2026-12-18, board delay threshold EUR 10,000, no regulatory
deadline supplied (none is invented).

What the page says, on those stated inputs:

- **Execute by 2026-12-21** (day 3, threshold-bound):
  Δ(3) = EUR 8,449 ≤ EUR 10,000 < Δ(4) = EUR 11,286
  [UNCALIBRATED]. Sensitivity: σ halved → 2026-12-24, σ doubled →
  2026-12-19, hazard doubled → 2026-12-20.
- **Cost of delay out to one month** [UNCALIBRATED]: 1 day
  EUR 2,809; 7 days EUR 19,924; 14 days EUR 41,962; deferring
  29 of 30 days EUR 443,962 — the tail is compression: the same
  mitigation forced into the final day is mostly disruption cost,
  which is exactly the cliff the execute-by date exists to keep the
  board away from.
- **Planned pace** clears by 2027-01-17, front-loaded (84.4% open
  at day 2, 39.7% at day 10, 10.8% at day 20); certainty-equivalent
  total EUR 86,822 (disruption 19,184 + accrual 8,896 + variance
  penalty 8,742 + permanent 50,000) against baselines EUR 450,000
  (all on day 1) and EUR 531,200 (hold to last day) [UNCALIBRATED].
- **Do nothing for the month:** incident probability
  `1 − e^{−0.03}` ≈ 3.0%, expected loss EUR 29,554 [UNCALIBRATED] —
  and the consequences the money does not price, stated on the page
  in common language: half-open is the boundary failure the
  [[fail-closed]] ruling exists to prevent (the system kept
  answering while no longer able to prove its answers);
  reconciliation inconsistency compounds daily as processor and bank
  ledgers disagree; replay/double-processing risk when a payment of
  unknown state is retried and the original later settles; PCI DSS /
  NIS2-class regulatory exposure for a payment path that cannot
  prove its own state (no fine, clock or deadline is asserted —
  any regulatory date must be supplied with its basis); and customer
  trust, where a month of "payment not received" for money the bank
  says never moved converts a defect into a reputation.

## Closures (recorded plainly)

- **Calibration data: absent.** No fitted hazard/volatility/impact
  estimates exist in the repo today; every rendered figure is
  UNCALIBRATED until named evidence says otherwise, and no figure
  here may be quoted as a loss estimate.
- **Inputs are caller-supplied.** Exposure, hazard, volatility,
  risk aversion, impact coefficients, threshold, start date and any
  deadline (with basis) arrive as values; the crate invents no
  defaults and no FX conversion (EUR/USD/GBP/SGD explicit, as in
  `mitred-hybrid`).
- **The model is a decision aid on contracted assumptions.**
  One-day steps, quadratic disruption, constant hazard/volatility
  over the window, certainty-equivalent variance pricing. It does
  not model attacker adaptation, correlated exposures, or
  mitigation that itself changes `h`/`σ` mid-window; sensitivity
  rows show how much the answer moves when the stated inputs move.
- **Dictionary proposals are proposals.** The seven missing terms
  are listed for the dictionary's owner; `mitred-pdf` was not
  modified by this workstream.
- **Not wired in.** Standalone crate; workspace integration, CLI
  surface, and feeding `BoardSection` into the `mitred-pdf` report
  schema are the coordinator's integration step, not claimed here.
- **No push/merge/publish** performed for this workstream.

## Tests

11 named tests in `crates/mitred-board` (scope: this crate only),
hand-computed where arithmetic is asserted: trajectory hand case
(risk-neutral `x₁ = 49.5` vs risk-averse `x₁ = 1.98/0.042 ≈ 47.143`
vs linear 50), permanent-impact schedule-independence
(`(γ/2)X² = 20` on the hand case, trajectory unmoved), trajectory
shape across a 60-point parameter grid including the early-clear
regime, deadline binding (threshold/deadline/horizon) and
impossible/unsourced deadline refusals, cost-of-delay monotonicity
with hand-checked landmarks (Δ(1)/Δ(7)/Δ(14)), execute-by
derivation with volatility/hazard sensitivity (days 6/3/1/2),
renderer calibration banner (uncalibrated and calibrated) plus
dictionary-reference validation, typed refusals (refused
calibration, invalid numbers, forged/bare-number JSON), date
arithmetic (year boundary, leap years) and refusal of invalid
dates, and the payment-processor half-open scenario end to end.
