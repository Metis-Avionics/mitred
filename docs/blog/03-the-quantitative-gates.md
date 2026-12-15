<!--
title: The quantitative gates
date: 2026-12-15
order: 3
slug: the-quantitative-gates
summary: Seven fail-closed gates, contracted BSM assumptions, Almgren-Chriss with regulatory deadlines as hard constraints, a dual-engine cross-check — and the first healthcare-DC report, excerpted.
-->

# The quantitative gates

`mitred gate economic` runs seven gates in order, each PASS/FAIL with
its detail, fail-closed throughout: convergence, monotonicity,
deadline feasibility, ALE ≤ asset value, control coverage,
registry markets, cost sum. A gate that cannot run is a failure,
never a pass.

**Gate set (contract row `mitred.econ.report/v1`):** seed convention
splitmix64, relative mean-stability tolerance 0.05 per surface,
pricing model BSM/Black-76, reporting horizon quarter, and a
risk-free proxy that is *disclosed, not implied* — config
`[economics] risk_free_rate`, marked "placeholder pending treasury
calibration".

## BSM with contracted assumptions

The Black-Scholes-Merton / Black-76 pricing analogy in
`crates/mitred-economics/src/bsm.rs` takes a required
`PricingAssumptions` parameter — model, horizon, disclosed risk-free
proxy. An undisclosed proxy is a typed refusal, not a default.
Proptest invariants: the premium is monotone in volatility and in
time; the zero-vol case collapses deterministically to the discounted
forward intrinsic; overflow hardening rejects non-finite outputs and
extreme inputs (`|r·t| ≥ 700`). The analogy is a decision lens, never
a hedge instrument — the ALE stays the baseline, and a sharp
**BSM-vs-ALE** disagreement is an input finding, not a rounding error.

## Almgren-Chriss with regulation deadlines as hard constraints

`src/ac.rs` maps the classic execution trade-off literally: acting
fast costs operational disruption (temporary impact, η·(Δx)²); acting
slow accrues expected loss while exposure persists (σ·x per step, with
σ = LEF/365). The optimizer is the classic closed form,
κ = √(λσ²/η), exponent-stable; λ = 0 degrades to the linear schedule.
The deadlines enter as constraints, not advice: the binding window is
the tenant's schedule-binding row — NIS2 Art. 23(3) final report,
720 h = 30 days — and the front-load clock is the earliest applicable
notice among the declared regimes (NIS2's 24 h early warning, which
Art. 23(4) requires to state containment measures). A schedule that
cannot honour its clock is a typed `ImpossibleDeadline` refusal.

Every schedule ships its preregistered baselines — A: mitigate
immediately; B: mitigate at the deadline — and its honest verdict: it
is *supported* only where it beats both, otherwise the run reports
`inconclusive` (the falsifiability discipline the module adopted from
economic-prv PR #9).

## The dual-engine cross-check

Two engines carry the numbers: the Monte Carlo loss harness
(`mitred-economics`'s own sampler, native, and the same FAIR-U
convention `mitred-quantify` documents) and the matchgorithm
analytics' GBDT exposure prediction. The run of record is seed 42
(splitmix64), 100,000 paths × 2 per surface — true antithetic pairs
with all uniforms mirrored — streaming Welford statistics, an analytic
Gaussian control variate with its β frozen from the preflight batch,
deterministic splitmix64 batch seeds, and finite-metric rejection.
The convergence gate holds each surface to the 0.05 relative
tolerance; where the two engines' stories about the same surface
diverge beyond the contracted threshold (> 20%), the surfacing is
loud: the run prints the divergence instead of averaged-away
agreement — mirroring the crate's own rule that a sharp BSM-vs-ALE
disagreement is an input finding. (The threshold's surfacing wiring
is the program's contracted form; the committed tree's implemented
hooks are the convergence gate and the input-finding rule.)

## The first report: Ardmore Regional Health Data Centre

`mitred report risk-financial --tenant fixtures/econ/healthcare-dc.toml`
renders a deterministic markdown + JSON report for an authored GRC
tenant: a NIS2 health sector operator, CER critical entity, EMEA +
ASEAN markets, EUR. Excerpt — the `phr-vault` surface,
from the committed golden (`fixtures/golden/risk-financial-v1.md`):

```
loss curve (quarter, EUR) — ALE ≤ asset gate: PASS
- mean quarterly 65983.32 (SE ±112.68) — ALE annualized 263933.27 — asset 1800000.00
- percentiles: P50 57252.68 | P90 92114.48 | P95 111768.31 | P99 167925.35
- exceedance (loss ≥ x): ≥60000: 0.4231, ≥120000: 0.0382, ≥300000: 0.0005

BSM delay option
- S 65983.32 | K 140000.00 | T 0.0821 y | premium 0.87 (Δ 0.0003, vega 18.3832)
- implied vol 0.7320 (input 0.7320)

Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.2733)
day 1: execute 15779.36 — inside the 24 h clock: yes
totals: disruption 19013.40 + accrual 229.92 = schedule cost 19243.32
baselines: immediate 140000.00 (A), deadline 142169.31 (B) — optimized beats both: yes
```

On the smaller `backup-gateway` surface the schedule starts at day-1
execute 295.10 (mean quarterly 7374.87, SE ±9.01); across the whole
tenant the totals are disruption 76449.00 + accrual 651.92 =
schedule cost 77100.92, cents-exact, with expected-loss reduction
13555.33. The controls ranked to execute next include
**AC-3 Access Enforcement ⇐ d3f:MultiFactorAuthentication —
satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM**,
machine-checked against NIST 800-53 Rev. 5 names and the ingested
ontology, with the living record honestly marked `in-progress`.

The report's own honest limits, verbatim in spirit: loss inputs are
calibration placeholders; the Monte Carlo proves the computation, not
the economics; the deadline data is engineering data for scheduling
gates — NOT legal advice; and a surface where no correlated CVE lands
is reported exactly as that — "recorded, never invented".
## The schedule and the exceedance curve, drawn

![Almgren-Chriss remaining exposure by day, one line per surface, κ per line](charts/ac-schedule.svg)

![Monte-Carlo quarterly loss percentiles per surface — P50/90/95/99, log scale](charts/loss-percentiles.svg)

Both render from the committed healthcare-DC golden (seed 42). The dual-engine
cross-check chart lands on [data visuals](charts.html) when the coupling wave's
fixture is committed.
