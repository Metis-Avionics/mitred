# Bayesian-Financial Informed GNN Hybrid

Leo directive, 2026-12-18 01:04: GNN candidate ranking informed by
financial quantification; generalised exposure cost scaling with company
size; exposures quantified and verified.

Implementation: `crates/mitred-hybrid` (standalone crate, own
`[workspace]`, plain data — no dependencies on sibling crates; deps are
serde/serde_json only). This document is the design and honesty record.

## The hard caveat

**Uncalibrated financial outputs are never presented as results.** Every
number the crate emits carries a `CalibrationState`:

- `Calibrated { evidence }` — fitted/validated against named evidence.
  The evidence string is mandatory and non-empty; there is no
  representation of "calibrated, evidence unspecified", in constructors
  or in deserialization.
- `Uncalibrated { reason }` — a placeholder figure; the reason says why
  and what would calibrate it.
- `Refused { reason }` — must not be used as a number at all.

The state is a field of the output types (`ExpectedLoss`,
`RankedCandidates`, `FinancialClaim`), printed next to every figure in
the rendered report, and emitted as quads alongside every expected-loss
figure in the graph. A consumer cannot strip the label without visibly
discarding a field. Calibration propagates worst-first
(`Refused` > `Uncalibrated` > `Calibrated`), joining justifications
rather than dropping them. Any refused input refuses the whole
computation with a typed error — a partial ranking that silently drops
a refused candidate would understate exposure, so it is not offered.

**Today, every size-scaled figure this crate produces is
`Uncalibrated`.** That is correct, not a defect: no calibration dataset
exists yet (see Closures). The figures order a probe queue; they are
not loss estimates and must not be quoted as results. The renderer says
so in the report itself.

## Shape of the hybrid

Three distinct inputs per candidate, kept distinct in the output —
GNN proposes, posterior disposes:

1. **`GnnPrior`** — the GNN's proposal score as a plain `f64`, clamped
   to [0, 1] with the clamp recorded (`was_clamped`), non-finite scores
   refused outright. `origin` is mandatory and travels into every
   output, so a GNN-proposed candidate is always visibly GNN-proposed.
   The GNN score never enters the expected-loss arithmetic.
2. **`Posterior`** — the Bayesian eval loop's probability the candidate
   is real, validated to the open interval (0, 1) (exactly 0 or 1
   claims certainty no evidence loop may claim), carrying the loop's
   own calibration state.
3. **`ExposureCostModel`** — base loss-distribution summary (mean, p90)
   at the medium-band reference size, caller-supplied with its own
   calibration state and explicit `Currency` (EUR/USD/GBP/SGD, matching
   mitred-economics tenant currencies). The crate invents no default
   base loss and performs no FX conversion anywhere; mixing currencies
   in one ranking is refused, not converted.

**Expected loss** = `posterior × size-scaled exposure mean`, with
currency and calibration attached (`ExpectedLoss`). Ranking
(`rank_candidates`) is expected-loss descending, ties broken by
candidate id ascending — fully deterministic, independent of input
order. Each ranked entry shows GNN score and posterior side by side,
never merged. The ranking's own calibration is the worst-first
combination across all entries.

`ExpectedLoss::unscaled` is the one path by which a genuinely
`Calibrated` expected loss can exist today: calibrated posterior ×
calibrated exposure mean, with no placeholder multiplier involved.

## Company-size scaling

`CompanySize`: micro / small / medium / large / enterprise.
Classification from headcount and/or annual revenue; both missing is
refused (size is never guessed), zero headcount is refused, and when
both signals are present the larger band wins (exposure is not
understated by picking the smaller signal).

| Band       | Headcount | Annual revenue (nominal currency units) | Multiplier |
|------------|-----------|------------------------------------------|------------|
| Micro      | 1–9       | ≤ 2,000,000                              | ×0.25      |
| Small      | 10–49     | ≤ 10,000,000                             | ×0.5       |
| Medium     | 50–249    | ≤ 50,000,000                             | ×1.0       |
| Large      | 250–999   | ≤ 250,000,000                            | ×2.5       |
| Enterprise | ≥ 1,000   | > 250,000,000                            | ×6.0       |

Threshold provenance: the micro/small/medium rows follow the EU SME
definition's headcount and turnover ceilings (Commission Recommendation
2003/361/EC) as a naming convention; large/enterprise extend the same
ladder. Revenue thresholds are in nominal units of the stated currency
with no FX conversion — a documented approximation.

**The multipliers are UNCALIBRATED placeholder constants.** Rationale
for the shape only: incident cost grows with company size but
sublinearly (fixed response costs dominate small incidents; record-count
and downtime exposure grow slower than headcount), so the ladder rises
roughly ×2 per band at the small end, flattening to ×2.4–×2.5 at the
large end, medium as the ×1.0 reference. The numbers are invented
placeholders with that shape, not estimates from data. Every scaled
figure inherits `Uncalibrated` with the reason *"company-size exposure
multipliers are placeholder constants, not fitted to loss data"* —
including figures scaled from a calibrated base. Monotonicity is
pinned by test.

`sensitivity_across_bands` renders the same posterior and base exposure
at all five bands, so the scaling law is visible rather than buried in
a single number; every row carries its calibration state.

## Financial claim verification

`FinancialClaim { amount, currency, calibration, provenance, status }`
with `status: Unverified | Verified { evidence } | Refuted`. Fields are
private; the only routes to `Verified` (`FinancialClaim::verified`,
`FinancialClaim::verify`) require a non-empty evidence reference, and
deserialization enforces the same gate — verified-without-evidence does
not deserialize. A claim whose calibration is `Refused` cannot be
verified: there is no number there to verify. Refuted claims keep their
amount for the record but the renderer prints them as refuted, never as
a live figure.

## Report and graph emission

`render_exposure_report` (markdown) prints the calibration state next to
every figure — expected losses, scaled exposures, posteriors, claims —
labels the GNN column "proposed, unverified" with origins, and refuses
with a typed `RenderRefused` error if any figure to be printed is
`Refused`, rather than printing it as a number.

`emit_quads` emits deterministic N-Quads (rank order, fixed predicate
order; byte-identical for identical rankings) into
`urn:mitred:graph:economics`, subjects
`urn:mitred:hybrid:candidate:<id>`, with `calibrationState` and
`calibrationLabel` quads alongside every `expectedLoss` quad, and
`posterior` / `gnnPriorScore` / `gnnOrigin` as separate predicates. The
label enters the graph with the number.

## Source verification: economics market tables (2026-12-18)

Asked to verify `ROOKIE_ROLLOUT` / `ROLE_BAND_DIFFSETS` in
`crates/mitred-economics` (read-only): **neither identifier exists** —
not in mitred-economics, and not anywhere in the mitred repo (grep over
all `.rs`/`.md`/`.toml`/`.json`, excluding `target/`; also no
case-insensitive `rookie` or `diffset` hits in any crate). There are no
role-band or rookie market tables to inherit data or provenance from;
nothing in this crate is built on them, and any claim that they exist
in source is closed until they land.

The market tables that do exist in `crates/mitred-economics/src/lib.rs`
are regulatory, not financial: `MARKET_ROLLOUT_ORDER`
(`["UK", "IE", "EU", "EMEA", "NA", "APAC"]`, Leo 2026-12-10) and
`ROLLOUT_MARKETS: &[MarketEntry]` — compile-time static tables of
per-market framework names/references/status/scope, with provenance
comments stating UK/IE/EU framework names are verified (status as of
2026-12-10, verification notes in `docs/economics.md`) and EMEA/NA/APAC
are slots with no mappings asserted. `discount_rate_for` reads
per-market rates from config and its doc comment states every rate is
"a placeholder pending calibration" — the same honesty posture this
crate adopts for its multipliers. mitred-economics was not modified by
this workstream.

## Closures (recorded plainly)

- **Calibration data: absent.** No loss dataset, no fitted size
  multipliers, no measured posterior calibration exists in the repo
  today. Until one does, every size-scaled output is `Uncalibrated` by
  construction, and no figure from this crate may be quoted as a loss
  estimate, an exposure result, or evidence in a report to a client.
- **Base loss distributions are caller-supplied.** This crate provides
  no default mean/p90; whoever supplies one owns its calibration state.
- **No FX.** Cross-currency comparison is refused. A multi-currency
  ranking needs a dated, sourced rate table first — not invented here.
- **Revenue thresholds are nominal-currency approximations** (no FX),
  and the large/enterprise bands are this crate's convention, not an
  external standard.
- **GNN scores are inputs, not validated here.** Their calibration is
  the GNN workstream's closure; this crate only guarantees the score is
  labelled with its origin and never enters the arithmetic.
- **Not wired in.** Standalone crate; workspace integration, CLI
  surface, and any live-graph ingestion of the economics quads are the
  coordinator's integration step, not claimed here.

## Tests

12 named tests in `crates/mitred-hybrid` (scope: this crate only),
hand-computed: expected-loss arithmetic (0.25 × 400,000 = 100,000 at
medium; ×2.5 large = 250,000), monotonic scaling, classification
thresholds and fail-closed cases, ranking order with id tie-break and
input-order independence, uncalibrated-label propagation from calibrated
inputs, refusal cases (posterior bounds, non-finite GNN score, clamp
recording, empty ranking, mixed currencies, refused candidate naming),
claim verification gate including forged-JSON rejection, renderer
calibration printing and refused-figure refusal, sensitivity table
values across all five bands, quad determinism and labelling, and
worst-first calibration combination.
