# Complexity engine — FP/FN/TP/TN attached to the Bayesian eval loop

Directive: Leo, 2026-12-18 01:04. Crate: `crates/mitred-complexity`
(standalone non-member crate, own `[workspace]`, same pattern as
`mitred-eval` / `mitred-verify`; coordinator integrates). Plain data in,
plain data out, no cross-crate dependency: the eval loop and verification
layer hand over settled candidates, this crate hands back matrices,
calibration-evidence suggestions, and graph complexity features. It
applies nothing itself.

## Settled candidates and the confusion matrix

A candidate is **settled** only when both sides are decisive:

- predicted verdict (eval loop): `Verified` / `Refuted` / `Inconclusive`
- ground truth (verification outcome): `Verified` / `Refuted` / `Inconclusive`

Decisive × decisive lands in TP/FP/FN/TN. `Inconclusive` on either side
is tracked separately — breakdown by which side could not decide, count
and rate reported beside every matrix — and **never** forced into a cell.
A candidate the loop couldn't call, or verification couldn't settle, is
evidence about the loop's coverage, not a rounding error in its accuracy.

Metrics: precision, recall, F1 (count form `2TP/(2TP+FP+FN)`, so TP=0
with FP,FN>0 is a measured 0.0), specificity, FPR, FNR, accuracy,
inconclusive/settled rates. Every metric **refuses with a typed error**
on a zero denominator, naming the metric. No NaN, no fake 0.0 for
"never predicted positive".

Wilson score intervals accompany precision, recall, and FNR
(`z = 1.959963984540054` for 95% by default). Slice comparisons are made
on intervals, not point estimates — slice counts are small and rates sit
near 0/1, exactly where normal approximations misbehave.

Per-slice matrices, each with its own inconclusive counts:

- **framework** (`attack`, `atlas`, `d3fend`, `capec`, `cwe`, … — free
  plain string, the ontology owns the vocabulary)
- **severity** (`info`…`critical`)
- **source** (`gnn` vs `deterministic` vs `other:<label>` — the slice
  that tells us whether the learned proposer earns its keep)
- **complexity band** (`low`/`medium`/`high`; candidates with no band
  are counted as unknown-band, never guessed into one)

Reference pattern: the local `mitred-validation` harness matrix. This
crate keeps the shape and hardens the refusal from `None` to a typed
error that names the metric.

## Calibration evidence export

`calibration_evidence(matrix, config)` turns a matrix (overall or one
slice — each slice refuses independently) into bounded adjustment
suggestions as plain data:

- **Gate:** below `min_settled` settled candidates (default **30**,
  configurable, must be ≥1) the export refuses with typed
  `InsufficientEvidence { settled, required }`. Inconclusive candidates
  do not count toward the minimum. No adjustment is invented from a
  tiny sample.
- **Estimates:** Beta-posterior means under a documented prior
  (default uniform Beta(1,1) — itself an UNCALIBRATED choice), Wilson
  intervals beside them. No credible-interval machinery is faked;
  Wilson is the interval this crate can hand-verify.
- **Suggestions** (log-odds deltas, each with raw delta, `clamped` flag,
  basis counts, and a rationale string carrying the numbers):
  - *Prior:* `logit(prevalence) − logit(reference_prior)`, prevalence =
    (TP+FN)/settled, reference default 0.5.
  - *Verified-evidence LLR:* `logit(precision) − logit(target_precision)`,
    target default 0.95 (mirrors the verified threshold). Precision
    below target dampens Verified-direction evidence.
  - *Refuted-evidence LLR:* `logit(NPV) − logit(target_npv)`,
    NPV = TN/(TN+FN). This is the FN-sensitive knob: false negatives
    drag NPV down and dampen refutations. Absent (not invented) when
    TN+FN=0; the matrix counts in the export make the omission
    checkable.
- **Bounds:** every delta clamped to ±`max_abs_delta_log_odds`
  (default 1.0). Clamping is never silent.
- **Label:** the export and every suggestion are labelled
  **UNCALIBRATED**, including above the minimum. Meeting the count makes
  a suggestion evidence-backed, not proven. It earns "calibrated" only
  when the adjustment's own outcomes are measured (closure below).
- Precision/recall Wilson zero denominators refuse the whole export
  typed rather than emitting a partial record that looks complete.

## Graph/code complexity features

Input: an N-Quads snapshot (the live graph's own format; literal objects
record the subject node only and are counted, blank nodes supported) or
a plain edge list (`a -> b`, `a b`, `a,b`). Parsing is fail-closed: a
malformed line refuses the whole snapshot with its line number — a
half-parsed graph understates complexity exactly where it matters.
Duplicate edges collapse (counted); self-loops are counted separately
and excluded from degrees/components.

Features: fan-in/fan-out and total degree per node, degree distribution,
weakly connected components and cluster sizes, largest-component
fraction, edge/node ratio, McCabe-style cyclomatic number
`M = E − N + 2P`, directed density (refuses typed for N<2).

Banding thresholds (**UNCALIBRATED constants**, configurable):

| Band | Node (total degree) | Graph |
|---|---|---|
| Low | < 4 | ratio < 1.0 and max degree < 8 |
| Medium | 4–9 | ratio ≥ 1.0 or max degree ≥ 8 |
| High | ≥ 10 | ratio ≥ 2.0 or max degree ≥ 20 |

## The FN-risk hypothesis — stated plainly, built to be refuted

**Hypothesis:** graph/code complexity predicts where false negatives
hide — settled candidates in high-complexity bands will show a higher
false-negative rate than low-complexity bands.

**Status: unproven.** The band prior adjustment (Low +0.0, Medium +0.25,
High +0.5 log-odds added to a candidate's prior) is an UNCALIBRATED
constant, and the hypothesis text travels with every suggestion so no
consumer can mistake it for a measured effect.

`assess_fn_risk(band_slices, min_actual_positives, z)` compares high- vs
low-band FNR Wilson intervals (medium reported for monotonicity):

- high interval entirely above low → `Supported` (still UNCALIBRATED —
  one comparison, not a fit)
- high interval entirely below low → **`Refuted`** — withdraw the prior
  adjustment, do not defend it
- overlap, missing band, or actual positives below the minimum →
  `InconclusiveEvidence`, no claim either way

## Event log and quads

Settled candidates are event-sourced, mirroring the eval loop:
append-only JSONL, candidate-id dedup (identical replay recorded and
counted zero additional times), conflicting replay rejected fail-closed
with state untouched, blank lines are corruption, errors name the line,
replay is deterministic and shares the live apply path, SHA-256 digest
of the canonical JSONL for readouts to cite.

N-Quads projection into **`urn:mitred:graph:eval`**, sorted and
deduplicated: per-candidate subjects, a matrix summary (counts, rates,
UNCALIBRATED label), and graph-snapshot/node subjects. A metric that
refuses emits an explicit `…Undefined` quad naming the refusal — absence
in the graph must never read as a measured 0. Unknown complexity band is
stated as `"unknown"`, not omitted.

## Constants (all UNCALIBRATED unless noted)

| Constant | Value | Meaning |
|---|---|---|
| `DEFAULT_MIN_SETTLED` | 30 | minimum settled candidates for calibration export |
| `DEFAULT_MAX_ABS_DELTA_LOG_ODDS` | 1.0 | bound on any suggested delta |
| Beta prior | Beta(1,1) | uniform rate prior |
| `DEFAULT_REFERENCE_PRIOR` | 0.5 | prevalence shift reference |
| `DEFAULT_TARGET_RATE` | 0.95 | target precision / NPV |
| `Z_95` | 1.959963984540054 | Wilson z (statistical constant, not a tuning knob) |
| Node band degrees | 4 / 10 | medium / high total-degree lines |
| Graph band ratios | 1.0 / 2.0 | medium / high edge-node ratio lines |
| Graph hub degrees | 8 / 20 | medium / high max-degree lines |
| FN-risk prior adjustment | 0.0 / +0.25 / +0.5 | low / medium / high log-odds |

## Closures (fail-closed, recorded)

- **No adjustment is applied by this crate.** Suggestions are plain data;
  the eval loop owns application. Until adjustment outcomes are
  themselves measured, everything stays labelled UNCALIBRATED.
- **No Beta credible intervals.** Wilson intervals only — the interval
  this crate can hand-verify. Adding incomplete-beta machinery without
  a hand-checkable reference would be decoration.
- **No live graph connection.** Snapshots arrive as text; SPARQL/store
  wiring belongs to the live-graph workstream.
- **No workspace membership yet.** Standalone crate; coordinator adds
  the member + internal dep row at integration.
- **FN-risk adjustment is a hypothesis, not a finding.** If band slices
  refute it, the constant gets withdrawn. The engine's job is to make
  that verdict unavoidable, in either direction.

## Verification (scope-labelled)

`cargo test --manifest-path crates/mitred-complexity/Cargo.toml` —
**19 tests passed, 0 failed, crate scope only** (not workspace scope).
Named hand-computed tests cover: matrix metrics (TP8/FP2/FN1/TN9),
Wilson known values (8/10 and 8/9 at z=1.96), inconclusive exclusion
with count+rate, zero-denominator typed refusals, slice matrices summing
to overall with unknown-band counting, calibration deltas
(TP40/FP10/FN5/TN45, incl. clamping), insufficient-evidence refusal
(incl. inconclusive not counting toward the minimum), Beta estimates,
FN-risk supported/refuted/inconclusive, graph features on a fixture
graph, N-Quads parsing (literals/duplicates/self-loops), malformed-input
refusals, JSONL replay determinism + digest, duplicate/conflict
handling, and sorted quad emission with undefined metrics named.
Clippy `--all-targets -D warnings` clean, crate scope.
