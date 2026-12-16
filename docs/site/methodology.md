<!--
title: Methodology
date: 2026-12-16
order: 2
slug: methodology
summary: The interchange contract, the heatmap contract, the analytics and economics methodology, the falsifiability stance, and the graduated production-scale evidence.
-->

# Methodology

Every contract on this page is a machine-checked row in `mitred.toml`,
cross-asserted against the implementation by the test suite, so the
config and the code cannot drift apart silently. Producers validate;
consumers reject — fail-closed.

## The interchange contract — `mitred.interchange.v1`

The hypergraph contract any surface producer emits — the reference implementation's schema emitter is one such producer. Node kinds:
`collection`, `field`, `relation`, `policy`, `permission`, `agent`.
Edge kinds: `fan-out` (collection → its fields/relations), `fan-in`
(relation → referenced collection), `policy-coverage` (permission →
policy → governed collection). Validator rules, all typed rejections:

1. contract string matches (reject-on-mismatch is the versioning
   mechanism);
2. node ids unique and non-empty;
3. every edge endpoint, `parent`, `target`, `policy` and `collection`
   reference resolves;
4. tactic ids match `TA####`, CWE ids match `CWE-*`;
5. fan-in / fan-out per node stay inside the configured bounds
   (max_fan_in 12, max_fan_out 10 — the same blast-radius/coupling
   bounds as the gates);
6. findings documents carry severities from the contract vocabulary,
   and every TESTED_BY edge names a surface that exists in the
   interchange.

The emitter wave's producer-side checklist: emit the exact contract
discriminator, carry `generated_by` naming emitter + run, tag every
surface node with the tactic ids its exposure analysis rates it open
to (the mapping's affinity signal), keep fan bounds or fail its own
run, pass `interchange::validate` before writing, and keep
determinism — a re-emitted graph must not churn a byte-stable golden.

## The scanning contract — `mitred.findings/v1` / `mitred.findings.v1`

Slash form is the schema the scanning pipeline normalizes every
scanner into; dot form is the report-consumption mirror the ingest
emits. Pinned rows: tools `["zap", "nuclei", "sqlmap", "aggregate"]`,
scan kinds `passive / active`, severities `critical…unknown`,
confidences `high…false-positive`, request excerpts bounded at 2000
chars. Other versions are loud rejections naming the contract string.
TESTED_BY edges carry scan-ran evidence; EXPLOITS anchors require
active + severity ≥ high + confidence high + request evidence.
Loopback-only targets are machine-checked; evidence hygiene redacts
secrets before anything is stored.

## The heatmap contract — `mitred.heatmap.v1`

```
v(surface, technique) = 1.0 when test-covered (TESTED_BY from
                          findings v1)
                       0.5 when defense-mitigated, no test evidence
                       0.0 otherwise — recorded, never claimed covered
aggregate(surface)    = mean(v over the surface's techniques)
```

Config constants (1.0 / 0.5 / 0.0) and in-code constants are
cross-asserted. Properties held by construction and machine-checked
by proptest (256 cases): every score in [0, 1]; adding test coverage
or a defense can only raise a score; the aggregate is the mean;
deterministic and order-independent (BTreeMap-backed). The honesty
rationale: D3FEND covers ~51% of live ATT&CK techniques in the PoC
(363/706, a lower bound) — 0.5/0.0 rows record gaps, never smooth
over them.

## Analytics methodology — the gap ranking

The matchgorithm analytics rank surfaces by outstanding-gap priority,
deterministic end to end: k-means (seeded k-means++ + bounded Lloyd,
seed 42, three risk tiers) clusters surface-exposure feature rows
`[fan_in, fan_out, techniques, test_covered, defenses, heat]`; the
GBDT (stage-wise depth-1 stumps, 50 stages, learning rate 0.5, seed
42) predicts severity-weighted exposure with findings-v1 severities
as labels; gradient descent calibrates the λ blend
`λ·gbdt + (1−λ)·tier_prior` by minimising its squared error against
the recorded exposures, λ bounded in `[0.0, 1.0]`. The seed is
recorded in the report header (seed 42, stamp alongside the mapping
cost). All three algorithms feed the ranking; all reproducible.

## Economics methodology — quantified risk, timed and priced

The loss model is FAIR in shape: loss-event frequency × loss
magnitude, both distributions, combined by a deterministic seeded
Monte Carlo (splitmix64, 100,000 paths × 2 per surface — true
antithetic pairs — streaming Welford, an analytic Gaussian control
variate with β frozen from the preflight batch, finite-metric
rejection, convergence tolerance 0.05 per surface). BSM/Black-76 is a
pricing analogy on contracted assumptions (`PricingAssumptions` is a
required parameter; an undisclosed risk-free proxy is a typed
refusal; lognormal loss process; quarter horizon). Almgren-Chriss
turns quantified risk into a schedule: disruption η·(Δx)² where η =
cutover/exposure², exposure accrual σ·x with σ = LEF/365, regulatory
deadlines (NIS2 Art. 23(3): 24 h early warning, 72 h notification,
720 h final report) as hard constraints, and every schedule priced
against its preregistered baselines A (immediate) and B (deadline).

Seven economic gates (`mitred gate economic`), fail-closed:
convergence, monotonicity, deadline feasibility, ALE ≤ asset value,
control coverage, registry markets, cost sum. Provenance sits on every
number; tenant loss inputs are calibration placeholders, marked as
such; deadline data is NOT legal advice.

## The falsifiability stance

- Numbers are **computed, never claimed** — a coverage figure is a
  count over the graph, printed as computed.
- No findings means "no findings at [tool, version, date, target,
  config]" — never "provably secure".
- A schedule is **supported** only where it beats both preregistered
  baselines on cost; otherwise the run reports `inconclusive`, never
  a winner. A run that converges and reproduces proves the
  *computation*, not the economics.
- Assumptions are stated with results; placeholders are marked as
  placeholders; honesty limits are printed in the report, not hidden
  in a README.
- Coverage does not imply security: an unmapped attack path
  contributes no number, and the coverage gates are what catch that.

## The graduated production scale — computed at production scale

Since the graduation production run (2026-12-16) the three pinned
MITRE bundles are committed in `data/`, and the full-corpus ontology
ingest is the CLI of record — the report surfaces ride a production
catalog, not the embedded samples. The production ingest's own
printed accounting (asserted equal to the loader's recorded pins,
machine-checked by the opt-in bundle proofs):

| production count | value |
| --- | --- |
| ATT&CK Enterprise 20.1 STIX objects | 26,698 |
| techniques admitted | 867 |
| tactics | 15 |
| mitigations admitted (M-id class) | 44 |
| deprecated stubs recorded (skip accounting) | 224 (268 = 44 + 224) |
| D3FEND published counter bindings | 12,921 |
| resolved counter edges | 9,926 |
| D3FEND defenses | 149 |
| skips recorded, never silent | 2,995 (offense-only 1,534 + internal-counter 456 + technique-not-in-catalog 1,005) |

The heatmap contract's honesty line, computed at catalog scale: the
resolved counter edges land on **441 of the 867** admitted techniques
(**50.9%**, 5,257 edges over 149 defenses) — the full-corpus analog
of the PoC-era 363/706 lower bound above. Over the union corpus (270
surfaces across the five cross-repo fixtures) the graduated live
report computes the per-surface rows the report carries: 597
techniques recorded unmapped (injective mapping, assignment cost
476.0000, seed 42, λ 1.0), and **84/270 = 31.1% D3FEND coverage** —
computed, not claimed. The graduated report, its two-run byte proof
and the full runbook of record sit in `reports/graduated/`.

## Visual contracts, drawn

![the heatmap contract grid](charts/heat-surface-technique.svg)

![the ontology graph map](charts/graph-self-ontology.svg)

![surface vector map — premium × CVSS](charts/vectors-surface.svg)

Every figure is built from committed fixtures; the deterministic render is
byte-compared across two runs in CI. Contracts, not decoration.
