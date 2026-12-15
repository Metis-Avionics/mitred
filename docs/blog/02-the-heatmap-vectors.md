<!--
title: The heatmap vectors
date: 2026-12-15
order: 2
slug: the-heatmap-vectors
summary: covered = 1.0, mitigated = 0.5, uncovered = 0.0 — the mitred.heatmap.v1 contract, how it is computed, why the range is enforced, and how it couples to the economics scheduler.
-->

# The heatmap vectors

Every mapped (surface, technique) pair in MITRED carries a three-valued
score, fixed by contract row `mitred.heatmap.v1`
(`mitred.toml [contracts.heatmap]`):

```
v(surface, technique) =
    1.0  test-covered   — a TESTED_BY edge ingested from findings v1
                          touches this surface and the technique
    0.5  mitigated      — a D3FEND defense counters the technique,
                          but no test does
    0.0  uncovered      — recorded, never claimed covered
aggregate(surface) = mean(v over the surface's techniques)
```

## How it is computed

`crates/mitred-matchgorithm/src/heatmap.rs` holds the constants as code
(`COVERED_SCORE`, `MITIGATED_SCORE`, `UNCOVERED_SCORE`) and asserts
them against the config's contract values — the config row and the
implementation cannot drift apart silently, because the test suite
cross-asserts both. The computation itself is deliberately boring:

- a `TechniqueCoverage` row carries two booleans (`test_covered`,
  `defense_mitigated`) per technique;
- the score picks 1.0 / 0.5 / 0.0 from those two booleans — nothing
  else influences it;
- the per-surface vector is a `BTreeMap` keyed by technique id, so the
  order is deterministic without effort;
- the aggregate is the plain mean; an empty surface aggregates to 0.0
  — recorded, never silently perfect.

## Why the contract range is enforced

The range `[0.0, 1.0]` is not decoration. The rule is machine-checked
with assertions ("score must sit in the contract range") and by
proptest — 256 cases over: order independence, recompute stability,
monotone coverage (adding a test can only raise a score; adding a
defense can only raise a score), aggregate-is-mean, and
contract-range. The reason is honest coverage accounting: D3FEND
covers only ~51% of live ATT&CK techniques in the PoC corpus —
363/706, a lower bound, and that is the README's own sentence.
A 0.5 or 0.0 is a *record* of a gap, not a failure to be smoothed
over; the report prints the computed coverage and never a claimed one.

The committed golden report (`fixtures/golden/attack-surface-v1.md`)
shows the values in use: `col:messages` aggregates to heat 1.00 —
its technique carries the `[TESTED_BY ingested]` marker from the
findings fixture — while the other five surfaces (a field, a policy,
an agent, a collection, a relation) sit at 0.50: defense-mitigated,
test-uncovered, counted and printed as such.

## The coupling: matchgorithm → economics

The two engine suites share one seed convention: splitmix64 with a
fixed vector at seed 42, pinned identically in
`crates/mitred-matchgorithm/src/rng.rs` and
`crates/mitred-economics/src/rng.rs` — a shared fixed-vector test in
both crates means any divergence between the suites fails loudly.

The heatmap also feeds the gap-ranking analytics. The feature row for
a surface is `[fan_in, fan_out, techniques, test_covered, defenses,
heat]`; k-means (seed 42, three risk tiers) clusters on
`[fan_in, fan_out, heat]`; the GBDT (50 boosting stages, learning
rate 0.5, seed 42 — `attack_surface.rs`) predicts exposure with
findings-v1 severities as labels; gradient descent calibrates the λ
blend `λ·gbdt + (1−λ)·tier_prior` against the recorded exposures,
with λ bounded in `[0.0, 1.0]` after calibration. All three
algorithms feed the ranking, all deterministic, the seed recorded in
the report header.

The Almgren-Chriss scheduler the economics crate runs keeps the
matching bounded-cost construction: the temporary-impact coefficient
is η = cutover/exposure², so every step's disruption η·(Δx)² is
bounded by the tenant's own cutover cost — full front-loading costs
exactly that, nothing more exotic can appear. The coupling contract's
tier-modulated variant (risk tiers scaling the disruption coefficient
inside a bounded range, 0.5×–2.0×) is the program's specified form of
this coupling; the committed tree carries the fixed-η construction,
and the modulated wiring is the wave that is pending — stated here as
a limitation, not smoothed away.

## The falsifiable framing

No schedule in the economics crate is presented as a proven optimum.
Every schedule is priced against its preregistered baselines —
A: mitigate immediately (front-load all), B: mitigate at the
compliance deadline (hold and back-load) — recorded before the run.
A schedule that beats both is reported *supported at this λ on these
inputs*; anything else reports `inconclusive`. A computation that
converges proves the computation, never the economics. The heatmap
vectors carry the same discipline from the other side: they are
contracted values computed from evidence rows, and where the evidence
is absent the number says so.
## The heatmap, drawn

![the heatmap contract — surface rows × technique columns, 1.00/0.50/0.00, dot = TESTED_BY](charts/heat-surface-technique.svg)

The committed validated-use-case golden renders this grid at build time. Full
matrix, per-figure fixture numbers, and the interactive panels live on the [data
visuals](charts.html) page.
