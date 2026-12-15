<!--
title: MITRED
date: 2026-12-15
order: 0
slug: index
summary: MITRED — pentesting and automated security reporting across your repos; static evidence pages.
-->

# MITRED — static evidence pages

MITRED (MITRE + maître d') is a Rust workspace that orchestrates a
security assessment the way a maître d' runs a dining room: ATT&CK,
D3FEND, CAPEC and CWE ingested into one normalized catalog; directus-rs
engine surfaces mapped to techniques and defenses; scanners run and
normalized into findings; quantified risk and economics; and one
deterministic report at the end. It is also the CI gate for the
Metis-Avionics repos: baselines only shrink, and a run fails when any
gate fails.

These pages are the project's public face: static HTML, no JavaScript,
rendered deterministically from the repository's own documentation.
Every number on them is sourced from the repo's code, fixtures,
goldens or evidence records; the [methodology page](methodology.html)
states the contracts and the falsifiability stance.

## The validated use case, in one page

The ontology mapping's deliverable is an executable acceptance record
— five criteria, all green on the committed fixture corpus:

| # | Criterion | How it is checked |
|---|---|---|
| 1 | Report byte-stable | two-run byte equality; golden `fixtures/golden/attack-surface-v1.md` |
| 2 | Mapping completeness | every surface node has ≥ 1 technique and ≥ 1 D3FEND defense mapping |
| 3 | TESTED_BY ingestion | findings-v1 scan-ran edge ingests and renders `[TESTED_BY ingested]` |
| 4 | Heatmap stability | proptest, 256 cases (order independence, recompute stability, monotone coverage, aggregate-is-mean, contract range) |
| 5 | Honesty | the report prints `D3FEND coverage: X% computed (N/N …)` — computed, not claimed |

The coverage line from the committed golden: **"D3FEND coverage:
100.0% computed (6/6 surface techniques countered by >= 1 defense) —
a computed figure, not a claim."** The report's mapping header:
assignment cost 0.0000, 0 techniques unmapped, seed 42
(stamp 13679457532755275413).

Around it: `cargo test --workspace` (36 test binaries, 0 failures),
clippy `-D warnings --all-targets`, `cargo fmt --check`, `cargo deny
check`, `cargo-machete`; the economics report carries the same
two-run byte equality on its golden. And the loop has caught a real
bug: the engine's create-gate privilege-escalation defect (HIGH,
2026-12-15), surfaced because the D3FEND mapping flagged the
permission surface as defense-critical — see
[the scanner→ontology loop](the-scanner-ontology-loop.html).

## What is honest here

- The full Enterprise ATT&CK corpus is ingestable via the shipped
  loaders but not yet wired to a live data source; the catalog state
  (6 techniques / 6 defenses on the sample corpus) is stated as such.
- D3FEND covers ~51% of live ATT&CK techniques in the PoC corpus
  (363/706, a lower bound) — unmapped techniques are recorded, never
  claimed as defended.
- Loss inputs in the economics fixture are calibration placeholders;
  the Monte Carlo proves the computation, not the economics.
- A clean scan is reported as "no findings at [tool, version, date,
  target, config]" — never as "provably secure".

## Visuals

The [data charts](charts.html) render deterministically from the committed golden fixture — the AC schedule, the loss percentiles, the dual-engine cross-check, and the tier map. No hand-drawn figures anywhere on this site.
![the heatmap contract grid from the validated use case](charts/heat-surface-technique.svg)
