<!--
title: MITRED
date: 2026-12-15
order: 0
slug: index
summary: MITRED — pentesting and automated security reporting across your repos; static evidence pages.
-->

# MITRED — static evidence pages

MITRED (MITRE + maître d') is a Rust workspace that orchestrates a
security assessment **for your codebase** the way a maître d' runs a
dining room: ATT&CK, D3FEND, CAPEC and CWE ingested into one normalized
catalog; your repository's surfaces enumerated and mapped to techniques
and defenses; scanners (OWASP ZAP, nuclei, SQLMap) run and normalized
into typed findings; quantified risk and economics under real regulatory
deadlines; and one deterministic report that ranks what to defend, when,
and why.

## It lives in a real pipeline

Three enforcement points, all evidence-first:

- **`pre-commit`** — the fast lane: formatting, lint, and Power-of-Ten
  structural greps over the staged diff; a `.unwrap()` that clippy cannot
  see or an `unsafe` block refuses the commit with a true line number.
- **`pre-push`** — the full battery: locked resolution, fmt, clippy
  `-D warnings`, workspace tests, rustdoc, dependency policy
  (`cargo-deny`), crate hygiene (`cargo-machete`), and the report
  contract. Locally what CI runs — one shared battery script so the two
  cannot drift.
- **CI** — the same battery on every push, the scanner cadence (cheap
  passive ZAP per push; full-strict, nuclei templates and SQLMap
  scheduled), and the rolling readout: findings-v1 → ontology →
  evidence edges → the attack-surface report, fast-forward-only.

Baselines only shrink; a run fails when any gate fails; a clean scan is
reported with its tool, version, date, target, and config — never as
"provably secure". The [full integration walk](pipeline.html) carries
the how: hooks, battery, cadence, and the loop end to end.

## What it has actually caught

On its first real target, the loop surfaced a HIGH-class
privilege-escalation defect: a create gate answering `200` where the
authorization contract demanded `403` — caught **because** the D3FEND
mapping flagged the permission surface as defense-critical, which caused
an adversarial persona test to be written. That is the methodology's
core claim: the ontology is not decoration, it drives the tests that
find real authorization and injection-class defects (the classes behind
most CVEs). Cacheability hygiene, contract violations, and typed
rejection behavior come out of the same loop; every finding is
schema-typed, provenance-tagged, and fed back into the graph as
TESTED_BY evidence.

## The reference implementation is a witness, not the subject

[directus-rs](https://github.com/Metis-Avionics/directus-rs) is the large
Node-to-Rust migration MITRED was first validated against — the dogfood
target that proved the loop on a live codebase. The instrument is the
point; the witness appears only as evidence.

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

## The cross-repo threat map — five repos, one union

The same instrument, scaled from one fixture corpus to five real
repos: the union interchange (270 nodes / 221 edges, the five
committed cross-repo fixtures merged on their documented merge keys),
six scanner ledgers merged into 19 typed findings, and the union
report rendered against the full-bundle catalog (867 techniques / 149
defenses). The punchline is computed, in the report's own honesty
line: **D3FEND coverage 31.1% computed (84/270)** — 0
test-covered, the uncovered list per repo on the committed
coverage tables. The directus example's financial framing rides the
same union: ten cited surfaces priced through the healthcare-DC
tenant, the schedule inside the NIS2 window at
**156,073.58 EUR** (cents-exact, two-run byte-equal). See
[the cross-repo threat map](the-cross-repo-threat-map.html) for the
union, the battery and the pricing, end to end.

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
