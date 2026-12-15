<!--
title: The validated use case
date: 2026-12-15
order: 5
slug: the-validated-use-case
summary: Five acceptance criteria, a byte-stable report, and D3FEND coverage that is computed, not claimed — the executable honesty record.
-->

# The validated use case

The MITRED-ONTOLOGY wave's deliverable is not a demo; it is an
executable acceptance record. The crate-level test
(`crates/mitred-matchgorithm/tests/validated_use_case.rs`) and the
CLI form (`mitred report attack-surface --interchange … --findings …
--out …`) assert five criteria on the committed fixture corpus
(`docs/program-evidence/validated-use-case.md`):

1. **Report byte-stable** — two runs are byte-identical, and the
   golden fixture `fixtures/golden/attack-surface-v1.md` matches byte
   for byte.
2. **Mapping completeness** — every surface node in the interchange
   fixture (collection, field, relation, policy, permission, agent)
   carries ≥ 1 technique and ≥ 1 D3FEND defense mapping.
3. **TESTED_BY ingestion** — a findings-v1 ledger (scan-ran evidence)
   ingests and renders the `[TESTED_BY ingested]` marker on the
   affected surface's technique.
4. **Heatmap stability** — proptest with 256 cases: order
   independence, recompute stability, monotone coverage,
   aggregate-is-mean, contract-range.
5. **Honesty** — the report prints a computed coverage figure, not a
   claimed one.

The golden report's own header line gives the run's fingerprint:

```
- mapping: assignment cost 0.0000, 0 technique(s) unmapped —
  matchgorithm mapping (seed 42, stamp 13679457532755275413)
```

and its coverage section closes with the exact sentence:

```
- D3FEND coverage: 100.0% computed (6/6 surface techniques countered
  by >= 1 defense) — a computed figure, not a claim
```

That line is the style rule in miniature — the same rule the graph's
~51%-coverage honesty follows (`docs/prototype.md`): D3FEND covers
363/706 live ATT&CK techniques in the PoC — a lower bound, stated as
one. Numbers are counted, never asserted.

## What is honest about the catalog state

The matchgorithm analytics run on the sample corpus: 6 techniques /
6 tactics / 2 mitigations / 2 patterns / 2 weaknesses / 6 defenses.
The full Enterprise ATT&CK corpus (~600 techniques, ~40 tactics) is
ingestable via the shipped loaders, but it has not been wired to a
live-data source yet — noted plainly in the evidence record, not
buried. The sample fixtures carry provenance headers inside each file.

The reference implementation's schema emitter side is proven the same way: the live
emitter's `mitred.interchange.v1` output byte-matches the committed
interchange golden (21 nodes / 19 edges) — proven three ways: golden
test, proptest, and the flag-gated live round-trip.

## Beyond the fixture: the live graduation

The mitred-watch CI pipeline (`security.yml` → `mitred-watch.yml`)
ingests real CI findings in `mitred.findings/v1` and renders the
attack-surface report per commit — the first live run consumed the
real security-first-green findings artifact (1 observation,
1 TESTED_BY edge, 0 EXPLOITS anchors, 1 unknown cross-ref recorded
loudly).

## The gate battery around it

All of it sits inside the workspace's full battery: `cargo test
--workspace` (36 test binaries, 0 failures), clippy `-D warnings`
across `--all-targets`, `cargo fmt --check`, `cargo deny check`
(the committed `deny.toml`), and `cargo-machete`; the CLI crate
compiles in release and `mitred report attack-surface` plus
`mitred ingest-findings` run for real. The economics suite adds its
own two-run byte equality — asserted at the CLI boundary and in
tests — for the risk-financial report golden.

Five criteria, byte-stable twice over, computed figures everywhere.
That is the whole deliverable: not "trust the tool", but "here is the
byte the tool must produce, and the test that refuses anything else".
## The report, as a map

![surface vector map — premium reach on a log axis × mean CVSS height, dots sized by asset value](charts/vectors-surface.svg)

The five criteria are already on this page as text; here they are as geometry:
each arrow's reach is a surface's BSM hedge premium, its height the mean CVSS
base score, its color the criticality class. The [data visuals](charts.html)
page carries the full interactive set.
