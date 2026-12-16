# The graduated production run — the full-corpus live report of record

The graduation/production-run wave (2026-12-16). The full-corpus live
attack-surface report — the union corpus surfaces riding the production
ontology catalog — produced by `mitred ingest` over the committed MITRE
bundles, proven reproducible and byte-stable. Every number here is
computed by the run, none claimed.

## The data decision of record

The three pinned full-corpus inputs ARE committed in `data/` (the
`data/*` graduation exception in `.gitignore`): the graduated run must
be reproducible from the committed fixtured inputs, and the largest
bundle is under GitHub's 100 MB hard cap — plain git objects, no LFS.
Sizes (`du -b`) and sha256s (`sha256sum`):

| file | bytes | sha256 |
| --- | --- | --- |
| `data/enterprise-attack.json` | 49,257,997 | `f92e8ec8b0e6f56fa310063332ba8f7524330ef51286c1b7e5315f4d2ee0b042` |
| `data/d3fend-counters.json` | 27,216,963 | `af3cea2763bf83de69c5e90fc231e923dac3fbaeb1d6116a98574c5470d261e9` |
| `data/d3fend.json` | 4,833,645 | `e1546d432c6aa64d45b62dd9e9484b0774ae84de7ff3605ff9dd4e20278957bf` |

`enterprise-attack.json` is ATT&CK Enterprise 20.1 (26,698 STIX
objects); `d3fend-counters.json` is the
`tools/build_d3fend_counters.py` merge of the D3FEND published
`off_to_def` SPARQL result bindings (12,921 bindings); `d3fend.json`
is the D3FEND 1.6.0 core graph. A refreshed bundle is a conscious pin
update recorded with its sha256 (data/README.md).

## 1. The production ingest (the CLI of record)

```
mitred ingest --attack data/enterprise-attack.json \
              --counters data/d3fend-counters.json \
              --catalog-out <production catalog snapshot>
```

The run's own printed accounting — asserted equal to the landed
loader's recorded counts (docs/program-evidence/cross-corpus-map.md
§3 and docs/blog/06-the-cross-repo-threat-map.md), and
machine-asserted by the opt-in pins proofs against the committed
bundles (results of record, this graduation run: **2 passed** /
**1 passed**, finished in 12.10 s / 18.67 s):

```
cargo test -p mitred-ingest --locked --test full_bundle_data -- --ignored
cargo test -p mitred-matchgorithm --locked --test full_corpus_mapping -- --ignored
```

- full-bundle ATT&CK ingest: **26,698 objects** — tactics **15**,
  techniques **867**, mitigations **44**, deprecated stubs recorded
  **224** (every course-of-action accounted: **268 = 44 + 224**)
- d3fend counters: **12,921 bindings → 9,926 resolved counters edges
  over 149 defenses**; skips recorded, never silent: offense-only
  1,534, internal-counter ids 456, technique-not-in-catalog 1,005
  (12,921 − 2,995 = 9,926)
- catalog snapshot: 867 techniques / 149 defenses, byte-deterministic
  serialization asserted before the write

## 2. The union corpus chain (regenerable; tooling committed)

```
python3 tools/cross_corpus_union.py            # union interchange: 270 nodes / 221 edges
# six per-target in-runs (consumers + graph emissions):
mitred ingest-findings --findings fixtures/scanning/cross-repo/<ledger>.json \
  --interchange reports/cross-corpus/union-interchange.json \
  --graph-out reports/cross-corpus/in-runs/<target>-graph.json \
  --out       reports/cross-corpus/in-runs/<target>-consumer.json
# targets/ledgers in fixed order (tools/cross_corpus_union.py INRUNS):
#   mitred-serve←findings-mitred-serve.json, directus-rs-fork←findings-directus-rs.json,
#   directus-rs-engine←findings-directus-rs-engine.json, theDAF←findings-theDAF.json,
#   theSix←findings-theSix.json, economic-prv←findings-economic-prv.json
python3 tools/cross_corpus_union.py unions     # union consumer: 19 findings; union graph: 16 nodes / 6 edges
python3 tools/cross_corpus_union.py selftest   # two runs byte-identical (interchange+consumer+graph)
```

In-run parity vs the committed orchestrator proofs
(`fixtures/scanning/cross-repo/cli-ingest/`): **5 of 6 byte-equal**;
the mitred-serve pair differs only in the ledger's regenerated
`generated_by` stamp (content-identical) — the recorded parity class.

## 3. The graduated live report

```
mitred report attack-surface \
  --interchange reports/cross-corpus/union-interchange.json \
  --findings    reports/cross-corpus/union-consumer.json \
  --catalog     <production catalog snapshot> \
  --analytics   analytics.json \
  --out         attack-surface.md
```

- **271 rendered rows** (270 surface rows + the computed-coverage
  honesty section); 270 surfaces tiered (seed 42, λ 1.000000,
  assignment cost 476.0000, **597 techniques recorded unmapped** —
  injective at full-corpus scale)
- catalog of record: 867 techniques / 15 tactics / 44 mitigations /
  149 defenses (the production catalog, not the embedded samples)
- the honesty line, computed: **84/270 = 31.1% D3FEND coverage**
  (surface techniques countered by ≥ 1 defense) — a computed figure,
  not a claim; test-covered: 0 (no TESTED_BY evidence resolves onto
  the union's interchange surfaces in this corpus)
- **two-run byte-proof**: the CLI's in-run re-render assert, plus an
  external re-render to a second path — report and analytics both
  `cmp`-byte-identical across the two runs
- the graduated report is **byte-equal to the committed
  reports/cross-corpus/attack-surface.md of record** — the production
  run reproduces the live corpus report exactly

## What is committed vs regenerable

Committed here: this README, `attack-surface.md`, `analytics.json`.
Regenerable (generated, never committed; the same discipline as
reports/cross-corpus): the union interchange/consumer/graph, the
catalog snapshot, the in-run emissions — every one reproducible from
the committed bundles + fixtures via the committed tools above.

Commits: the data decision + truth-tracker alignment (the graduation
data commit), then this report of record, then the methodology page
section (`docs/site/methodology.md`, the deterministic site render +
two-run proof unchanged).
