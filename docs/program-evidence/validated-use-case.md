# Validated use case — evidence record

All five acceptance criteria green on the committed fixture corpus:

1. **Report byte-stable** — two-run byte-equality on `attack-surface-v1.md`
   (the golden is committed in the repo at
   `fixtures/golden/attack-surface-v1.md`).
2. **Mapping completeness** — every surface node in the interchange fixture
   has ≥1 technique and ≥1 defense mapping.
3. **TESTED_BY ingestion** — a findings-v1 ledger (scan-ran evidence)
   ingests and renders the `[TESTED_BY ingested]` marker on the affected
   surface.
4. **Heatmap stability** — proptest with 256 cases: order independence,
   recompute stability, monotone coverage, aggregate-is-mean, contract-range.
5. **Honesty** — the report prints `D3FEND coverage: X% computed (N/N …)` —
   a computed figure, not a claimed figure.

## Catalog state (honest)

The matchgorithm analytics run on the sample corpus (6 techniques / 6
tactics / 2 mitigations / 2 patterns / 2 weaknesses / 6 defenses). The full
Enterprise ATT&CK corpus (~600 techniques, ~40 tactics) is ingestable via
the shipped loaders (`mitred-ingest` with the full STIX bundles) but has not
been wired to a live-data source yet — the loaders accept any STIX bundle
that meets the typed shape.

## Live graduation status

The directus-rs schema emitter (`crates/schema/src/interchange.rs`) produces
`mitred.interchange.v1` from a live SchemaOverview and the output
byte-matches the committed interchange golden (21 nodes / 19 edges —
proven three ways: golden test, proptest, flag-gated live round-trip).

The mitred-watch CI pipeline (`security.yml` → `mitred-watch.yml`) ingests
real CI findings (mitred.findings/v1) and renders the attack-surface report
per commit — the first live run consumed the real security-first-green
findings artifact (1 observation, 1 TESTED_BY edge, 0 EXPLOITS anchors,
1 unknown cross-ref recorded loudly).
