# data/ — MITRE datasets (fetched, normalized; the three pinned full-corpus bundles committed at graduation)

`mitred ingest` downloads the pinned MITRE datasets here
(ATT&CK 20.1, CAPEC, CWE 5.0, D3FEND 1.6.0 — see `mitred.toml`
`[datasets]` and docs/sources.md) and normalizes them into
`graph/normalized/`.

- Datasets are fetched and normalized into `graph/normalized/`. Only
  this README lives in git **with one graduation exception**: since the
  production-run wave (2026-12-16) the three pinned full-corpus
  bundles ARE committed — `data/enterprise-attack.json` (ATT&CK
  Enterprise 20.1 STIX), `data/d3fend-counters.json` (the
  `tools/build_d3fend_counters.py` merge of the D3FEND published
  counter mappings) and `data/d3fend.json` (D3FEND 1.6.0 JSON-LD core
  graph). Rationale of record: the graduated full-corpus run must be
  reproducible from the committed inputs, and the largest bundle is
  49,257,997 bytes — under GitHub's 100 MB hard cap. Sizes and SHA-256s
  are recorded in the data-tracking commit and in
  `reports/graduated/README.md`. A refreshed fetch remains a conscious
  pin update: the pins and the opt-in proofs
  (`cargo test -p mitred-ingest --test full_bundle_data -- --ignored`)
  move together. `data/d3fend-full-mappings.json` stays untracked.
- PoC datasets already downloaded live in
  `~/workspace/metis/threat-graph/data/`; they are fetched fresh by
  mitred runs, not copied in.

## `data/samples/` — committed authored fixtures (exception)

Since the graduation data commit (2026-12-16) the three pinned
full-corpus bundles above are committed too; `data/samples/` is the
earlier exception in `.gitignore`: small, *authored* fixtures the
loaders embed at **compile time** (`include_str!` — they are build
inputs, not fetched data). Each fixture carries a provenance header
naming the MITRED-ONTOLOGY wave as its author; see
docs/MATCHGOITHM.md "data provenance" and
docs/survey/reference-survey.md. `mitred ingest` still fetches the
real, pinned bundles into this directory — a refreshed bundle is a
conscious pin update recorded alongside the SHA-256s.
