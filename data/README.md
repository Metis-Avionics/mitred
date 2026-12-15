# data/ — MITRE datasets (fetched, never committed)

`mitred ingest` downloads the pinned MITRE datasets here
(ATT&CK 20.1, CAPEC, CWE 5.0, D3FEND 1.6.0 — see `mitred.toml`
`[datasets]` and docs/sources.md) and normalizes them into
`graph/normalized/`.

- Datasets are **never vendored and never committed** (see
  `.gitignore`). Only this README lives in git.
- PoC datasets already downloaded live in
  `~/workspace/metis/threat-graph/data/`; they are fetched fresh by
  mitred runs, not copied in.

## `data/samples/` — committed authored fixtures (exception)

The pinned full datasets stay uncommitted. `data/samples/` is the
exception in `.gitignore`: small, *authored* fixtures the loaders
embed at **compile time** (`include_str!` — they are build inputs,
not fetched data). Each fixture carries a provenance header naming
the MITRED-ONTOLOGY wave as its author; see docs/MATCHGOITHM.md
"data provenance" and docs/survey/reference-survey.md. `mitred
ingest` still fetches the real, pinned bundles into this directory —
those remain never-vendored, never-committed.
