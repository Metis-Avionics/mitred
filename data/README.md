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
