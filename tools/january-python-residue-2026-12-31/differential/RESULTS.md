# Differential results — Python originals vs Rust ports

Harness: `run_differential.sh` (this directory). Every case runs both
implementations with identical argv; stdout, stderr, exit code and every
produced file are compared byte-for-byte after masking only (a) the
`generated_at` timestamps the tools embed in their output (these differ
between any two runs, Python-vs-Python included) and (b) the
side-specific output directory that both tools print in their status
lines (each side is given its own directory, by construction).

Corpora: the recorded fixtures of the mitred snapshot
(`finish/mitred/.scanning/fixtures`, `finish/mitred/fixtures/scanning`,
`finish/mitred/.zap/baseline-full.json`, dogfood fixtures), the pack's
own endpoint manifests, and — for validate_polars — the two recorded
medallion datasets with their recorded evidence files.

## Totals (final run, 2026-12-31)

**62 PASS, 0 FAIL, 2 DIVERGED** (harness exit 0; full list in
`summary.txt`). The end-to-end selftest contract (normalize → validate
→ aggregate → baseline_diff over the recorded fixtures) is covered by
the case groups below.
- Diverged (named, accepted): 2 cases, both the uncaught-exception
  stderr class — exit codes and stdout byte-identical; stderr is the
  Python traceback vs the port's one-line error carrying the same
  exception message:
  - `normalize-malformed-zap` — Python: traceback ending in the
    JSONDecodeError; port: `normalize_findings: Expecting property name
    enclosed in double quotes: line 1 column 2 (char 1)`, exit 1 both.
  - `baseline-missing` — Python: traceback (FileNotFoundError); port:
    `baseline_diff: [Errno 2] No such file or directory: '<path>'`,
    exit 1 both.

## Case groups

- **validate** (14 fixture files + multi-file + malformed + missing
  schema + missing file + foreign schema): byte-identical, including
  the invalid fixture's 13-violation report (order and `repr()`
  formatting preserved).
- **normalize** (nuclei/zap/sqlmap raws, selftest + dogfood fixtures,
  `--fail-on` variants incl. exit 2, missing input, bad scan-meta):
  output JSON byte-identical after `generated_at` masking; stdout
  byte-identical after path masking.
- **aggregate** (full four-tool merge, empty dir, step-summary append,
  unknown-tool refusal): byte-identical, including the summary table's
  Python-dict-repr histograms and the `$GITHUB_STEP_SUMMARY` append
  (text + trailing newline).
- **baseline_diff** (new-high exit 2, critical threshold exit 0,
  self-diff, real `.zap` baseline, default threshold): byte-identical.
- **sqlmap_targets** (manifest with GET/POST/PUT mix, trailing-slash
  base, empty manifest): stdout/stderr/exit and both output files
  byte-identical.
- **--help** for all five scripts: byte-identical at terminal width 80.
- **validate_polars**: Python polars is not installed in this sandbox
  (`ModuleNotFoundError` in every local interpreter), so no fresh
  Python run exists. The Rust port is compared against the **recorded**
  evidence produced by the Python originals (polars 2.2.0) in both
  medallion packs: `evidence/polars_validation.json` equal after
  masking only the `polars_version` field (see divergence 1 in the
  pack README), stdout verdict equal on `all_pass` + `counts`, and the
  written parquet files proven equal to the recorded parquet files by
  read-back (schema + rows) in the crate's integration tests. Parquet
  container bytes are NOT claimed identical.

## Unit tests (scopes labelled)

- `pyjson` crate: 5/5 (crate scope).
- `security-pipeline-rs` crate: 12/12 (crate scope).
- `validate-polars-rs` crate: 2/2 integration tests in
  `tests/parquet_readback.rs` (crate scope; one per recorded dataset,
  each asserting exit 0 plus silver/gold parquet read-back equality).
