# Differential results — corpus v8.1 validator/normaliser, Python → Rust port

Date: 2026-12-30. Crate: `../../rust/corpus-tools-rs/` (Rust edition 2024,
`cargo build --offline`, deps serde_json + sha2 from the local registry cache).
Python originals: lane3-corpus `src/build_v81.py`, `src/validate_corpus.py`
(unmodified; the Python build was run from a scratch copy under `python/build-src/`
because the script resolves its output path relative to itself — the recorded
`corpus-v8.1.jsonl` was never written; its sha256 before and after the run is
`856ee131…bed296`, and the v8 source remains `ae79d2cb…030512`).

Harness: `run_differential.sh` in this directory (rerunnable; writes
`summary.txt`, outputs under `python/` and `rust/`). **Verdict: ALL CHECKS PASS.**

## Build (v8 → v8.1), 325 rows

| Check | Result |
|---|---|
| sha256 recorded v8.1 | `856ee131dbf7afb9fb8b29b3204af819eced6b715ffa309b1f0ff8fe90bed296` |
| sha256 fresh Python build | `856ee131dbf7afb9fb8b29b3204af819eced6b715ffa309b1f0ff8fe90bed296` |
| sha256 Rust build | `856ee131dbf7afb9fb8b29b3204af819eced6b715ffa309b1f0ff8fe90bed296` |
| Byte identity | Rust output **byte-identical** (`cmp`) to both the recorded `corpus-v8.1.jsonl` and a fresh Python build — no divergences, no fallback needed |
| Build stats (field-identical, Python vs Rust) | rows 325, provenance_normalised **35**, eligible_backfilled **257**, training_dict_created **3**, eligible_true_preserved **8**, eligible_false_preserved **60**, v8_sha256 `ae79d2cb…030512`, v81_sha256 `856ee131…bed296` |
| Eligibility census of Rust-built v8.1 | 325 rows: **317 False / 8 True**; provenance is a dict on 325/325 rows |

Serialisation reproduced byte-for-byte: `json.dumps(sort_keys=True)` with
default separators (`, ` / `: `), `ensure_ascii=True` escaping (73 non-ASCII
strings in the corpus), and Python float repr (226 floats, 46 distinct values,
all one-decimal in [2.1, 9.8]; the repr implementation also covers the
scientific-notation ranges and is unit-tested beyond the corpus values).

## Validator (R1..R9)

Both reports were run with the exact corpus path strings recorded in the
original reports, so **no field had to be excluded** — the Rust reports are
**byte-identical** (`cmp`) to the recorded reports and to fresh Python reports.

v8 report (`validation_report_v8.json`), 325 rows, 33 passing / 292 failing:

| Rule | R1 | R2 | R3 | R4 | R5 | R6 | R7 | R8 | R9 |
|---|---|---|---|---|---|---|---|---|---|
| Failures | 0 | 0 | 0 | 35 | 35 | 35 | 3 | 257 | 0 |

v8.1 report (`validation_report_v81.json`), 325 rows, **325 passing / 0 failing**,
all nine rules at 0 failures. Example-id lists and the recorded reports'
`rules` key ordering (failing rules sorted first, then zero-failure rules in
`all_rules` order — the Python `setdefault` artefact) are reproduced exactly,
which is what makes byte identity possible. The Rust validator on the
Rust-built v8.1 also reports 325/325.

## Tests

`cargo test --offline`: **10/10 passed, crate scope** (`corpus-tools-rs`,
`tests/corpus_semantics.rs`), named tests covering: string-provenance rows
fail R4/R5/R6 (and only those); build normalises string provenance and the
row then passes all rules; eligible backfill when absent (incl. `setdefault`
reason preservation); eligible True/False preserved untouched with no
backfill marker; training-null creates the dict and counts both
`training_dict_created` and `eligible_backfilled`; suppression rule requires
exactly `false` (`true`, `0`, and missing policy all fail — Python `is False`
identity); duplicate ids fail R2 once per extra occurrence; sorted-keys /
ensure-ASCII / default-separator serialisation; Python float repr table.
