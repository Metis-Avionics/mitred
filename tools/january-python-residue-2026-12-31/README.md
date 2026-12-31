# January lane 2 — P0 Python residue ported to Rust

Date: 2026-12-31. Programme: no-Python (record:
`rust-port-no-python-2026-12-30/`). This lane ports the P0 residue the
December programme left behind: the six live security-pipeline Python
scripts. **All six are ported, differentially proven against the Python
originals on the recorded corpora, and marked superseded. No Python
original was deleted.**

## Verdict per script

| Script | Port | Differential |
|---|---|---|
| `validate_findings.py` | `security-pipeline-rs validate-findings` | Byte-identical (14 fixture files + multi-file + error paths) |
| `normalize_findings.py` | `security-pipeline-rs normalize-findings` | Byte-identical modulo `generated_at` (raw fixtures, dogfood fixtures, `--fail-on` exit-2 paths, error paths) |
| `aggregate_findings.py` | `security-pipeline-rs aggregate-findings` | Byte-identical modulo `generated_at` (full merge, empty dir, step-summary, refusal paths) |
| `baseline_diff.py` | `security-pipeline-rs baseline-diff` | Byte-identical (incl. exit 2 on new ≥high findings) |
| `sqlmap_targets.py` | `security-pipeline-rs sqlmap-targets` | Byte-identical (stdout/stderr/exit + both output files) |
| `validate_polars.py` (canonical + lane-1 adaptation) | `validate-polars-rs --profile canonical\|lane1` | Verdict JSON equal to the **recorded** Python evidence modulo the `polars_version` field; parquet proven equal by read-back. Fresh Python run impossible in this sandbox (no Python polars installed) — named, not hidden |

Full case list and totals: `differential/RESULTS.md` and
`differential/summary.txt` (harness: `differential/run_differential.sh`).
Two cases diverge in one named way only: where the Python original dies
with an **uncaught exception**, the port prints a one-line error with
the same exception message and the **same exit code** instead of a
traceback (stdout byte-identical in both cases).

## Layout

- `originals/` — the six Python originals as copied from the canonical
  snapshots (sha256 in `supercession/SUPERSESSION.md`), plus the lane-1
  `validate_polars.py` adaptation as `validate_polars_lane1.py`.
- `rust/` — Cargo workspace (edition 2024):
  - `pyjson` — a small CPython-faithful JSON value/parser/printer
    (insertion-ordered objects, CPython error messages, `repr()` /
    `dumps()` byte formats). Shared by both binaries.
  - `security-pipeline-rs` — one binary, five subcommands
    (`validate-findings`, `normalize-findings`, `aggregate-findings`,
    `baseline-diff`, `sqlmap-targets`); it also dispatches on argv[0],
    so symlinks named `validate_findings` etc. behave as drop-in
    replacements. `--help` output is byte-identical to the originals'.
  - `validate-polars-rs` — the medallion validator on the Rust polars
    crate (`=0.55.2`, pinned); `--root` selects the pack tree,
    `--profile` selects the canonical or lane-1 check set.
- `fixtures/` — endpoint manifests for the sqlmap_targets differential.
- `differential/` — harness, per-case outputs, RESULTS.md.
- `supercession/SUPERSESSION.md` — the supersession register.

## Tests (scopes labelled)

- `cargo test -p pyjson` — 5/5 passed (crate scope).
- `cargo test -p security-pipeline-rs` — 12/12 passed (crate scope).
- `cargo test --release -p validate-polars-rs` — 2/2 integration tests
  passed (crate scope; parquet read-back on both recorded datasets).
- Differential harness — **62 PASS, 0 FAIL, 2 DIVERGED** (the two
  named traceback-class cases); `differential/summary.txt`.

## Named divergences (complete list)

1. **`polars_version` field.** The Python original reports the Python
   polars version (`"2.2.0"` in the recorded evidence). The port
   reports the Rust polars crate version (its package version is
   pinned to the polars version, `0.55.2`). The field now truthfully
   names the engine that produced the verdict. Masked in the
   differential; everything else in the verdict JSON is byte-equal.
2. **`validate-polars-rs` CLI.** The originals take no arguments and
   resolve paths from their own file location; the port takes
   `--root` (default `.`) and `--profile canonical|lane1`. One binary
   covers both Python variants (the lane-1 adaptation adds the B1/B2 +
   gold-lineage checks and a wider gold parquet schema).
3. **Uncaught-exception stderr.** Traceback text is not reproduced;
   exit codes and stdout are identical (2 differential cases).
4. **Parquet bytes.** Row/schema equality is proven by read-back;
   container byte-identity across polars writer versions is not
   claimed.

## Quirks of the originals, preserved deliberately

- `aggregate_findings.py` accepts `--schema` but never reads it (its
  docstring claims revalidation; the code checks the `schema` field
  and the tool allowlist only). The port follows the code.
- `sqlmap_targets.py` emits GET targets for **every** GET endpoint
  (docstring says "with a query"), a fixed default POST body, and a
  trailing newline in both files even when empty.
- `baseline_diff.py` fingerprints on the first whitespace token of
  `request_excerpt` only; unknown severities rank −1.
- `validate_findings.py` runs object checks only where the schema node
  declares `type: object` (likewise arrays/strings); violation order
  and Python `repr()` formatting are reproduced exactly.
- `normalize_findings.py`: broken nuclei lines are skipped loudly and
  counted in `scan_meta.skipped_broken_lines`; `--fail-on` exits 2
  **after** writing the output file.

## Wiring changes needed (NOT done by this lane — browser route)

The ports are drop-in CLI replacements. Swapping the workflows is a
workflow edit and therefore goes through the browser route, per the
lane brief. Required changes:

**mitred `.github/workflows/security.yml`** (12 `python3` invocations):
lines 85/93 (validate), 110/116/124 (normalize), 133 (aggregate), 141
(validate), 149 (baseline_diff), 193/199/205/211 (dogfood
normalize/validate) → the corresponding `security-pipeline-rs`
subcommands (or argv0 symlinks). The `setup-python` steps (lines
47–50, 161–164) become unnecessary for these steps once swapped.

**mitred `.github/workflows/dogfood.yml`** (7 invocations): lines
60/68/76 (normalize), 84 (aggregate), 92/110 (validate), 100
(baseline_diff) → same replacements.

**directus-rs `.github/workflows/security.yml`**: normalize (209, 307,
441), validate (217, 315, 450, 582, 637, 643), baseline_diff (330),
sqlmap_targets (539), aggregate (640) → same replacements.

**validate_polars.py** is not referenced by any workflow found (grep
over both snapshots); it is run manually from the medallion packs —
callers there should switch to `validate-polars-rs --root <pack>
--profile <canonical|lane1>`.

Note: the canonical mitred checkout (`~/workspace/metis/mitred`) has
no `.github/` and no `scripts/security/` — the live copies are the
finish-pack snapshots and the GitHub repos, so the swap lands with the
repos' next pushes.

## Build / push status

- Built with cargo/rustc 1.101.0, `RUSTC_WRAPPER=""` (the box was
  shared with several other lanes' gates; the polars tree took several
  attempts across two service restarts — cargo's cache made each
  restart resumable). One offline-resolution note: the polars
  `parquet` feature needs the `snap` crate, which was not in the local
  registry cache; it was fetched from crates.io (network available),
  after which the build is fully cached.
- **Pushed** per the standing rule: snapshot commit
  `90b071bfed0e98bb4ce32cf22894cfcb524725bcb2bf2fc04010bb0ad1e5e913`
  on `Metis-Avionics/mitred` branch `snapshot/finishing-2026-12-25`
  (PR #5's snapshot branch), 464 UTF-8 files under
  `tools/january-python-residue-2026-12-31/`, verified by reading the
  directory back at that ref. Staging tree:
  `finish/january-python-residue-push-stage/`; sync record saved
  alongside it. Excluded from the snapshot (connector is UTF-8-only):
  the 4 binary `.parquet` copies inside the differential's copied
  datasets — the recorded originals live in their own medallion packs,
  and the read-back test that proves them is included. Build `target/`
  directories are likewise not pushed.
