# Supersession register — January Python residue (P0)

Date: 2026-12-31. Lane: January lane 2 (P0 Python residue port).
Rule: a Python original is **superseded** by its Rust port once the
differential in `../differential/RESULTS.md` passes for it. Originals
are **not deleted** — they remain the reference implementation and the
differential oracle. Workflow files still invoke the Python originals
until the wiring swap lands (browser route; list in the pack README).

| # | Python original (canonical copy in `../originals/`) | Live locations (snapshots) | Rust port | Status |
|---|---|---|---|---|
| 1 | `validate_findings.py` (sha256 ab1ac3dc…) | mitred `scripts/security/`; directus-rs `scripts/security/` | `security-pipeline-rs` subcommand `validate-findings` (also argv0 dispatch) | SUPERSEDED — differential byte-identical |
| 2 | `normalize_findings.py` (sha256 60d7ffb1…) | mitred + directus-rs `scripts/security/` | `normalize-findings` | SUPERSEDED — differential byte-identical (modulo `generated_at`) |
| 3 | `aggregate_findings.py` (sha256 685e4335…) | mitred + directus-rs `scripts/security/` | `aggregate-findings` | SUPERSEDED — differential byte-identical (modulo `generated_at`) |
| 4 | `baseline_diff.py` (sha256 468e2765…) | mitred + directus-rs `scripts/security/` | `baseline-diff` | SUPERSEDED — differential byte-identical |
| 5 | `sqlmap_targets.py` (sha256 5cdf0dc6…, single variant across all copies) | directus-rs `scripts/security/` only | `sqlmap-targets` | SUPERSEDED — differential byte-identical |
| 6 | `validate_polars.py` (sha256 beb051ff…, canonical) + `validate_polars_lane1.py` (lane-1 adaptation, sha256 6eaae154…) | medallion packs (`mitred-cycles-medallion-polars-2026-12-29/src/`, `build-list-execution-2026-12-30/lane1-medallion/src/`) | `validate-polars-rs` (`--profile canonical` / `--profile lane1`) | SUPERSEDED — differential vs recorded evidence + parquet read-back (see RESULTS.md; `polars_version` field divergence named) |

Remaining Python in the security pipeline after this lane: none in
scope. The mitred repo's other Python residue (security-pipeline
scripts outside this P0 list, e.g. `crossfyre_live_gate.py`,
`dogfood` helpers, corpus tooling) was covered by the 2026-12-30 pack
or remains P1/P2 per `rust-port-no-python-2026-12-30/INVENTORY.md`.
