# Patch log — canonical files edited in place

Coordinator handles pushes; these are local in-place edits only, nothing
pushed or merged. Full unified diffs in `diffs/`.

## 1. `~/workspace/metis/finish/mitred-cycles-medallion-polars-2026-12-29/src/run_cycles.py`
Patched copy also at `src/run_cycles.py` in this lane; original preserved
at `originals/run_cycles.py`; diff: `diffs/run_cycles.py.diff`.

- Header docstring: B1/B2/B3/B8 + ruling summary added.
- Imports: `uuid`, `datetime/timezone` added.
- B8: `SKIP_DIRS` replaced by `ARTEFACT_DIRS` (= old set + `dist`, `build`,
  `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.tox`); `SKIP_DIRS` kept
  as alias; `is_artefact_dir()` also treats `*.oxigraph` store dirs as
  artefact; `VENDORED_DATA_MIN_BYTES = 1_000_000`.
- B8: `enumerate_repo` rewritten — artefact dirs excluded at any depth and
  accounted separately (`artefact_file_count/bytes/paths_sample`, `.git`
  skipped but not counted as artefact); included files ≥1 MB tagged as
  `vendored_data_files/_bytes`; payload gains `inventory_semantics`.
  `scan_repo` uses the same artefact predicate.
- B2: `make_cycle_id(repo, run_started, tip)` = uuid5; `Cycle` takes
  `run_started`, tracks current `cycle_id`; `emit` stamps `cycle_id` on
  bronze records; `receipt` includes `cycle_id` in the signed body.
  `run_repo_cycle` computes the tip and sets the cycle_id before staging.
- Ruling (1): `to_silver(..., modes=...)` stamps every silver record with
  typed `mode` (`full` / `ci_evidence`).
- B1 + ruling (2)/(3): `to_gold` rewritten — returns `(gold, refused)`;
  gold built only from silver report records, mode read from the silver
  parent, every gold carries `silver_parent_hash`; orphans refused and
  returned counted; full+empty → `gold_type=empty_cycle`,
  `report_ready=false`; CI → `mode="ci_evidence"`,
  `gold_type="ci_evidence"`. New helpers `cycle_substance()` and
  `gold_subset_violations()`.
- `main()`: passes mode map to `to_silver`; writes `gold_refused.jsonl`;
  summary gains `gold_refused_no_silver_parent`,
  `gold_subset_of_silver_violations`, `run_started`, `cycle_ids`.
- B3: `main()` writes `dataset/cycle_key.json` (key hex + PROTOTYPE HMAC
  label + archived-dataset UNVERIFIABLE note).
- B1 ledger: full-mode settlement now requires substance as well as the
  inventory-hash match; ledger entries gain `cycle_id` and `substance`.

## 2. `~/workspace/metis/finish/mitred-cycles-medallion-polars-2026-12-29/src/medallion_quarantine.py`
Patched copy at `src/medallion_quarantine.py`; original at
`originals/medallion_quarantine.py`; diff:
`diffs/medallion_quarantine.py.diff`.

- B2: Q5 duplicate key is now `(cycle_id, repo, stage, content_hash)`
  (cycle_id `None` for legacy records → pre-B2 behaviour).
- B2: Q4 binding additionally matches `cycle_id` when both sides carry
  one; receipt body reconstruction includes `cycle_id` when present.
- Silver output records carry `cycle_id` through.

## Not edited
- The reinvestigation pack (`medallion-quarantine-reinvestigation-2026-12-30/`)
  is untouched; its `src/quarantine.py` is byte-identical to the pre-patch
  gate. The lane's adapted corpus generator lives at `src/gen_eval.py`
  (original at `originals/gen_eval.py`).
- The archived 2026-12-29 dataset is untouched (read-only replay only).
- Canonical `run_cycles.py` was patched but NOT re-run in place — the
  canonical dataset on disk is still the 2026-12-29 run. The re-run
  happened only in this lane (`dataset/` here).
