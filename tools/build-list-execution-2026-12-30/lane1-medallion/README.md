# Lane 1 — Medallion build-list execution (B1/B2/B3/B8) — 2026-12-30

LOCAL ONLY — nothing pushed, nothing merged. Coordinator handles pushes.
All numbers carry their scope; test/gate counts are never presented
beyond the scope named beside them.

## Per-item status

| Item | Status | One-line proof |
|---|---|---|
| B1 gold binds substance | **DONE** | Lane re-run: 6 full gold (`mode=full`, substance=true), 3 distinct CI gold (`mode=ci_evidence`); seven unsettled |
| B2 cycle_id | **DONE** | Boundary column 12 → **0**; held-out attacks unchanged 100/100 cases, 96/96 records (test split, regenerated corpus scope) |
| B3 persist cycle key | **DONE** | New dataset receipts verify **81/81** with persisted key; archived set stays UNVERIFIABLE |
| B8 artefact exclusion | **DONE** | theDAF 406 files / 112,528,192 B → 361 files / 91,871,880 B; diff explained below |
| Leo ruling: gold ⊆ silver | **DONE** | Violations 0, refused orphans 0, 3 named tests pass (below) |

## Leo ruling — bronze → silver → gold, full stop

**Was there a bypass? No.** In the pre-ruling code, gold was already
produced only from silver: `run_cycles.main()` calls
`to_silver(cyc.bronze, ...)` and passes its silver output to
`to_gold(silver, outcomes)` (canonical
`mitred-cycles-medallion-polars-2026-12-29/src/run_cycles.py`; the same
structure is in `originals/run_cycles.py` in this lane). No code path
built gold from bronze or from the CI-evidence intake, so there is no
bypass defect to record in `win_loss.jsonl`.

**Gap found and fixed:** silver records were not distinctly typed, so
ruling point (1) was not mechanically satisfiable. Now `to_silver`
stamps every silver record with `mode` — `"ci_evidence"` for
theMQL/seven/Metis-Avionics, `"full"` for the other six — and `to_gold`
reads the mode **from the silver parent**, never from bronze.

**Mechanical invariant (ruling 2/3):** every gold record carries
`silver_parent_hash`; `to_gold` returns `(gold, refused)` — a candidate
with no silver parent is refused into `dataset/gold_refused.jsonl`,
counted in `evidence/run.json` (`gold_refused_no_silver_parent`), never
silently dropped or promoted. `gold_subset_violations()` is the
standalone checker; Polars validation re-checks it independently.
This run: **violations 0, refused 0** (dataset scope).

Named tests (all in `tests/test_lane1.py`, 15/15 passed, lane-package scope):
- `test_gold_subset_of_silver_by_hash` — ruling (2)
- `test_ci_evidence_passes_through_typed_silver` — ruling (1)
- `test_gold_without_silver_parent_refused_and_counted` — ruling (3)

## B1 — gold binds substance

`cycle_substance()` (in `src/run_cycles.py`): a cycle has substance iff
enumerate counted files OR scan scanned files OR commits OR pattern
leads are non-zero. Full-mode + no substance → gold still emitted but
`gold_type="empty_cycle"`, `report_ready=false`, and the ledger entry is
`settled=false` (settlement now requires substance AND the
inventory-hash match). CI-evidence cycles → distinct gold:
`mode="ci_evidence"`, `gold_type="ci_evidence"`.

Re-run confirmation (lane dataset scope, 9 repos):
- (a) theMQL, seven, Metis-Avionics carry **ci_evidence gold**, not full
  gold. seven: `report_ready=false`, ledger `cycle_inconclusive`,
  `settled=false` — unchanged from 2026-12-29, now type-distinct too.
- (b) The 6 full repos (mitred, theDAF, theSix, economic-prv,
  directus-rs, theLiGI) all have substance → `gold_type=full`,
  `report_ready=true`. No real full repo in this run was payload-empty;
  the empty-full path is proven at synthetic unit scope
  (`test_payload_empty_full_cycle_gets_no_ready_gold`).

## B2 — cycle_id

`cycle_id = uuid5("mitred-cycle|<repo>|<run_started>|<git tip>")`
(CI repos: tip = `no-local-clone`), stamped on bronze, silver, gold and
receipts — 81/81, 81/81, 9/9, 81/81 in the lane dataset; 9 distinct ids.
Gate changes (`src/medallion_quarantine.py`): Q5 duplicate key scoped
per cycle_id; Q4 receipt binding also matches cycle_id when both sides
carry one. Legacy records without cycle_id fall back to pre-B2
behaviour (archived-dataset replay still reproduces silver 81 /
quarantine 0, hashes equal — `evidence/archived_regression.json`).

Evaluation (regenerated corpus `evidence/eval_corpus.jsonl`, 212 cases,
generator adapted in `src/gen_eval.py`: each `cycle()` mints a fresh
cycle_id; the former boundary class is registered as benign):
- Test split: **attacks 100/100 cases, 96/96 target records** — identical
  to the pre-B2 v2 baseline (no detection regression); **benign 32/32
  clean** (28 original + 4 former boundary), 0 false-quarantined;
  **boundary cases 0, boundary-quarantined 0** (was 12 records/validator).
- Train split: attacks 52/52, benign 28/28.
- (d) Real lane dataset through the patched gate: **quarantine 0**
  (81 bronze → 81 silver), signature leg `verified`.

## B3 — persist cycle signing keys

`main()` writes `dataset/cycle_key.json` beside the dataset: key hex,
`run_started`, and the label **"PROTOTYPE HMAC — NOT production"**
(HMAC-SHA256 prototype signer; production ML-DSA-65 signer custody is
Leo's gate — no production key was created or implied).
Proof (`src/verify_receipts.py` → `evidence/receipt_verification.json`):
**81/81 receipts verified** end-to-end with the persisted key (body hash
+ HMAC signature + unique bronze binding incl. cycle_id).
The archived 2026-12-29 dataset has no key file and stays labelled
**UNVERIFIABLE** — checked by `test_archived_dataset_stays_unverifiable`;
nothing about it is retro-claimed.

## B8 — enumerate artefact exclusion

`inventory_hash` semantics (also in the enumerate payload's
`inventory_semantics` field): sha256 over the sorted list of **included**
relative paths. Included = every file not under an artefact directory.
Artefact = `ARTEFACT_DIRS` at any depth (`target/`, `node_modules/`,
`.venv/`, `dist/`, `build/`, `__pycache__`, `.mypy_cache`,
`.pytest_cache`, `.ruff_cache`, `.tox`, `target-live/`, `target-verify/`)
or any `*.oxigraph` store dir. `.git` is skipped but not counted as
artefact. Included files ≥ 1 MB are tagged as the **vendored_data** byte
class (listed with sizes; still inside the inventory).

theDAF diff, line-by-line (`evidence/thedaf_enumerate_diff.json`,
single-repo re-enumeration scope; before-numbers reproduce the insights
pack's 406 files / 112.5 MB exactly):

| Line | Files | Bytes | Explanation |
|---|---|---|---|
| Before (original logic) | 406 | 112,528,192 | hash `08a3e0b6…` |
| Excluded: `.mypy_cache/` | −18 | −8,892,640 | mypy cache DBs — generated cache |
| Excluded: `tools/mitred-threat-graph/graph/threat-graph.oxigraph/` | −17 | −11,735,977 | generated Oxigraph store (`.sst`/`.log`) |
| Excluded: `.pytest_cache/` | −5 | −24,861 | test-run cache |
| Excluded: `.ruff_cache/` | −5 | −2,834 | linter cache |
| **After (patched logic)** | **361** | **91,871,880** | hash `b3a6cb90…` |
| Artefact class total | 89 | 21,353,623 | the 45 above + 44 files in dirs the old logic already skipped (e.g. `target/`) |
| Vendored-data class (still in inventory, tagged) | 5 | 86,617,249 | `enterprise-attack.json` 55,277,605; `cwec_v5.0.xml` 19,105,731; `d3fend.owl` 6,728,377; `stix-capec.json` 4,480,297; `graph/normalized/d3fend.json` 1,025,239 |

So the 112 MB anomaly decomposes honestly: ~20.7 MB was generated
artefact (now excluded), ~86.6 MB is vendored threat-intel data (real
repo content — kept in the inventory, but no longer masquerading as
source bytes), leaving ~5.3 MB of ordinary files.

## Re-run & validation (all lane-dataset scope)

- Full 9-repo cycles re-run with the patched runner, same split as
  2026-12-29 (6 full local + 3 CI-evidence): bronze 81, silver 81,
  quarantine 0, gold 9, receipts 81, bronze chain OK.
- Polars validation (`src/validate_polars.py`, Polars 2.2.0):
  **all_pass = true**, including the new checks `gold_subset_of_silver`,
  `cycle_id_on_*`, `silver_typed_*`, `gold_mode_matches_silver_parent`,
  `gold_full_report_ready_has_substance` (`evidence/polars_validation.json`).
- Tests: **15/15 passed, lane-package scope** (`tests/test_lane1.py`).

## Files

- `src/` — patched `run_cycles.py`, `medallion_quarantine.py`, adapted
  `validate_polars.py`, `gen_eval.py`, plus `evaluate_lane.py`,
  `verify_receipts.py`, `enumerate_diff.py`
- `originals/` + `diffs/` + `PATCH_LOG.md` — pre-patch canonical copies,
  unified diffs, and the in-place patch log (canonical
  `run_cycles.py`/`medallion_quarantine.py` in
  `mitred-cycles-medallion-polars-2026-12-29/src/` were patched in place
  but NOT re-run there — the canonical dataset remains the 2026-12-29 run)
- `dataset/` — the new run's dataset (incl. `cycle_key.json`,
  `gold_refused.jsonl`)
- `evidence/` — `run.json`, `eval_results_lane.json`, `eval_corpus.jsonl`,
  `receipt_verification.json`, `thedaf_enumerate_diff.json`,
  `polars_validation.json`, `archived_regression.json`
- `results.json`, `win_loss.jsonl` (every entry `suppression_allowed=false`)
