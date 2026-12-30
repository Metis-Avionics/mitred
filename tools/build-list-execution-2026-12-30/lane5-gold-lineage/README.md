# Lane 5 — Independent Gold-Lineage Audit (2026-12-30)

Cross-check on Lane 1, done independently: producer code read from source,
dataset lineage verified mechanically, invariant harness written from the
ruling. Nothing pushed, nothing merged, no Lane 1 files changed.

**Ruling under audit:** bronze → silver → gold, full stop. Any gold produced
without passing through silver is a defect. A silver stage that passes empty
records through unchanged does not satisfy the ruling's intent
("silver in name only").

## Verdict in one paragraph

No literal bronze→gold bypass exists in the cycle pipeline that produced the
2026-12-29 dataset — mechanically, **9/9 gold records hash-match a same-repo
report-stage silver record, 0 orphaned** (scope: archived dataset only).
But the archived silver stage is a pass-through (**81/81 silver payloads
byte-identical to bronze**), the 3 CI-evidence gold records rest on
payload-empty shell silver, and gold lineage names a *bronze* hash, not a
silver parent. One true bypass exists elsewhere: the Caldera adapter mints
its `gold` field directly from the raw payload with no silver stage at all.
The theDAF Python prototype and the Rust `daf-medallion` crate are clean:
gold is constructed only from `SilverRecord`s, with lineage and a
fail-closed quality gate.

## 1. Producer inventory (every gold-producing site found)

Grep scope: `gold` / `to_gold` over `~/workspace/metis/finish/*/src`,
`*/prototype/src`, examples, `*.py`/`*.rs`, excluding `target/` and this
lane. 11 sites inventoried (full machine-readable list in `results.json`):

| Site | Input source | Verdict |
|---|---|---|
| `mitred-cycles-medallion-polars-2026-12-29/src/run_cycles.py:341` `to_gold` (Lane 1 rebuilt, 2026-12-30) | silver list only; iterates silver report records; `silver_parent_hash` named; mode read from typed silver parent stamped in `to_silver` (:311) | **THROUGH-SILVER** |
| `medallion-quarantine-reinvestigation-2026-12-30/src/run_cycles_original_2026-12-29.py:245` `to_gold` (archived original; produced the dataset below) | silver report records; `mode` taken from in-memory `outcomes[repo]`, not from silver | **THROUGH-SILVER mechanically — defects D1/D2/D3** |
| `medallion-quarantine-reinvestigation-2026-12-30/src/quarantine.py` `validate_stream` | bronze → silver only; no gold construction anywhere in the pack's validator | NOT-A-PRODUCER |
| `thedaf-medallion-2026-12-25/src/medallion.py:171` `to_gold` | `list[SilverRecord]` only; lineage `{**s.lineage, "silver_id": …}`; completeness < 0.6 → held, named | **THROUGH-SILVER** |
| `daf-medallion-rust-2026-12-25/wt/crates/daf-medallion/src/lib.rs:629` `to_gold` | `&[SilverRecord]` only; `lineage.silver_id = Some(…)`; quality gate holds below-bar; `publish_gold` (L830) is a cache projection of existing `GoldRecord`s, not a producer; its integration test (`tests/medallion.rs`) builds gold only via bronze→`to_silver`→`to_gold` | **THROUGH-SILVER** |
| `medallion-gold-wiring-2026-12-25/src/gold_wiring.py:136` (in `run_pipeline` :123) | delegates to `medallion.to_gold(silver, tenant)` | THROUGH-SILVER (delegates) |
| `mitred-medallion-benefit-2026-12-26/src/mitred_medallion.py` | consumes gold from `gold_wiring.run_pipeline`; annex/index only | NOT-A-PRODUCER (consumer) |
| `caldera-adapter-prototype-2026-12-29/src/caldera_adapter.py:399–415` `ingest_evidence` | raw `OperationReport` payload — the same payload stored as the record's `bronze` field: `gold=redact_facts(payload)` (:415). No silver stage/type exists in the module | **BYPASS — D4** |
| `thesix-rig-context-cache-2026-12-25/src/context_cache.py:212` `put`, gold at :226 | raw `put()` arguments; `_silver()` (:173) only collapses whitespace + retags, then `_gold_gate` promotes the in-memory item | **BYPASS-ADJACENT / silver-in-name-only — D5** (separate context-cache taxonomy, not a medallion dataset producer) |
| `medallion-oxigraph-live-2026-12-25` (ingests gold Turtle), `medallion-cycles-insights-2026-12-30` (reads gold.jsonl), hypercomplex/octonion gold-shaped encodings | pre-existing gold | NOT-A-PRODUCER (consumers) |
| `toolmark-proof` `golden.rs` | "golden" = golden-file tests | NOT-A-PRODUCER (name collision, cleared) |

## 2. Dataset lineage — archived 2026-12-29 dataset

Scope: `mitred-cycles-medallion-polars-2026-12-29/dataset/` as archived
(files dated 2026-12-29 21:27; `run.json`: bronze 81, silver 81, gold 9,
receipts 81). Lane 1's rebuilt producer has **not** regenerated this
dataset at audit time. Method: `analyze_dataset.py` (this lane), results in
`results.json`.

- **n gold = 9; with silver parent (same repo, report stage, hash match) = 9;
  orphaned = 0.** Silver ⊆ bronze likewise: 81/81.
- **But:** 0/9 gold records name a `silver_parent_hash` field. Lineage is
  `{"bronze_hash": …}` only, resolved by Lane 5's validator through the
  legacy rule (gold `content_hash` == `lineage.bronze_hash` == the silver
  report record's hash) — see D3.
- **Silver pass-through:** 81/81 silver payloads byte-identical to their
  bronze payloads. Original `to_silver`
  (`run_cycles_original_2026-12-29.py:226–242`) copies the payload unchanged;
  its only acts are secret-pattern quarantine and exact-duplicate
  quarantine (0 quarantined in this dataset). No canonicalisation — unlike
  `thedaf-medallion`'s `to_silver`, which normalises, validates and scores.
  → **D1, silver in name only (whole dataset).**
- **CI-evidence repos (theMQL, seven, Metis-Avionics):** gold minted by the
  original `to_gold` from the silver *report* record, whose payload is
  `{"report_ready": …, "mode": "ci_evidence_summary"}`. The silver behind
  it is substance-free: `enumerate = {lane_closed: "local_clone_absent"}`,
  `scan = {candidates: 0}`, `quantify = {candidates: 0}`,
  `verify.findings_validated = 0` for all three.
  - `theMQL`: CI intake had 30 runs recorded (assess/intel payloads) →
    gold `report_ready=true`. The runs are *counted*, never carried as
    evidence payloads.
  - `Metis-Avionics`: 5 runs → gold `report_ready=true`, same shell shape.
  - `seven`: **0 runs, `verify = "no_evidence"`, `report_ready=false` —
    gold still minted**, and the win/loss ledger correctly left it
    unsettled (`cycle_inconclusive`), while theMQL/Metis-Avionics settled
    as `cycle_completed` on CI counts alone.
  → **D2, gold from shell silver.** Under the ruling's intent this is the
  "silver in name only" defect class applied to gold promotion: the stage
  exists, the substance does not.
- **Hash not repo-unique (D3):** `content_hash = sha(payload)` excludes
  repo/stage, so identical constant payloads collide across repos — 8
  silver hashes are shared by 2–6 records, including the report hash
  `06e8b851…` shared by theMQL and Metis-Avionics. Their two gold records
  are identical except the `repo` field; the lineage hash alone cannot
  identify which silver record is the parent.

## 3. Invariant harness

`gold_lineage_validator.py` (stdlib only) enforces, on any
bronze/silver/gold JSONL triple: (a) every gold names a silver parent hash
that exists in silver; (b) gold ⊆ silver by record hash; (c) silver ⊆
bronze likewise; (d) violations are quarantined with reasons, never
silently accepted; (e) CI-evidence gold passes only when its silver parent
is distinctly typed at the silver-record level.

Tests (`test_gold_lineage_validator.py`, run evidence in
`test_run_evidence.txt`): **8/8 pass** — orphan gold refused,
bronze→gold direct record refused, tampered parent hash refused,
legitimate chain passes, CI-evidence chain passes only when its silver is
distinctly typed (untyped refused, `mode="ci_evidence"` silver passes),
silver-without-bronze-parent quarantined, no-parent-named refused,
legacy 2026-12-29 shape resolves but is labelled as legacy resolution.

**Run on the archived 2026-12-29 dataset** (`validator_on_archived_dataset.json`,
`quarantine_archived_2026-12-29.jsonl`, exit code 1):
bronze 81, silver 81, gold 9 → **gold accepted 6, gold quarantined 3,
silver quarantined 0**. All 9 parents resolved only via
`legacy_content_hash_eq_bronze_hash`. The 3 quarantined are exactly
theMQL, seven, Metis-Avionics:
`ci_evidence_gold_silver_parent_not_distinctly_typed`.

Note on Lane 1's rebuilt producer (read, not re-run — Lane 5 does not
execute Lane 1's pipeline): its `to_silver` stamps record-level
`mode="ci_evidence"` and its `to_gold` names `silver_parent_hash` and
types CI gold distinctly, which is the shape this harness accepts. Whether
its regenerated dataset passes is for the coordinator to verify by running
this harness against the new dataset files.

## 4. Defects (all in `win_loss.jsonl`, `suppression_allowed=false`)

- **D1 (high)** — Silver in name only, cycle pipeline: pass-through
  `to_silver`, 81/81 payloads unchanged. Evidence:
  `run_cycles_original_2026-12-29.py:226–242`; `results.json → silver_passthrough`.
- **D2 (high)** — CI-evidence gold from shell silver: 3/9 gold records;
  `seven` gold minted with zero evidence of any kind. Evidence: archived
  silver payloads per repo (`results.json → per_repo`); original
  `to_gold` :245–256 promotes every report record unconditionally.
- **D3 (medium)** — Gold lineage names bronze, not silver; payload-only
  hash is not repo-unique (theMQL ≡ Metis-Avionics gold hash). Evidence:
  archived `gold.jsonl` (0/9 with `silver_parent_hash`).
- **D4 (high)** — Caldera adapter bypass: `gold=redact_facts(payload)`
  constructed from raw intake alongside `bronze`, no silver stage.
  Evidence: `caldera_adapter.py:410–415`.
- **D5 (low)** — theSix rig context cache: gold tag applied after a
  whitespace-only "_silver" step on raw `put()` input. Evidence:
  `context_cache.py:173–176, 212–226`. Different taxonomy; same pattern.

## 5. Fix specs for the coordinator to route (Lane 5 changes no Lane 1 files)

1. **Cycles pipeline (Lane 1):** regenerate the dataset with the rebuilt
   producer, then gate the regenerated triple with this lane's harness —
   acceptance = validator exit 0 with 0 quarantined and parent resolution
   `silver_parent_hash` for 9/9 gold. Until then, the archived dataset's
   3 CI gold records stand quarantined per §3, and its silver should be
   described as pass-through silver in any pack that cites it.
2. **Silver substance (Lane 1):** give cycle `to_silver` a real transform
   (canonicalisation + validation + quality fields, as in
   `thedaf-medallion`), or explicitly rename the stage's claim. A filter
   is a gate, not a silver transform.
3. **Hash uniqueness (Lane 1):** bind repo+stage+cycle into the record
   hash (the rebuilt producer's `cycle_id` is a start; the content hash
   itself should not collide across repos).
4. **Caldera adapter (owning lane):** insert a named silver stage between
   bronze and the redacted gold field (canonicalise + validate, then
   redact), or rename the field so it is not claimed as medallion gold.
5. **Context cache (owning lane):** either document its bronze/silver/gold
   tags as a separate cache taxonomy (not medallion lineage) or route
   promotion through the medallion silver contract.

## Files in this lane

- `gold_lineage_validator.py` — invariant harness (CLI + `validate()`).
- `test_gold_lineage_validator.py` — 8 named tests; `test_run_evidence.txt`.
- `analyze_dataset.py` — mechanical lineage/substance check; `analysis_run_evidence.txt`.
- `results.json` — producer inventory + dataset lineage results (all counts scope-labelled).
- `validator_on_archived_dataset.json`, `quarantine_archived_2026-12-29.jsonl` — harness run on the archived dataset.
- `win_loss.jsonl` — 5 defect entries, `suppression_allowed=false`.
