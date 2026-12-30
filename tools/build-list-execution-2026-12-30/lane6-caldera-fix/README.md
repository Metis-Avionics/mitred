# Lane 6 — Defect Fix (Caldera D4, Context-Cache D5) — 2026-12-30

Nothing pushed, nothing merged. Canonical file patched in place; full
diff and pre/post copies live in this lane dir.

## D4 (high) — Caldera adapter bronze→gold bypass — **DONE**

Pre-fix: `ingest_evidence` in
`~/workspace/metis/finish/caldera-adapter-prototype-2026-12-29/src/caldera_adapter.py`
built `gold=redact_facts(payload)` directly from raw intake alongside
`bronze`; no silver stage existed in the module (Lane 5 audit §1/§4).

Fix (detail in `PATCH_LOG.md`, diff in `PATCH.diff`):
- New silver stage `silver_from_bronze()`: canonicalisation (normalised
  keys, whitespace-collapsed strings — substantive, not a copy) plus a
  per-kind validation/quarantine gate and a quality block, following
  the shape of thedaf-medallion's `medallion.py` `to_silver` and
  Lane 1's rebuilt `run_cycles.py` silver stage.
- Gold is built only by `gold_from_silver(SilverEvidence)` — the
  module's only gold constructor. It refuses non-silver input and
  hash-mismatched (tampered) silver by name (`GoldLineageError`).
  Gold = credential-redacted silver canonical payload.
- `EvidenceRecord` now carries the silver payload and
  `silver_parent_hash`; records failing the silver gate are quarantined
  with named reasons (bronze retained, silver/gold `None`).
- All prior behaviours intact: scope-receipt precondition,
  destructive-ability refusal, allowlist/cleanup gates,
  candidate-never-finding, credential redaction, agent-removal exit gate.

Tests (prototype-package scope, `python3 -m unittest discover -s tests`):
- Before: **13/13 pass** (`evidence/tests_before.txt`).
- After: **18/18 pass** (`evidence/tests_after.txt`) — the 13
  pre-existing tests unchanged, plus 5 new named tests in
  `tests/test_caldera_medallion_lineage.py`:
  gold-without-silver impossible (no code path), gold's parent hash
  resolves in silver, silver canonicalisation is substantive, tampered
  silver blocks gold, invalid bronze quarantined with no gold.

Harness validation (Lane 5 `gold_lineage_validator.py`):
`export/export_triple.py` runs a fixture adapter operation and exports
bronze/silver/gold JSONL (`export/{bronze,silver,gold}.jsonl`).
Result (`evidence/harness_run.txt`, `evidence/harness_results.json`):
**exit 0 — bronze 3, silver 3, gold 3; gold accepted 3/3, all via
`silver_parent_hash` resolution; 0 gold quarantined, 0 silver
quarantined.** Acceptance criterion met.

## D5 (low) — theSix rig context cache "gold" tag — **DONE (position note, no code change)**

Per brief, the cache taxonomy was not rewritten. Position:

**Recommendation: rename at the next prototype revision.** The cache's
`bronze/silver/gold` item tags (`context_cache.py`: `_silver()` collapses
whitespace only, `_gold_gate()` then promotes the item to `gold`) should
be renamed to labels that do not collide with medallion vocabulary —
e.g. `raw → cleaned → promoted`, or simply reuse the L0–L6 tier names
the cache already has. The tags denote *cache-promotion state* (has the
item been cleaned? did it pass the placement quality gate?), not
medallion lineage: there is no bronze record hash, no silver parent
hash, and no dataset behind them.

**Collision risk if left as-is:** any future grep, audit, or report that
counts "gold" producers/consumers across the estate (exactly what
Lane 5's inventory did) will keep flagging this cache as a
bronze→gold bypass or "silver in name only" site, and — worse — a
reader could mistake a cache item tagged `gold` for a medallion gold
record that passed through silver, importing lineage guarantees
(parent hash, quarantine gate, redaction) that the cache never
provided. The risk is misreading, not data corruption: the cache is
prototype-scope, in-memory/tiered, and produces no medallion dataset.

**Justification for leaving the code untouched now:** the vocabulary is
internally consistent within the cache pack, the pack is explicitly
prototype scope, and renaming mid-flight would churn its tests and
L6 event log format for a documentation-grade defect. The rename is
safe to defer **only while** the cache never feeds a medallion dataset,
a report, or another pack's gold count; if any of those happen first,
the rename (or routing promotion through the medallion silver
contract) becomes a precondition, not a tidy-up.

## Files in this lane

- `caldera_adapter.py` — patched copy (canonical file patched in place).
- `caldera_adapter.py.orig` — pre-fix copy. `PATCH.diff`, `PATCH_LOG.md`.
- `tests/test_caldera_medallion_lineage.py` — the 5 new named tests
  (also installed in the canonical pack's `tests/`).
- `evidence/tests_before.txt`, `evidence/tests_after.txt` — suite runs.
- `export/export_triple.py` + `export/{bronze,silver,gold}.jsonl` —
  fixture export; `evidence/harness_run.txt`,
  `evidence/harness_results.json`, `evidence/harness_quarantine.jsonl`
  (empty) — Lane 5 harness evidence.
- `win_loss.jsonl` — D4 fix entry + D5 position entry,
  `suppression_allowed=false` on both.
