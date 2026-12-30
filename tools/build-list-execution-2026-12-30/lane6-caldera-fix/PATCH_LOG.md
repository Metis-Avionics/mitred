# Patch log — Lane 6 (D4 fix), 2026-12-30

Canonical file patched in place:
`~/workspace/metis/finish/caldera-adapter-prototype-2026-12-29/src/caldera_adapter.py`
Full unified diff: `PATCH.diff` in this lane dir (pre-fix copy:
`caldera_adapter.py.orig`; patched copy: `caldera_adapter.py`).
Line numbers below are post-patch unless marked "pre-fix".

| # | Location | Before | After |
|---|----------|--------|-------|
| 1 | Module docstring, design point 3 (lines ~13–20) | "ingested as bronze records; facts redacted (credentials/tokens) before gold" — no silver stage mentioned | States bronze → silver → gold, full stop (Leo ruling 2026-12-30; Lane 5 defect D4); gold constructed ONLY from a silver record and names its silver parent hash; no bronze → gold code path |
| 2 | New error class after `PromotionGateError` (~line 75) | — | `GoldLineageError(AdapterError)`: raised when gold is requested from a non-silver parent, or when a silver record's stored hash no longer matches its canonical payload (tampered silver) |
| 3 | New silver stage section before `EvidenceRecord` (~lines 118–215) | No silver stage/type existed anywhere in the module | `TRANSFORM_VERSION = "caldera-medallion/v1"`; `_canonicalise()` (key normalisation: strip/lower/spaces→underscores, recursive; string whitespace-collapse); `SilverEvidence` dataclass (`silver_id`, `kind`, `canonical_payload`, `silver_hash`, `lineage{bronze_hash, transform, schema_version}`, `quality{completeness, validity}`); `silver_from_bronze(kind, payload, bronze_hash)` — canonicalise + per-kind validation contract (operation_report: non-empty `operation_id`, dict `facts`; ability_result: non-empty `ability_id`/`technique_id`, `status ∈ {success, failure}`, `detected ∈ {True, False, None}`) returning `(SilverEvidence, [])` or `(None, reasons)` for quarantine; `gold_from_silver(silver)` — the module's ONLY gold constructor: refuses non-`SilverEvidence` input by name, recomputes the silver hash and refuses on mismatch, returns `redact_facts(silver.canonical_payload)` |
| 4 | `EvidenceRecord` dataclass (pre-fix lines 186–195; the bypass site was pre-fix 410–415 in Lane 5's numbering of the pack copy) | Fields: `record_id, kind, sha256, bronze, gold (dict), suppression_allowed`. Docstring: "gold is redacted" (of the raw payload) | Fields add `silver: Optional[dict]`, `silver_parent_hash: Optional[str]`, `quarantined: bool`, `quarantine_reasons: list`; `gold` becomes `Optional[dict]` (None iff quarantined). Docstring states gold is built only by `gold_from_silver()` and names its parent via `silver_parent_hash` |
| 5 | `CalderaAdapter.__init__` | `receipts`, `evidence`, `candidates`, `external_actions`, `_deployed` | Adds `self.silver: list[SilverEvidence]` and `self.quarantine: list[dict]` |
| 6 | `CalderaAdapter.ingest_evidence` (the D4 bypass site; pre-fix: `gold=redact_facts(payload)` constructed in the same expression as `bronze=copy.deepcopy(payload)`) | bronze and gold both built directly from the raw intake payload; no silver | Per payload: bronze hash → `silver_from_bronze()` → on failure, record stored quarantined (bronze retained, `silver/gold/silver_parent_hash = None`, reasons named, entry appended to `self.quarantine`, `suppression_allowed=False`) → on success, silver appended to `self.silver` and gold built ONLY as `gold_from_silver(silver)`, with `silver_parent_hash=silver.silver_hash` and `silver=` the canonical payload stored on the record |

Behaviour preserved (verified by the unchanged pre-existing suite):
scope-receipt precondition, destructive-ability refusal, allowlist,
cleanup mandate, candidate-never-finding + promotion gates, credential
redaction before gold (now redaction of the silver canonical payload),
failure = inconclusive-debt, agent deploy/remove receipts, leftover-agent
exit gate, lane closure by name, response-plugin external-only import.

New test file (canonical):
`~/workspace/metis/finish/caldera-adapter-prototype-2026-12-29/tests/test_caldera_medallion_lineage.py`
(copy in this lane dir under `tests/`) — 5 named tests:
`test_gold_without_silver_impossible_no_code_path`,
`test_gold_parent_hash_resolves_in_silver`,
`test_silver_canonicalisation_is_substantive`,
`test_tampered_silver_blocks_gold`,
`test_invalid_bronze_quarantined_no_silver_no_gold`.

No other canonical files changed. Nothing pushed, nothing merged.
