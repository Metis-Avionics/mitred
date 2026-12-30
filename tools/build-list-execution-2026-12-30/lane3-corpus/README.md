# Lane 3 — Corpus (B7 + B6) — build-list execution 2026-12-30

LOCAL ONLY. Nothing pushed, nothing merged. Coordinator handles pushes.
All numbers below are scope-labelled where they appear.

## Per-item status

| Item | Status | Reason |
|---|---|---|
| B7 corpus v8 schema hygiene | **DONE** | Validator built and run on v8 (325 rows); cleaned corpus v8.1 produced (v8 untouched); validator passes 325/325 on v8.1; leakage recomputed on v8.1. |
| B6 lead-labelling sample + protocol | **DONE (prepare-only, as specified)** | Stratified 180-lead worksheet with BLANK labels + protocol + Polars precision pipeline prepared and proven on SYNTHETIC labels only. The labelling itself is a human gate and was **not** executed — per-lead precision remains UNMEASURED. No part of B6 was downgraded; the human labelling was never this lane's to do. |

## B7 — details (scope: corpus v8 / v8.1, 325 rows each)

- Validator: `src/validate_corpus.py` (9 rules: id present/unique,
  primary_label present, provenance dict, provenance.source non-empty,
  provenance shape with source_refs list + stratum key, training dict,
  training.eligible explicit bool, policy.suppression_allowed == false).
- v8 failures per rule (`validation_report_v8.json`): provenance-as-string
  rules R4/R5/R6 **35 each**; R7 training-not-a-dict **3** (training is null on
  MIG-C1-AGGREGATE-COUNT-LEAK-2026-12-25, MIG-G1-AUTH-POSTGRES-2026-12-25,
  MIG-G4-POLICIES-PERMISSIONS-PG-2026-12-25); R8 training.eligible not an
  explicit bool **257** (254 absent inside a training dict + the 3 null rows —
  reconciles the pack's "absent on 257"); all other rules 0. Only 33/325 v8
  rows pass all 9 rules.
- v8.1 (`corpus-v8.1.jsonl`, sha256
  `856ee131dbf7afb9fb8b29b3204af819eced6b715ffa309b1f0ff8fe90bed296`;
  built by `src/build_v81.py`; v8 sha256 verified unchanged,
  `ae79d2cbce0bdfe9c6b1b8b17b4ddd0a872f7faa647dac0182e51775fb030512`):
  - 35 string-provenance rows normalised to
    `{source: <original string>, source_refs: [], stratum: null,
    normalised: true, original_shape: "bare_string",
    original_value: <original string>}` — auditable, original preserved twice.
  - `training.eligible` backfilled explicitly on all 257 failing rows
    (default false, flagged `eligible_backfilled: true`; the 3 null-training
    rows got a full training dict). Preserved: 8 True, 60 False.
    Result: 317 False / 8 True (corpus v8.1 scope).
  - **Eligibility criteria:** none are documented per-row in the v8 pack
    (only learner-gate targets), so **no row was promoted** — only the
    original 8 True rows are eligible in v8.1.
  - No row's `primary_label` was changed (verified programmatically against
    v8, id-by-id).
  - Validator on v8.1: **325/325 pass** (`validation_report_v81.json`).
- Leakage (`src/leakage.py`, `leakage_result.json`): source-only
  majority-label classifier accuracy **0.9231 on v8 and 0.9231 on v8.1**
  (300/325 correct, 29 distinct sources, both scopes). Unchanged, as
  expected — normalisation preserves the original string as
  `provenance.source`, so hygiene is not leakage remediation.
  **Learner STILL PARKED.**

## B6 — details (scope: 6 full cycle repos; cycle frame 5,074 leads)

- Bronze/silver carry only aggregate `pattern_counts`, not per-lead
  file/line — so per-lead context was re-enumerated from the local clones
  with the cycle scanner's exact patterns/rules (`src/build_worksheet.py`).
  Cross-check: re-enumerated totals match cycle counts **exactly** per repo
  (mitred 953, theDAF 773, theSix 1,041, economic-prv 300, directus-rs 1,922,
  theLiGI 85; total 5,074) and all 6 clone HEADs match the cycle scope heads.
  Dirty worktrees (mitred 20 lines, theDAF 1, theSix 2) did not affect counts.
- Sample: **180 leads, 30 per repo**, stratified proportionally to cycle
  pattern counts with minimum 3 per non-empty class per repo, seed 20261230.
  By class (sample scope): unwrap 45, expect 56, test_attr 54, unsafe 22,
  todo 3, fixme 0 — fixme has 0 leads in all 6 repos in the cycle frame, so
  no fixme stratum exists. Full tables: `sample_composition.json`.
- Worksheet: `labelling_worksheet.jsonl` + `.csv` — repo, file, line,
  pattern class, snippet, ±1 line context, file churn touches, repo commits.
  Labels verified BLANK on 180/180 rows. **No agent labelling was done or
  implied.**
- Protocol: `LABELLING_PROTOCOL.md` — TP/FP/UNCERTAIN definitions, human
  labeller (Leo only if he chooses), double-labelling (all unsafe/todo/fixme
  + random 20%) with adjudication, precision formula, and what a completed
  sheet would change (churn-weighting fit, learner-gate re-evaluation —
  which additionally still faces the 0.9231 corpus leakage above).
- Precision pipeline: `src/precision_pipeline.py` (Polars 2.2.0), run
  end-to-end against `synthetic_labels_SYNTHETIC.jsonl` →
  `synthetic_precision_output.json`, stamped SYNTHETIC throughout.
  **Synthetic outputs are pipeline proof only, never measurements.**

## Files

- `src/validate_corpus.py`, `src/build_v81.py`, `src/leakage.py`,
  `src/build_worksheet.py`, `src/precision_pipeline.py`,
  `src/make_synthetic_labels.py`
- `corpus-v8.1.jsonl`, `validation_report_v8.json`,
  `validation_report_v81.json`, `leakage_result.json`
- `labelling_worksheet.jsonl`, `labelling_worksheet.csv`,
  `sample_composition.json`, `LABELLING_PROTOCOL.md`,
  `synthetic_labels_SYNTHETIC.jsonl`, `synthetic_precision_output.json`
- `results.json`, `win_loss.jsonl` (`suppression_allowed=false` everywhere;
  learner recorded STILL PARKED in every entry)
