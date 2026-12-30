# Lane 2 — Policy / Power-of-Ten checker (B4, B5, B9) — 2026-12-30

LOCAL ONLY — nothing pushed, merged, published, or signed with a production
key. All work is in this directory; **no canonical file was edited in place**
(the fixed checker is a lane copy; `PATCHLOG.md` records the full divergence
from canonical `policy_check.py` 0.1.0-prototype → lane 0.2.0-lane2-prototype).

## Per-item status

| Item | Status | One-line reason |
|---|---|---|
| B4 — per-rule ground-truth fixture harness | **DONE** | 21 rows (19 rules, pot-10 as legs + parent) × clean/planted twins: **21 TP+TN, 0 FP, 0 FN, no rule UNPROVABLE on both twins** (fixture programme scope, below). pot-10 split and mv-3 bootstrap fixed first, per spec. |
| B5 — wire pe-2/pe-5 evidence into the DAG | **DONE** | New `policy_evidence` DAG stage produces structured pe-2/pe-5 evidence from corpus v8 + the 2026-12-29 cycle dataset; on the real mitred clone pe-2 and pe-5 flip **UNPROVABLE → PASS**. pe-4 is *not* produced — see downgrade note. |
| B9 — pot-6 attestation path or retirement | **DONE (option a)** | Minimal signed-attestation intake built (prototype HMAC, labelled NOT-PRODUCTION): valid → PASS, forged → FAIL, expired → FAIL, missing → UNPROVABLE, all demonstrated on fixtures. |
| Re-run across 9 real repos + certificate delta | **DONE** | **0 issued / 9 refused before → 0 issued / 9 refused after.** Refusals narrowed where the defects were checker artefacts; no certificate force-issued. See `certificate_delta.md`. |

## B4 — confusion table (fixture programme scope)

Scope label: 21 rows; 1 clean twin + 1 planted twin per row; synthetic
single-crate Rust fixture repos (git-committed, evidence bound to head);
checker 0.2.0-lane2-prototype; each fixture run in its own pack with its own
ledger. Full machine-readable table: `fixtures/results.json` (details +
cross-talk per row). \*pe-1's designed planted outcome is UNPROVABLE
(stale evidence is fail-closed UNPROVABLE in the spec), counted as a
blocking TP and labelled as such in results.json.

| Rule | Clean twin (expect PASS) | Planted twin (expect FAIL*) | Verdict | Cross-talk on planted twin |
|---|---|---|---|---|
| pot-1 | PASS | FAIL | TP (TP+TN) | — |
| pot-2 | PASS | FAIL | TP (TP+TN) | — |
| pot-3 | PASS | FAIL | TP (TP+TN) | — |
| pot-4 | PASS | FAIL | TP (TP+TN) | — |
| pot-5 | PASS | FAIL | TP (TP+TN) | — |
| pot-6 | PASS | FAIL | TP (TP+TN) | — |
| pot-7 | PASS | FAIL | TP (TP+TN) | — |
| pot-8 | PASS | FAIL | TP (TP+TN) | — |
| pot-9 | PASS | FAIL | TP (TP+TN) | — |
| pot-10 | PASS | FAIL | TP (TP+TN) | pot-10c (its own leg, by construction) |
| pot-10c | PASS | FAIL | TP (TP+TN) | — |
| pot-10e | PASS | FAIL | TP (TP+TN) | — |
| pe-1 | PASS | UNPROVABLE | TP (TP+TN) | pot-10, pot-10e (same stale evidence binding, by construction) |
| pe-2 | PASS | FAIL | TP (TP+TN) | — |
| pe-3 | PASS | FAIL | TP (TP+TN) | pe-2, pe-4, pe-5 (the planted `suppression_allowed=true` sits in the shared policy record, so the structured pe evaluators also fail it — the flag is global by design) |
| pe-4 | PASS | FAIL | TP (TP+TN) | — |
| pe-5 | PASS | FAIL | TP (TP+TN) | — |
| mv-1 | PASS | FAIL | TP (TP+TN) | — |
| mv-2 | PASS | FAIL | TP (TP+TN) | — |
| mv-3 | PASS | FAIL | TP (TP+TN) | — |
| mv-4 | PASS | FAIL | TP (TP+TN) | — |

Fixes that made this possible (details in `PATCHLOG.md`):
- **(a) pot-10 split** into `pot-10c` (code leg: deny(warnings)/forbid in
  **all** crate roots — a deliberate tightening over the old any-root test,
  flagged in the patch log) and `pot-10e` (evidence leg: clean gate bound to
  the checked commit). Parent = worse leg; legs block only through the
  parent. The insights §3b FN (dirty fixture reading UNPROVABLE on both
  twins) now FAILs via the code leg — unit test
  `test_pot10_original_masking_case_now_fails`.
- **(b) mv-3 three states**: bootstrap (no prior entry) = PASS-with-note
  "bootstrap baseline set"; second run inside the 92-day cadence window =
  PASS; stale = FAIL. The harness's first run caught a fourth case — a
  200-day-old entry for the *same* commit passed — fixed by checking age
  before same-commit (mv-3(c)'s quarterly floor has no same-commit
  exemption); regression covered by the mv-3 fixture row.
- **mv-2 / mv-4 extensions**: both were checker-behaviour-only rules with no
  plantable violation. The checker now binding-checks a
  `presented_certificate` in evidence (mv-2) and recomputes pre-existing
  ledger entry hashes (mv-4), giving each a real FAIL path without changing
  their PASS behaviour when no such evidence is presented.

## B5 — `policy_evidence` DAG stage

`stage_policy_evidence.py` adds stage `policy_evidence` (predecessors:
verify, quantify; feeds report) to the run_cycle DAG pattern, with an
HMAC-signed stage receipt (prototype, NOT-PRODUCTION) in
`pe_evidence/stage_receipts.jsonl`.

Evidence required, per spec text — pe-2: per-quantity TP/FP/TN/FN rates with
privilege and performance contexts recorded **separately**; pe-5: corpus
version, settled-negative count, learner state, mutually consistent.
The stage recomputes all of it from existing data (corpus v8, 325 rows —
sha256-bound in the receipt; cycle silver/ledger for the subject binding):

- pe-2: TP 125, FP 138, **TN 0 and FN 0 recorded explicitly as unmeasured**
  (corpus v8 has no TN/FN class — recorded, not omitted, not invented);
  FP privilege known 138/138, FP min-privilege admin 13; FP with
  performance context 127/138 (stage definition: non-empty
  `execution.contexts`); ex-ante probabilities 0/325 → calibration state
  labelled uncalibrated per quantity.
- pe-5: corpus v8, 325 rows, label counts reconcile; vendor/CNA-settled
  negatives recomputed **15 raw / 14 deduped** (dedup = one vendor decision
  event per (product, settler, settlement date); collapses the
  CVE-2026-0765/0766 pair, matching the corpus v8 README); learner parked.

Proof (`pe_evidence/before-after.json`, mitred local clone @d439eea scope):
before (cycle-only evidence, as the 2026-12-29 DAG produced) pe-2/pe-5 =
**UNPROVABLE**; after (stage output) pe-2 = **PASS**, pe-5 = **PASS**.

**Downgrade note — pe-4:** the stage does *not* produce pe-4 evidence.
Corpus candidate records carry no complexity matrix, so "complexity matrix
is part of candidate identity" cannot be evidenced from existing data;
instrumentation missing = a complexity-matrix hash recorded per candidate
at candidate-creation time in mitred. pe-4 stays FAIL on mitred (legacy
record), honestly, and is the one pe rule this lane could not wire.

## B9 — pot-6 attestation intake (option a)

Format + signer in `attestation.py`; verification in the checker.
Record: `{subject, rule, claim, signer, issued_at, expires, evidence_hash,
signature}`; `evidence_hash` = inventory hash of the checked tree;
signature = prototype HMAC (NOT-PRODUCTION; production = ML-DSA-65, owed).
Demo (`pot6/demo-results.json`, fixture-tree scope): valid → **PASS**,
forged → **FAIL**, expired → **FAIL**, missing → UNPROVABLE. Option (a) was
cheap and is now the only path by which pot-6 can pass anywhere; retirement
was not needed. On the 9 real repos pot-6 remains UNPROVABLE — no
attestations exist for them and none were fabricated here.

## Certificate delta (9 real repos)

Before **0 issued / 9 refused** → after **0 issued / 9 refused**, with
per-repo blocking changes attributed honestly (checker fix vs HEAD drift vs
deliberate tightening) in `certificate_delta.md` / `certificate_delta.json`.
Headlines: mitred blocking 12 → 10 (pe-2, pe-5 now PASS); theMQL / seven /
Metis-Avionics 14 → 13 (mv-3 bootstrap fix); directus-rs pot-10 unmasked to
a real FAIL; theSix pot-10 PASS → FAIL under the all-roots code leg (1/14
roots); theDAF/theSix pe-1 flips are HEAD drift since the canonical run,
not checker changes.

## Tests

`tests/test_lane2.py` — **18 named cases, all passing** (unittest scope:
lane2-policy package): pot-10 leg isolation ×2, original masking case,
mv-3 bootstrap / in-window / stale, pot-6 valid / forged / expired /
missing / tree-tamper, pe-2 structured pass + merged-context fail, pe-5
structured pass + deduped>raw fail, mv-4 tampered ledger, mv-2 mismatched
presented certificate, and the harness-table invariant test.
Reproduce: `python3 harness.py` (full programme, ~5–6 min on this VM),
`python3 stage_policy_evidence.py`, `python3 pot6_demo.py`,
`python3 rerun_real_repos.py`, `python3 -m unittest discover -s tests`.

## Deliverables map

`policy_check.py` (fixed copy) · `PATCHLOG.md` · `harness.py` + `fixtures/`
(42 fixture repos, per-fixture packs, `fixtures/results.json`) ·
`stage_policy_evidence.py` + `pe_evidence/` (stage evidence, receipts,
before/after) · `attestation.py` + `pot6_demo.py` + `pot6/` ·
`rerun_real_repos.py` + `rerun/` (reports, certificates, ledger, evidence)
· `certificate_delta.json` + `certificate_delta.md` · `tests/` ·
`win_loss.jsonl` (suppression_allowed=false on every entry) ·
`confusion_table.md`.
