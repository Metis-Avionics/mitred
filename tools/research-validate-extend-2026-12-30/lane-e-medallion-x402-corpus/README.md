# Lane E — medallion/Polars, x402, corpus/policy validation — 2026-12-30

Local only. No push, merge, publish, payment, or mainnet anything. Original
packs were not modified: every re-run that writes files ran on a copy under
`work/`. All numbers below are scope-labelled; evidence in `evidence/`,
code in `src/`, assertions in `tests/test_lane_e.py` (**8/8 passed,
lane-E pack scope**).

## Verdicts per sub-lane

| Sub-lane | Verdict |
|---|---|
| Medallion reconciliation (recorded dataset) | **validated** — counts, chain and gold reproduce exactly from the files |
| Medallion adversarial robustness (original `to_silver`) | **downgraded** — catches 2 of 4 injected flaw classes; tampered and late/forked records reach silver |
| Medallion extension (hardened deterministic rebuild) | **extended** — rebuild-from-bronze reproduces gold hashes exactly; hardened pipeline quarantines 4/4 injections, gold unchanged |
| x402 mock (original pack) | **validated** (prototype/mock scope only) — 8/8 original tests re-run green; all adversarial payment cases refused |
| x402 extension (idempotency-key ledger) | **extended** — double-settlement prevented in the mock |
| Corpus v8 recount | **validated** — 325 rows, sha256 matches, vendor-settled negatives 15 raw / 14 deduped confirmed from the jsonl itself |
| Corpus leakage audit | **downgraded for learner use** (unchanged from v8's own position) — provenance perfectly separates TP from FP; learner stays parked |
| Corpus extension (provenance-blind split) | **extended** — split defined and counted, zero mechanism-group leakage between splits |
| Policy classifier (2026-12-25 pack) | **validated** (crate scope) — cargo test 6/6 re-run; recorded rule cases all re-checked; the "113 records" claim clarified below |

## 1. Medallion — re-verification (dataset-file scope, 9 repos / 81 stage records)

Recomputed from `dataset/*.jsonl` themselves (`src/validate_lane_e.py`,
stdlib json/hashlib):

- bronze **81** = silver **81** + quarantine **0**; silver ∪ quarantine
  partitions bronze exactly (no overlap, nothing dropped).
- Hash chain intact in file order; **every bronze `content_hash`
  recomputes as sha256(payload)** — 81/81.
- Gold **9** = report-stage silver exactly (hash-for-hash); every gold
  record `submit_approved: false`; receipts **81**; ledger **9**.
- Stage coverage: all 9 repos × all 9 DAG stages present, no gaps.
- Ledger: `suppression_allowed=false` on all 9; settled 8, **`seven`
  settled=false** (`cycle_inconclusive`) — matches the original README.
- Original pack tests re-run in place (read-only): **6/6 passed,
  prototype-package scope**.
- Polars: system python3 has no polars and no pack venv exists, but
  `pip install polars` succeeded into an isolated target dir
  (`work/polars-try`, removed after use) at exactly the recorded version,
  **Polars 2.2.0**. `validate_polars.py` re-run on a copy:
  `all_pass: true`, counts bronze 81 / silver 81 / quarantine 0 / gold 9.
  So the recorded Polars evidence is re-verified with real Polars, not a
  stdlib substitute; the stdlib recomputation above independently agrees
  on every invariant.

## 2. Medallion — NEW adversarial validation (copy of the dataset)

Four chain-valid records injected into a copy, one flaw class each
(duplicate exact record; secret-pattern payload; payload tampered after
hashing with stale `content_hash`; late/forked `submit`-stage record with
`prev_hash` pointing mid-chain and payload claiming `approved: true`):

- **Original `to_silver` (unmodified): quarantined 2/4** — duplicate
  (`duplicate_of`) and secret-pattern. The **tampered record reached
  silver** (the original pipeline never recomputes `content_hash` from
  payload) and the **late/forked record reached silver** (no chain or
  stage-uniqueness check). Gold was not altered by these two injections
  (gold is report-stage only; extra report-stage records beyond gold 9:
  0), but silver — the canonical layer everything downstream consumes —
  is polluted, and the fork breaks the chain invariant for any later
  append. **This is why the sub-lane is downgraded**: the recorded
  dataset reconciles exactly, the recorded pipeline is not
  tamper-evident.
- **Hardened pipeline (extension, §5): quarantined 4/4**, one named reason
  each (`duplicate`, `secret_pattern`, `hash_mismatch_payload_tampered`,
  `chain_fork_or_late`); gold hash set unchanged.

## 3. x402 — re-verification + adversarial (mock scope only)

- Original pack tests re-run on a copy: **8/8 passed, prototype-package
  scope** (benchmark in the copy: 2,000 mock calls, ~5,004 calls/sec —
  in-process mock figure, excludes chain/facilitator latency and gas).
  This matches the 2026-12-29 consolidation README's 8/8 claim.
- Adversarial cases (`src/x402_adversarial.py`, evidence
  `evidence/x402_adversarial.json`), all refused:
  - **Replayed payment proof**: first call 200, replay **402
    `nonce_replay`**, settlements stay at 1.
  - **Payment for a verdict/scope change**: routes `/v1/verdict/set`,
    `/v1/scope/expand`, `/v1/submit/approve` all **404
    `unknown_route`**. By design there is nothing to buy: `PRICES`
    contains only framework lookup, hybrid search, dag run-cycle and
    board report. Payment cannot buy a verdict, a scope change, or a
    submission in this design — refused by absence, not by a check that
    could be bypassed.
  - **Amount mismatch**: exact underpay (49,999) and overpay (50,001)
    both **402 `amount_mismatch`**; `upto` settle above the authorized
    value refused with `settle_exceeds_authorization`; settlements
    after all attempts: 0.
  - **Tampered proof** (value edited after signing): **402** (surfaced
    as `amount_mismatch` — the amount check fires before the signature
    check in `verify()` ordering; refusal is what matters, recorded
    as-is).

## 4. Corpus v8 + policy classifier — recount, dedup, suppression, leakage

Recount from `corpus-v8.jsonl` itself:

- **325 rows, 325 unique IDs**, file sha256
  `ae79d2cbce0bdfe9c6b1b8b17b4ddd0a872f7faa647dac0182e51775fb030512`
  — matches the v8 README. Labels: TP 125, FP 138, ENGINEERING_OBSERVATION
  54, DISPUTED_VENDOR_POSITION 6, VERSION_SPECIFIC_BEHAVIOUR 2.
  `candidates.jsonl`: 52 rows, as recorded.
- **`suppression_allowed=false` on all 325 rows** — field location is
  `policy.suppression_allowed`; there is no top-level field on any row.
- **Vendor/CNA-settled semantic negatives: 15 raw / 14 deduped**,
  reproduced by an explicit settler set (vendor_settled_directus 1,
  vendor/CNA REJECTED 8, certcc CNA 2, assigning CNA 2, Auth0/Unit 42
  GHSA-withdrawn 1, Express maintainers/CNA 1); dedup pair
  CVE-2026-0765 / CVE-2026-0766 (same mechanism, per v8 README).
  Internally-settled FP: 123.
- **Leakage audit (corpus-v8 scope, core TP+FP rows n=263):** single
  features ranked by majority-class accuracy at separating TP from FP —
  **`provenance.source`: 1.000 (perfect separation)** and
  `settlement.settled_by`: 1.000 (its near-duplicate);
  `evidence.reproduction.status` 0.996; `boundary_crossed` emptiness
  0.970; `has_cvss` 0.924; `privilege.basis` 0.837. Strongest
  provenance-correlated field: **`provenance.source`** — every
  `directus_advisory` row is TP, every internal-settler row is FP, so
  the label is fully determined by where the row came from, not by its
  semantics. Any learner trained on these features learns provenance,
  not security. This confirms, from the v8 file itself, why the learner
  stays parked; it is not a new defect in v8, whose own README and
  per-row `training.feature_exclusions` already ban these fields.

Policy classifier pack (2026-12-25):

- Rust crate re-run on a copy (cargo 1.101.0): **6 passed / 0 failed,
  policy-classifier crate scope** — the six recorded rule cases
  (Leo case = FP + engineering + version-specific, scoring and
  suppression off; non-admin boundary = TP; unproven privilege →
  inconclusive; performance without server-completion proof →
  inconclusive; not reproduced → inconclusive, never FP; model signal
  toy case) all pass unchanged.
- **"113 deduped records" clarified**: 113 is the harvest-level deduped
  count in `data/summary.json` / `DATASET.md`, including 2 withdrawn
  records excluded from the dataset. `data/dataset.jsonl` itself has
  **112 rows** (111 TP + 1 FP, the Leo case); `data/dataset-v2.jsonl`
  has **232 rows**. No discrepancy in the files — the 113 figure must
  not be quoted as a dataset row count.

## 5. Extensions (one per passing sub-lane, all tested)

- **Medallion**: hardened deterministic rebuild-from-bronze
  (`hardened_to_silver` in `src/validate_lane_e.py`) — adds payload-hash
  recomputation, chain-continuity and (repo, stage) uniqueness checks in
  a fixed order. On the clean dataset: silver 81, quarantine 0, **gold
  hashes reproduced exactly**, second run byte-identical. On the
  injected copy: 4/4 quarantined, gold unchanged (§2).
- **x402**: idempotency-key ledger wrapper (`IdempotentAPI` in
  `src/x402_adversarial.py`) — same key + same payment payload replays
  the original receipt with **no second settlement** (settlements 1,
  payee balance exactly 50,000 atomic after a retry); same key +
  different payload refused **409 `idempotency_key_conflict`**.
- **Corpus**: provenance-blind evaluation split definition with counts
  (`evidence/provenance_blind_split.json` holds the ID lists). Split
  unit = mechanism group (product, first CWE, minimum privilege), 125
  groups, deterministic sha256 ordering (seed `lane-e-split-v1`), every
  4th group to test. **Train 240 / test 85 rows; group leakage between
  splits: 0.** Vendor-settled negatives land 10 train / 5 test — which
  itself shows the split cannot fix the gate: a 5-row vendor-negative
  test cell is not an evaluation. Banned features: `provenance.*`,
  `settlement.*`, `schema_version`, `training.*`, and all
  presence/missingness indicators.

## 6. Limits (unchanged, restated plainly)

- Vendor/CNA-settled negatives are still **15 raw / 14 deduped vs ~50
  needed** — gap 35 raw / 36 deduped. Admin-context vendor-settled
  negatives and ex-ante probability capture (0/325) are unchanged.
  **Learner parked; the hard policy gate remains the product.**
- x402 is **mock only**: HMAC stands in for EIP-712/EIP-3009, facilitator
  is in-process, prices are uncalibrated hypotheses not set by Leo, and
  the **entity, tax, KYT, refund and wallet-custody gates are all open**
  (Leo/legal decisions). No mainnet, no real funds, no payer custody —
  nothing in this lane moves any of those gates.
- Medallion receipts use the prototype HMAC signer (ML-DSA-65 is
  production work); the hardened rebuild is a Python validator in this
  pack, not wired into `run_cycles.py` or the Rust receipts crate.
- Competitive note (evidence only): public x402 ecosystem material
  describes payment-for-API access; nothing found in these packs
  evidences any competitor shipping a payment rail that structurally
  refuses verdict/scope purchases — and nothing here evidences market
  demand for one either. No novelty or demand claim is made.

## Files

- `src/validate_lane_e.py` — medallion reconciliation, adversarial
  injection, hardened rebuild, corpus recount/leakage/split, policy
  dataset checks → `evidence/validation.json`
- `src/x402_adversarial.py` — x402 adversarial cases + idempotency
  extension → `evidence/x402_adversarial.json`
- `evidence/provenance_blind_split.json` — train/test ID lists
- `tests/test_lane_e.py` — 8/8 passed, lane-E pack scope
- `win_loss.jsonl` — this lane's outcomes, `suppression_allowed: false`
- `work/` — disposable copies the re-runs executed in (x402 pack,
  medallion pack, policy crate)
