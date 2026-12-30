# Patch log — policy_check.py (Lane 2 copy)

Canonical source: `policy-complexity-poweroften-release-2026-12-30/src/policy_check.py`
(checker 0.1.0-prototype). Lane copy: `lane2-policy/policy_check.py`
(checker **0.2.0-lane2-prototype**). **No canonical file was edited in place** —
all changes live in the lane copy; the coordinator decides on promotion.
This file is the complete record of the divergence.

| # | Change | Item |
|---|---|---|
| 1 | `CHECKER_VERSION` 0.1.0-prototype → 0.2.0-lane2-prototype; added prototype `ATTEST_KEY` (labelled NOT-PRODUCTION). | all |
| 2 | **pot-10 split**: new rules `pot-10c` (code leg: `deny(warnings)`/`forbid` in **all** crate roots) and `pot-10e` (evidence leg: clean gate bound to checked commit), each PASS/FAIL/UNPROVABLE; parent `pot-10` = worse leg. Legs are reported but block only through the parent. **Deliberate tightening**: the old code leg passed if *any* root carried deny/forbid; the leg now requires all roots (theSix real-repo effect: pot-10 PASS→FAIL, 1/14 roots). | B4(a) |
| 3 | **mv-3 bootstrap/window/stale**: no prior ledger entry for the repo → PASS with note "bootstrap baseline set"; last entry same commit → PASS; last entry within `reverify_max_age_days` (92) → PASS; older → FAIL STALE. Replaces first-run FAIL. | B4(b) |
| 4 | **pot-6 attestation intake**: evidence `attestations[]` verified (HMAC prototype signature, subject/rule binding, expiry, `evidence_hash` = `repo_inventory_hash` of the checked tree). Valid → PASS; forged/expired/hash-mismatch → FAIL; missing → UNPROVABLE. | B9(a) |
| 5 | **Structured pe-2/pe-4/pe-5**: when `policy_records` carries a `pe2`/`pe4`/`pe5` block, the checker evaluates it arithmetically (per-quantity rates present, contexts recorded separately, label sums reconcile, settled-negative deduped ≤ raw, learner state recorded, complexity-identity flag + matrix hash). Legacy `consistent` boolean remains the fallback when no block is present. | B5 |
| 6 | **mv-2**: a `presented_certificate` in evidence is binding-checked (repo + commit + checker version); mismatch → FAIL (STALE). Absent → previous PASS behaviour. (Extension so mv-2 has a plantable violation; it was checker-behaviour-only before.) | B4 |
| 7 | **mv-4**: pre-existing ledger entries' `entry_hash` values are recomputed; any mismatch/unparseable entry → FAIL. (Extension so mv-4 has a plantable violation.) | B4 |
| 8 | New helpers: `repo_inventory_hash`, `attestation_payload`, `verify_attestation`, `ledger_entries`, `ledger_chain_ok`. Stdlib only, same as canonical. | all |

Unchanged: all other rule logic, waiver handling, certificate issuance/refusal
semantics (issue only on zero blocking), HMAC prototype certificate signer,
ledger append format.

Addendum (same day, after first harness run): mv-3 ordering refined — the
cadence-age check now runs **before** the same-commit check, because the
first harness run exposed a real FN: a 200-day-old ledger entry for the
*same* commit passed mv-3. mv-3(c)'s quarterly floor applies even when
nothing changed, so same-commit does not exempt staleness. The mv-3 fixture
row and the mv-3 unit tests cover all three states plus this regression.
The 9-repo rerun is unaffected (every repo was a bootstrap first run in the
fresh lane ledger — verified in rerun/reports).
