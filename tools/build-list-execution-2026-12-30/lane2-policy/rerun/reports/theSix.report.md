# theSix — policy/Power-of-Ten evidence report
commit `a6b30a0f1c2c` · version `0.5.0` · checker `0.2.0-lane2-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| mv-1 | PASS | MECHANICAL | version 0.5.0 from package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | bootstrap baseline set: first-ever verification run for this repo (no prior ledger entry); cadence clock starts now |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded; all pre-existing ledger entry hashes recompute |
| pe-1 | UNPROVABLE | MECHANICAL | 1 gate(s) recorded but bound to 18d4fb8, not the checked commit a6b30a0f1c — stale evidence |
| pe-2 | NOT-APPLICABLE | MECHANICAL | Baseline: applies only to repos carrying a finding-policy surface (mitred). Repos opt in per-repo with reason recorded. |
| pe-3 | PASS | MECHANICAL | no finding-policy records; fail-closed behaviour attested by gate/DAG evidence in manifest |
| pe-4 | NOT-APPLICABLE | MECHANICAL | Baseline: complexity-identity applies to mitred-bearing repos only. |
| pe-5 | NOT-APPLICABLE | MECHANICAL | Baseline: corpus consistency applies to mitred-bearing repos only. |
| pot-1 | FAIL | PARTIAL | unsafe blocks outside ffi: 0; direct-recursion suspects (heuristic): 33 |
| pot-10 | FAIL | MECHANICAL | code leg pot-10c=FAIL; evidence leg pot-10e=UNPROVABLE (parent = worse leg) |
| pot-10c | FAIL | ? | deny(warnings)/forbid present in only 1/14 crate roots |
| pot-10e | UNPROVABLE | ? | no clean gate bound to the checked commit in evidence (evidence commit 18d4fb8 vs head a6b30a0f1c) |
| pot-2 | FAIL | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 7 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | FAIL | MECHANICAL | functions > 60 lines: 35; worst: ('tests/negative/main.rs', 'covered_cases', 873) |
| pot-5 | FAIL | MECHANICAL | assertion density 0.90/function over 1262 functions (threshold 2.0) |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | smallest-scope is ATTESTATION-ONLY; no pot-6 attestation in evidence |
| pot-7 | FAIL | PARTIAL | unwrap/expect in non-test code: 140 (6.9/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 3 (threshold 40) |
| pot-9 | FAIL | PARTIAL | raw-pointer deref patterns outside ffi: 4 (heuristic) |
