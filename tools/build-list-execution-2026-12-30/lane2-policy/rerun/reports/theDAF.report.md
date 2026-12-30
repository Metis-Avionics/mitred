# theDAF — policy/Power-of-Ten evidence report
commit `b12a3b23c8fd` · version `0.3.2` · checker `0.2.0-lane2-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| mv-1 | PASS | MECHANICAL | version 0.3.2 from workspace.package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | bootstrap baseline set: first-ever verification run for this repo (no prior ledger entry); cadence clock starts now |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded; all pre-existing ledger entry hashes recompute |
| pe-1 | UNPROVABLE | MECHANICAL | 1 gate(s) recorded but bound to e22f1f8, not the checked commit b12a3b23c8 — stale evidence |
| pe-2 | NOT-APPLICABLE | MECHANICAL | Baseline: applies only to repos carrying a finding-policy surface (mitred). Repos opt in per-repo with reason recorded. |
| pe-3 | PASS | MECHANICAL | no finding-policy records; fail-closed behaviour attested by gate/DAG evidence in manifest |
| pe-4 | NOT-APPLICABLE | MECHANICAL | Baseline: complexity-identity applies to mitred-bearing repos only. |
| pe-5 | NOT-APPLICABLE | MECHANICAL | Baseline: corpus consistency applies to mitred-bearing repos only. |
| pot-1 | FAIL | PARTIAL | unsafe blocks outside ffi: 0; direct-recursion suspects (heuristic): 39 |
| pot-10 | FAIL | MECHANICAL | code leg pot-10c=FAIL; evidence leg pot-10e=UNPROVABLE (parent = worse leg) |
| pot-10c | FAIL | ? | deny(warnings)/forbid present in only 2/13 crate roots |
| pot-10e | UNPROVABLE | ? | no clean gate bound to the checked commit in evidence (evidence commit e22f1f8 vs head b12a3b23c8) |
| pot-2 | FAIL | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 1 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | FAIL | MECHANICAL | functions > 60 lines: 13; worst: ('crates/daf-core/tests/contract_tests.rs', 'generation_counter_pin_matches_workspace', 188) |
| pot-5 | FAIL | MECHANICAL | assertion density 1.21/function over 858 functions (threshold 2.0) |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | smallest-scope is ATTESTATION-ONLY; no pot-6 attestation in evidence |
| pot-7 | PASS | PARTIAL | unwrap/expect in non-test code: 22 (1.9/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 5 (threshold 40) |
| pot-9 | FAIL | PARTIAL | raw-pointer deref patterns outside ffi: 5 (heuristic) |
