# economic-prv — policy/Power-of-Ten evidence report
commit `3970707df1a4` · version `0.2.3` · checker `0.1.0-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| be-1 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| be-2 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| be-3 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| mv-1 | PASS | MECHANICAL | version 0.2.3 from workspace.package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | re-verification for this commit in ledger at 2026-12-30T07:16:34.874445+00:00 |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded |
| pe-1 | UNPROVABLE | MECHANICAL | no gate evidence in manifest |
| pe-2 | NOT-APPLICABLE | MECHANICAL | Baseline: applies only to repos carrying a finding-policy surface (mitred). Repos opt in per-repo with reason recorded. |
| pe-3 | UNPROVABLE | MECHANICAL | no policy records and no fail-closed attestation in evidence |
| pe-4 | NOT-APPLICABLE | MECHANICAL | Baseline: complexity-identity applies to mitred-bearing repos only. |
| pe-5 | NOT-APPLICABLE | MECHANICAL | Baseline: corpus consistency applies to mitred-bearing repos only. |
| pot-1 | FAIL | PARTIAL | unsafe blocks outside ffi: 0; direct-recursion suspects (heuristic): 6 |
| pot-10 | FAIL | MECHANICAL | deny(warnings) in 10/14 crate roots; gate on commit not clean |
| pot-2 | PASS | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 0 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | FAIL | MECHANICAL | functions > 60 lines: 13; worst: ('crates/cli/src/main.rs', 'update_living', 277) |
| pot-5 | FAIL | MECHANICAL | assertion density 0.69/function over 382 functions (threshold 2.0) |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | smallest-scope is ATTESTATION-ONLY in the spec; no signed attestation in evidence |
| pot-7 | FAIL | PARTIAL | unwrap/expect in non-test code: 91 (9.0/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 0 (threshold 40) |
| pot-9 | FAIL | PARTIAL | raw-pointer deref patterns outside ffi: 3 (heuristic) |
