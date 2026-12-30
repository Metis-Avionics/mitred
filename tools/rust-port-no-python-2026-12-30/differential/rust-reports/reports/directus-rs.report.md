# directus-rs — policy/Power-of-Ten evidence report
commit `0ae9b29027d8` · version `0.1.1` · checker `0.1.0-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| be-1 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| be-2 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| be-3 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| mv-1 | PASS | MECHANICAL | version 0.1.1 from workspace.package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | re-verification for this commit in ledger at 2026-12-30T07:16:34.292251+00:00 |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded |
| pe-1 | UNPROVABLE | MECHANICAL | 1 gate(s) recorded but bound to a4db087, not the checked commit 0ae9b29027 — stale evidence |
| pe-2 | NOT-APPLICABLE | MECHANICAL | Baseline: applies only to repos carrying a finding-policy surface (mitred). Repos opt in per-repo with reason recorded. |
| pe-3 | UNPROVABLE | MECHANICAL | no policy records and no fail-closed attestation in evidence |
| pe-4 | NOT-APPLICABLE | MECHANICAL | Baseline: complexity-identity applies to mitred-bearing repos only. |
| pe-5 | NOT-APPLICABLE | MECHANICAL | Baseline: corpus consistency applies to mitred-bearing repos only. |
| pot-1 | FAIL | PARTIAL | unsafe blocks outside ffi: 0; direct-recursion suspects (heuristic): 51 |
| pot-10 | UNPROVABLE | MECHANICAL | deny(warnings) in 3/23 roots; no clean gate bound to the checked commit in evidence (evidence commit a4db087 vs head 0ae9b29027) |
| pot-2 | FAIL | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 11 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | FAIL | MECHANICAL | functions > 60 lines: 178; worst: ('crates/flows/tests/ops.rs', 'transform_parses_json_strings_and_rejects_invalid_text', 866) |
| pot-5 | FAIL | MECHANICAL | assertion density 1.09/function over 2338 functions (threshold 2.0) |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | smallest-scope is ATTESTATION-ONLY in the spec; no signed attestation in evidence |
| pot-7 | FAIL | PARTIAL | unwrap/expect in non-test code: 354 (6.4/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 1 (threshold 40) |
| pot-9 | FAIL | PARTIAL | raw-pointer deref patterns outside ffi: 32 (heuristic) |
