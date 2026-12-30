# mitred — policy/Power-of-Ten evidence report
commit `d439eeaadc24` · version `0.1.0` · checker `0.1.0-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| be-1 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| be-2 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| be-3 | NOT-APPLICABLE | MECHANICAL | no submission candidate in evidence; bounty-enforcement rules govern submission candidates only |
| mv-1 | PASS | MECHANICAL | version 0.1.0 from workspace.package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | re-verification for this commit in ledger at 2026-12-30T07:16:33.146066+00:00 |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded |
| pe-1 | UNPROVABLE | MECHANICAL | no gate evidence in manifest |
| pe-2 | FAIL | MECHANICAL | FindingPolicy + complexity-identity built 2026-12-25; corpus v8 = 325 records, vendor-settled negatives 15 raw / 14 deduped vs ~50 needed; per-quantity TP/FP rates NOT fully calibrated and learner parked -> pe-2/pe-4/pe-5 cannot pass on current evidence |
| pe-3 | PASS | MECHANICAL | suppression_allowed=false in policy records |
| pe-4 | FAIL | MECHANICAL | FindingPolicy + complexity-identity built 2026-12-25; corpus v8 = 325 records, vendor-settled negatives 15 raw / 14 deduped vs ~50 needed; per-quantity TP/FP rates NOT fully calibrated and learner parked -> pe-2/pe-4/pe-5 cannot pass on current evidence |
| pe-5 | FAIL | MECHANICAL | FindingPolicy + complexity-identity built 2026-12-25; corpus v8 = 325 records, vendor-settled negatives 15 raw / 14 deduped vs ~50 needed; per-quantity TP/FP rates NOT fully calibrated and learner parked -> pe-2/pe-4/pe-5 cannot pass on current evidence |
| pot-1 | FAIL | PARTIAL | unsafe blocks outside ffi: 1; direct-recursion suspects (heuristic): 12 |
| pot-10 | FAIL | MECHANICAL | deny(warnings) in 21/22 crate roots; gate on commit not clean |
| pot-2 | FAIL | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 14 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | FAIL | MECHANICAL | functions > 60 lines: 60; worst: ('crates/mitred-graph/src/lib.rs', 'build_graph_in', 318) |
| pot-5 | FAIL | MECHANICAL | assertion density 1.00/function over 1102 functions (threshold 2.0) |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | smallest-scope is ATTESTATION-ONLY in the spec; no signed attestation in evidence |
| pot-7 | FAIL | PARTIAL | unwrap/expect in non-test code: 474 (14.3/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 2 (threshold 40) |
| pot-9 | FAIL | PARTIAL | raw-pointer deref patterns outside ffi: 2 (heuristic) |
