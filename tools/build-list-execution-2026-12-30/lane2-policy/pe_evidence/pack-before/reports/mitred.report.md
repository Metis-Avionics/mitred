# mitred — policy/Power-of-Ten evidence report
commit `d439eeaadc24` · version `0.1.0` · checker `0.2.0-lane2-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| mv-1 | PASS | MECHANICAL | version 0.1.0 from workspace.package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | bootstrap baseline set: first-ever verification run for this repo (no prior ledger entry); cadence clock starts now |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded; all pre-existing ledger entry hashes recompute |
| pe-1 | UNPROVABLE | MECHANICAL | no gate evidence in manifest |
| pe-2 | UNPROVABLE | MECHANICAL | repo carries a policy surface but no policy records in evidence |
| pe-3 | UNPROVABLE | MECHANICAL | no policy records and no fail-closed attestation in evidence |
| pe-4 | UNPROVABLE | MECHANICAL | repo carries a policy surface but no policy records in evidence |
| pe-5 | UNPROVABLE | MECHANICAL | repo carries a policy surface but no policy records in evidence |
| pot-1 | FAIL | PARTIAL | unsafe blocks outside ffi: 1; direct-recursion suspects (heuristic): 12 |
| pot-10 | FAIL | MECHANICAL | code leg pot-10c=FAIL; evidence leg pot-10e=FAIL (parent = worse leg) |
| pot-10c | FAIL | ? | deny(warnings)/forbid present in only 21/22 crate roots |
| pot-10e | FAIL | ? | gate evidence bound to checked commit but no gate conclusion=pass |
| pot-2 | FAIL | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 14 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | FAIL | MECHANICAL | functions > 60 lines: 62; worst: ('crates/mitred-graph/src/lib.rs', 'build_graph_in', 314) |
| pot-5 | FAIL | MECHANICAL | assertion density 1.00/function over 1102 functions (threshold 2.0) |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | smallest-scope is ATTESTATION-ONLY; no pot-6 attestation in evidence |
| pot-7 | FAIL | PARTIAL | unwrap/expect in non-test code: 474 (14.4/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 2 (threshold 40) |
| pot-9 | FAIL | PARTIAL | raw-pointer deref patterns outside ffi: 2 (heuristic) |
