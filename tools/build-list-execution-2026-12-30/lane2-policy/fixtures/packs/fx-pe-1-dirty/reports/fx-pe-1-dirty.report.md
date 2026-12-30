# fx-pe-1-dirty — policy/Power-of-Ten evidence report
commit `7b3119313a4a` · version `0.1.0` · checker `0.2.0-lane2-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| mv-1 | PASS | MECHANICAL | version 0.1.0 from package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | bootstrap baseline set: first-ever verification run for this repo (no prior ledger entry); cadence clock starts now |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded; all pre-existing ledger entry hashes recompute |
| pe-1 | UNPROVABLE | MECHANICAL | 1 gate(s) recorded but bound to 0000000stale, not the checked commit 7b3119313a — stale evidence |
| pe-2 | PASS | MECHANICAL | structured policy record consistent: per-quantity rates recorded; privilege/performance contexts separate |
| pe-3 | PASS | MECHANICAL | suppression_allowed=false in policy records |
| pe-4 | PASS | MECHANICAL | structured policy record consistent:  |
| pe-5 | PASS | MECHANICAL | structured policy record consistent: corpus v8 fixture slice, internally consistent |
| pot-1 | PASS | PARTIAL | unsafe blocks outside ffi: 0; direct-recursion suspects (heuristic): 0 |
| pot-10 | UNPROVABLE | MECHANICAL | code leg pot-10c=PASS; evidence leg pot-10e=UNPROVABLE (parent = worse leg) |
| pot-10c | PASS | ? | deny(warnings)/forbid present in 1/1 crate roots |
| pot-10e | UNPROVABLE | ? | no clean gate bound to the checked commit in evidence (evidence commit 0000000stale vs head 7b3119313a) |
| pot-2 | PASS | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 0 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | PASS | MECHANICAL | functions > 60 lines: 0 |
| pot-5 | PASS | MECHANICAL | assertion density 3.00/function over 1 functions (threshold 2.0) |
| pot-6 | PASS | ATTESTATION-ONLY | valid attestation by lane2-fixture-signer (prototype HMAC, NOT-PRODUCTION), expires 2027-01-29 |
| pot-7 | PASS | PARTIAL | unwrap/expect in non-test code: 0 (0.0/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 0 (threshold 40) |
| pot-9 | PASS | PARTIAL | raw-pointer deref patterns outside ffi: 0 (heuristic) |
