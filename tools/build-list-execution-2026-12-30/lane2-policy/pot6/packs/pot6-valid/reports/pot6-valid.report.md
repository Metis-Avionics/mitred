# pot6-valid — policy/Power-of-Ten evidence report
commit `` · version `None` · checker `0.2.0-lane2-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| mv-1 | FAIL | MECHANICAL | no semver version found at repo root (found: None) |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | bootstrap baseline set: first-ever verification run for this repo (no prior ledger entry); cadence clock starts now |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded; all pre-existing ledger entry hashes recompute |
| pe-1 | UNPROVABLE | MECHANICAL | no gate evidence in manifest |
| pe-2 | NOT-APPLICABLE | MECHANICAL | Baseline: applies only to repos carrying a finding-policy surface (mitred). Repos opt in per-repo with reason recorded. |
| pe-3 | UNPROVABLE | MECHANICAL | no policy records and no fail-closed attestation in evidence |
| pe-4 | NOT-APPLICABLE | MECHANICAL | Baseline: complexity-identity applies to mitred-bearing repos only. |
| pe-5 | NOT-APPLICABLE | MECHANICAL | Baseline: corpus consistency applies to mitred-bearing repos only. |
| pot-1 | PASS | PARTIAL | unsafe blocks outside ffi: 0; direct-recursion suspects (heuristic): 0 |
| pot-10 | UNPROVABLE | MECHANICAL | code leg pot-10c=UNPROVABLE; evidence leg pot-10e=UNPROVABLE (parent = worse leg) |
| pot-10c | UNPROVABLE | ? | no crate roots (lib.rs/main.rs) found |
| pot-10e | UNPROVABLE | ? | no clean gate bound to the checked commit in evidence (evidence commit none vs head unknown) |
| pot-2 | PASS | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 0 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | PASS | MECHANICAL | functions > 60 lines: 0 |
| pot-5 | FAIL | MECHANICAL | assertion density 0.00/function over 0 functions (threshold 2.0) |
| pot-6 | PASS | ATTESTATION-ONLY | valid attestation by lane2-demo-signer (prototype HMAC, NOT-PRODUCTION), expires 2027-01-29 |
| pot-7 | PASS | PARTIAL | unwrap/expect in non-test code: 0 (0.0/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 0 (threshold 40) |
| pot-9 | PASS | PARTIAL | raw-pointer deref patterns outside ffi: 0 (heuristic) |
