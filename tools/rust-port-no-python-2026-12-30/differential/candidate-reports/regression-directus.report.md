# regression-directus — policy/Power-of-Ten evidence report
commit `` · version `0.1.0` · checker `0.1.0-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| be-1 | PASS | MECHANICAL | known-CVE corpus pulled 2026-12-30 from 3 source(s), 480 records, candidate NO_MATCH |
| be-2 | PASS | MECHANICAL | Gate D NON-DUPLICATE on 2026-12-30 with search evidence (nearest prior: none found) |
| be-3 | FAIL | MECHANICAL | be-3 REFUSED: Gate C classification is ENGINEERING_OBSERVATION, not CONFIRMED_SECURITY — only a confirmed security issue may be submitted as one |
| mv-1 | PASS | MECHANICAL | version 0.1.0 from package |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | FAIL | MECHANICAL | no prior re-verification of this commit in the maintenance ledger (first certification run establishes the baseline; cadence clock starts now) |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded |
| pe-1 | UNPROVABLE | MECHANICAL | no gate evidence in manifest |
| pe-2 | NOT-APPLICABLE | MECHANICAL | Baseline: applies only to repos carrying a finding-policy surface (mitred). Repos opt in per-repo with reason recorded. |
| pe-3 | UNPROVABLE | MECHANICAL | no policy records and no fail-closed attestation in evidence |
| pe-4 | NOT-APPLICABLE | MECHANICAL | Baseline: complexity-identity applies to mitred-bearing repos only. |
| pe-5 | NOT-APPLICABLE | MECHANICAL | Baseline: corpus consistency applies to mitred-bearing repos only. |
| pot-1 | PASS | PARTIAL | unsafe blocks outside ffi: 0; direct-recursion suspects (heuristic): 0 |
| pot-10 | UNPROVABLE | MECHANICAL | deny(warnings) in 1/1 roots; no clean gate bound to the checked commit in evidence (evidence commit none vs head unknown) |
| pot-2 | PASS | PARTIAL | bare `loop {` blocks (bound not mechanically provable for each): 0 |
| pot-3 | PASS | PARTIAL | Box::leak/mem::forget/Box::into_raw outside ffi: 0 (named patterns only; general post-init allocation is attestation) |
| pot-4 | PASS | MECHANICAL | functions > 60 lines: 0 |
| pot-5 | PASS | MECHANICAL | assertion density 2.00/function over 1 functions (threshold 2.0) |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | smallest-scope is ATTESTATION-ONLY in the spec; no signed attestation in evidence |
| pot-7 | PASS | PARTIAL | unwrap/expect in non-test code: 0 (0.0/kloc, threshold 5.0) |
| pot-8 | PASS | PARTIAL | macro_rules! definitions: 0 (threshold 40) |
| pot-9 | PASS | PARTIAL | raw-pointer deref patterns outside ffi: 0 (heuristic) |
