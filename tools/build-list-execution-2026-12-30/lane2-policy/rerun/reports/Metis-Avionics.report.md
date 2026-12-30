# Metis-Avionics — policy/Power-of-Ten evidence report
commit `` · version `None` · checker `0.2.0-lane2-prototype` · verdict **REFUSED** (certificate REFUSED)

| Rule | Status | Decidability | Detail |
|---|---|---|---|
| mv-1 | UNPROVABLE | MECHANICAL | no local clone; Cargo.toml version not mechanically read |
| mv-2 | PASS | MECHANICAL | certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal |
| mv-3 | PASS | MECHANICAL | bootstrap baseline set: first-ever verification run for this repo (no prior ledger entry); cadence clock starts now |
| mv-4 | PASS | MECHANICAL | this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded; all pre-existing ledger entry hashes recompute |
| pe-1 | UNPROVABLE | MECHANICAL | no gate evidence in manifest |
| pe-2 | NOT-APPLICABLE | MECHANICAL | Baseline: applies only to repos carrying a finding-policy surface (mitred). Repos opt in per-repo with reason recorded. |
| pe-3 | UNPROVABLE | MECHANICAL | no policy records and no fail-closed attestation in evidence |
| pe-4 | NOT-APPLICABLE | MECHANICAL | Baseline: complexity-identity applies to mitred-bearing repos only. |
| pe-5 | NOT-APPLICABLE | MECHANICAL | Baseline: corpus consistency applies to mitred-bearing repos only. |
| pot-1 | UNPROVABLE | PARTIAL | no local clone in scope; source not mechanically evaluated |
| pot-10 | UNPROVABLE | MECHANICAL | no local clone in scope; source not mechanically evaluated |
| pot-10c | UNPROVABLE | ? | no local clone in scope; source not mechanically evaluated |
| pot-10e | UNPROVABLE | ? | no local clone in scope; source not mechanically evaluated |
| pot-2 | UNPROVABLE | PARTIAL | no local clone in scope; source not mechanically evaluated |
| pot-3 | UNPROVABLE | PARTIAL | no local clone in scope; source not mechanically evaluated |
| pot-4 | UNPROVABLE | MECHANICAL | no local clone in scope; source not mechanically evaluated |
| pot-5 | UNPROVABLE | MECHANICAL | no local clone in scope; source not mechanically evaluated |
| pot-6 | UNPROVABLE | ATTESTATION-ONLY | no local clone in scope; source not mechanically evaluated |
| pot-7 | UNPROVABLE | PARTIAL | no local clone in scope; source not mechanically evaluated |
| pot-8 | UNPROVABLE | PARTIAL | no local clone in scope; source not mechanically evaluated |
| pot-9 | UNPROVABLE | PARTIAL | no local clone in scope; source not mechanically evaluated |
