# Gate record CB1-1 — ECDSA-2PC malicious-participant classes

- Candidate: any ECDSA-2PC keygen/signing key-compromise candidate in the
  classes disclosed by Coinbase (malicious participant).
- Possibility-space reference: code-trace of src/cbmpc/protocol/ecdsa_2p.cpp
  at HEAD 0842040 (v0.3.0), this lane, 2026-12-30.
- Gate D sources queried:
  - Repo security advisories (GitHub API, coinbase/cb-mpc): 1 hit —
    GHSA-h3cp-c5xm-jjj8 (saved ../ghsa-repo-advisories-2026-12-30.json).
  - Repo security advisories (coinbase/cb-mpc-go): 0.
  - NVD keyword cb-mpc: 0 (re-queried 2026-12-30; prior nvd-cbmpc.json 0).
  - OSV (cb-mpc-go): {}.
  - Local disclosed corpus: 80 Coinbase reports, 0 cb-mpc.
  - Global GHSA DB (prior ghsa-cbmpc.json): UNRESOLVED — rate-limit error
    body; failing source named, superseded by repo-scoped pull above.
- Nearest prior: GHSA-h3cp-c5xm-jjj8 — keygen issue fixed v0.1.1, signing
  issue fixed v0.2.2, both malicious-participant ECDSA-2PC key-security
  issues; signing issue originally reported via HackerOne (99poros).
- **Gate D verdict: DUPLICATE (GHSA-h3cp-c5xm-jjj8)** for any pre-fix form.
- Verify at HEAD: fixes present in substance — interactive valid-Paillier
  proof at keygen (ecdsa_2p.cpp:161–195), curve.check on peer points,
  final signature verification (:408). No unpatched variant traced.
- Gate C: not reached (duplicate + fixed at HEAD).
- suppression_allowed=false
