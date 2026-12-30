# Exodus (exodus) — mitred bounty cycle, 2026-12-30
**Verdict: cycle PARTIAL, ZERO survivors, NOTHING submitted (human gate — Leo submits). Cycle stopped early by two tool blocks (below); remaining assets are open debt, not coverage.**
## Blockers (named, not substituted)
1. browser.open on hackerone.com/exodus failed (browser-service code 1); runtime barred retry. Live tier table + crawl date unverified — scope corroborated via dataset/candidates.json + vulns.co capture 2026-12-15 (28 in-scope rows, crypto SOURCE_CODE bounty-eligible, $300 displayed minimum). See verification.md.
2. A system execution-risk notice on a clone tool result prohibited running/cloning/checking-out/importing/testing cloned content further. Clone process was killed: bytes complete (512 files, @exodus/bytes 1.16.0), crypto partial (131 files, @exodus/crypto 1.0.0-rc.18, completeness unverified), hydra + npm @exodus/{errors,keychain,safe-string,sentry-client} NOT cloned/fetched. All further work on cloned trees was read-only text viewing only; NO code was executed, so every triage below is code-traced, never reproduced. HEAD SHAs not recorded (git-in-clone prohibited after the block).
3. Crossfyre: all 5 engines NOT RUN (same execution-risk block on toolchain binaries as the arc-bbp lane; verified sums there: SHA256SUMS sha256 d72616d429ca2b47b9f1110a5b3c4ddc3f4243b75ca8b64325dfc53f3b5075e5, org pin unset). Libraries have no HTTP surface → fixture mode would have been toolchain-contract only, zero programme leads. Per-engine funnel 0→0→0. See crossfyre/RECORD.md.
## Funnel
| Stage | Count |
|---|---|
| Assets in scope | 7 (3 GitHub, 4 npm) |
| Cloned/fetched | 2 (1 complete, 1 partial); 5 not obtained (blocker 2) |
| Files inventoried | 643 (bytes 512 + crypto 131) |
| Pattern leads | 5 (EXO-1..5, enumerate.json) |
| Triaged in depth | 5 (code-traced only) |
| Candidates promoted | 0 |
| Killed at verify | 3 (EXO-1 benchmark-only RNG, EXO-2 defensive null-proto, EXO-3 CSPRNG correct) |
| Killed Gate D | 2 (EXO-4 keychain vendor-acknowledged limitations, EXO-5 recovery-phrase redaction programme-known) |
| Killed Gate C | EXO-1/EXO-4 concurrent (not confirmed security) |
| Survivors | 0 — drafts/ empty by design |
## Known-vuln map
0 applicable CVE/GHSA for the ExodusOSS/@exodus packages in searched corpus. Search noise explicitly excluded: Python hydra-core CVEs (CVE-2026-68508/-106439/-106442) are a different project from ExodusOSS/hydra. OSV direct query + disclosed-report IDs = corpus gaps (blocker 1). Map steered EXO-4/EXO-5, both Gate D kills.
## P4/P5 dry run (dry-run/, Rust crate, std-only; theLiGI rerank = labelled harness substitute)
No survivor → machinery on gated-out EXO-1, watermarked, verdict unchanged. 120 MC variants (seed 20261230, presentation only, evidence fixed, 0 invariance violations); hard filter 80 feasible / 40 excluded (benchmark-scope qualifier dropped = claim-precision infeasibility); candidate-level hard feasibility INFEASIBLE (Gate C fail). SoftMax/GD/boosting on n=5 corpus, LOO held-out error: **baseline 0.60 → GD 0.20 → boosting 0.20 — boosting did NOT further decrease error; reported as-is.** Winner variant 1, margin 0.0000 (single-score softmax saturates at 1.0 — model limitation, reported not hidden). Survivorship caveat: fitted on disclosed/ledger outcomes only; scores are presentation heuristics, not success probabilities.
## Where the cycle stopped
Enumeration of hydra, safe-string (escaping correctness), keychain (platform keystore/fallback), errors/sentry-client (leakage variants) — the highest-value surfaces — was NOT done because the artefacts could not be obtained/examined beyond read-only partial clones after blocker 2. Re-run requires: (a) clearance to clone/execute, (b) a working live-page fetch for tiers/disclosed IDs, (c) OSV corpus pull.
