# Gate record — ARC-1

**Candidate:** arc-remote-signer v1 gRPC signer (host service on 0.0.0.0:10340, production config TLS and client-auth disabled) signs arbitrary caller-supplied messages with the validator key: no caller authentication/authorisation, no message-type binding, no double-signing (watermark) protection.
**Repo / HEAD:** circlefin/arc-remote-signer @ a95f05b2d8e90af0bc9e890efd9ee7bc8b51b5b0

## Source → sink story (verify stage)
- Source: any caller who can reach TCP 10340 sends `SignRequest{message}` — proto `arc/signer/v1/signer.proto` carries ONLY `bytes message` (no kind/height/round/replica, no identity).
- Boundary: `internal/app/service/signer/v1/signer.go` `Service.Sign` checks only nil/empty message + ready state, forwards to enclave; `internal/enclave/service/enclave/enclave.go` `SignMessage` signs with the installed key. No auth interceptor in `internal/app/public/public.go`; TLS/mTLS exist but are OPTIONAL and disabled in `configs/app.production.yaml` (host 0.0.0.0, tls.enabled=false, clientAuth.enabled=false).
- Sink/harm: signatures on arbitrary — including mutually conflicting — consensus messages under a validator identity: equivocation / consensus-safety risk if the port is reachable beyond the validator process.
- Minimum-privilege evidence: the ONLY privilege needed is network reachability to the signer port. No credential, token, or client certificate is required under the shipped production config. BUT reachability itself presumes the attacker is already on the validator host / private validator network segment — the signer's documented deployment model (architecture.md: malachite → sidecar) treats that segment as trusted.
- Reproduction: **CONFIRMED locally** (loopback/in-process only, no live infrastructure). Harness `harness/harness_arc1_test.go` (copy; original run inside the clone at `internal/app/service/signer/v1/harness_arc1_test.go`) drives the REAL `Service.Sign` with a real Ed25519 key behind the enclave interface, bare `context.Background()` (no credentials/metadata): two conflicting messages (`vote:height=100,round=0,value=AAA` / `...=BBB`) both signed, both signatures verify against the validator public key — equivocation oracle demonstrated. Clean control in the same test: empty message → `InvalidArgument`; uninitialised service → `Internal`. Run result 2026-12-30: `TestHarnessARC1_UnauthenticatedArbitraryAndConflictingSigning PASS`, plus upstream `TestSign_ForwardsOnlyMessageAfterInitialization`, `TestSign_ValidatesRequestAndReadyState`, `TestSign_SanitizesEnclaveError` PASS (package scope: internal/app/service/signer/v1). Toolchain: go1.25.5 + buf v1.50.0 generated the pb code (proto/pb is not committed upstream).

## Framework / defence mapping
- CWE-862 (Missing Authorization), CWE-862/863 family; CWE-338 n/a. Secondary: CWE-862 → improper access control on a security-critical function.
- ATT&CK: T1552/T1553-adjacent n/a for chain validators; mapped primarily as CWE + consensus equivocation (BFT safety violation). Defence: enable mTLS (clientAuth) by default, bind loopback/private interface only, adopt v2-style watermarked signing (kind/height/round + persistent watermark + replica identity) in the standalone signer, refuse arbitrary-message signing (sign only structured consensus payloads).

## Gate D — duplicate check
Sources queried (2026-12-30): HackerOne arc-bbp page + dataset (disclosed_reports=0 in dataset; mirrors show disclosed activity), hacktivity mirrors (bugbounty.wiki / bountyhunte.rs), web search for Arc/Circle disclosed reports, OSV.dev full lockfile corpus (known-vuln-map.md: 64 unique dependency IDs, none naming this issue), GitHub Advisory Database REST (rate-limited — corpus gap recorded), repo changelogs/issues in clones, arc-node CHANGELOG + remote-signer client source.
Nearest prior work:
1. **arc-node v0.9.0 (vendor's own changelog + `crates/remote-signer/src/error.rs`)**: v2 protocol sends kind/height/round with every request "so the signer can refuse conflicting messages", adds a persistent watermark, and the client explicitly states falling back to v1 "would bypass the watermark entirely". The vendor KNOWS v1 has no conflict protection and has shipped the successor design.
2. HackerOne #3578199 (malachite vote flooding) and #3966160 (Arc RPC tracer DoS) — different surfaces, not this issue.
Why it differs from a fresh finding: it doesn't, materially — the gap is a documented, vendor-acknowledged property of the legacy v1 protocol with a shipped v2 remedy in the sibling repo. Submitting the v1 observation as a novel vulnerability invites a duplicate/informative close (the exact loss-ledger failure Leo's 2026-12-30 rule exists to prevent).
**Gate D verdict: DUPLICATE (vendor-known design limitation, remedy shipped in arc-node v0.9.0 v2 protocol) — KILLED at Gate D.**

## Gate C — classification (recorded concurrently)
Minimum-privilege analysis cuts against a clean security classification: exploitation requires pre-existing presence on the validator's trusted network segment; the enclave trust model documents the host→signer hop as an internal trust domain, and v1's semantics are version-specific legacy behaviour superseded by v2.
**Gate C classification: engineering observation / version-specific behaviour — NOT confirmed security vulnerability. Would independently fail Gate C.**

## Matchgorithm feasibility (hard constraints)
Gate D pass = false; Gate C confirmed-security = false → candidate **INFEASIBLE** for submission, excluded exactly (not low-ranked). Used, clearly labelled, as the DRY-RUN candidate for the report-variant Monte Carlo machinery (dry-run/). Gate verdict unchanged by the dry run.
