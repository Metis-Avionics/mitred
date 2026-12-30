# chainlink — Batch 1 lane D deep verification, 2026-12-30
Prior state: 4,969 files inventoried, 462 stored leads (pattern-scan-rust), 0 candidates promoted.
Method note: a runtime execution-risk check fired on this lane's cloned trees. Recorded, never worked around: no code was executed, built, or git-processed in any clone; verification below is code-trace from the stored enumeration data plus plain file viewing only. Execution-based verification is execution_blocked for this lane.

## P1 refresh
Prior corpus reused: OSV `@chainlink/contracts` 0 vulns, OSV `github.com/smartcontractkit/chainlink` 0 vulns. Disclosed corpus gold: chainlink 2 rows (feed-covered). GitHub Advisory repo-scoped API: UNRESOLVED (rate-limited pack-wide; stored cloudflare GHSA pulls in this pack are rate-limit error bodies, same egress). No NON-DUPLICATE verdict is claimed for anything in this lane.

## Deep-verified top leads (code-traced at the cloned HEAD)
1. **deserialisation — 1 stored lead, VERIFY KILL.** Sole hit is a test function name in `core/services/registrysyncer/orm_test.go:24` (`TestRegistrySyncerORM_InsertAndRetrieval`). No deserialisation sink exists behind it.
2. **tls-verification-off — 17 stored leads, VERIFY KILL / Gate C engineering observation.** All shipped-code hits are the operator-facing `InsecureSkipVerify` client option: plumbed from CLI/config (`core/cmd/app.go:114`, `core/cmd/shell.go:619-636`, `core/cmd/oidc_device_auth.go`), emits a warning log when on ("InsecureSkipVerify is on, skipping SSL certificate verification"), defaults off, and the OIDC path carries a dedicated refusal test (`TestOIDCDeviceLogin_RefusesInsecureSkipVerify`). Minimum-privilege gate: reaching it requires the node operator's own configuration — the operator is the only victim of their own setting. Not a CONFIRMED_SECURITY issue.
3. **sql-construction (7) + ssrf-request-construction (19) — VERIFY KILLS (class-level).** SQL hits are a GraphQL query literal in a CI action and `execute(...)` test calls in vault/workflow tests. SSRF hits are `.github/.agents/skills/` workflow-monitor scripts and their unit tests (mocked `urlopen`, fixed api.github.com URL) — CI tooling, not node software, no attacker-controlled URL.
4. **shell-exec shipped-code sample — VERIFY KILL at sampled level.** Non-test hits concentrate in `core/scripts/cre/environment/` — operator-run local CRE dev-environment tooling executing fixed commands (`go`, `docker`, `gh`, `brew`) and operator-supplied config values, with gosec annotations stating the operator controls the values. No remote/unprivileged path traced. Sampled, not exhaustive.

## Funnel (this lane)
Stored leads 462 → deep-traced top classes: deserialisation 1/1, tls 17/17, sql 7/7, ssrf 19/19, shell-exec sampled → candidates promoted 3 (CL-B1-1..3, class records) → killed at Verify 3 classes (+1 sampled class) → Gate D kills 0 (nothing survived verify to gate) → Gate C kills 1 (CL-B1-1) → **survivors 0**.
Crossfyre (P2): not run — no loopback surface established; 0 leads claimed. P4/P5: no survivors; dry run not performed in this lane (debt).

## Exactly where the lane stopped
Stopped after the four highest-signal classes were deep-traced. Remaining stored classes (secret-handling 60, authz-check 60, crypto-signing 60, fs-path 60, symlink 48, xss 46, archive-extraction 24) were NOT deep-verified lead-by-lead — authz/crypto samples read as design documentation of authorisation checks in `core/capabilities/` (confidentialrelay/vault enforce signed-owner authorisation), but that is a sample, not a clearance. Open debt recorded in batch1-ledger.jsonl.
