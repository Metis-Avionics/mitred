# Verification — Bitwarden (bitwarden) — reentry-code-1, 2026-12-30

Status: **BLOCKED (execution_blocked) — triage-only, NOT cycled. VDP programme (offers_bounties=false, all assets eligible_for_bounty=false).**
- Clone/enumeration: execution-risk check flagged third-party code; no clone/build/test/execution, no workaround. Advisory-traced verification only.
- Scope verified from reentries.json: 16 named repos (clients, server, ios, android, directory-connector, key-connector, mcp-server, sdk-sm, sdk-go, self-host, helm-charts, splunk, sm-action, terraform-provider-bitwarden-secrets, sm-ansible, sm-kubernetes). Self-host QA/dev images out of scope per asset text. In-scope count 29.
- Crossfyre (P2): not run — no loopback surface without a clone; 0 leads claimed.
- Candidates: B-C1..B-C4 Gate D duplicates (IDs in gate records); B-C5 Gate C/scope kill (Vaultwarden ≠ Bitwarden); B-C6 unresolved, Gate D UNRESOLVED except the CVE-2020-15879 SSRF class which is a known duplicate.
- P4/P5: 0 survivors, not applied.
- Human gate: nothing submitted; VDP in any case.
