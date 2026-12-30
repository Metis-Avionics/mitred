# Notion — verification

Scope: asset "Github Repositories or other public artifacts owned by makenotion" (OTHER, eligible_for_bounty=true, empty instructions); public subset only. Org listing pulled from GitHub API (resolved, 2026-12-30): most public repos are forks of upstream projects — excluded from candidate space (upstream Gate D by construction). First-party repos cloned and read: notion-sdk-js (@ HEAD = release 5.35.2), notion-mcp-server, notion-cookbook.

Verification mode: **code-traced only**. N1 died at Gate D (known/fixed class, fix verified present at HEAD in Client.ts). N2 died at Gate C (documented opt-in unsafe flag). See gate-records/N1-N2-kills.md. Gate D sources resolved: OSV 0 for @notionhq/client and @notionhq/notion-mcp-server; GitHub Advisory API 0 for both repos.

Crossfyre (P2): not run — recorded with reason in enumerate.json.
P4/P5: no survivors; dry run not performed in this lane.

**Result: cycled (first-party public repos). 2 candidates, 0 survivors. Nothing submitted — human gate with Leo.**
