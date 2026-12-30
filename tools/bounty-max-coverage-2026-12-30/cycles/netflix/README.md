# Netflix — mitred bounty cycle, 2026-12-30 (batch 2, rerank #17)

Programme: HackerOne `netflix`. **HUMAN GATE: nothing submitted; Leo submits.** Local-only; no live-target testing.

## Funnel
- Scope verified (`verification.md`): 30 assets; open source in scope is exactly **Zuul (Primary), Atlas (Secondary), Spectator (Secondary)** — all other Netflix OSS explicitly out of scope.
- P1 map (`known-vuln-map.md`): OSV 0 for all three projects' Maven coordinates; two Zuul-name-space CVEs correctly attributed (Spring Cloud's CVE-2021-22113 — different codebase; Netty CVE-2021-21295 — fixed in zuul PR #980) and pre-killed at Gate D (`gate-records/kills.md`).
- Clone/enumeration: **BLOCKED** — batch clone stage terminated by the runtime execution-risk stop before the Netflix clones began. 0 files, 0 leads (`enumerate.json`).
- Candidates: **0**. Crossfyre: NOT RUN (Zuul target-mode is the batch's best re-run prospect). Survivors: **0**. `drafts/` empty.
