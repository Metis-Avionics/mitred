# TRON DAO — mitred bounty cycle, 2026-12-30 (batch 2, rerank #15)

Programme: HackerOne `tron_dao`. **HUMAN GATE: nothing submitted; Leo submits.** Local-only; no live-target testing; no testing against TRON networks (programme also bars it).

## Funnel
- Scope verified (`verification.md`): single SOURCE_CODE asset `tronprotocol/java-tron` (all branches), Low $2,000 / Medium $10,000 / High $25,000 / Critical $100,000 — the richest table in batch 2.
- P1 map (`known-vuln-map.md`): the field is **publicly worked over** — a public TVM storage-collision disclosure (with PoC) and a public third-party audit (Dec 2026) publishing 3 HIGH + ~13 lower findings across exactly the in-scope areas (precompiles, PBFT sync, JSON-RPC). Four classes gated out in advance at Gate D (`gate-records/kills.md`).
- Clone/enumeration: **BLOCKED** — clone interrupted by the runtime execution-risk stop; partial clone unused; 0 files enumerated (`enumerate.json`).
- Candidates: **0**. Crossfyre: NOT RUN (no local surface; target-mode plausibly feasible on a cleared re-run — java-tron serves HTTP locally). Survivors: **0**. `drafts/` empty.
