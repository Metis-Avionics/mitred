# Source packs used (all under ~/workspace/metis/finish/)

- `blockers-improvements-2026-12-26/README.md` — P0 diagnosis: consolidation/proof-debt/human-gate blockers, not design.
- `directus-12-8-parity-complete-2026-12-26/README.md` + `lanes/oauth-ext-studio.md`, `lanes/pg-gate-matrix.md`, `lanes/union2.md`, `lanes/advisory-hunt.md` (via parent README) — union a4db087 ≈50.5% of 39 surfaces; full gate 817/1 workspace scope; shares/auth PG bug; OAuth tip 3589841 scoped gates; union-2 execution-risk block.
- `nplus1-blockers-fix-2026-12-26/README.md` — N+1 branch f9366ce off 6ebadd9, scoped gates only (engine_fixture 11/11, api lib 45/45, schema lib 22/22 — crate/fixture scope); DAG receipts prototype 10/10 prototype-package scope, Rust crate 5/5 crate scope, both in-pack, not in mitred tip.
- `full-scope-finish-2026-12-25/README.md` + `full-scope-mitred-2026-12-25/README.md` + `full-scope-directus-2026-12-25/README.md` + `full-scope-platform-repos-2026-12-25/README.md` — fd0f762 / 45fb550 (840/0/2 workspace scope) / theSix 18d4fb8 415/0/17 all-features workspace scope / theDAF e22f1f8 314/0/0 default workspace scope / economic-prv 253eb3a 141/0/0 workspace scope / theLiGI b86aeda blocked; bundle hashes recomputed matching 2026-12-25; clone-verify blocked execution-risk.
- `dec-worktree-audit-2026-12-26/README.md` + `git-inventory.json` — 135 own worktrees, 124 clean / 11 dirty, 0 stashes; 185 finish packs; preserve/discard classification.
- `dec-remains-push-2026-12-26/README.md` — archive draft PRs #17 theSix, #6 mitred, #71 theDAF, #10 directus-rs (advisory files archived, not integrated).
- `daf-medallion-push-verify-2026-12-26/README.md` — medallion fbe961e on e22f1f8, byte-identical on PR #69 head d4ebed9; crate gates 7 unit + 3 integration, crate scope.
- `engineering-audit-issues-2026-12-29/README.md` — same-day GitHub-main audit: theDAF issues #73 (PostgresCache TTL), #74 (worker durability), theSix #18 (Redis BLOCKING_IO), #19 (move-docs drift) filed. Baselines there are GitHub main SHAs, NOT local finishing tips — do not conflate.

Limits: no new tests run in this audit; no repo modified; gates are cited pack evidence with scope labels, never transferred across tips.
