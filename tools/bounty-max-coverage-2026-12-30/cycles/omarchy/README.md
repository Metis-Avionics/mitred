# Omarchy — mitred bounty cycle, 2026-12-30 (bounty-max-coverage, batch 2, rerank #11)

Programme: HackerOne `omarchy`. **HUMAN GATE: nothing submitted; Leo submits.** Local-only; no live-target testing. Standing prerequisites P1–P5 applied (`../STANDING-PREREQUISITES.md`).

Scope (`verification.md`): single SOURCE_CODE asset `github.com/omacom/omarchy`, bounty Medium $250 / High $750 / Critical $1,500; upstream-dependency and docs/example findings out of scope for payment. Corroborated by H1 page text via search + bugbounty.fyi (policy read 16 Dec 2026) + vulns.co (2026-12-15) + dataset; direct live fetch not completed this batch — re-verify before any submission.

## Funnel
- **P1 known-vuln map first** (`known-vuln-map.md`): 2 known classes — CVE-2026-134935/GHSA-4p88-4hgh-4356 (privileged-chown symlink LPE, in the out-of-scope sibling `omarchy-pkgs` repo, fixed 1.0.0-4) and the docker-group-by-default LPE (fixed 4.0.1, public writeup).
- Clone: `omacom/omarchy` shallow clone **completed** (8,198 working-tree files) — then a **runtime execution-risk check fired on the cloned content**; per standing rule the clone was not processed further (no execution, no git operations, no Rust enumeration over it).
- Leads: full enumeration **blocked** (see `enumerate.json`). Pre-stop delivered text covered the two mapped classes at HEAD.
- Candidates promoted: **0**. Gate record OMA-1: docker-group class killed at Verify (fix present and hardened at HEAD; Gate D duplicate-class); privileged-chown variant in the in-scope repo UNRESOLVED (blocked) and gated out.
- Crossfyre (P2): NOT RUN, 0 programme leads — no serveable loopback HTTP surface in scope (`crossfyre/RECORD.md`).
- Survivors: **0**. `drafts/` empty. P4/P5 dry run: not run (optional, no time after the blocked enumeration; verdicts unaffected).
