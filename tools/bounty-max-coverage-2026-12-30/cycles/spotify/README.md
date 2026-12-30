# Spotify / Backstage — mitred bounty cycle — 2026-12-30

Plain verdict: **scope confirmed, Backstage core in scope and bounty-eligible, but ZERO survivors. The cycle stopped at Gate D / Gate C — nothing is submittable, nothing was submitted (human gate: Leo submits).**

Standing prerequisite (Leo, 2026-12-30): known-vuln map first for every programme attack — see `known-vuln-map.md` (OSV sample: 71 advisories / 32 packages, plus GitHub advisories page; counts are floors). Machinery rule: pipeline machinery in Rust, no Python pipeline code (ranking/matchgorithm harnesses are Rust; Python was used only for OSV API fetching/formatting of the map).

## Funnel
- Repos cloned: 1 — backstage/backstage, shallow (--depth 1), HEAD `8c1415048ea17ae1857183e995456842c43643b5` (2026-12-30), 13,221 files (7,951 .ts/.tsx), working tree 321 MB excl. .git.
- Leads generated: 426 pattern file-hits (non-test) across 6 pattern classes (URL fetch 145, path/file 104, proxy 62, template 55, command exec 38, auth middleware 22) + Crossfyre 0 (not run, below).
- Leads triaged: 7 candidate stories deep-read (~30 files).
- Candidates: 7 (C1–C7).
- Kills at verify: C1 (fix present in HEAD), C2 (defence present in HEAD), C3 (sanitizer hardened, no new variant), C4 (known/fixed class).
- Kills at Gate D (DUPLICATE): C1 CVE-2026-24048/GHSA-q2x5-4xjx-c6p9; C2 GHSA-472h-9c5j-prrr + GHSA-9ghw-48h5-v2w5; C3 CVE-2026-106558 cluster; C4 CVE-2026-24046; C5 GHSA-27GW-FW83-XFPP. C6 Gate D UNRESOLVED (not submittable by rule).
- Kills at Gate C: C6 (engineering observation / unresolved, minimum-privilege unproven), C7 (engineering observation — 303 redirect not followed, fail-closed).
- Survivors: **0**. Drafts in `drafts/`: none (empty by design). No execution-based reproduction was run: monorepo install forbidden (resource rule) and an execution-risk flag was raised on the cloned tree this session — all verification is labelled **code-traced, not executed**.

## Crossfyre (leads only, never verdicts)
Engines NOT RUN — named blockers in `crossfyre/README.md`: tarball download incomplete, sha256 mismatch vs sums (observed sums-file sha256 `d72616d429ca2b47b9f1110a5b3c4ddc3f4243b75ca8b64325dfc53f3b5075e5`; template org pin unset, not invented), no serve seam without monorepo install, execution-risk flag on clone.
Per-engine funnel (leads → survivors): toolmark 0→0, plessor 0→0, voyage-active 0→0, doorward (parked) 0→0, ambulo (parked) 0→0. Manual pattern leads: 426 file-hits → 0 survivors.

## Report-variant Monte Carlo + Matchgorithm (DRY RUN, prototype scope)
No survivor, so the machinery was demonstrated on gated-out C6 in `dry-run/` — watermarked DRY RUN, gate verdict unchanged.
- Variants: 48 Monte-Carlo samples (seed 20261230, Rust LCG), 16 unique presentation combos; factual content FIXED/identical across variants.
- Ranking: real theLiGI `theligi_topic::rank` + graph-primitive rerank (harness substitute, labelled — theLiGI has no rerank function). Rerank winner V28 (score clamped 1.05, margin 0.00 — tie at clamp, reported honestly); exact-selection winner by base score V39 (0.8952).
- Features: triage clarity, impact legibility, reproduction completeness, duplicate-differentiation sharpness.
- Matchgorithm HARD layer (CP-SAT-shaped exact boolean checking, hand-rolled — no solver library; exhaustive exact selection): candidates feasible 0/7, infeasible excluded 7 (C1–C7, incl. C6 — layer working as designed); variants feasible 48/48 (evidence invariance held), excluded 0.
- SOFT layer held-out error (n=24 dataset, 16 train / 8 held-out, disclosed outcomes + ledger, analyst-scored features): before fitting 0.500 → after gradient descent 0.000 → after boosting 0.000. **Boosting did NOT further decrease error vs GD — settled result, reported as-is.** GD decrease on an 8-entry held-out set is weak evidence.
- Survivorship caveat: model/features derive from disclosed outcomes only (paid/surviving visible; duplicates/informatives under-represented) — prototype scope throughout.

## Files
verification.md (scope/bounty), known-vuln-map.md/.json, enumerate.json, gate-records/C1–C7, crossfyre/README.md, dry-run/ (Rust harness + variant-ranking.json + matchalgorithm.json + DRY-RUN-winner-draft.md), ledger.jsonl.
