# Certificate-status delta — before vs after (Lane 2 fixed checker)

Scope: 9 real repos, same subjects/paths as certification pack; before = canonical pack final reports (checker 0.1.0-prototype); after = lane rerun pack (checker 0.2.0-lane2-prototype, fresh lane ledger, mitred evidence merged with B5 stage pe2/pe5 blocks; no other evidence changed; no attestations fabricated for real repos)

**Totals: before 0 issued / 9 refused → after 0 issued / 9 refused.**
Refusals narrowed per-repo but no certificate was force-issued; every repo still has genuine blocking rules.

| Repo | Blocking before | Blocking after | Rule status changes (before → after) |
|---|---|---|---|
| Metis-Avionics | 14 (mv-1, mv-3, pe-1, pe-3, pot-1, pot-10, pot-2, pot-3, pot-4, pot-5, pot-6, pot-7, pot-8, pot-9) | 13 (mv-1, pe-1, pe-3, pot-1, pot-10, pot-2, pot-3, pot-4, pot-5, pot-6, pot-7, pot-8, pot-9) | mv-3: FAIL→PASS; pot-10c: —→UNPROVABLE; pot-10e: —→UNPROVABLE |
| directus-rs | 10 (pe-1, pe-3, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-7, pot-9) | 10 (pe-1, pe-3, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-7, pot-9) | pot-10: UNPROVABLE→FAIL; pot-10c: —→FAIL; pot-10e: —→UNPROVABLE |
| economic-prv | 9 (pe-1, pe-3, pot-1, pot-10, pot-4, pot-5, pot-6, pot-7, pot-9) | 9 (pe-1, pe-3, pot-1, pot-10, pot-4, pot-5, pot-6, pot-7, pot-9) | pot-10c: —→FAIL; pot-10e: —→FAIL |
| mitred | 12 (pe-1, pe-2, pe-4, pe-5, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-7, pot-9) | 10 (pe-1, pe-4, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-7, pot-9) | pe-2: FAIL→PASS; pe-5: FAIL→PASS; pot-10c: —→FAIL; pot-10e: —→FAIL |
| seven | 14 (mv-1, mv-3, pe-1, pe-3, pot-1, pot-10, pot-2, pot-3, pot-4, pot-5, pot-6, pot-7, pot-8, pot-9) | 13 (mv-1, pe-1, pe-3, pot-1, pot-10, pot-2, pot-3, pot-4, pot-5, pot-6, pot-7, pot-8, pot-9) | mv-3: FAIL→PASS; pot-10c: —→UNPROVABLE; pot-10e: —→UNPROVABLE |
| theDAF | 7 (pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-9) | 8 (pe-1, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-9) | pe-1: PASS→UNPROVABLE; pot-10c: —→FAIL; pot-10e: —→UNPROVABLE |
| theLiGI | 8 (pe-3, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-9) | 8 (pe-3, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-9) | pot-10c: —→FAIL; pot-10e: —→FAIL |
| theMQL | 14 (mv-1, mv-3, pe-1, pe-3, pot-1, pot-10, pot-2, pot-3, pot-4, pot-5, pot-6, pot-7, pot-8, pot-9) | 13 (mv-1, pe-1, pe-3, pot-1, pot-10, pot-2, pot-3, pot-4, pot-5, pot-6, pot-7, pot-8, pot-9) | mv-3: FAIL→PASS; pot-10c: —→UNPROVABLE; pot-10e: —→UNPROVABLE |
| theSix | 7 (pot-1, pot-2, pot-4, pot-5, pot-6, pot-7, pot-9) | 9 (pe-1, pot-1, pot-10, pot-2, pot-4, pot-5, pot-6, pot-7, pot-9) | pe-1: PASS→UNPROVABLE; pot-10: PASS→FAIL; pot-10c: —→FAIL; pot-10e: —→UNPROVABLE |

## Reading the changes (honest attribution)
- **mitred pe-2 FAIL→PASS, pe-5 FAIL→PASS**: B5 `policy_evidence` stage evidence (structured, recomputed from corpus v8). pe-4 stays FAIL (legacy summary; no complexity matrix in corpus data).
- **mv-3 FAIL→PASS on theMQL/seven/Metis-Avionics**: B4(b) bootstrap fix — the lane rerun pack has a fresh ledger, so these are first-ever runs in this pack: PASS-with-note 'bootstrap baseline set', not FAIL. In the canonical pack their mv-3 FAIL was the bootstrap artefact compounded by empty commit.
- **pot-10 legs now visible everywhere** (pot-10c/pot-10e are new rows; they block only through the parent).
- **theSix pot-10 PASS→FAIL**: deliberate tightening — pot-10c now requires deny(warnings)/forbid in ALL crate roots (theSix: 1/14). The old code passed on any single root. This is a definition change, flagged in PATCHLOG.md, not newly discovered code debt alone.
- **directus-rs pot-10 UNPROVABLE→FAIL**: the B4(a) unmasking on a real repo — code leg FAILs (3/23 roots), so the parent is a real FAIL instead of a masked UNPROVABLE.
- **theDAF/theSix pe-1 PASS→UNPROVABLE and blocking-count increases**: NOT a checker change — both local clones' HEADs moved after the canonical run (theDAF e22f1f8→b12a3b2, theSix 18d4fb8→a6b30a0), so the canonical gate evidence is stale against the checked commit. Fail-closed working as designed.
- **pot-6 unchanged on all 9 real repos (UNPROVABLE)**: no attestations exist for real repos and none were fabricated; the B9 intake is proven on fixtures only. pot-6 remains a blocking rule in every real refusal until Leo's reviewers sign attestations.
