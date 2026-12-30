# Bundle inventory — zero-local-bundles programme

Generated 2026-12-30 (read-only inventory; nothing deleted, nothing pushed).

## Method

- Sweep: every `*.bundle` under `~/workspace` (per-top-level-directory `find`
  with `node_modules`/`target`/`.git` pruned; the two named locations plus
  `~/workspace/metis/tarballs/` and `~/workspace/metis/push-packages/`).
- Per bundle: size, `git bundle verify` (run in an empty scratch repo),
  `git bundle list-heads`.
- GitHub presence: GitHub connector read tool `list_commits` with
  `sha=<exact tip SHA>`, `perPage=1`, owner `Metis-Avionics`
  (`get_commit`/`list_branches`/`search_commits` are outside the connector's
  reviewed read set, so they were not used). A returned commit with the exact
  SHA = commit exists on GitHub; `404` = it does not. Method validated with a
  known-on-GitHub SHA (directus-rs `d10dccde…` returned) and negative
  controls (flipped-digit and foreign SHAs 404). All PRs (state=all) of all
  six repos were also listed: no PR head SHA or head branch matches any
  bundle primary tip except where noted for mitred.
- Local presence: plain reads of `.git/refs/**` and `.git/packed-refs` under
  `~/workspace/metis/` and `~/workspace/theSix/` (no fetch/push run).
  ⚠️ Many lane clones use a **local-path origin** (recorded in
  `finish/unpushed-work-audit-2026-12-25/lane-other-repos.md`), so a local
  `refs/remotes/origin/*` entry does **not** prove GitHub presence; the
  connector result is authoritative.

## Headline counts

- **41 bundles total** — 20 in `your_files/metis-finish-bundles/`, 21 under
  `~/workspace/metis/` (9 in `finish/*`, 6 in `finish/*/lanes|fixes`, 3 in
  `tarballs/`, 2 in `push-packages/`, 1 in `finish/dec-streams-*`).
- **Verify: 39 OK** ("records a complete history"). **2 incremental** —
  verify fails in an empty repo because prerequisite `aef56fbe…` is absent
  (see rows 10 and 17); that prerequisite is itself a bundle-only head and is
  NOT on GitHub.
- **Class (a) — every head tip already on GitHub: 8 bundles, all mitred
  (SHA-256).** Safe-to-delete candidates, subject to parent verification.
- **Class (b) — at least one head tip NOT on GitHub: 33 bundles.** Blockers.
  For every class-(b) bundle the blocker reason is the same mechanism: the
  exact commits exist only in local clones/bundles. A connector snapshot
  push (`push_files`) creates a **new** commit from file contents — the head
  SHA will differ and the bundle's history (parent chain, authorship,
  timestamps, merge structure) cannot be reproduced by a snapshot. Only a
  real `git push` of the bundle's history preserves these SHAs.
- Base refs that ARE on GitHub (but do not rescue their bundles):
  directus-rs `main d10dccde`, theDAF `main 3e24dea8` / `4717ac16`,
  theSix `main 9437315c`, economic-prv `master b319c80c`,
  theLiGI `main 921df35a`, mitred `main 64a4e5dd…` (SHA-256).

## Class (a) — tips already on GitHub (8)

All mitred (SHA-256 repo; GitHub `Metis-Avionics/mitred` is a SHA-256 repo —
its current main tip returned by the connector is 64-hex). Every head SHA
below was returned exactly by `list_commits`. Branch-name probing is not
available for this repo through the reviewed read tools (even `main` 404s
by name while the default commit list works), so presence is proven by
exact-SHA lookup, not by branch name. Two heads are additionally proven by
merged PRs: `837a7ff0…` = head of merged PR #2
(`governance/per-collection-matrix`), `b0f62816…` = head of merged PR #3
(`graduation/production-run`) — both appear as origin refs inside bundle 1.

| # | Bundle | Size (B) | Verify | Heads (ref → tip) | Local ref |
|---|---|---|---|---|---|
| 1 | `your_files/metis-finish-bundles/mitred-finish-2026-12-18.bundle` | 12,245,104 | OK, complete history, sha256 | 15 branch heads + 3 origin refs + worktree heads; tips incl. `main 64a4e5dd…`, `disposition/mitred-2026-12-19 bb036c27…`, `unhappy-path/mitred-2026-12-19 11325353…`, `origin/governance/per-collection-matrix 837a7ff0…` (PR #2), `origin/graduation/production-run b0f62816…` (PR #3) — **all 24 unique SHAs FOUND on GitHub** | `finish/mitred` clone holds the same refs |
| 2 | `your_files/metis-finish-bundles/mitred-merge-final-2026-12-19.bundle` | 12,358,404 | OK, sha256 | `merge/final-2026-12-19 d7e75785…`, `main 64a4e5dd…` — both FOUND | local heads in `finish/mitred` |
| 3 | `your_files/metis-finish-bundles/mitred-integrate-recon-compute-2026-12-25.bundle` | 12,528,386 | OK, sha256 | `integrate/recon-compute-2026-12-25 6474f736…`, `main 64a4e5dd…` — both FOUND | `finish/mitred` `refs/heads/integrate/recon-compute-2026-12-25` |
| 4 | `your_files/metis-finish-bundles/mitred-merge-failopen-sign-policy-2026-12-25.bundle` | 12,553,050 | OK, sha256 | `merge/failopen-sign-policy-2026-12-25 1d5bcfcd…`, `main 64a4e5dd…` — both FOUND | `finish/mitred` `refs/heads/merge/failopen-sign-policy-2026-12-25` |
| 5 | `your_files/metis-finish-bundles/mitred-merge-rig-executor-gate-2026-12-25.bundle` | 12,506,650 | OK, sha256 | `merge/rig-executor-gate-2026-12-25 cc79ee42…`, `main 64a4e5dd…` — both FOUND | local refs present (3 hits) |
| 6 | `your_files/metis-finish-bundles/mitred-merge-validation-p0-2026-12-25.bundle` | 12,473,555 | OK, sha256 | `merge/validation-p0-wiring-2026-12-25 bb61af03…`, `main 64a4e5dd…` — both FOUND | local ref present (1 hit) |
| 7 | `metis/finish/full-scope-mitred-2026-12-25/mitred-full-scope-2026-12-25.bundle` | 12,681,145 | OK, sha256 | `merge/full-scope-mitred-2026-12-25 fd0f7628…` — FOUND | local ref present (1 hit) |
| 8 | `metis/finish/remaining-work-2026-12-25/lanes/06-bundles/mitred-lane6-docs-2026-12-25.bundle` | 12,362,337 | OK, sha256 | `finish/lane6-mitred-docs-2026-12-25 01344a56…`, `merge/final-2026-12-19 d7e75785…` — both FOUND | `finish/mitred` `refs/heads/finish/lane6-mitred-docs-2026-12-25` |

## Class (b) — tip NOT on GitHub (33)

Blocker reason for every row below, unless a special reason is stated:
**exact tip SHA returns 404 from the GitHub connector and no PR head
matches it; the commit exists only locally. A connector snapshot push
creates a new commit with a different SHA and cannot reproduce this
history — only a real `git push` of the bundle/clone history can.**

### directus-rs (13)

| # | Bundle | Size (B) | Verify | Primary head(s) → tip | GitHub | Local ref |
|---|---|---|---|---|---|---|
| 9 | `metis/finish/dec-streams-directus-fixes-2026-12-29/directus-fixes-2026-12-29.bundle` | 2,405,598 | OK | `fix/directus-next-2026-12-29` → `654fbf13` | 404 | none found in searched ref files |
| 10 | `metis/finish/directus-12-8-parity-complete-2026-12-26/lanes/directus-advisory-hunt-2026-12-26.bundle` | 2,309,843 | OK | `hunt/advisory-12-8-2026-12-26` → `00580d6a` | 404 | none found |
| 11 | `metis/finish/directus-12-8-parity-complete-2026-12-26/lanes/oauth-ext-studio/oauth-ext-studio.bundle` | 2,402,671 | OK | `lane/oauth-ext-studio-2026-12-26` → `35898414` | 404 | none found |
| 12 | `metis/finish/directus-parity-automate-2026-12-26/lanes/directus-hunt-failopen-2026-12-26.bundle` | 2,132,222 | OK | `hunt/failopen-2026-12-26` → `6171f50d` | 404 | none found |
| 13 | `metis/finish/directus-parity-automate-2026-12-26/lanes/union-merge-2026-12-26.bundle` | 2,307,796 | OK | `merge/union-parity-2026-12-26` → `a4db087d` | 404 | remote-tracking copies in lane worktrees (local-path origin — not GitHub proof) |
| 14 | `metis/finish/directus-parity-continue-2026-12-25/directus-ndt-reconcile-2026-12-25.bundle` | 2,127,270 | OK | `HEAD` → `692aff64` | 404 | `refs/heads/reconcile/threat-hunt-abc-settings-2026-12-25` in `mitred-ndt-wt` clone |
| 15 | `metis/finish/directus-remaining-defensive-2026-12-25/directus-remaining-defensive-2026-12-25.bundle` | 2,070,912 | OK | `HEAD` → `37e86a2b` | 404 | `refs/heads/fix/auth-defensive-2026-12-25` in lane clones |
| 16 | `metis/finish/directus-rs-name-empty-fix-2026-12-25/directus-rs-fix-2026-12-25.bundle` | 1,954,723 | OK | `fix/name-empty-validation-2026-12-25` → `7bc00fa0` | 404 | `finish/directus-rs` local branch, same name |
| 17 | `metis/finish/directus-strangler-audit-2026-12-25/directus-rs-campaign-corpus-2026-12-25.bundle` | 2,007 | **FAIL — incremental**, prerequisite `aef56fbe` absent | `campaign/corpus-2026-12-25` → `9ef0a6ff` | 404 (tip and prerequisite both) | `refs/heads/campaign/corpus-2026-12-25` in strangler-audit clone |
| 18 | `metis/finish/mitred-training-corpus-migration-2026-12-25/fixes/directus-rs-migration-gaps-2026-12-25.bundle` | 12,055 | **FAIL — incremental**, prerequisite `aef56fbe` absent | `fix/migration-gaps-2026-12-25` → `657d9e3e` | 404 | `refs/heads/fix/migration-gaps-2026-12-25` in strangler-audit clone |
| 19 | `your_files/metis-finish-bundles/directus-rs-finish-2026-12-18.bundle` | 1,837,547 | OK | 9 heads: `main d10dccde` (on GitHub), `finish/tempo-2026-12-18 0ae9b290`, `outstanding/integration 1aeb2136`, `outstanding/ops-bridge-d bac809da`, `outstanding/workflows 9ce3189d`, `outstanding/schema-nuclei 09f8a72c`, `outstanding/conformance a62bc25e`, `outstanding/milestones 2d718f5a`, `unhappy-path/directus-rs-2026-12-19 24f972b6` | all non-main heads 404 | all exist as local branches in `finish/directus-rs` |
| 20 | `your_files/metis-finish-bundles/directus-rs-fix-name-empty-2026-12-25.bundle` | 1,954,780 | OK | `fix/name-empty-validation-2026-12-25` → `7bc00fa0` (+ `main d10dccde`) | tip 404 | as row 16 (same tip as row 16's bundle) |
| 21 | `your_files/metis-finish-bundles/directus-rs-fix-unhappy-failopen-2026-12-25.bundle` | 1,958,557 | OK | `fix/unhappy-failopen-lane-c-2026-12-25` → `aef56fbe` | 404 | remote-tracking copies in lane worktrees (local-path origin) |
| 22 | `your_files/metis-finish-bundles/directus-rs-full-scope-2026-12-25.bundle` | 2,077,358 | OK | `merge/full-scope-2026-12-25 45fb5504`, `lane-directus-graphql ccebb2fe`, `lane-directus-nested-relational 5b014aed`, `lane-directus-schema-diff-apply ceb17a0c`, `lane-writer eaa9b003`, `merge/rungs-2026-12-25 6ebadd92` | all 404 | local branches / remote-tracking copies in lane clones |
| 23 | `your_files/metis-finish-bundles/directus-rs-merge-final-2026-12-19.bundle` | 1,943,388 | OK | `merge/final-2026-12-19` → `74819391` (+ `main d10dccde`) | tip 404 | `finish/directus-rs` local branch, same name |
| 24 | `your_files/metis-finish-bundles/directus-rs-merge-rungs-2026-12-25.bundle` | 2,028,585 | OK | `merge/rungs-2026-12-25` → `6ebadd92` | 404 | `refs/heads/merge/rungs-2026-12-25` in lane clones |

### theDAF (4)

| # | Bundle | Size (B) | Verify | Primary head(s) → tip | GitHub | Local ref |
|---|---|---|---|---|---|---|
| 25 | `your_files/metis-finish-bundles/theDAF-decisions-major-2026-12-25.bundle` | 1,165,400 | OK | `decisions/thedaf-major-2026-12-25` → `e22f1f85` (+ `main 3e24dea8`, on GitHub) | tip 404 | `metis/theDAF` local branch, same name |
| 26 | `your_files/metis-finish-bundles/theDAF-merge-final-2026-12-19.bundle` | 1,163,808 | OK | `merge/final-2026-12-19` → `529bc289` (+ `main 3e24dea8`) | tip 404 | `finish/theDAF` local branch, same name |
| 27 | `metis/push-packages/theDAF-feat-daf-security-hardening-b12a3b2.bundle` | 799,033 | OK | `feat/daf-security-hardening` → `b12a3b23` | 404 | `metis/theDAF` local branch, same name |
| 28 | `metis/tarballs/theDAF-feat-daf-security-hardening-07279f5.bundle` | 658,084 | OK | 10 heads incl. `feat/daf-security-hardening 07279f58`, `feat/daf-http-better-auth`/`feat/native-thesix-hierarchy 708275dc`, `fix/daf-audit-blockers 5b92dd57`, `fix/daf-auditlog-rls 8cee7329`, `fix/hardening 46e16c67` (+ `main 4717ac16`, on GitHub) | all non-main heads 404 | `708275dc` exists as local branches in `metis/theDAF`; others not found in searched ref files |

### theSix (4)

| # | Bundle | Size (B) | Verify | Primary head(s) → tip | GitHub | Local ref |
|---|---|---|---|---|---|---|
| 29 | `your_files/metis-finish-bundles/theSix-decisions-rebase-2026-12-25.bundle` | 1,296,100 | OK | `decisions/thesix-rebase-2026-12-25` → `18d4fb89` (+ `main 9437315c`, on GitHub) | tip 404 | `metis/theSix` local branch, same name |
| 30 | `your_files/metis-finish-bundles/theSix-merge-final-2026-12-19.bundle` | 1,294,781 | OK | `merge/final-2026-12-19` → `468e4088` (+ `main 9437315c`) | tip 404 | `metis/theSix` local branch, same name |
| 31 | `metis/push-packages/theSix-feat-hierarchy-alignment-dcce870.bundle` | 1,273,990 | OK | `feat/hierarchy-alignment` → `dcce8704` | 404 | `metis/theSix` local branch, same name |
| 32 | `metis/tarballs/theSix-feat-hierarchy-alignment-07a76f4.bundle` | 1,247,197 | OK | `feat/hierarchy-alignment`/`feat/six-tls`/`fix/hardening` → `07a76f4d`, tags `v0.2.0 45d47ea4`, `v0.2.1 d4564f43`, `v0.2.2 cd9fb14f`, `v0.2.3 5c30552d` (+ `main 9437315c`) | branch tip 404; tag SHAs are annotated-tag objects — commits API peels them to commits that exist on GitHub, but the tag objects/refs themselves could not be confirmed with the reviewed read tools | tags exist locally in `metis/theSix`; branch tip not found in searched ref files |

### economic-prv (3)

| # | Bundle | Size (B) | Verify | Primary head(s) → tip | GitHub | Local ref |
|---|---|---|---|---|---|---|
| 33 | `your_files/metis-finish-bundles/economic-prv-merge-final-2026-12-19.bundle` | 356,546 | OK | `merge/final-2026-12-19` → `253eb3a6` (+ `master b319c80c`, on GitHub) | tip 404 | `finish/economic-prv` local branch, same name |
| 34 | `your_files/metis-finish-bundles/economic-prv-merge-final-2026-12-25.bundle` | 356,546 | OK | identical to row 33 (byte-identical refresh, per bundles README) | tip 404 | as row 33 |
| 35 | `metis/finish/remaining-work-2026-12-25/lanes/06-bundles/economic-prv-lane6-p7-2026-12-25.bundle` | 357,621 | OK | `finish/lane6-prv-p7-2026-12-25` → `9c87b53c`, `merge/final-2026-12-19` → `253eb3a6` | both 404 | both exist as local branches in `finish/economic-prv` |

### theLiGI (3)

| # | Bundle | Size (B) | Verify | Primary head(s) → tip | GitHub | Local ref |
|---|---|---|---|---|---|---|
| 36 | `your_files/metis-finish-bundles/theLiGI-merge-final-2026-12-19.bundle` | 207,228 | OK | `merge/final-2026-12-19` → `b86aeda2` (+ `main 921df35a`, on GitHub) | tip 404 | `finish/theLiGI` local branch, same name |
| 37 | `your_files/metis-finish-bundles/theLiGI-merge-final-2026-12-25.bundle` | 207,228 | OK | identical to row 36 | tip 404 | as row 36 |
| 38 | `metis/finish/unpushed-work-audit-2026-12-25/theLiGI-scaffold-ci-2026-12-25.bundle` | 207,717 | OK | `scaffold/fail-closed-2026-12-19` → `9ef15b35`, `merge/final-2026-12-19` → `b86aeda2`, `main 921df35a` | non-main heads 404 | both exist as local branches in `finish/theLiGI` |

### mitred SHA-1 tarball (1) and local-only repos (2)

| # | Bundle | Size (B) | Verify | Primary head(s) → tip | GitHub | Local ref |
|---|---|---|---|---|---|---|
| 39 | `metis/tarballs/mitred-main-89c5a4f.bundle` | 407,383 | OK (sha1) | `main` → `89c5a4f4`, worktree heads `91dd6b5e`, `48fe06d0` | all 404 — **special reason:** this is the old SHA-1 mitred graph; GitHub `Metis-Avionics/mitred` is a SHA-256 repo, so these SHAs cannot exist there. A snapshot would create new SHA-256 commits, not these. | none found in searched ref files |
| 40 | `metis/finish/unpushed-work-audit-2026-12-25/optimizer-validation-2026-12-25.bundle` | 18,616 | OK | `master` → `b16486db` | **No GitHub repo exists** for optimizer-validation (per `lane-other-repos.md` in the same directory: local-only repo, no remote). A snapshot cannot apply — there is no destination repo, and creating one is a separate decision. | local ref present (1 hit) |
| 41 | `metis/finish/unpushed-work-audit-2026-12-25/recon-l5-l6-2026-12-25.bundle` | 13,142 | OK | `feat/l5-l6-reconciliation-2026-12-25` → `e5695ea6`, `fix/unhappy-failopen-lane-b-2026-12-25` → `567e6fa2` | **No GitHub repo exists** for the L5/L6 recon crate (same source as row 40: local-only, no remote; intended mitred integration, not yet integrated). No snapshot destination exists. | `e5695ea6` local ref present (1 hit); `567e6fa2` not found in searched ref files |

## Notes for the parent verifier

- Nothing was deleted, pushed, fetched, or cloned. `git bundle verify` /
  `list-heads` were run against the bundle files only, in an empty scratch
  repo under `/tmp`.
- Class (a) rests on exact-SHA commits-API lookups (with negative controls),
  not on branch names, because `list_branches`/`get_commit` are outside the
  connector's reviewed read set. Before deleting any class-(a) bundle, a
  branch-level confirmation (e.g. `git ls-remote` from a credentialed clone,
  or `get_commit` via an approved `call-tool`) would close the last gap:
  presence of the commit object vs. reachability from a named branch.
- Duplicate-content bundles: rows 16/20 (same directus-rs tip), 33/34 and
  36/37 (byte-identical 19→25 refreshes), 22/24 (rungs tip shared).
- The two incremental bundles (rows 17–18) are only usable on top of a repo
  that already has `aef56fbe…` — which itself survives only in row 21's
  bundle and local lane clones. Treat rows 17, 18, 21 as one unit.
