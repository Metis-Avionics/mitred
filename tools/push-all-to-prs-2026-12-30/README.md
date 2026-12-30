# Push-all-to-PRs programme — master pack — 2026-12-30

Leo's directives executed: (1) ALL work pushed to its appropriate PR;
(2) NO local bundles whatsoever — every bundle's history pushed and
verified on GitHub, then the bundle deleted; unverified bundles stay
as named blockers, never deleted.

## Headline — read this first

- **Pushed today:** 3 snapshot chunks + 2 new draft PRs (table §1).
  Every PR read back after writing (§2).
- **Bundles: 41 found, 0 deleted.** No bundle's tip could be verified
  on GitHub — including the 8 mitred bundles a first-pass inventory
  flagged as candidates: the parent re-check overturned that flag
  (exact-SHA `list_commits` → 404 and `search_commits` → 0 results for
  the sampled tips `fd0f7628…` and `d7e75785…`). The connector has no
  route that reproduces git history (a snapshot push mints a new
  commit SHA by construction), and no credentialed `git push` route is
  available to it. **Zero bundles were deleted, because zero bundles
  were verified.** Full per-bundle table: `bundles-inventory.md`.
- **Nothing merged, nothing published.** All snapshot PRs remain
  open/draft (theSix #16 open/ready as before) with their
  do-not-merge texts intact.
- Completeness statement is scoped in §5 — it is not "all pushed".

## 1. What was pushed today (2026-12-30, this programme)

| # | Target | Commit | Files | Bytes | Content |
|---|---|---|---|---|---|
| 1 | mitred PR [#5](https://github.com/Metis-Avionics/mitred/pull/5), branch `snapshot/finishing-2026-12-25` | `35adbac97a6a` | 29 UTF-8 | 1,064,769 staged | `tools/dec-streams-2026-12-29/`: IR fusion, corpus v8 (325 rows), december-streams master, P0 consolidation, DAG+x402, nine-repo cycles + Polars dataset (JSONL), engineering audit, github-resolve-all, ci-caldera-lanes record, quaternion audit, directus-fixes README. Omissions (labelled in PR comment): `*.pyc`, `*.parquet` (JSONL equivalents included), directus-fixes worktree + bundle |
| 2 | mitred PR #5, same branch | `55d692086592` | 67 UTF-8 | 489,941 staged | `tools/research-validate-extend-2026-12-30/`: research validation/extension lanes A–E + merged win/loss ledger. Omissions: `*.pyc`, `*.parquet` in lane-E work copies |
| 3 | directus-rs PR [#9](https://github.com/Metis-Avionics/directus-rs/pull/9), branch `snapshot/finishing-2026-12-25` | `95da4df1f3c4` | 3 UTF-8 | 263,983 | Exact remaining delta of local commit `654fbf1` (`fix/directus-next-2026-12-29`): `crates/api/src/management.rs`, `crates/api/tests/grc_control_test.rs`, `docs/SESSION_NOTES.md`. Parent content `3589841` was already on this branch, so no duplication. **This is not the union-3 merge** (still needs its execution-risk approval); PG replay still owed |
| 4 | theDAF — NEW draft PR [#75](https://github.com/Metis-Avionics/theDAF/pull/75), branch `ci/dependabot-split-2026-12-30` off main `ab702c77` | `2ba5f46759a5` | 1 | — | `.github/dependabot.yml` (new file; none existed): per-directory npm groups, apps/web auth chain isolated. From `ci-fixes-local-2026-12-29/fix2-dependabot/`, YAML-validated |
| 5 | theMQL — NEW draft PR [#16](https://github.com/Metis-Avionics/theMQL/pull/16), branch `ci/dependabot-split-2026-12-30` off main `97256d43` | `faa40b17e55d` | 1 | — | `.github/dependabot.yml` (new file; none existed): cargo groups split per family (rustls family together; jsonwebtoken, zip separate) |

Dated update comments posted on mitred #5
([comment](https://github.com/Metis-Avionics/mitred/pull/5#issuecomment-8212862638))
and directus-rs #9
([comment](https://github.com/Metis-Avionics/directus-rs/pull/9#issuecomment-8212865791))
labelling both chunks lossy with their omissions. Sync records saved
adjacent to each stage dir (`*.muse-github-snapshot-sync.json`).

Earlier today (previous lane, for the record): mitred #5 also received
the Dec-29 analysis packs (`752f1c7e`) and the quaternion
edition-2024 correction (`2c615ef2`).

## 2. PR readbacks after all writes (2026-12-30)

| PR | State | Head |
|---|---|---|
| mitred #5 | open, draft | `55d692086592` `snapshot/finishing-2026-12-25` |
| directus-rs #9 | open, draft | `95da4df1f3c4` `snapshot/finishing-2026-12-25` |
| theDAF #75 (new) | open, draft | `2ba5f46759a5` `ci/dependabot-split-2026-12-30` |
| theMQL #16 (new) | open, draft | `faa40b17e55d` `ci/dependabot-split-2026-12-30` |
| theSix #16 | open, ready (unchanged) | `11dfd9c9fb1f` — local tip `18d4fb8` fully snapshotted per PR body; no new theSix work existed to push |
| theDAF #69 | open, draft (unchanged) | `d4ebed9a6c38` — finishing line + early-Dec Python delta already on it |
| economic-prv #12 | open, draft (unchanged) | `a924534313ab` — local tip `9c87b53` fully snapshotted 2026-12-26 |
| theLiGI #8 | open, draft (unchanged) | `7070044d0bf2` — local tip `9ef15b3` snapshotted except its two workflow files (see §4) |

## 3. Bundles — zero-bundles directive: result

Inventory: **41 `.bundle` files** (20 in
`~/workspace/your_files/metis-finish-bundles/`, 21 under
`~/workspace/metis/`). Verify: **39 OK** (complete history),
**2 incremental** (directus-rs campaign-corpus + migration-gaps;
both need prerequisite `aef56fbe…`, itself bundle-only). Full table
with every ref/tip: `bundles-inventory.md`.

**Deleted: 0.** Deletion rule was push + verify GitHub head == bundle
tip, then delete. No bundle met it:

- 38 bundles: every non-base tip returns 404 / no PR head matches.
  The connector cannot reproduce the history — `push_files` creates a
  new commit from file contents, so the resulting head SHA can never
  equal the bundle tip. The only route that preserves these SHAs is a
  real `git push` from a credentialed clone, which the connector does
  not provide and which must not be replaced with a PAT in chat.
  These bundles are the *only* surviving copy of that history —
  deleting them unverified would destroy it, the opposite of the
  directive's intent.
- Correction to the inventory lane's first pass: it classified 8
  mitred bundles as "tips already on GitHub" from exact-SHA lookups.
  Parent re-verification with two independent methods
  (`list_commits?sha=` → 404; `search_commits hash:` → total_count 0,
  for tips `fd0f7628855c…` and `d7e757850da1…`) did **not** confirm
  presence, so the classification is withdrawn and all 8 stay.
- `mitred-main-89c5a4f.bundle` (SHA-1 graph): GitHub mitred is a
  SHA-256 repo; those SHAs cannot exist there at all.
- `optimizer-validation` and `recon-l5-l6` bundles: **no GitHub repo
  exists** for either — no destination; creating repos is a separate
  Leo decision.

**What unblocks zero bundles:** Leo pushes the bundles from a
credentialed clone (`git push` of each bundle's refs to its repo), or
grants a route with equivalent history-preserving write access. Each
bundle is listed in `bundles-inventory.md` with repo, refs and tips,
ready for that push; deletion follows verification per bundle.

## 4. What remains, and why

| Remain | Why |
|---|---|
| 41 bundles (above) | No history-preserving push route via connector; tips unverified on GitHub; not deleted |
| Workflow files: mitred sqlmap `security.yml` fix, theLiGI `9ef15b3` (2 files), Crossfyre template as a live workflow | GitHub App lacks `workflows` permission — connector writes 403. Leo push or permission grant. (The diffs themselves are on mitred #5 inside the ci-fixes-local pack record) |
| ~210 older finish packs (of 231 pack dirs; categorisation in `packs-categorisation.md`) | 157.2 GiB total across all packs, 90.2% binary by bytes — embedded clones' `target/`/`node_modules/`/`.git/`, not pack-authored content. The pack-authored text of the Dec-29/30 work is pushed (§1); older packs were already selectively pushed in the Dec-25/26 lanes (33 packs carry sync evidence). Bulk-pushing the remainder would snapshot build artefacts and repo copies, not work product; per-pack triage (push text / bundle-only / discard) remains a Leo decision. Suggested-target totals per pack are in `packs-categorisation.md` |
| Dirty worktrees (172 clones/worktrees inventoried, `local-repos-inventory.md`) | Uncommitted content is preserve-only by rule; nothing cleaned or discarded |
| Local branches whose tips are not on GitHub (per-clone list in `local-repos-inventory.md`) | Same history route problem as bundles: their content is represented in snapshot PRs where a finishing tip was snapshotted; their exact commits are not pushable via the connector |
| directus union-3 merge (lands `654fbf1` for real) | Separate execution-risk approval (H1) — snapshot in §1 item 3 is visibility, not the merge |
| Binaries/oversize in pushed packs (`*.parquet`, PDFs, data JSONs) | Snapshot route is UTF-8-text-only; labelled in each PR |

## 5. Completeness statement (scoped)

Against the named inventory — the 2026-12-30 quaternion/unpushed
audit's remainder list plus the two items Leo named in this
programme (IR-fusion chunk, dependabot PRs) plus the
research-validate-extend pack produced in parallel today:

- IR fusion ✅ pushed (mitred #5, `35adbac9`); corpus v8 ✅ pushed
  (same commit); Dec-29 streams/cycles/audit packs ✅ pushed (same
  commit); research-validate-extend ✅ pushed (`55d69208`);
  directus fix `654fbf1` content ✅ pushed to directus-rs #9
  (`95da4df1`); dependabot configs ✅ new draft PRs theDAF #75,
  theMQL #16.
- Already on their PRs before today, verified by readback: theSix
  #16, theDAF #69, economic-prv #12, theLiGI #8 (§2).
- **Not pushed, named blockers:** all 41 bundles (§3), all workflow
  files, dirty-worktree contents, and the bulk older finish packs
  (§4). It would be wrong to call this "all work pushed": everything
  that the connector route *can* carry from the named inventory is
  pushed and read back; the history-shaped remainder is blocked on a
  route only Leo can open.

## 6. Programme files

- `bundles-inventory.md` — all 41 bundles, refs, tips, verify, class.
- `packs-categorisation.md` — 268 finish entries, targets, sync proof.
- `local-repos-inventory.md` / `.json` — 172 clones/worktrees,
  branches, dirty counts, the `654fbf1` diff.
- Stage dirs + sync records: `stage-mitred-dec29/`,
  `stage-mitred-research-validate/`, `stage-directus-fix/`,
  `stage-dependabot-theDAF/`, `stage-dependabot-theMQL/`
  (each with adjacent `*.muse-github-snapshot-sync.json`).
