# December worktree audit — 8–26 Dec 2026 — 2026-12-26

Plain verdict: **yes, remains exist, and they are now all named.
Nothing was cleaned, deleted, committed or pushed in this audit
(read-only local inventory). The current finishing lines are on
GitHub as draft PRs; what remains local is (1) 11 unique dirty
worktrees, (2) full git history in bundles, (3) workflow files and
binaries the connector cannot carry, (4) branches outside pushed
tips, and (5) ~185 finish packs / early packs / prototypes with no
GitHub home. Do not clean the local workspace until the preserve
list below is either pushed, bundled or explicitly discarded by
Leo.**

## Method / scope

- Walked `~/workspace/metis` + `~/workspace/theSix` (symlink to
  `metis/theSix`, counted once): **171 git dirs found, 35 external**
  (bounty clones, Directus Node oracles, Crossfyre — not Leo work
  to push), **135 unique own repos/worktrees**.
- Per worktree: branch, HEAD, `git status --porcelain` modified +
  untracked counts, stash list. Evidence: `git-inventory.json`
  in this pack (dirty file samples included).
- Cross-checked against prior verified packs
  `github-push-verify-2026-12-26`, `early-dec-unpushed-2026-12-26`,
  `unpushed-work-audit-2026-12-25` and the PRs created since
  (theDAF #70 daf-ts, Python delta on #69, medallion benefit on
  mitred #5). PR state itself was not re-read in this lane;
  counts below are local evidence.

## Headline counts

- **124 of 135 own worktrees clean, 11 dirty, 0 stashes anywhere.**
- Dirty totals: 65 modified files, 13 untracked entries
  (unique-worktree basis; symlink duplicate excluded).
- `~/workspace/metis/finish/`: 185 pack dirs, 174 with README —
  the great majority are local-only evidence/prototype packs,
  not repo snapshots.
- 20 bundles in `~/workspace/your_files/metis-finish-bundles/`
  plus lane bundles inside packs — full-history route, Leo pushes.

## On GitHub (draft, lossy-labelled, unmerged)

mitred #5 (tip `2b3b6a4` + medallion-benefit tools) and skill #4;
directus-rs #9 (`3589841`, parity not 100% stated in body);
theSix #16 (`18d4fb8` + README edit); theDAF #69 (`fbe961e`
medallion + Python oxigraph/helix delta) and #70 (daf-ts subdir);
economic-prv #12 (`9c87b53`); theLiGI #8 (`9ef15b3`, workflow fix
itself not on branch). theMQL/seven: no local clone, GitHub is
frontier.

## Dirty worktrees — classify before any clean

| Worktree | HEAD | Dirty | Classification |
|---|---|---|---|
| directus donkey wave-d wt | `6ebadd9` | 5M+3U (tus/studio/storage) | **Preserve, then discard candidate** — superseded by landed import/export/tus lane; diff-check in Jan, do not push (would regress) |
| directus NDT auth-providers wt | `c73a756` | 13M+4U | **Preserve, then discard candidate** — superseded by landed OAuth lane |
| directus NDT websockets wt | `7b011cf` | 7M+2U | **Preserve, then discard candidate** — superseded by landed websockets 21/22 |
| full-scope mitred wt | `fd0f762` | 2U (`skills/`, lint script) | **Discard candidate** — already on mitred PR #4/#5 |
| finish/mitred (scanner lanes) | `27a969a` | 12M mitred-pdf + board inputs | **Preserve** — board-reporting edits; crate exists in pushed tip but these exact edits were never pushed; diff vs tip before discarding |
| mitred-rules | `71b6efb` | 3M fixtures/tests | **Preserve** — pipeline-rule fixture edits, uniqueness unproven |
| thesix-rebase wt | `18d4fb8` | 1M README | **Discard candidate** — README edit included in PR #16 snapshot |
| old mitred main clone | `d439eea` (11 Dec) | 18M+2U dashboard/disclosure/validation | **Preserve as archive** — early line superseded by Rust finishing line; bundle before any delete |
| mitred-py scaffold | `91dd6b5` (10 Dec) | 1M `.gitignore` | **Discard candidate** — Python scaffold superseded, labelled |
| old theDAF clone | `b12a3b2` (11 Dec) | 1M README | **Preserve** until diffed vs PR #69 tree |
| old theSix clone | `a6b30a0` | 2M README + `theSix.toml` | **Preserve** — README matches rebase wt (pushed), but `theSix.toml` edit differs from rebase wt and is **not** in PR #16 |

## Committed but not on GitHub

1. **Full history, every repo** — snapshots carry no commits,
   deletions, modes, symlinks or binaries. Bundles are the route.
2. **Workflow files, every repo** — App lacks `workflows`
   permission; includes theLiGI CI fix itself.
3. **Binaries/oversize** — mitred 3 data JSONs + 4 PDFs,
   economic-prv 1 `.pyc`, daf-ts favicon/env/node_modules excluded.
4. **directus-rs advisory lane `00580d6`** — outside PR #9 tip,
   labelled; needs union merge + gate + replay (automated next).
5. **mitred branches outside tip**: compute seam `e1cdd80`
   (integrated via `6474f73`), lane6 docs `01344a5`, parked
   ambulo/doorward proofs, mc-fallback `efb52e1`.
6. **theSix/theLiGI old branches** — cherry-equivalent/superseded,
   labelled in PR bodies.
7. **No GitHub home**: optimizer-validation `b16486d`, L5/L6 recon
   bundles, early packs (production-readiness, publish-gate,
   helix-dev, osint, threat-graph, security-gates, daf-wrapup,
   hardening, team-analysis, toolchain), push-packages/tarballs,
   and the prototype packs under `finish/` (Rig context cache,
   medallion Python, hybrid/startup/living, digital twins,
   parallel recommender, etc.). These are evidence, not lost
   code — but cleaning deletes them.

## Clean-up rule (recommended, Leo decides)

- **Push**: nothing new required before parking; January
  automated-next is advisory union merge, then snapshot update.
- **Preserve**: every dirty worktree above except the three
  discard candidates, all bundles, all `finish/` packs, early
  packs, bounty evidence. Archive/bundle before deleting any
  old clone.
- **Discard candidates** (only after Leo confirms): full-scope
  `skills/` duplicate, thesix-rebase README duplicate, mitred-py
  `.gitignore`, and the three superseded directus lane worktrees
  after a January diff-check against landed lanes.
- Target dirs / node_modules / venvs are regenerable and are the
  safe clean; cargo-overstay per repo as established.

## Human gates only

Workflows permission; bundle pushes for full history; merge/close/
publish; confirming discard candidates; daf-ts long-term home.
Everything else is automated January work.
