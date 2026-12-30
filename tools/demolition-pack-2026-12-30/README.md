# Demolition pack — stale & prunable, AST analysis + tree shaking — 2026-12-30

**This is a proposal. Nothing in any repo was deleted, edited or cleaned.**
Demolition itself runs later, per repo, with a green-gate proof after each cut.
Leo's no-clean rule stands for everything in §7 until he decides.

## Method and evidence discipline

- **Dependency class is anchored on cargo-machete 0.10.1** (installed and run
  this session on every clone; full output in `evidence/machete/<repo>.txt`).
  Machete is the baseline evidence for unused dependencies, per Leo's ruling —
  it already anchors directus-rs's DRS-G1 machete slot gate.
- **AST/structural analysis covers what machete cannot see** — dead items,
  orphaned modules, stale features, commented-out code, cross-repo duplicates:
  `src/analyse2.py` (mod-tree reachability from crate roots, org-wide
  identifier consumer search across all six trees, manifest/feature
  cross-reference, normalised-content duplicate hashing). Raw output:
  `evidence/analysis.json`. This is structural analysis, not a compiler; its
  limits are stated where they bite (see the two corrected false orphans, §3).
- **Confidence classes** (same discipline as quarantine/CI work):
  `PROVEN-DEAD` (test-cut verified) · `NO-CONSUMER-FOUND` (org-wide search,
  no consumer) · `STALE-SUPERSEDED` (a named survivor replaces it) ·
  `UNCERTAIN` (listed as questions, never candidates). Dynamic dispatch,
  trait objects, FFI, macros and feature-unification deps are automatic
  UNCERTAIN unless positively resolved — and §2 shows why.
- **Published-crate rule:** an unused item in a published crate is public API.
  Removing it is a breaking change and is flagged as such, never lumped with
  internal dead code.
- **Scope of trees analysed** (local clones, heads as of 2026-12-30):
  theDAF `b12a3b2` (feat/daf-security-hardening), theSix `a6b30a0`
  (unhappy-path/thesix-2026-12-19), mitred `d439eea` (main, 2026-12-11),
  economic-prv `3970707`, directus-rs `0ae9b29` (2026-12-18),
  theLiGI `921df35` (2026-12-01). theMQL, seven and the org repo have **no
  local clone** — no AST claims are made for them; their entries are
  inventory-only (§7). Clone heads lag GitHub in known places (mitred and
  directus-rs especially); findings are against these trees and must be
  re-based before any cut.

## 1. Headline results

| Repo | .rs files | Lines | Machete: crates/deps flagged | AST deps agreeing | Orphan files (corrected) | No-consumer internal items | No-consumer public-API items* | Uncertain items | Commented-out code |
|---|---|---|---|---|---|---|---|---|---|
| theDAF | 80 | 20,366 | 2 / 2 | 2 | 0 | 0 | 33 | 10 | 1 block, 6 lines |
| theSix | 85 | 32,561 | 1 / 1 | 1 | 0 | 6 (xtask visibility) | 41 | 8 | 0 |
| mitred | 90 | 34,145 | 10 / 27 | 6 | 0 | 0 | 237 | 10 | 0 |
| economic-prv | 55 | 10,771 | **0 / 0 — clean** | 0 | 0 | 0 | 55 | 8 | 0 |
| directus-rs | 198 | 81,398 | 6 / 12 | 9 | 0 | 17 (xtask visibility) | 150 | 18 | 0 |
| theLiGI | 72 | 8,389 | 38 / 96 | 94 | 0 | 0 | 139 | 61 | 0 |

\* Public-API items are **not** demolition candidates by default — see §4.
Totals: machete flags **138 unused dependencies** across 57 crates;
the two methods agree on the dependency class almost everywhere they overlap
(theLiGI 94 AST vs 96 machete is the strongest cross-check).

**The single largest finding is not dead code — it is scaffold weight in
theLiGI** (§5) and **dependency declarations ahead of wiring in mitred**
(§5). The mature trees (theDAF, theSix, economic-prv) are lean: economic-prv
is machete-clean, and theDAF's only two flags are one refuted false positive
and one tool-crate item.

## 2. Test-cuts — the discipline working both ways

Two scratch test-cuts were run (scratch copies under `scratch/`, repos
untouched). They point in opposite directions, which is the point.

### 2.1 REFUTED — `proc-macro2` in ast-extract (theDAF + theSix vendored copies)

Machete and the AST cross-reference **both** flagged `proc-macro2` as unused
in `ast-extract` (no textual use in `src/`). Test-cut: removed it in a scratch
copy → **build fails**, `error[E0599]: no method named 'start' found for
struct 'proc_macro2::Span'` at `src/main.rs:80,101`
(`evidence/testcut-ast-extract-errors.txt`). Root cause: the code calls
`Span::start()`, which exists only under proc-macro2's `span-locations`
feature — the direct dependency's job is **feature enablement**, invisible to
both tools. **Verdict: NOT dead. Do not cut.** Standing rule from this:
any dep whose role may be feature unification is UNCERTAIN by construction,
and machete findings need a test-cut or a mechanism check before they are
called proven. (In CI, this class is handled by
`[package.metadata.cargo-machete] ignored = [...]` with a comment naming the
mechanism — see §6.)

### 2.2 PROVEN-DEAD — `serde` in `directus-db` (directus-rs)

Machete flagged `serde` (and `openssl`) in `crates/db`; AST agreed on
`serde`. Test-cut in a scratch copy of the whole workspace: removed the
`serde` line from `crates/db/Cargo.toml` (serde_json kept — it is used,
`ddl.rs`/`engine.rs`) → **`cargo check -p directus-db --offline` green and
`cargo test -p directus-db --offline` 36/36 passed** (crate scope;
`evidence/testcut-directus-db-test.log`). **Verdict: PROVEN-DEAD, crate
scope.** `openssl` in the same crate was not test-cut and stays
NO-CONSUMER-FOUND pending its own cut test.

## 3. Orphaned files — corrected to zero, and why

The reachability pass initially flagged 3 files. All 3 are **method
artefacts, corrected here**: `crates/daf-ffi/src/bin/parity.rs` (theDAF) and
`crates/mitred-dashboard/src/bin/{demo,web}.rs` (mitred) live under
`src/bin/`, which Cargo auto-discovers as binary targets — they are in the
build graph; the analyser's roots only followed `lib.rs`/`main.rs`.
**Corrected count: 0 proven orphaned source files across the six trees.**
The real orphan problem is one level up — whole stale clones and pack trees
(§7), not files inside live trees.

## 4. Dead items — internal vs public API

- **Internal, NO-CONSUMER-FOUND (23 items):** all 23 are in the two `xtask`
  binary crates (theSix 6, directus-rs 17) and are `pub` items used only
  within their own file/module (e.g. directus xtask `policy.rs`:
  `PolicyReport`, `validate_living_toml_text`; theSix xtask colour consts
  `RESET`/`BOLD`/`YELLOW`/`CYAN`). These are **visibility overreach, not dead
  code**: the demolition action is narrowing `pub` → private/`pub(crate)`,
  which is zero-risk for binary crates and shrinks the surface a reader must
  hold. Ranked low, safe, do-first.
- **Public API, no org-internal consumer (655 items):** theDAF 33, theSix 41,
  mitred 237, economic-prv 55, directus-rs 150, theLiGI 139. Org-internal
  absence proves nothing about external consumers of published crates
  (crates.io dependents are only partially checkable, and mitred/theLiGI
  items may be consumed by Leo's own tooling outside these trees). **These
  are a review list for the next major version of each crate, not a
  demolition list.** Notable clusters worth a human look first:
  `daf-cache`'s traversal helpers (`_dfs_collect`, `_bfs_collect`,
  `_astar_collect`, `_trie_delete_prefix`) — see §5.2; thesix population/intent
  setters (`set_population_owner`, `set_intent`, …) — setters with no reader
  in-tree are either write-only state (a smell worth a decision) or external
  API.
- **UNCERTAIN (115 items):** traits, type aliases and macro/FFI-adjacent
  items, quarantined from candidacy per the discipline. theLiGI holds 61 of
  them — consistent with a scaffold whose wiring is incomplete (§5.1).

## 5. Ranked demolition candidates

### 5.1 theLiGI scaffold weight — STALE-SUPERSEDED / build-or-discard (P1)

Machete flags **96 unused deps across 38 of theLiGI's crates** (AST agrees on
94) — `serde`, `tokio`, `tracing`, `uuid`, `thiserror` declared per-crate
ahead of wiring, plus cross-crate deps (`theligi-browser`, `themql-artifact`,
`daf-application`, `daf-http`, …) with no use yet. This is Leo's known
by-design scaffold, so the candidate is not "delete 96 lines" — it is the
standing **build-or-discard decision per crate**: wire the crate (deps become
used) or drop the declarations until it is wired. Estimated saving if
discarded-until-wired: 96 manifest lines and their compile-time cost across
37 crates; risk: low (nothing compiles against them today — that is what
"unused" means here), but each crate's intent must be confirmed before its
declarations are dropped. Last touched: clone head 2026-12-01.

### 5.2 `daf-cache` retirement — STALE-SUPERSEDED (P1)

Leo's ruling stands: theSix is cache authority, `daf-six` is the integration,
and daf-six's own docs state "DAF no longer owns cache backends". Yet
`crates/daf-cache` remains a theDAF workspace member, last touched 2026-12-11,
with exactly **one in-org consumer found**: `daf-ffi` (`use
daf_cache::MemoryCache`, parity binary). Demolition path: migrate daf-ffi's
`MemoryCache` use to the daf-six/thesix surface (or record daf-ffi as the
named exception), then retire the crate at the next major version — it is
published, so removal is breaking and version-gated. Its unused traversal
helpers (§4) are supporting evidence, not the reason.

### 5.3 mitred dependency declarations ahead of wiring (P2)

Machete flags 27 deps in 10 mitred crates. Two clusters:
- **`mitred-graph` declares `daf-application`, `daf-core`, `daf-six`,
  `thesix` — all four unused.** Either the native-theSix integration lands in
  this crate or the declarations go; leaving both is the debt. (The
  composition work shows the graph layer is where daf-six belongs — this is a
  build decision wearing a demolition costume.)
- **`mitred-dashboard` declares 8 unused deps** (`bytes`, `h3`, `h3-quinn`,
  `hex`, `sha2`, `mitred-config`, `mitred-economics`, `mitred-scope`) and
  `mitred-blob` 3 (`mitred-core`, `serde`, `serde_json`). A test-cut of
  mitred-blob's three was attempted and **blocked by the known foundation
  version skew (F-5)** — the scratch workspace would not resolve offline
  against the local theDAF clone — so these stay NO-CONSUMER-FOUND, not
  proven, until the pin unification lands. Risk per dep: low once test-cut;
  do not cut dashboard's QUIC stack (`h3`/`h3-quinn`) on search alone — it is
  the class most likely to be feature/lazy wired.

### 5.4 directus-rs unused deps (P2)

12 machete flags in 6 crates; `serde` in directus-db is PROVEN-DEAD (§2.2).
Remaining: `openssl` + `serde` (directus-db/api/query/flows — `serde` in
crates whose code uses serde_json but not serde itself is a recurring
pattern; each still needs its own test-cut because derive macros can hide
use), `loom` in directus-flows (UNCERTAIN by rule — loom is a test-model
dependency whose use is cfg-gated; do not cut on this evidence), `tracing`
in directus-mcp, and the sealed-bench crate's five workspace deps
(bench harness — likely genuinely unused, test-cut will tell). The local
clone predates the union/fix lines, so re-base before cutting.

### 5.5 Duplicated logic (P2)

- **`ast-extract` vendored twice, byte-identical** (normalised-content hash
  match): `theDAF/tools/mitred-threat-graph/tools/ast-extract/` and
  `theSix/mitred/tools/ast-extract/` — same 10,207-byte `main.rs`, last
  touched 2026-12-11 in both. It is a standalone tool detached from both
  workspaces. Survivor: one canonical home (org tooling), the other copy
  becomes a pointer. Saving: one full tool copy (~10 KB source + its
  Cargo.lock) and, more importantly, one less place for the two to drift.
  Note §2.1: its `proc-macro2` dep is **not** part of any cut.
- **directus-rs internal:** `crates/ext-host/src/contract.rs` and
  `crates/flows/src/contract.rs` are content-identical (721 B). Survivor:
  whichever crate owns the contract concept; the other imports it. Small,
  but it is exactly the drift seed the medallion duplicates grew from.
- **Medallion instances ×3** (from the theDAF PR #76 misplacement audit):
  three overlapping medallion implementations exist across the PR #5 archive
  lanes; PR #76's Rust gate in `daf-medallion` is the designated survivor.
  Dedup, not three moves — already recorded there; restated here so the
  demolition list and the placement list cannot drift apart.

### 5.6 Stale features — questions, not candidates

Features with no `cfg(feature)` reference in their own crate: mitred
`prv-engine` (mitred-economics) and `daf-six` (mitred-graph) — both are
**held features**, not dead ones: prv-engine is off pending the thesix
version skew (F-6), and the daf-six feature is the integration §5.3 says to
land or drop. directus-auth `mssql`/`oracle` and directus-web `server`,
theLiGI rig-agentic `rig-runtime`: no in-crate cfg use found; for published
crates an unreferenced feature can still be a downstream switch. **Class:
UNCERTAIN — Leo questions:** are the mssql/oracle drivers still planned
surfaces, and is `server` the intended web feature name? Answers convert
these to candidates or to documented holds.

### 5.7 Commented-out code (P3, trivial)

One block estate-wide: theDAF `crates/daf-crypto/src/at_rest.rs:8`, 6 lines.
Either restore it as a test or delete it in the follow-on; it is the only
find, which is itself a (good) result.

## 6. CI design — cargo-machete as a standing gate

Machete output is only baseline evidence if it runs continuously. Current
state, from the workflow files and gate records in these trees:

| Repo | Machete in CI today? | Evidence |
|---|---|---|
| theDAF | **Yes** | `.github/workflows/ci.yml` installs cargo-deny+cargo-machete+cargo-audit and runs `cargo machete` |
| theSix | **Yes** | ci.yml runs the contract's deny+machete gates via `cargo xtask run machete` |
| economic-prv | **Yes** | ci.yml installs a pinned cargo-machete and runs `cargo machete --skip-target-dir` |
| directus-rs | **Yes (GitHub main)** | PR #7 (merged 2026-12-29) added the machete slot (DRS-G1) to the xtask CI battery; the local clone (2026-12-18) predates it |
| mitred | **Yes (GitHub)** | gate battery incl. machete (fmt·clippy·test·doc·deny·machete·contract) green on PR #4 at merge 2026-12-29; local clone has no workflows (2026-12-11) |
| theLiGI | **No — gains it** | TETANUS.md declares machete a required gate, but neither ci.yml nor publish-crates.yml runs it — declared-not-wired, the §5.1 pattern in CI form |
| theMQL | **Gains it (unverified)** | no local clone; GitHub CI exists (stale since 2026-10-07 per the CI audit); machete presence not verified |
| seven | **Gains it** | no workflows at all (CI audit) — needs its first workflow regardless |
| Metis-Avionics (org) | n/a | no Rust code |

**Template:** `templates/machete-job.yml` in this pack adds a pinned
cargo-machete job (failing on unused deps) to the uniform CI design,
alongside the Crossfyre and authenticated-CI templates. Two standing rules
travel with it: (1) §2.1's lesson — legitimate feature-unification deps are
suppressed only via `[package.metadata.cargo-machete] ignored` with the
mechanism named in a comment, never by weakening the job; (2) **landing the
template in each repo's `.github/workflows/` stays behind the GitHub App
workflows-permission gate** — the same gate already blocking the Crossfyre
template and the theLiGI layout fix. Nothing in this pack changes a workflow
file.

## 7. Workspace-level stale inventory (recommendations only — no deletion)

- **41 git bundles** (20 in `~/workspace/your_files/metis-finish-bundles/`,
  21 under `~/workspace/metis/`): full inventory with per-bundle tips in
  `push-all-to-prs-2026-12-30/bundles-inventory.md` — **0 verified present on
  GitHub**. They are currently the only copy of several histories, so they
  are simultaneously "stale" and load-bearing. Recommendation unchanged:
  push from a credentialed clone, verify tips, then delete; until then they
  stay. This pack does not re-litigate Leo's zero-bundles ruling — it
  records that the blocker is the route, not the will.
- **172 local clones/worktrees** under `~/workspace/metis/` (push-all
  inventory): the overwhelming majority are finish-pack lane clones of the
  same six repos at different tips. Recommendation: once each pack's PR is
  read back as landed, its lane clones become discard candidates **as a
  list for Leo**, pack by pack — never a bulk clean.
- **~265 finish packs / 157 GiB**, 90.2% of it embedded clones'
  `target/`/`node_modules/` artefacts (push-all categorisation). The
  artefact bulk is regenerable by definition; the pack sources are the
  record. Recommendation: `cargo-overstay`-class artefact pruning is the
  safe first cut and needs no per-file decision; pack sources stay until
  their PRs land.
- **Stale local branches:** theDAF local `main` untouched since 2026-11-14
  and 8 feature branches all from 2026-12-10/11 (the real theDAF frontier is
  on GitHub, not in this clone); theSix `main` at 2026-10-16 with 7 lane
  branches from December; economic-prv `master` at 2026-09-30. These clones
  are snapshots, not frontiers — any demolition cut must be re-based onto
  the GitHub head first, which is also why this pack cuts nothing.
- **Duplicate medallion instances:** §5.5 — survivor designated (theDAF
  PR #76 `daf-medallion`), the other instances are archive copies on
  mitred PR #5.

## 8. What the follow-on demolition lane needs

Per repo, in order: (1) re-base the analysis onto the GitHub head;
(2) test-cut each machete flag in scratch (the §2 discipline — expect
~1-in-N refutations of the §2.1 type and record them); (3) apply cuts in
small batches, workspace gate green after each batch, scope-labelled;
(4) public-API items only at major-version boundaries, from the §4 review
list; (5) theLiGI per-crate build-or-discard decisions from Leo.
Estimated total saving if P1–P2 land: ~140 manifest dependency lines,
one vendored tool copy, one retired crate (at a major bump), and the
compile time those deps cost every CI run — deliberately not converted
into a minutes figure, because no before/after CI timing was measured.

## Evidence index

- `evidence/machete/<repo>.txt` — cargo-machete 0.10.1 raw output, six repos
  (economic-prv: clean).
- `evidence/analysis.json` + `src/analyse2.py` — AST/structural results and
  the analyser (fast Counter-based variant; the original per-item-regex
  variant `src/analyse.py` produced identical headline counts on its
  completed runs but was too slow under contention to persist its JSON —
  recorded here rather than smoothed over).
- `evidence/testcut-ast-extract-errors.txt` — the §2.1 refutation (E0599).
- `evidence/testcut-directus-db-test.log` — the §2.2 proof (check green,
  tests 36/36, crate scope).
- `templates/machete-job.yml` — the CI template addition (§6).
- `scratch/` — the two test-cut trees (repos untouched; scratch target/
  artefacts pruned).
