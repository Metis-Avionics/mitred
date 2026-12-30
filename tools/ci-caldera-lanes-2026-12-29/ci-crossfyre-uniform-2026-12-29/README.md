# CI failures + uniform Crossfyre pipelines — all Mētis Avionics repos — 2026-12-29

Plain verdict: **default branches are mostly green; the red is concentrated
in three places — mitred's weekly security lane (sqlmap step), theLiGI's
publish loop (structural, same root cause as its known CI fix), and
Dependabot's own grouped-update jobs (theDAF, theMQL). No repo currently
runs Crossfyre in GitHub CI at all.** A uniform five-engine template is
built and YAML-validated in this pack; it is **not pushed** — workflow
files are exactly what the Muse GitHub App cannot write (no
`workflows` permission), so landing it is Leo-push or App-permission,
same gate as the theLiGI fix.

Scope: all 9 org repos (theDAF, theMQL, theLiGI, theSix, economic-prv,
seven, Metis-Avionics, mitred, directus-rs), Actions runs read via the
public GitHub API 2026-12-29 (last 30 runs/repo + latest per workflow on
the default branch). Evidence: `evidence/ci-runs-last30.json`,
`evidence/ci-failures.json`. Job/step detail from the jobs API; raw logs
need auth the public API doesn't give, so two diagnoses are step-level
proven and log-level owed — labelled as such.

## Current state per repo (default branch, latest run per workflow)

| Repo | CI | Security/other | State |
|---|---|---|---|
| theDAF | ✅ success 2026-12-26 `d4a37d1` | Dependabot npm grouped ❌ ×2 | CI green; Dependabot red |
| theMQL | ✅ success (stale, 2026-10-07) | Dependabot cargo grouped ❌ repeatedly | CI green but stale; Dependabot red |
| theLiGI | PR #8 ❌ (see below) | Publish-next-crate ❌ every run | **Red, structural** |
| theSix | ✅ success 2026-12-26 `7c55a24` | — | Green |
| economic-prv | ✅ success (master) | — | Green |
| seven | — | — | **No workflows at all** |
| Metis-Avionics | ✅ validate success | — | Green (stale, Sep) |
| mitred | ✅ CI success 2026-12-26 | Security scanning ❌ 2026-12-28 weekly | **Weekly lane red** |
| directus-rs | ✅ CI success | Security ✅, mitred-watch ✅, web-e2e ❌ on snapshot branch only | Green on main |

## Diagnoses

### 1. mitred — Security scanning weekly failure (2026-12-28, run 52299632942, `e764363`)
- Failing job `scheduled-full`: step **"sqlmap (batch, budget-capped at
  10 minutes)"** failed. ZAP baseline job passed.
- Downstream `ingest-and-report` then failed its loud check ("must have
  produced at least one findings artifact") — a cascade, not a second
  bug; the lane is designed to fail loud when an upstream scanner dies.
- The prior weekly run (2026-12-26) succeeded, so this is a regression
  or an environment flake in the sqlmap lane specifically: git-pinned
  sqlmap bootstrapped via `uv` at run time (network-sensitive), against
  the loopback serve seam, 10-minute budget. **Step-level proven;
  log-level cause owed** (logs need authenticated access). First check
  on re-run: uv/git fetch failure vs budget timeout vs determinism
  assert — in that order.
- Fix direction regardless: cache/pin the sqlmap bootstrap like every
  other pin in that file, and let ingest run on partial artifacts with
  the missing lane named (it already names; it should not also block
  the ZAP/Nuclei evidence from landing).

### 2. theLiGI — Publish next crate failing every run (latest 2026-12-29 17:39, run 52577085351)
- Step **"Publish first unpublished crate"** fails, on a `*/10 * * * *`
  cron — a failure loop firing every 10 minutes.
- Structural root cause, same family as the known CI bug: the workflow
  clones theMQL/theDAF **one level up** (`../theMQL`) while the
  workspace's path deps expect them **two levels up** (`../../`). The
  local fix (`9ef15b3`, both workflow files) exists but is **not on the
  branch** — it is workflow-only and the App lacks `workflows`
  permission; PR #8's body says exactly this and its CI fails at Format
  for the same sibling reason.
- Until Leo pushes `9ef15b3` or grants the permission, both theLiGI CI
  and this publish loop stay red. Recommend also dropping the cron to
  daily until green — a 10-minute red loop is noise, not signal.
  (Publishing itself is a Leo gate regardless.)

### 3. theDAF + theMQL — Dependabot grouped-update jobs failing
- The failing step is **"Run Dependabot"** itself, in Dependabot's own
  runner — not repo CI (theDAF CI on the same head is green; theMQL CI
  is green).
- theDAF: both grouped npm_and_yarn attempts for daf-ts failed
  2026-12-26 (updates #1825391932/#1825391933) — one giant grouped
  update spanning daf-ts root + apps/web + packages/daf with the
  next-auth/@auth/core major chain inside. Likely update-graph
  conflict; split the group (per-directory groups, auth chain separate).
- theMQL: grouped cargo updates (rustls/rustls-webpki/jsonwebtoken/zip)
  have failed repeatedly since 2026-09-30 — same class: one grouped PR
  carrying several major-line bumps. Split per-crate or per-family.
- These do not block merges; they silently stop security updates
  landing, which is the real cost. Dependabot's internal log is only
  visible in the Dependabot UI — diagnosis is step+pattern level.

### 4. Branch-scoped failures (not default-branch defects)
- theSix snapshot branch CI (2026-12-25, run 51849943398): deny, clippy,
  soak and fuzz-smoke jobs failed on the lossy snapshot tree; **main is
  green** (2026-12-26). Snapshot ≠ main; no action on main.
- theDAF snapshot CI ×3 and mitred snapshot CI (2026-12-25/26): same
  class — snapshot trees, mains green.
- directus-rs web-e2e: failed at "Boot the stack and drive the scenario
  battery" on a snapshot/archive branch; main workflows all green.
  web-e2e has no recent main run — schedule one before trusting it.
- economic-prv: one older PRV-assurance failure (2026-12-16, branch);
  master green.
- Metis-Avionics validate: one historical failure was a runner
  "Set up job" failure (infrastructure), followed by success. No action.

### 5. seven — no CI exists
No workflows, no runs. Research repo with an explicit safety boundary;
minimum uniform treatment is a lint/validate workflow, not the full
pipeline. Named as a gap, not a failure.

## Uniformity audit (why "uniform" is work, not a rename)

- Toolchain pins drift: theSix `1.98`, economic-prv `1.98.1`, theLiGI
  `1.100.0`, theDAF floating `stable`, mitred/directus-rs their own.
  (Leo's 1.101.0 is now installed locally; raising pins is a per-repo
  declared decision, not done here.)
- Security lanes exist only in mitred, directus-rs, theDAF
  (mitred-gates). **Crossfyre appears in zero GitHub workflows.**
  All five engines exist only as local mitred adapter lanes.
- Triggers, concurrency, permissions and artifact policies all differ.
- theSix's contract model is the right uniformity anchor: its
  `theSix.toml` + `cargo xtask contract` checks CI jobs against the
  declared gate list in both directions. Uniformity should mean
  *same declared spine, repo jobs checked against it*, not identical
  files for unlike repos.

## The uniform Crossfyre pipeline (template in `templates/crossfyre.yml`)

One file, copied unchanged; per-repo values only in a marked REPO
CONFIG block. YAML-validated; matrix covers all five engines.

- **Pin:** toolchain **v0.1.50** (the proven pin; security floor
  ≥0.1.47 for GHSA-956v-fr77-frx4). Upstream **v0.1.54** exists
  (2026-12-27, Apache-2.0, SHA256SUMS published) — upgrading requires
  the adapter differential re-proof first, per the adapter contract.
  Install verifies tarball → SHA256SUMS → org-pinned sums hash;
  unset pin fails closed.
- **Runtime shape:** engines as loopback daemons + `postgres:16`
  service (their mandatory store), token auth on, evasive modes off,
  announced UA. Paid closed components (plessor-authz, pacing, egress)
  are **not** used — open-source binaries only, and the lane measures
  what the OSS binaries do without them.
- **Targets:** loopback fixture / the repo's own serve seam only.
  No external target exists in the design.
- **Gate semantics (from the 2026-12-25 proofs, not preference):**
  engine findings are **leads, never verdicts** — raw NDJSON hashed
  and uploaded; the workflow fails only on adapter-contract breaches.
  Adopted lanes gate (toolmark, plessor, voyage **active only** —
  passive sources phone third parties and stay out of CI). Parked
  lanes run advisory so all five stay exercised: doorward (native
  wins), ambulo (feroxbuster wins). Running a parked engine as if it
  were coverage would repeat the mistake the proofs corrected.
- **Cadence:** PR + weekly cron + dispatch — not per-push (daemon +
  Postgres spin-up per engine is real cost).

### Applicability per repo

| Repo | Fixture kind | Note |
|---|---|---|
| mitred | serve-seam (8857 pattern) | Adapter crates already exist (`mitred-native`) |
| directus-rs | app boot | Security workflow already boots the app; reuse |
| theDAF | serve/fixture | mitred-gates already runs scanner lanes here |
| theSix / theMQL / economic-prv / theLiGI | shared fixture | Library repos: lane tests the toolchain contract, not the library — labelled as such |
| seven / Metis-Avionics | none (exempt) | No serveable target; docs/validate only |

Per-repo landing also needs two small scripts the template calls
(`scripts/ci/boot-fixture.sh`, `scripts/ci/run-crossfyre-engine.sh`) —
thin wrappers over the proven mitred adapter; writing them is
implementation work for the landing PR, not this audit.

## Landing route (permission-honest)

Workflow files cannot be pushed through the connector: the GitHub App
lacks `workflows` permission (proven 2026-12-25: tree writes touching
`.github/workflows/*` 403; excluding them succeeds and is a labelled
omission, never a silent fix). So, per repo, exactly one of:

1. Leo grants the App `workflows` permission → Tempo lands
   `crossfyre.yml` + the theLiGI `9ef15b3` fix in one pass, reads CI back.
2. Leo pushes the template + scripts from the bundle/local trees.
3. Park — template stays in this pack, proven design, zero repos landed.

**Nothing was pushed, merged or published by this audit. No draft PR
was created for the template** — a PR whose central file cannot be
included by the available route would misrepresent its own contents.

## Prioritised remediation order

1. **theLiGI workflows fix** (`9ef15b3`) — unblocks CI + publish loop;
   one Leo action (push or permission) clears both this and item 4.
2. **mitred sqlmap lane** — pin/cache the bootstrap; re-run weekly lane
   and read the log before deeper surgery.
3. **Dependabot group splits** — theDAF daf-ts, theMQL cargo families;
   security updates are silently stalled until then.
4. **Land uniform Crossfyre template** — after a v0.1.50 sums pin is
   recorded and the two wrapper scripts are written; v0.1.54 upgrade
   only after differential re-proof.
5. **seven minimum validate workflow**; web-e2e main-branch run for
   directus-rs; toolchain pin alignment as separate per-repo decisions.

## Limits

- Raw job logs were not accessible via the public API; diagnoses 1
  and 3 are step-level + pattern-level, named as such.
- Crossfyre template is design + YAML validation only — no engine ran
  in GitHub Actions under it; first landing run is the proof.
- CI state is a snapshot of 2026-12-29 ~22:15 CET; runs after that
  are not covered.
