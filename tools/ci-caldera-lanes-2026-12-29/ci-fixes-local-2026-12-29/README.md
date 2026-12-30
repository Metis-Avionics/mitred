# Local CI fixes — 2026-12-29

Three diagnosed CI failures from
`~/workspace/metis/finish/ci-crossfyre-uniform-2026-12-29/README.md`,
prepared **locally only — nothing pushed**. The parent handles pushes;
two of the three fixes are workflow files, which the GitHub App cannot
push anyway (no `workflows` permission — see Limits).

| Fix | Dir | Contents |
|---|---|---|
| 1. mitred sqlmap bootstrap + partial ingest | `fix1-mitred-sqlmap/` | `security.yml` (fixed copy), `security.yml.diff` |
| 2. Dependabot group splits | `fix2-dependabot/` | `theDAF-dependabot.yml`, `theMQL-dependabot.yml`, `NOTES.md` |
| 3. theLiGI workflow fix | `fix3-theligi/` | `9ef15b3.diff`, `9ef15b3.stat.txt`, `9ef15b3-branches.txt`, `NOTES.md` |
| Validation | `evidence/` | `yaml-validation.json` |

## Fix 1 — mitred weekly security lane (sqlmap)

**Found locally:** `~/workspace/metis/finish/mitred/.github/workflows/security.yml`
(the finish-pack mitred tree; the older `~/workspace/metis/mitred/` tree
has no `.github/` at all). It contains the exact failing step
"sqlmap (batch, budget-capped at 10 minutes)" in job `scheduled-full`.
Note vs the diagnosis: this local copy already provisions sqlmap via
`uv tool run --from sqlmap==1.10.12` (not the older git bootstrap), but
it still **fetches from the network on every run with no cache** —
the same fragility class the diagnosis names.

Changes in the fixed copy (see `security.yml.diff`, 171 lines):

- **Cached bootstrap:** new `actions/cache@v4` step restoring
  `~/.local/share/uv/tools/sqlmap`, keyed
  `sqlmap-${SQLMAP_VERSION}-uv-${UV_VERSION}-${runner.os}-amd64`.
  Provisioning now uses the cached binary when present and runs
  `uv tool install sqlmap==1.10.12` only on a cache miss (the cache
  post-step then saves it). Exact pin + `--version` assert kept.
- **Fail-loud, not fail-blocking:** the provision step is
  `continue-on-error` with an `id`; the install-marker step only writes
  the marker on success and otherwise emits a loud `::error::` +
  `sqlmap-skipped.txt`. The sqlmap scan step records a non-zero driver
  rc in `sqlmap-failed.txt` (uploaded with the artifacts) and exits 0;
  normalize-sqlmap treats a missing log as a loud absence instead of a
  hard `test -f` failure. ZAP/Nuclei evidence therefore lands.
- **Partial ingest:** `ingest-and-report` now runs with
  `if: always() && (schedule || dispatch) && needs.scheduled-full.result != 'cancelled' && != 'skipped'`
  (previously a failed `scheduled-full` effectively cascaded). Its loud
  check still fails on **zero** artifacts, but with ≥1 lane present it
  proceeds and **names the missing lane(s)** (zap/nuclei/sqlmap) via
  `::error::` and the step summary, matching the aggregate ledger's
  `missing_tools` posture.

## Fix 2 — Dependabot group splits

**Found locally:** no `dependabot.yml` in any local tree (searched
`~/workspace/metis` to depth 4 — zero hits), and **no local theMQL tree
at all**. Both configs are therefore new proposed files, grounded in
the diagnosis pack plus local daf-ts package evidence — full detail
in `fix2-dependabot/NOTES.md`. Verify the theDAF `daf-ts/` directory
prefix and theMQL's `/` cargo root against the live repos before
landing.

- theDAF: one npm entry per directory — `/daf-ts`,
  `/daf-ts/apps/web`, `/daf-ts/packages/daf`; inside apps/web the
  `auth-chain` group (next-auth + @auth/*; local evidence:
  next-auth 5.0.0-beta.25, @auth/prisma-adapter ^2.7.2 in
  `~/workspace/metis/daf-ts/apps/web/package.json`) is separate from
  the rest of the app.
- theMQL: one cargo entry at `/` with three groups — `rustls-family`
  (rustls, rustls-webpki, webpki, tokio-rustls, hyper-rustls),
  `jsonwebtoken`, `zip`. Each group raises its own PR.

## Fix 3 — theLiGI workflow fix

**Found locally, complete:** commit
`9ef15b358696a18bae10071cbd1c09a3ba51e5f6` in
`~/workspace/metis/finish/theLiGI/`, contained only in the local
`scaffold/fail-closed-2026-12-19` branch — not on local `main`
(`921df35`) and not on any `origin/*` branch in that clone. Its full
diff is extracted as evidence: 2 workflow files, 4 lines — sibling
clones `../` → `../../` in `.github/workflows/ci.yml` (pwsh) and
`.github/workflows/publish-crates.yml` (bash). The diagnosis pack's
extra suggestion (publish cron `*/10` → daily until green) is **not**
in this commit and was not added. No push attempted.

## Validation evidence

`evidence/yaml-validation.json` — `python yaml.safe_load` results:

- Fix 1 `security.yml`: **OK** (jobs: zap-passive, scheduled-full,
  ingest-and-report; new ingest `if:` recorded in the JSON).
- Fix 2 `theDAF-dependabot.yml`: **OK** (version 2, 3 npm updates,
  groups as above).
- Fix 2 `theMQL-dependabot.yml`: **OK** (version 2, 1 cargo update,
  3 groups).
- Fix 3's two workflow files (current main-checkout versions in
  `finish/theLiGI/.github/workflows/`): **OK** — the `9ef15b3` changes
  are inside `run:` scalars and do not affect YAML structure.

Caveat: PyYAML (YAML 1.1) parses the workflows' `on:` key as `True` —
visible in the validation JSON's top keys. That is a parser quirk,
pre-existing in the original files; GitHub's parser handles `on:`
correctly. YAML validation is syntax-level only: no workflow has been
executed, and Fix 1's cache/provision behaviour is first proven by its
first real weekly/dispatch run.

## Limits / landing gates

- **Nothing was pushed, merged, or published.** Prepared for the
  parent to land.
- **Fix 1 and Fix 3 are workflow files** (`.github/workflows/*`): the
  Muse GitHub App lacks `workflows` permission (proven 2026-12-25,
  per the diagnosis pack), so they need a Leo push or that permission
  grant — the connector cannot land them.
- **Fix 2 is config, not a workflow file:** `dependabot.yml` lives at
  `.github/dependabot.yml`, outside `.github/workflows/`, so the
  `workflows` permission gap does not apply to it.
- Diagnosis for Fix 1 remains step-level (raw logs need authenticated
  access); the cache + partial-artifact changes are the fix direction
  the diagnosis specifies regardless of which of uv-fetch / timeout /
  determinism proves to be the log-level cause.
