# Fix 2 — Dependabot group splits: local findings

## What was found locally

- **No `dependabot.yml` exists in any local tree searched** (2026-12-29):
  `find ~/workspace/metis -maxdepth 4 -name "dependabot.y*ml"` → zero hits.
  In particular `~/workspace/metis/theDAF/.github/` contains only
  `workflows/` (ci.yml, mitred-gates.yml, publish.yml) — no dependabot.yml.
  So both files in this directory are **new proposed configs (sketches
  grounded in the diagnosis pack + local package evidence)**, not edits
  of a found file. The live grouped config exists only on GitHub.
- **theDAF / daf-ts layout (local evidence):** `~/workspace/metis/daf-ts/`
  (also staged at `~/workspace/metis/finish/early-dec-prs-2026-12-26/stage-daf-ts/daf-ts/`)
  has exactly the three directories the diagnosis names:
  root (`package.json`: turbo 2.11.14, typescript ^5.8.2, pnpm workspace),
  `apps/web` (`next-auth 5.0.0-beta.25`, `@auth/prisma-adapter ^2.7.2`),
  `packages/daf` (`@metis/daf`, @swc/*, vitest, typescript).
  On GitHub the tree sits under `daf-ts/` in the theDAF repo (diagnosis:
  grouped updates "for daf-ts"), so the config directories are
  `/daf-ts`, `/daf-ts/apps/web`, `/daf-ts/packages/daf`. **Verify the
  daf-ts/ prefix against the live repo before landing** — locally the
  tree is a standalone checkout, so the prefix comes from the diagnosis
  pack, not from a local theDAF checkout.
- **theMQL: no local tree exists** (`find ~/workspace -maxdepth 4 -iname
  "*themql*"` → zero hits). The cargo family names (rustls,
  rustls-webpki, jsonwebtoken, zip) come from the diagnosis pack only.
  The theMQL config assumes a single cargo workspace at `/` — verify
  against the live repo before landing.

## What the fix contains

- `theDAF-dependabot.yml` → lands as theDAF `.github/dependabot.yml`:
  one npm update entry per directory (root / apps/web / packages/daf);
  inside apps/web, `auth-chain` group (next-auth + @auth/*) separate
  from `web-app-dependencies` (everything else, auth excluded).
- `theMQL-dependabot.yml` → lands as theMQL `.github/dependabot.yml`:
  one cargo entry at `/` with three separate groups — `rustls-family`
  (rustls, rustls-webpki, webpki, tokio-rustls, hyper-rustls),
  `jsonwebtoken`, `zip`. Each group = its own PR; unmatched deps get
  individual PRs.

Groups within one entry were used instead of duplicate directory
entries, because Dependabot raises one PR per group and rejects
duplicate (ecosystem, directory) update entries.

## Landing note

dependabot.yml is **config, not a workflow file** — it is not under
`.github/workflows/`, so the GitHub App's missing `workflows`
permission does not block it the way it blocks Fix 1 and Fix 3.
