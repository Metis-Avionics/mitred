# mitred-harness-ci

Private test-harness repository. Purpose: run the 11 blocked-handover
verification harnesses on GitHub's CI runners, because executing cloned
third-party programme code is blocked in the local sandbox.

## mitred test CI registry — a factory over triples

These harnesses are registered on **mitred's test CI workflow** in
`registry/`: one declarative registration per programme, named
`<asset-name>-<scope>.ci` after the programme's in-scope asset and its
HackerOne scope type (e.g. `files-source-code.ci`,
`mongodb-source-code.ci`, `bitwarden-server-source-code.ci`). Each
registration IS a triple — **(asset-name, programme, scope)** — and
the workflow is a factory over the registry: its `prepare` job runs
`registry/generate-matrix.py`, which derives from each triple the
leg's job identity, script and artefact name (`<asset-name>-<scope>`),
and the `factory` job manufactures one job per triple. Adding a
programme = dropping a new `.ci` file into `registry/`, zero workflow
edits — demonstrated by the synthetic `example-source-code.ci`
registration, which gains a matrix leg flagged `"example": true` and
is never executed. Manual dispatch accepts a single triple
(asset name / programme / scope inputs) to run just that leg; a
partial or unmatched triple fails closed. Committed matrix snapshot:
`registry/matrix.generated.json`; index: `registry/REGISTRY.md`.
This repo is the execution venue; moving the registrations into the
mitred repo proper is Leo's later call and sits behind the GitHub
App's missing `workflows` permission.

## What this is

- `scripts/` — one self-contained, non-interactive harness script per
  programme (files, stripe, mongodb, bitwarden, defectdojo, ruby, valve,
  nodejs, automattic, concretecms, discourse), copied byte-identical
  (sha256-verified) from the bounty pack's `blocked-handover/scripts/`
  on 2026-12-30, on Leo's explicit confirmation.
- `run-all.sh` — the original master runner (runs all 11 in sequence and
  bundles outputs into `blocked-handover-results.tar.gz`). Kept for the
  Kali route; CI uses the matrix workflow instead.
- `.github/workflows/harness.yml` — mitred's test CI workflow: a manually
  dispatched **factory** workflow whose legs are manufactured from the
  registry triples by a `prepare` job (no hand-maintained programme
  list), one job per triple, `continue-on-error` per leg, each leg's
  output (`out/<handle>/`, including `run.log`) uploaded as an artefact
  named `<asset-name>-<scope>` from its triple. Dispatch inputs select
  either the full registry or a single triple. Actions are pinned by
  full commit SHA; the workflow token is `contents: read` only; the
  repo needs and holds **no secrets**.

## Rules of use

- Harnesses run **only against the pinned public clones** named inside
  each script. No live target is touched, no account is used.
- **Nothing is submitted anywhere from CI.** Outputs return as artefacts
  and are adjudicated under Gate D / Gate C in the bounty pack, exactly
  as the Kali route's returned archive would be.
- A FAILED leg is data, not a workflow failure: scripts record per-step
  failures and exit 0 by design; the workflow also continues on error.

## Running it

GitHub → Actions → `blocked-handover-harness` → Run workflow. Leave
the three inputs blank for the full registry, or fill all three
(asset name, programme, scope — exactly as registered) to run a
single triple's leg. Then download the `<asset-name>-<scope>`
artefacts and hand them back for gate adjudication.
