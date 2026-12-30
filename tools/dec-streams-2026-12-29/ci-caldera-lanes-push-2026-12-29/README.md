# CI failures + Caldera + analysis lanes — attack & push — 2026-12-29

Plain verdict: **all local work landed — CI fixes prepared and validated,
Caldera adapter prototype built and green, analysis packs staged for
push. The GitHub push itself is BLOCKED on an expired approval card:
the mitred snapshot push was not performed and must not be retried
until Leo approves again. No snapshot PR was merged (none had gates
green for merging; PR #5 is do-not-merge by its own body).**

## 1. CI fixes — prepared locally, validated, not landed

Pack: [ci-fixes-local-2026-12-29](../ci-fixes-local-2026-12-29/README.md)

- **Fix 1 — mitred sqlmap lane.** Source found at
  `finish/mitred/.github/workflows/security.yml` (exact failing step
  "sqlmap (batch, budget-capped at 10 minutes)"). Fix: `actions/cache`
  for the pinned sqlmap tool install (cache-miss install only),
  provision/scan fail-loud-not-blocking with named failure markers,
  `ingest-and-report` runs on partial artifacts and names the missing
  lane instead of blocking ZAP/Nuclei evidence. YAML-validated.
  **Landing gate:** it is a `.github/workflows/*` file — the GitHub App
  lacks `workflows` permission; needs Leo push or permission grant.
- **Fix 2 — Dependabot group splits.** No `dependabot.yml` exists in
  any local tree, and live-repo checks this lane ran confirm it is
  also absent on GitHub: theDAF `.github/` contains only `workflows/`,
  theMQL `.github/dependabot.yml` not found. Proposed new configs
  (YAML-validated): theDAF — one npm entry per directory (`/daf-ts`,
  `/daf-ts/apps/web`, `/daf-ts/packages/daf`), next-auth/@auth chain
  in its own group (live-verified: `daf-ts/package.json` exists on
  theDAF main; local daf-ts shows next-auth 5.0.0-beta.25); theMQL —
  cargo at `/` (live-verified workspace root Cargo.toml), separate
  rustls-family / jsonwebtoken / zip groups. `dependabot.yml` is
  config, not a workflow file, so the workflows-permission gap does
  NOT block these — they are push-ready as new draft PRs once the
  approval gate below clears.
- **Fix 3 — theLiGI `9ef15b3`.** Commit exists locally, contained only
  in branch `scaffold/fail-closed-2026-12-19`; full diff extracted in
  the pack (2 workflow files, `../` → `../../` sibling clones).
  **Landing gate:** workflow-only — same Leo push/permission gate.

YAML validation (syntax-level, `yaml.safe_load`): all fixed files OK.
No workflow was executed; that limit is stated, not hidden.

## 2. Caldera adapter prototype — built, green

Pack: [caldera-adapter-prototype-2026-12-29](../caldera-adapter-prototype-2026-12-29/README.md)

Mock-only Python stdlib prototype implementing all 7 adapter design
points from the 2026-12-29 Caldera mapping: scope-receipt precondition,
ability allowlist with destructive/Impact refusal, mandatory cleanup,
sha256-hashed bronze evidence intake, credential redaction before
gold, candidate-never-finding verification bridge (executed technique
= candidate; failure = inconclusive-debt, never clean;
`suppression_allowed=false`), agent-removal exit gate, lane closes by
name when adapter absent, Response-plugin actions imported only as
external attributed actions. Tests **13/13 passed, prototype-package
scope**. No real Caldera instance was run.

## 3. Analysis packs — staged for push, push BLOCKED on approval

Staging tree: `ci-caldera-push-stage/` (38 UTF-8 files, 334,261 B),
target: mitred draft PR
[#5](https://github.com/Metis-Avionics/mitred/pull/5), branch
`snapshot/finishing-2026-12-25`, under
`tools/ci-caldera-lanes-2026-12-29/`:

- `ci-crossfyre-uniform-2026-12-29/` — CI audit + uniform Crossfyre
  template (template sits under `tools/`, not `.github/workflows/`,
  so it is pushable by the connector; landing it AS a workflow is
  still the workflows-permission gate)
- `ci-authenticated-mitred-2026-12-29/` — authenticated-CI prototype
  (14/14 prototype-package scope, from its own pack)
- `mitred-caldera-map-2026-12-29/` — Caldera mapping
- `caldera-adapter-prototype-2026-12-29/` — §2 above
- `mitred-incident-responders-2026-12-29/`, `mitred-ir-replay-2026-12-29/`,
  `mitred-swiss-cheese-forensics-2026-12-29/` — IR lanes
- `ci-fixes-local-2026-12-29/` — §1 above

Lossy label: one snapshot commit, no history/deletions/modes/binaries;
`__pycache__`/`.pyc` excluded; no workflow files under
`.github/workflows/` included.

**Push attempt result:** branch head had moved to `10404ff2…` (a
github-actions bot dogfood commit atop the recorded `35a755ef…`);
all staged paths are new additions, no divergence on those paths.
The `push_files` call's approval **expired unanswered**
(`approval_expired`, approval_id
`connector-attempt-589a4cb29f3cdd46be8590dcbec01c0e8a9e5347b2408ccf13048f55c5576402`):
**the action was not performed.** Per instruction it was NOT retried.
The sync record was not advanced. **Leo: approve the GitHub write
approval card to let this push (and the two dependabot draft PRs)
proceed.** Everything is staged and re-runnable in one step.

## 4. Merge discipline

No snapshot PR merged. mitred #5's own body says do not merge and its
gate check was failing in the resolve-all pass; nothing in this lane
changed that. Merges remain gated on green full gates, per instruction.

## 5. Remediation / next steps (in order)

1. Leo approves the pending GitHub write → push staged 38 files to
   PR #5 branch, read back, advance sync record; then open theDAF and
   theMQL dependabot draft PRs from the Fix-2 configs, read back.
2. Leo pushes (or App gains `workflows` permission): mitred
   `security.yml` fix, theLiGI `9ef15b3`, Crossfyre template landing.
3. First authenticated-CI dispatch and Caldera Mock-plugin lab proof
   remain January proof items, unchanged.
