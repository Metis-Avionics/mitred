# mitred test CI — harness registry

Every blocked programme's test is registered here, on mitred's test CI
workflow, under the naming convention:

```
<asset-name>-<scope>.ci
```

- **asset-name** — the programme's in-scope asset the harness exercises,
  kebab-cased, taken from the pack's recorded asset/scope data
  (HackerOne asset inventory in `asset-coverage/asset-inventory.jsonl`
  and the lane records in `blocked-handover/analysis/<handle>/`).
  Leo's examples are followed verbatim where he gave them
  (`files-source-code`, `stripe-source-code`, `mongodb-source-code`).
- **scope** — the HackerOne scope type of that asset, kebab-cased.
  All 11 current registrations exercise source code, so all carry
  `source-code` (scope type `SOURCE_CODE`).

## The factory shape (Leo's directive, 2026-12-30)

The workflow is a **factory over registry triples**. Each `.ci`
registration IS a triple:

```
(asset-name, programme, scope)
```

- **asset-name** — derived from the file name: the part before the
  `-<scope>.ci` suffix.
- **programme** — the registration's `programme` field.
- **scope** — the registration's `scope` field.

`.github/workflows/harness.yml` runs according to those three values
and nothing else. Its `prepare` job runs
`registry/generate-matrix.py`, which parses and validates every `.ci`
file (required keys, filename convention, scope suffix, referenced
script exists) and derives from each triple the leg's identity,
script and **artefact name `<asset-name>-<scope>`**; the `factory`
job then manufactures one job per triple from that matrix — job name,
script and artefact are all triple-derived. There is no
hand-maintained programme list anywhere in the workflow.

**Adding a programme = dropping one new `.ci` file into `registry/`,
zero workflow edits.** Demonstrated by
`registry/example-source-code.ci`: a synthetic registration (programme
`EXAMPLE`, clearly labelled, added 2026-12-30 for this purpose only).
The generated matrix gains its leg — flagged `"example": true` — and
the workflow never executes it: the run and upload steps are skipped
for example legs, and its script (`scripts/example.sh`) is a labelled
no-op that is never invoked. It settles no gate records; delete the
file and regenerate the snapshot to remove the demonstration leg.

**Single-triple dispatch:** the workflow's manual dispatch accepts
three optional inputs — `asset_name`, `programme`, `scope`. Leave
all three blank to run the full registry; fill all three exactly as
registered to run just that leg (the prepare job passes them to the
generator's `--only-asset/--only-programme/--only-scope` mode, which
emits a one-leg matrix). A partial triple or a triple matching no
registration fails the prepare job closed — nothing runs.

The generated snapshot is committed at `registry/matrix.generated.json`
for review — regenerate with:

```
python3 registry/generate-matrix.py --check --out registry/matrix.generated.json
```

Each `.ci` registration records: programme and handle, the in-scope
asset (verbatim identifier), scope type, the harness script, every
source repo with branch and pinned commit (`HEAD-captured` where the
pack recorded no commit — the script captures HEAD into `commits.txt`
at clone time; nothing is invented), the expected outputs under
`out/<handle>/`, and the gate records the run settles (from
`blocked-handover/EXPECTED.md` and `blocked-handover/analysis/`).

## Registrations (11 real + 1 EXAMPLE)

The EXAMPLE row is the synthetic factory demonstration described
above — not a programme, never executed, settles nothing.

| Registration | Programme (handle) | Asset exercised | Script | Settles |
|---|---|---|---|---|
| `example-source-code.ci` | EXAMPLE (`example`) | EXAMPLE synthetic asset — not a real programme asset | `scripts/example.sh` (no-op, never invoked) | Nothing — EXAMPLE registration |

| Registration | Programme (handle) | Asset exercised | Script | Settles |
|---|---|---|---|---|
| `files-source-code.ci` | Files.com (`files`) | Files.com SDKs and MCP | `scripts/files.sh` | F-C2 Gate D record (F-E1 OSV leg) + F-E2 path-escape evidence leg |
| `stripe-source-code.ci` | Stripe (`stripe`) | Munkisrv Open Source Project | `scripts/stripe.sh` | S-C3 Gate D closure (S-E1) + signing/traversal evidence (S-E2); S-C4 sibling-SDK variant of H1 #1575014 |
| `mongodb-source-code.ci` | MongoDB (`mongodb`) | MongoDB Owned GitHub Repositories | `scripts/mongodb.sh` | M-C5 Gate D closure (M-E1); M-C5c BSON iteration-panic settling table; M-C5d Evergreen first inventory |
| `bitwarden-server-source-code.ci` | Bitwarden (`bitwarden`) | Bitwarden Server | `scripts/bitwarden.sh` | B-C6c sibling-authz matrix (B-E1); B-C6b icons SSRF checks (B-E2). VDP — no bounties |
| `django-defectdojo-source-code.ci` | DefectDojo (`defectdojo`) | github.com/DefectDojo/django-DefectDojo | `scripts/defectdojo.sh` | DD-C2 (DD-E1, adjacent to CVE-2023-48171); DD-C3 importer evidence (DD-E2) |
| `ruby-source-code.ci` | Ruby (`ruby`) | github.com/ruby/ruby | `scripts/ruby.sh` | R-C2 / R-C3 (R-E1 timing + safe-load fixtures against the built interpreter) |
| `source-sdk-2013-source-code.ci` | Valve (`valve`) | github.com/valvesoftware (source-sdk-2013) | `scripts/valve.sh` | V-C2 enumeration leg only — build/ASan leg SKIPPED-BY-DESIGN, V-C2 not settled by this run alone |
| `node-source-code.ci` | Node.js (`nodejs`) | github.com/nodejs/node | `scripts/nodejs.sh` | N-C2 (N-E1 permission-model fixtures); N-C3 conditional on the build leg |
| `jetpack-source-code.ci` | Automattic (`automattic`) | Jetpack | `scripts/automattic.sh` | A-C2 enumeration/authz-evidence leg (A-E1, adjacent to #2037902) |
| `concretecms-source-code.ci` | Concrete CMS (`concretecms`) | github.com/concrete5/concrete5 (harness clones concretecms/concretecms) | `scripts/concretecms.sh` | CC-C2 / CC-C3 enumeration leg (CC-E1) + Gate D material against the banked 121-id OSV map |
| `discourse-source-code.ci` | Discourse (`discourse`) | github.com/discourse/discourse | `scripts/discourse.sh` | D-C2 / D-C3 enumeration leg (D-E1) |

Open legs (instance replays needing Docker/Podman, the Files.com MCP
repo whose name is unconfirmed, Bitwarden B-E3, Valve's toolchain leg)
are recorded per-registration in each `.ci` file's `open_leg` entries —
the registry does not claim they are settled by a CI run.

## Venue

These registrations belong to **mitred's test CI workflow**. The
execution venue remains the new private `mitred-harness-ci` repo (the
local sandbox blocks executing cloned third-party code). Moving the
registrations into the mitred repo proper is Leo's later call and sits
behind the GitHub App's missing `workflows` permission — stated here,
not attempted.
