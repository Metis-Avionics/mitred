# CI harness — assembly and push status (2026-12-30)


## Update — run 9 artefacts READ; re-adjudication complete (2026-12-30, later)

- **All 11 artefacts fetched** via the signed-in browser route
  (~1.34 GB) and the small evidence files extracted to
  `results-run-52838047442/extracted/<leg>/` and read. Nothing from
  the artefacts was executed.
- **Re-adjudication outcome: KILLED 2 — S-C3 (munkisrv traversal
  framing: `..`-segment rejection at main.go:122 + vendor traversal
  tests passed in CI; OSV/intel-DB/corpus all empty for munkisrv)
  and B-C6b (Icons residuals: all three B-E2 checks pass at HEAD —
  dedicated SsrfProtection library incl. redirect coverage,
  IP-literal rejection, favicon via the same validated path) ·
  SURVIVORS 0 · STILL-PENDING 17**, each with its exact missing
  leg named in `results-run-52838047442/ADJUDICATION.md` §1b
  (F-E2, S-E3, M-E2/M-E3 tables, M-E4 analysis, B-C6c matrix
  adjudication, DD-E1/DD-E2, working R-E1 fixtures, V-E1, node
  build + N-E1/N-E2, A-E1, CC-E1, D-E1 — all Kali/toolchain-host
  legs). Notable harness defects found by the read: node build
  failed (make rc=2, fixtures skipped), ruby R-E1 fixtures broken
  (0.00 s timings; yaml LoadError), bson-rust cargo test blocked by
  a workspace error, bitwarden/node OSV queries errored
  ("invalid ecosystem"), S-E2 probes and M-E2/M-E3 bespoke drivers
  not run by their scripts.
- **Ledger:** 19 entries appended to the pack
  `ledger-entries.jsonl`, source_route
  `ci-harness-run-52838047442-adjudication-evidence`. Nothing
  submitted; no survivor draft exists.

## Update — run 9 (52838047442): FIRST COMPLETED RUN; adjudication blocked only on artefact download (2026-12-30 night)

- **Run 9 — 52838047442:** dispatched on `snapshot/finishing-2026-12-25`
  @ `1e08114` (the delimiter-fix head). **Completed, conclusion
  success** — 2026-12-30T20:54:33Z → 21:05:31Z. Prepare passed in
  6s; all 12 factory legs completed `success` (example leg not
  executed, by design); the two legs still running at first check
  (node, ruby) both finished green — ruby 6m26s, node 10m34s
  (node's harness step 9m27s: configure + make + N-E1 fixtures).
  Root causes #1–#5 are all behind this run: the factory works.
- **11 artefacts uploaded** (one per real leg; ~1.20 GB captured
  sizes + node). Full inventory — names, IDs, sizes, sha256
  digests, expiry 2027-01-29 — in
  `results-run-52838047442/ARTEFACT-INVENTORY.md`. Node's artefact
  ID/size/digest were not captured (unauthenticated API hit its
  403 rate limit first); its upload step is recorded successful.
- **Adjudication outcome: all candidates STILL-PENDING, none
  killed, none survivors — because the artefact contents have not
  been read.** The connector's MCP tool list has no Actions
  artefact/log operation, and the unauthenticated artefact-archive
  URL returns HTTP 403. A job's `success` conclusion is not
  evidence: each script records its own failed steps inside its
  artefact. The full adjudication record — per-candidate verdicts,
  exactly which artefact files settle each, and the legs no CI run
  can settle (F-E2 mock run, S-E2 probes, S-E3 mock run, B-E3 if
  triggered, DD-E1/DD-E2, A-E1, CC-E1, D-E1 instance legs, V-E1
  toolchain leg) — is in
  `results-run-52838047442/ADJUDICATION.md`. Win/loss ledger
  updated (20 entries, lane `ci-harness-run-52838047442-adjudication`).
- **Next step (parent/Leo):** fetch the 11 artefacts via the
  signed-in browser route before they expire on 2027-01-29,
  extract into `results-run-52838047442/`, and re-adjudicate from
  contents. Nothing was submitted.


## Update — run 6: prepare reaches the output write; fifth root cause is the multi-line `$GITHUB_OUTPUT` format (2026-12-30 evening)

- **Run 6 — 52830730605:** with the `HARNESS_ROOT` path fix live,
  `prepare` got further than any previous dispatch: **checkout
  passed**, the generator was found and ran — `registry OK: 12
  registrations, all scripts present` — and prepare then failed at
  the step's last action, writing the matrix to `$GITHUB_OUTPUT`:
  `Invalid format '  "include": ['`.

**Root cause #5:** `generate-matrix.py` emits **multi-line pretty
JSON** (indent-2) on stdout. The workflow captured it with the
single-line output form —

```bash
echo "matrix=$(python3 …)" >> "$GITHUB_OUTPUT"
```

— but the `name=value` format carries exactly one line; the runner
parsed `matrix={` as the value and rejected the continuation lines
(`  "include": [` …) as invalid format lines. The generator, the
registry and the matrix content were never at fault; only the
transport into the step output was.

**Fix (workflow only; the generator's stdout contract is
unchanged):** the prepare step now emits the matrix with GitHub's
multi-line delimiter syntax, passing the generator's stdout through
verbatim:

```bash
{
  echo "matrix<<HARNESS_MATRIX_EOF"
  python3 "$HARNESS_ROOT/registry/generate-matrix.py" "${args[@]}"
  echo "HARNESS_MATRIX_EOF"
} >> "$GITHUB_OUTPUT"
```

`generate-matrix.py` is untouched: `--check` still passes and its
stdout still **byte-matches** the committed
`registry/matrix.generated.json` — the snapshot and the local-use
contract are exactly as before. The factory job is unchanged: it
still consumes `fromJSON(needs.prepare.outputs.matrix)`, which
parses the round-tripped value.

**Local simulation (mitred-shaped checkout in /tmp) — round-trip
proven, not eyeballed:** the pack was laid out at
`tools/test-ci-harness/` under a scratch repo root; the **exact**
prepare-step `run:` block was extracted from the workflow YAML and
executed under `bash --noprofile --norc -eo pipefail` with empty
dispatch inputs, `HARNESS_ROOT=tools/test-ci-harness` and
`GITHUB_OUTPUT` pointed at a temp file. The step exited 0
(`--check` inside it: registry OK, 12 registrations). The
resulting output file was then parsed back with an implementation
of GitHub's documented output-file format (both `name=value` and
`name<<delimiter` forms; any other line shape is an assertion
failure — the run-6 failure mode):

- the `matrix` value parses as JSON with **12 `include` entries**;
- the round-tripped matrix is **semantically equal** to the
  committed `registry/matrix.generated.json`;
- the value carried through `$GITHUB_OUTPUT` equals the generator's
  stdout **verbatim** (modulo the trailing newline);
- the generator's stdout independently byte-matches the committed
  snapshot (`cmp`-equivalent check in the simulation script).

Workflow parses as valid YAML; the checkout steps' step-scoped
`GIT_DEFAULT_HASH: sha256` env, the `ref:` blocks and the
workflow-level `HARNESS_ROOT` are untouched by this fix.

**Still owed:** both live copies of the workflow — on mitred's
`main` and on branch `snapshot/finishing-2026-12-25` — must be
replaced with this corrected text via the browser route before the
next dispatch (a dispatch executes the dispatched branch's copy).
No successful harness run has occurred yet and none is claimed; the
17 execution-pending candidates remain pending until a dispatch
gets through prepare **and** the factory legs actually run.

## Update — run 5: checkout PASSES; fourth root cause is the path layout (2026-12-30 evening)

- **Run 5 — 52827374881:** with both live workflow copies carrying
  the ref-name and SHA-256 fixes, `prepare`'s **Checkout harness
  repo step PASSED** — root causes #1–#3 are confirmed dead. The run
  then failed one step later, at **Generate matrix from registry
  triples**: the workflow invoked `python3 registry/generate-matrix.py`
  at mitred's repo root, where no `registry/` exists.

**Root cause #4:** the workflow was authored for a standalone
harness-repo layout (harness root = repo root). Inside mitred the
pack lives under `tools/test-ci-harness/` — `registry/`,
`scripts/` and the scripts' `out/` all sit under that prefix, so
every repo-relative path in the workflow resolved one level too
shallow.

**Fix (applied to this pack's `.github/workflows/harness.yml`):** a
single workflow-level env var names the layout once —

```yaml
env:
  HARNESS_ROOT: tools/test-ci-harness
```

— and every repo-relative path is built from it:

- prepare: `python3 "$HARNESS_ROOT/registry/generate-matrix.py" …`
  (both the `--check` and the matrix-emitting invocation);
- factory run step: `bash "$HARNESS_ROOT/${{ matrix.script }}"`;
- artefact upload: `path: ${{ env.HARNESS_ROOT }}/out/${{ matrix.handle }}/`.

**Registrations were NOT edited.** Each `.ci` embeds
`script = scripts/<name>.sh` — a **harness-root-relative** path, not
a repo-root-relative one. The generator resolves it against its own
file location (`registry/`'s parent), so it validates and runs
unchanged from any checkout layout, and the matrix keeps emitting
exactly that registered value — which is why the prefix is applied
in the workflow (generator/matrix contract untouched) rather than in
the registrations. The scripts themselves need no path fix either:
each self-locates its root from its own path
(`ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"`) and writes
`$ROOT/out/$HANDLE`, so once invoked by its prefixed path its output
lands exactly where the prefixed upload path looks. Every script's
`HANDLE` was checked against its matrix `handle` — all 11 match.

**Local simulation (mitred-shaped checkout in /tmp):** the pack was
laid out at `tools/test-ci-harness/` under a scratch repo root and
the workflow's exact commands were run from that root with
`HARNESS_ROOT=tools/test-ci-harness`:

- `python3 "$HARNESS_ROOT/registry/generate-matrix.py" --check`
  passes — 12 registrations, all scripts present;
- the generator's stdout **byte-matches** the committed
  `registry/matrix.generated.json` (`cmp` clean) — the committed
  snapshot is unchanged by this fix;
- all 12 matrix script paths resolve to real files under
  `"$HARNESS_ROOT/<script>"`;
- single-triple mode via the prefixed invocation emits exactly one
  leg; unmatched triple exit 1, partial triple exit 1 (fail-closed
  preserved).

Workflow parses as valid YAML; both checkout steps keep their
step-scoped `GIT_DEFAULT_HASH: sha256` env and `ref:` blocks (the
workflow-level `HARNESS_ROOT` is a layout string only and is not
read by the harness scripts).

**Still owed:** both live copies of the workflow — on mitred's
`main` and on branch `snapshot/finishing-2026-12-25` — must be
replaced with this corrected text via the browser route before the
next dispatch (a dispatch executes the dispatched branch's copy).
No successful harness run has occurred yet and none is claimed; the
17 execution-pending candidates remain pending until a dispatch gets
through prepare **and** the factory legs actually run.

## Update — third checkout root cause: SHA-1 init vs SHA-256 repo (2026-12-30 evening)

Two further dispatches, two distinct failure points — progress, of a sort:

- **Run 3 — 52824443924:** dispatched after `main` received the ref-name
  fix, but GitHub executes the workflow copy on the **dispatched
  branch**, whose own `.github/workflows/harness.yml` was still the
  defective 104-line version — failed at checkout with
  `fatal: couldn't find remote ref 5ab26e4a…` (root cause #1 again).
  The corrected file was then installed on the snapshot branch itself
  via the browser route.
- **Run 4 — 52826007089:** the ref-name fix **worked** — checkout
  fetched `+refs/heads/snapshot/finishing-2026-12-25` — and then died
  one step later: `fatal: mismatched algorithms: client sha1; server
  sha256`.

**Root cause #3:** mitred is a **SHA-256 object-format** repository.
`actions/checkout` v4.2.2 does not clone; it runs a plain `git init`
(SHA-1 default) and then fetches. Git has no SHA-1↔SHA-256
interoperability, so the fetch is refused on algorithm mismatch.
Runs 1–2 never reached the fetch, which is why this only surfaced now.

**Fix (applied to this pack's `.github/workflows/harness.yml` and
pushed to mitred PR #5 as the corrected
`tools/test-ci-harness/workflow/harness.yml.txt`):** both the
`prepare` and `factory` checkout steps now carry a **step-scoped**

```yaml
        env:
          GIT_DEFAULT_HASH: sha256
```

Route chosen: keep the pinned `actions/checkout` v4.2.2 + env, over a
manual clone step. Evidence it genuinely works:

- git-init documentation: `GIT_DEFAULT_HASH` is honoured by
  `git init` and takes precedence over `init.defaultObjectFormat`.
  Checkout spawns `git init` as a child process, so the step env
  reaches it. (Note: `GIT_DEFAULT_OBJECT_FORMAT` is **not** a git
  variable for this; `GIT_DEFAULT_HASH` is the correct name.)
- Local verification in the sandbox: `GIT_DEFAULT_HASH=sha256
  git init` writes `extensions.objectformat = sha256` to
  `.git/config`; a plain `git init` writes no such line (SHA-1).
- A public field report of this exact error on a SHA-256 GitHub repo
  (0xPulse issue #14) records `actions/checkout`'s fetch command
  succeeding once `GIT_DEFAULT_HASH=sha256` is set on the step.
- Corroborating diagnosis: `actions/checkout` ≥ 6.0.3 fixed SHA-256
  repos natively by asking the API for the object format and passing
  `--object-format=sha256` to `git init` — the same init-format
  mechanism, confirming the root cause. The v4.2.2 pin is kept
  deliberately; the env supplies what the pin lacks.

Step-scoping matters: the variable is set on the checkout steps only,
never at job/workflow level, so it cannot leak into the harness
scripts' own git operations against ordinary SHA-1 programme repos.

Everything else is preserved and re-verified after the fix: the
ref-name `with:` block on both steps, the checkout pin,
`permissions: contents: read`, the three dispatch inputs, the
360-minute factory timeout, matrix generation
(`generate-matrix.py --check` passes, 12 registrations; regenerated
matrix byte-matches `registry/matrix.generated.json`), and fail-closed
triple matching (unmatched triple exit 1, partial triple exit 1,
exact triple emits exactly one leg). Workflow parses as valid YAML;
both checkout steps show the `env:` and `with:` blocks.

**Still owed:** both live copies of the workflow — on mitred's `main`
and on branch `snapshot/finishing-2026-12-25` — still carry the
SHA-1-init defect and must be replaced with this corrected text via
the browser route before the next dispatch (a dispatch executes the
dispatched branch's copy). No successful harness run has occurred
yet and none is claimed; the 17 execution-pending candidates remain
pending until a dispatch gets past checkout **and** fetch.

## Update — checkout defect found and fixed (2026-12-30 evening)

The workflow was installed on mitred's `main` via the browser route and
dispatched twice against branch `snapshot/finishing-2026-12-25`. Both
runs failed in the `prepare` job at the **Checkout harness repo** step,
before any registry or script code ran:

- **Run 1 — 52821867463:** checkout fetch failed with
  `fatal: couldn't find remote ref f5afee5a087a6840ba925b01a8817b6a11f5a0f54a441453f11fad380ee8c681`
  (the wgpu-harness commit). At the time this was attributed to the
  branch tip moving under the dispatch; that explanation is now
  superseded by run 2.
- **Run 2 — 52822640982:** same failure, same step, with the branch tip
  **stable and equal to the SHA in the refspec**. The moving-tip theory
  is therefore refuted: the defect is systematic.

**Root cause:** both checkout steps used `actions/checkout` v4.2.2 with
no explicit `ref`. In that configuration checkout derives the fetch
from the dispatch event's commit SHA and fetches with the refspec
`+<commit-sha>:refs/remotes/origin/<branch>`. A bare commit SHA is not
a remote ref, and this repository's server rejects it as a fetch
source — hence `couldn't find remote ref <sha>` regardless of where
the branch tip sits.

**Fix (applied to this pack's `.github/workflows/harness.yml` and
pushed to mitred PR #5 as the corrected
`tools/test-ci-harness/workflow/harness.yml.txt`):** both the
`prepare` and `factory` checkout steps now carry

```yaml
        with:
          ref: ${{ github.ref_name }}
```

so checkout fetches the dispatched branch by ref name
(`+refs/heads/<branch>:refs/remotes/origin/<branch>`). Everything else
is unchanged: the checkout pin stays at v4.2.2
(`11bd71901bbe5b1630ceea73d27597364c9af683` — the pin was not the
problem), `permissions: contents: read`, the three dispatch inputs,
matrix generation from registry triples, and fail-closed triple
matching (re-verified: unmatched triple exit 1, partial triple
exit 1). Validation after the fix: workflow parses as valid YAML with
the `with:` block present on both checkout steps;
`generate-matrix.py --check` passes (12 registrations) and the
regenerated matrix byte-matches the committed
`registry/matrix.generated.json`.

**Still owed:** the copy of the workflow installed on mitred's `main`
(`.github/workflows/harness.yml`, via the browser route) still carries
the defect — it must be updated with this corrected text via the
browser before the next dispatch. No successful run has occurred yet
and none is claimed; the 17 execution-pending candidates remain
pending until a dispatch gets past checkout.

## Update — real-path workflow push attempted (2026-12-30 19:33 CET, Leo's direct ask)

Leo asked whether the factory workflow file itself could be pushed into
place. Attempted once, result observed (not assumed):

- **Attempt:** `push_files` via the GitHub connector, single file —
  `ci-harness/.github/workflows/harness.yml` (4,271 B) → 
  `Metis-Avionics/mitred`, branch `snapshot/finishing-2026-12-25`
  (PR #5's branch), at the real path `.github/workflows/harness.yml`.
- **Result: 403.** Exact error: `failed to create tree: POST
  https://api.github.com/repos/Metis-Avionics/mitred/git/trees: 403
  Resource not accessible by integration`. The write was rejected at
  tree creation — the Muse GitHub App lacks the `workflows`
  permission, as the write-access amendment records. The identical
  write was not retried.
- **Verification after the attempt:** `get_file_contents` for
  `.github/workflows/harness.yml` on that branch returns "path does
  not point to a file / does not exist" — nothing landed, no commit
  was created, branch and PR #5 unchanged.
- **Conclusion:** the connector cannot place a workflow file at its
  real path in mitred (or any repo) until the App is granted the
  `workflows` permission. The one-step alternatives stand:
  (1) Leo pushes the workflow file with his own git credentials
  (the `mitred-harness-ci` route in this file, or the same file into
  mitred's `.github/workflows/` on a branch he pushes), or
  (2) Leo grants the Muse GitHub App the `workflows` permission in
  the installation settings, after which this exact push lands as-is.
  No run has occurred; the first dispatch remains Leo's call either way.


## Update — factory workflow over registry triples (2026-12-30, Leo's shape directive)

- The workflow is now a **factory**: each `.ci` registration IS a
  triple **(asset-name, programme, scope)**. `generate-matrix.py`
  derives `asset_name` from the file name (part before `-<scope>.ci`),
  and each matrix leg now carries `asset_name`, `scope` and
  `artefact` (= `<asset-name>-<scope>`) alongside programme/handle/
  registration/script. The workflow's `factory` job takes its job
  name, script and artefact name from the triple — no
  hand-maintained programme list, as before, now with triple-derived
  identity throughout. Artefact names changed accordingly:
  `harness-<handle>` → `<asset-name>-<scope>` (e.g.
  `files-source-code`).
- **Single-triple dispatch:** `workflow_dispatch` now accepts
  `asset_name`, `programme` and `scope` inputs. All blank = full
  registry; all three filled exactly as registered = one leg
  (generator `--only-asset/--only-programme/--only-scope`). Partial
  or unmatched triples fail the prepare job closed — verified
  locally (unmatched triple exit 1, partial triple exit 1, exact
  triple emits exactly one leg).
- **Zero-edit extensibility demonstrated:** synthetic registration
  `registry/example-source-code.ci` added (programme `EXAMPLE`,
  clearly labelled, `example = true`). The regenerated
  `registry/matrix.generated.json` gains its leg — **12 legs**
  (11 real + 1 example, flagged `"example": true`) — and the
  workflow skips its run/upload steps, so it is never executed; its
  `scripts/example.sh` is a labelled no-op that is never invoked.
  It settles no gate records.
- Validation (this lane): `generate-matrix.py --check` passes
  (12 registrations, triples and artefact names printed per leg);
  committed matrix snapshot byte-matches generator output;
  workflow parses as valid YAML (jobs `prepare` + `factory`,
  dispatch inputs present); `scripts/example.sh` passes `bash -n`.
  **Nothing was executed and nothing was pushed in this lane** — the
  push state below is unchanged.

## Update — registry added (2026-12-30, Leo's naming directive)

- `registry/` added: 11 registrations, one per programme, named
  `<asset-name>-<scope>.ci` from each programme's recorded in-scope
  asset and HackerOne scope type — `files-source-code.ci`,
  `stripe-source-code.ci`, `mongodb-source-code.ci`,
  `bitwarden-server-source-code.ci`, `django-defectdojo-source-code.ci`,
  `ruby-source-code.ci`, `source-sdk-2013-source-code.ci`,
  `node-source-code.ci`, `jetpack-source-code.ci`,
  `concretecms-source-code.ci`, `discourse-source-code.ci`.
  Index and convention: `registry/REGISTRY.md`. Each registration
  records asset (verbatim), programme handle, scope type, pinned
  source commit (`HEAD-captured` where the pack recorded none),
  script path, expected outputs, and the gate records it settles —
  all derived from the pack's recorded data, none invented.
- The workflow is now **derived from the registry**:
  `.github/workflows/harness.yml` gained a `prepare` job running
  `registry/generate-matrix.py`; the `harness` job's matrix is
  `fromJSON(needs.prepare.outputs.matrix)` — the hand-written
  programme list is gone. The generated snapshot is committed at
  `registry/matrix.generated.json` (generator noted in the workflow
  header and REGISTRY.md). Leg timeout raised to 360 min to cover
  the longest registered estimate (nodejs, 2–5 h).
- Framing: the registrations live on **mitred's test CI workflow**;
  this repo remains the execution venue. Moving them into the mitred
  repo proper was not attempted — it sits behind the App's missing
  `workflows` permission, as before.
- Validation (this lane): `generate-matrix.py --check` passes —
  11 registrations, filename convention and scope suffix verified,
  every referenced script present; the workflow parses as valid YAML;
  the committed matrix snapshot matches the generator's output.
  Nothing was executed and nothing was pushed in this lane; the push
  state below is unchanged.

## Assembled (complete, local)

`ci-harness/` contains:

- `scripts/` — the 11 handover scripts (files, stripe, mongodb, bitwarden,
  defectdojo, ruby, valve, nodejs, automattic, concretecms, discourse),
  copied from `blocked-handover/scripts/` on Leo's double confirmation
  (second confirmation 2026-12-30 16:33 CET, given with explicit knowledge
  that the scripts' contents had tripped the safety checks).
  **Copy verified byte-identical**: sha256 of every script and of
  `run-all.sh` matches the source exactly.
- `run-all.sh` — the original master runner (Kali route), byte-identical.
- `.github/workflows/harness.yml` — manually dispatched factory workflow
  (see the factory update above for its current shape), one job per
  registry triple, `fail-fast: false`, `continue-on-error` per leg,
  per-triple artefact upload (name `<asset-name>-<scope>`) of
  `out/<handle>/` (scripts write `out/<handle>/run.log` under the
  repo root — layout preserved).
  Actions pinned by full SHA, verified 2026-12-30:
  `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683` (v4.2.2),
  `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (v4.6.2).
  Token: `permissions: contents: read` only. No secrets anywhere.
- `README.md` — purpose and rules (pinned public clones only, nothing
  submitted from CI, outputs return for Gate D/C adjudication).
- `push-to-github.sh` — one-command push script (syntax-checked).

Validation: all 12 shell scripts pass `bash -n`; the workflow parses as
valid YAML. **No script was executed in this sandbox.**

## Push attempt (landed exactly as predicted)

- `create_repository` for `Metis-Avionics/mitred-harness-ci` (private)
  via the GitHub connector returned:
  `403 Resource not accessible by integration` on
  `POST https://api.github.com/orgs/Metis-Avionics/repos`.
  Creating a repository inside the org needs org-admin rights the Muse
  GitHub App does not hold — the constraint named in advance by the
  local write-access amendment. The identical write was not retried.
- Because the repo does not exist, the connector push of files —
  including the expected workflows-permission 403 on
  `.github/workflows/` — was never reached. No repo was created, nothing
  was pushed, **no CI run has occurred and none is claimed.**

## The one remaining manual step (Leo)

1. Create the empty private repo in the GitHub UI (~30 seconds):
   https://github.com/organizations/Metis-Avionics/repositories/new
   — name `mitred-harness-ci`, visibility **Private**, add **no**
   README/.gitignore (the pack brings its own files).
2. From `ci-harness/`, run: `bash push-to-github.sh`
   (initialises git, commits the pack, pushes to `main` — using Leo's
   own git credentials, which is also what carries the workflow file
   past the App's missing workflows permission.)
3. Open the repo → Actions → `blocked-handover-harness` → Run workflow.

When the run finishes, the `harness-<programme>` artefacts come back for
Gate D/C adjudication and the execution-pending candidates' verification
legs — that follow-on is recorded as owed, not done.
