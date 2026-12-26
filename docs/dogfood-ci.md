# Dogfood CI — MITRED dogfoods itself, lane by lane

Status: **built 2026-12-18** (Leo directive 2026-12-18 01:09: CI pipeline
so MITRED dogfoods itself actually using sqlmap via uv by Astral, OWASP
ZAP passive AND active as distinct lanes, Nuclei templates pinned,
orchestration verified end to end). The workflow has **never run on
GitHub** — local evidence and closures are recorded below, lane by lane,
and no lane is claimed green that did not run.

Files:

- `.github/workflows/dogfood.yml` — the pipeline (6 jobs).
- `scripts/dogfood/normalize.py` — loopback-asserting, deterministic
  normaliser wrapper (mapping rules stay in the one implementation,
  `scripts/security/normalize_findings.py`; see below).
- `scripts/dogfood/orchestration_verify.py` — the end-to-end assertions
  + five-framework readout renderer.
- `scripts/dogfood/boot-fixture.sh` / `teardown-fixture.sh` — the shared
  fixture boot/health/determinism/teardown steps.
- `scripts/dogfood/fixtures/` + `test_*.py` — synthetic fixtures
  (labelled in-file) and stdlib unit tests:
  `python3 -m unittest discover -s scripts/dogfood -v`.

## Orchestration map

```
push→main / PR ─┬─ build-test ─┬─ sqlmap (uv) ────────┐
                │              ├─ zap-passive ────────┤
weekly/dispatch ┼─ (same)      ├─ zap-active ─────────┤  findings v1 artifacts
                │              └─ nuclei ─────────────┘        │
                │                                               ▼
                └──────────────────────────── orchestration-verify
                                     aggregate → mitred ingest-findings
                                     → schema/loopback/ATLAS assertions
                                     → readout artifact (no auto-commit)
```

Each scan lane boots its **own** `mitred-serve` fixture on its own
runner (Actions jobs share no loopback) at `http://127.0.0.1:8857` —
loopback only, never production or third-party. The fixture has no
database; scanner probes and their honest outcomes (typed-grammar 400
rejections, "not injectable") are the evidence.

How this sits beside the existing workflows (built compatibly, not
duplicated blindly):

| workflow | owns |
|---|---|
| `ci.yml` | local battery mirrored + self-dogfood readout (empty ledger, commits rolling readout) |
| `security.yml` | weekly DAST depth: one combined runner, sqlmap level/risk 2/2 git-bootstrapped, ingest-and-report roll |
| `live-loop.yml` | fixture findings → consumer → five-framework readout; the (disabled) auto-commit gate |
| `dogfood.yml` | distinct per-scanner lanes, sqlmap via uv, orchestration-verify assertions; `contents: read` only, artifacts only |

## Lane table

| job | tool + pin | posture | target | evidence produced |
|---|---|---|---|---|
| `build-test` | rustc 1.99.0 (matches ci.yml) | push/PR/weekly/dispatch | — | workspace test result, dogfood script unit tests, fixture boot+determinism proof |
| `sqlmap` | uv 0.13.12 via `astral-sh/setup-uv@v10.4.2` (`require-checksums: true`); sqlmap 1.10.12 via `uv tool run --from sqlmap==1.10.12 sqlmap` | batch, level/risk 1/1, threads 2, 600s budget; confirmed injection (severity high) fails the lane | loopback fixture `/heat/scan-probe*`, `/healthz`, `/findings` | `findings-sqlmap.json` (mitred.findings/v1) + raw `sqlmap-log.txt` |
| `zap-passive` | ZAP image `ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1…`, `zaproxy/action-baseline@v0.15.0` | baseline (passive), warnings-not-failures | loopback fixture | `findings-zap-passive.json` + `report_json.json` |
| `zap-active` | same ZAP image digest, `zaproxy/action-full-scan@v0.13.0` | full scan (active), **weekly/dispatch only**; fails on NEW high alerts vs `.zap/baseline-full.json` | loopback fixture | `findings-zap-active.json` + `report_json.json` |
| `nuclei` | nuclei 3.11.1 (sha256 `ea63d4ae…` verified); curated `templates/nuclei` (9 files @ nuclei-templates `c57c4bb23c52adb11b48acdd986c830d02aca771`), tags `dos,fuzz` excluded, `-duc -ni` (no phone-home) | active, 50 rps, 600s budget; high+ match fails the lane | loopback fixture | `findings-nuclei.json` + raw `nuclei-findings.jsonl` |
| `orchestration-verify` | mitred CLI built `--locked`; security-lane aggregator/validator | runs even if a lane strict-gate failed; fails if an expected lane is missing (zap-active expected only on weekly/dispatch) | downloaded artifacts | `readout.md` (five frameworks, ATLAS explicit-empty allowed), `findings-all.json`, `consumer.json`, `graph.json` |

Normalisation contract: `.scanning/findings-schema.json`
(`mitred.findings/v1`, `x-mitred-mapping`). `scripts/dogfood/normalize.py`
does **not** re-implement the mapping — it loads
`scripts/security/normalize_findings.py` and adds the dogfood layer:
fail-closed loopback assertion over `--target` **and** every target
named inside the raw output (refusal = exit 2, no file written),
deterministic output (sorted observations/keys, pinnable
`--generated-at`), and `--fail-on` strict-gate semantics.

Orchestration details worth knowing:

- The aggregator keys contributors by tool, so zap-passive and
  zap-active (both `tool: zap`) cannot both enter one aggregate. The
  verify job stages **one** zap ledger (active preferred, else
  passive) as `findings-zap.json`; both lane files still appear in the
  readout lane table.
- Finished-piece smokes in `orchestration-verify`: ATLAS catalog loader
  (`cargo test -p mitred-ingest atlas`), and the standalone
  `mitred-intel` / `mitred-eval` / `mitred-live` / `mitred-verify`
  crates via `--manifest-path` (they are non-member crates until the
  coordinator integrates them; manifest-path tests work in either
  shape). Sample fixtures (`data/samples/atlas-sample.json`,
  `data/samples/nvd-sample.json`) are asserted to still declare
  authored-sample provenance — **sample data never passes as live
  intel**, and the readout labels them SAMPLE.
- Known shape, stated not hidden: ingesting scan findings against
  `fixtures/interchange/mitred-self.json` (the security.yml pattern)
  keeps graph TESTED_BY edges but drops consumer tested-by rows whose
  surface is not an interchange node (local simulation: 2 graph edges,
  consumer rows kept/dropped 0/2). The readout prints both numbers.

## Local verification evidence (2026-12-18, sandbox)

All commands run 2026-12-18 ~01:10–01:21 UTC on
`finish/tempo-2026-12-18`. Scope is labelled per row.

| check | command (essence) | result |
|---|---|---|
| uv absent → install | `which uv` → rc 1; `curl -LsSf https://astral.sh/uv/install.sh \| sh` | uv 0.14.0 installed to `~/.local/bin` |
| CI uv pin install | `curl -LsSf https://astral.sh/uv/0.13.12/install.sh` with `UV_INSTALL_DIR=/tmp/uv01312` | `uv 0.13.12 (x86_64-unknown-linux-gnu)` |
| setup-uv pin basis | GitHub API: setup-uv latest release `v10.4.2` (2026-12-03); its `known-checksums.json` bundles uv checksums up to **0.13.12** | pin `astral-sh/setup-uv@v10.4.2` + uv `0.13.12` + `require-checksums: true` |
| sqlmap via uv | `uv tool run --from 'sqlmap==1.10.12' sqlmap --version` (both uv 0.14.0 and pinned 0.13.12) | `1.10.12#pip`, rc 0 |
| fixture build/boot | `cargo build --manifest-path crates/mitred-serve/Cargo.toml --locked`; boot; `curl http://127.0.0.1:8857/healthz` | built 37s; `{"service":"mitred-serve","status":"ok","version":"0.1.0"}` |
| **real sqlmap run** | `timeout 240 uv tool run --from 'sqlmap==1.10.12' sqlmap --batch --level=1 --risk=1 --timeout=10 --threads=2 --flush-session -m sqlmap-urls.txt` vs booted fixture | rc 0; URI parameter "does not seem to be injectable"; 92× HTTP 400; no injection points |
| normalise real log | `scripts/dogfood/normalize.py --tool sqlmap … --fail-on high` + `validate_findings.py` | 0 observations (clean), schema OK |
| boot/teardown scripts | `boot-fixture.sh` → health+determinism proof; second boot while bound → **rc 2 stale-fixture refusal**; `teardown-fixture.sh` → port closed (curl rc 7); non-loopback `SCAN_TARGET_URL` → rc 2 refusal | all as specified (the stale-fixture guard was added after a real stale process was caught locally) |
| script unit tests | `python3 -m unittest discover -s scripts/dogfood -v` | **18 tests OK** (loopback refusals incl. raw-output targets, mapping per tool, determinism, ATLAS section, sample labels, missing-lane failure) |
| orchestration simulation | real sqlmap findings + **synthetic** zap/nuclei fixture findings → aggregate → validate → `mitred ingest-findings` (CLI built `--locked -p mitred`) → `orchestration_verify.py --expect-lanes sqlmap,zap-passive,nuclei` | ingest rc 0 (4 observations, 1 EXPLOITS-qualified, graph 7 nodes/5 edges); verify rc 0, readout carries all five frameworks, ATLAS "none recorded", zap-active "not run (posture)" |
| ZAP strict gate logic | `baseline_diff.py --baseline .zap/baseline-full.json --findings <synthetic zap-active> --min-severity high` | rc 2, 1 new high named (synthetic fixture — gate logic proven, no ZAP run) |
| nuclei binary + templates | download v3.11.1 zip, `sha256sum -c` vs pin, `nuclei -t templates/nuclei -validate` | sha256 OK; "All templates validated successfully" |
| finished-piece smokes | `cargo test --manifest-path crates/mitred-{intel,eval,live,verify}/Cargo.toml`; `cargo test --locked -p mitred-ingest atlas` | intel 37 passed, eval 27, live 14, verify 18 (per-crate scope); atlas filter 9 passed, 1 ignored |
| YAML | `python3 -c 'yaml.safe_load(dogfood.yml)'` | parses; 6 jobs; `contents: read`; triggers push/PR/schedule/dispatch |

## Closures — what did NOT run, and the exact step that closes it

1. **ZAP passive + active lanes never ran locally.** No `zap.sh` /
   zaproxy in the sandbox (`which zap.sh zaproxy docker` → absent;
   podman present, Java 17 present, image not pulled). The lane wiring
   mirrors security.yml's proven shapes (same image digest, action
   versions, rules file) and the normaliser/baseline-diff logic is
   unit-proven on synthetic fixtures, but that is not a ZAP run.
   *Close on CI:* dispatch the workflow (`workflow_dispatch` runs
   zap-active too) and read the `dogfood-findings-zap-*` artifacts.
   *Close on Kali:* `podman run --rm -v "$PWD:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c zap-baseline.py -t http://127.0.0.1:8857 -J report_json.json` (fixture booted first via `scripts/dogfood/boot-fixture.sh`; note the container needs host networking or the fixture bound where the container can reach loopback — `--network host` on Linux), then normalise with `scripts/dogfood/normalize.py --tool zap`.
2. **A completed nuclei scan never ran locally.** The pinned 3.11.1
   binary sha256-verified and validated the template set, but two
   bounded scan attempts against the booted fixture hung past their
   budgets (180s plain; 150s with `-duc -ni`) after the banner,
   producing no JSONL (rc 124 both times). Cause not established in
   the sandbox (network/DNS/template-compile environment are the
   suspects; not diagnosed further here). The CI lane carries a 600s
   budget and `-duc -ni`; if it also hangs there, the lane fails
   loudly (124 ≠ pass) and the stats output is the evidence.
   *Close on Kali/CI:* `nuclei -t templates/nuclei -u http://127.0.0.1:8857 -exclude-tags dos,fuzz -duc -ni -rl 50 -timeout 10 -retries 1 -j -o nuclei-findings.jsonl` with the fixture booted, then normalise `--tool nuclei`.
3. **The workflow itself has never run.** First `workflow_dispatch`
   is the proof for: setup-uv checksum path, ZAP actions against the
   per-runner fixture, artifact download/merge shapes, and the
   standalone-crate smokes on a clean runner. Until then every CI-only
   claim above is wiring, not evidence.
4. **sqlmap provisioning divergence (Leo's call).** security.yml
   git-bootstraps sqlmap at the signed tag, recording it as "not a
   maintained PyPI package". As of 2026-12-18 PyPI carries sqlmap
   1.10.12 (released 2026-12-03, no provenance attestation shown) and
   `uv tool run --from sqlmap==1.10.12` works — this lane follows
   Leo's explicit uv directive with an exact-version pin as the
   control. Reconciling security.yml onto uv (or this lane onto the
   git bootstrap) is a deliberate decision, not done here.
5. **Workspace test scope.** `build-test` runs
   `cargo test --workspace --locked` in CI; locally only the CLI build,
   the serve-seam build, and the per-crate smokes above were run
   (other finishing-programme workers were editing the tree
   concurrently). No workspace-wide green is claimed from local runs.
