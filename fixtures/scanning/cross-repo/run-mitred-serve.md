# run-mitred-serve.md — SCAN-ORCHESTRATOR run log (target 1 of 5)

Date: 2026-12-16 · Agent: SCAN-ORCHESTRATOR (ses_d83dfabb4ffeVHYmUO69zhy7B5,
cross-repo threat-mapping swarm lane 2). Target: `crates/mitred-serve` on
http://127.0.0.1:8857 — the RESERVED self-scan address of record
(`SCAN_TARGET_URL` of `.github/workflows/security.yml`). The CI-verified
recipe IS reused; deltas vs the workflow are named per section.

## Boot

- Build: `cargo build --manifest-path crates/mitred-serve/Cargo.toml --locked`
  (dev) — at mitred local main @ `0d73cce` via a detached
  `git worktree` (`/tmp/opencode/scan-orchestrator/mitred-wt`); no dirty
  working-tree file touched (an in-flight session holds a staged
  index in the main checkout — build + scan ran in the worktree, evidence
  written outside all repo trees).
- Boot: `/home/mint/.cargo-shared-target/debug/mitred-serve` (shared
  target-pool artifact of that build), booted on 127.0.0.1:8857
  (free-slot check first: `ss -ltn` — 0 listeners on 8857/8056/8057/8060).
- Boot log line: `mitred-serve: serving the serve seam on
  http://127.0.0.1:8857 (Ctrl-C to stop; loopback only)`.
- Boot proof (the security.yml gate, rerun verbatim): `/healthz` answers
  `{"service":"mitred-serve","status":"ok","version":"0.1.0"}`;
  `/interchange/summary` two-run byte-identical, `contract ==
  mitred.interchange.v1` asserted; `/heat/mitred` two-run byte-identical.
- Orphan discipline: booted process stopped after the battery (pid recorded,
  `kill` at teardown).

## Nuclei (real run)

- Tool: pinned `nuclei 3.11.1` (~/.local/bin/nuclei, the pinned binary per
  security.yml — sha256 of the release asset asserted in CI; local of
  record from the MITRED-SECURE wave, same version).
- Template gate + scan: curated committed set `templates/nuclei` (9 files —
  the 7 public exposure/misconfig/vuln templates + the 2 authored contract
  probes), flags the CI set: `-exclude-tags dos,fuzz -rl 50 -rld 1s
  -timeout 10 -retries 1 -j … -silent -duc`.
- Result: rc 0; 2 matches — EXACTLY the two authored info contract probes:
  - `mitred-serve-contract` @ `/healthz` (documented shape)
  - `mitred-serve-heat-surface` @ `/heat/scan-probe` (the parameterized
    surface live and rendering; `heat: 9` this boot — fnv1a-32 mod 101 is a
    function of the token; 12 was the MITRED-SECURE boot's value for
    `/heat/mitred`, `9` for `/heat/scan-probe` — deterministic per token)
- The exposure/misconfig/vuln classes (error-based-sql-injection,
  generic-env, git-config, directory-listing, crlf-injection-generic,
  cors-misconfig, basic-auth-detect): ZERO matches.
- DELTA vs CI: none (posture reproduced; local runs `-duc` and drop CI's
  `-stats` progress bar only).

## ZAP FULL (active) — the strict lane

- Tool: the PINNED image `ghcr.io/zaproxy/zaproxy`
  `@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c`
  (ZAP 2.17.0), podman 4.9.3 rootless `--network=host --userns=keep-id`,
  driven exactly like zaproxy/action-full-scan@v0.13.0:
  `zap-full-scan.py -t http://127.0.0.1:8857 -J report_full_mitred.json -c
  .zap/baseline-rules.conf -m 15 -T 6`.
- Result: **FAIL-NEW: 0 · WARN-NEW: 0 · INFO: 0 · PASS: 143**, exit 0.
  Every active attack class ran (SQLi, SSTI/Blind, padding oracle, NoSQL
  time-based, cmd time-based, XXE, XPATH, IDOR-probe, session-entropy…)
  — the serve seam holds (no database to inject, bounded grammar rejects
  everything malformed).
- Normalized: 1 observation — `zap-10049` “Storable and Cacheable Content”
  @ `/` (the fallback route's cacheability hygiene note), **info/medium**
  — the same class the CI push lane already surfaces on the fallback
  404s (triaged posture: warnings-not-failures; the strict gate reads
  ≥high only).
- STRICT WEEKLY GATE (baseline_diff, the security.yml posture): 
  `python3 scripts/security/baseline_diff.py --baseline
  .zap/baseline-full.json --findings findings-zap.json --min-severity
  high` → `PASS — no new high-risk observations vs baseline` (rc 0).
  THE RUN COMPLETED WITH THE FIND RECORDED (push posture:
  warnings-not-failures — completed even with info finds, per the lane
  directive).
- DELTA vs CI: podman local instead of the GH runner image pull (same
  pinned digest); report artifact committed to evidence dir instead of
  GH artifact store.
- Raw: `raw/zap-full-mitred-serve/report_full_mitred.json` + the scanner
  stdout summary in this dir's transcript.

## sqlmap (URI + POST JSON params, no auth — CI derivation verbatim)

- Tool: `sqlmap 1.10.12#stable` — git clone of the pinned tag `1.10.12`
  asserted to resolve to commit `0e3c13741aecc42dce4536d8a11d832c074d0fb5`
  (the security.yml pin — asserted at bootstrap), executed through a
  `uv 0.13.15`-vendored venv python (3.12.3, `uv venv --python 3.12`),
  ZERO pip, zero third-party deps (the uv directive, honored locally).
- Driver: `scripts/security/run_sqlmap.sh` byte-faithful, whole-run 600 s
  budget (the CI recipe's 10-minute cap).
- Targets (the CI derivation, verbatim semantics): GET
  `/heat/scan-probe*` (URI injection point), GET `/healthz`, GET
  `/findings`; POST `/ingest/findings` with a valid findings/v1 probe
  artifact (11 JSON parameters enumerated).
- Result: rc 0 (driver); ALL parameters not injectable + the typed
  grammar's rejections recorded by sqlmap itself (census: see the
  ledger's scan_meta + `raw/mitred-serve-sqlmap.log` — full log
  committed).
- DELTA vs CI + LATENT RECIPE BUG FOUND & FIXED: the CI workflow derives
  `sqlmap-urls.txt`/`sqlmap-posts.tsv` as RELATIVE paths and the venv-shim
  `cd`s into the sqlmap clone before exec, so sqlmap resolves `-m`/`-o`
  relative to the CLONE (first local GET pass failed with
  `[CRITICAL] the specified bulk file does not exist`). The local run
  passes ABSOLUTE paths (this should be a one-line CI fix later; driver
  itself unchanged). Evidence of the discovery: the failed first GET pass
  is preserved at `raw/directus-rs/…/sqlmap-…` process notes in the
  directus run log (same driver shared).

## Findings → ledger

- Per-tool ledgers normalized from REAL outputs
  (`scripts/security/normalize_findings.py`): zap (active), nuclei
  (active), sqlmap (active) → aggregated via
  `scripts/security/aggregate_findings.py` into
  `findings-mitred-serve.json` + schema-validated; then
  ingest-verified through the workspace CLI (built release @ 0d73cce
  from the same worktree, `cargo build --release --locked -p mitred`),
  `mitred ingest-findings` → `ingest-mitred-serve.json` (the CLI's loud
  stats + the output artifacts are part of this evidence set).

## Honest notes

1. This run is the LOCAL reproduction of the CI-verified battery recipe —
   same tool pins (nuclei 3.11.1, ZAP 2.17.0 digest, sqlmap tag 1.10.12),
   same flags, same rules file, same gate. Differences: runner
   (GH → podman-on-host), artifact store (GH → committed fixtures), plus
   the absolute-path fix above.
2. The 8857 serve process never outlives its lane: stopped post-battery.
3. `heat.mitred` renders 12 this day too (fnv1a-32 mod 101 over the
   token `mitred`) — the band is stable across runs; `/heat/scan-probe`
   → 9; both values are token-deterministic.
