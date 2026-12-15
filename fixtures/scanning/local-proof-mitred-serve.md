# local-proof-mitred-serve.md — the MITRED-SECURE wave's local run record

Real scanner run against the serve seam — `crates/mitred-serve` booted on
`http://127.0.0.1:8857` (the RESERVED self-scan address of record in
`findings-mitred-self.json`. That escalation ("no serveable HTTP target")
is CLOSED by this wave). Everything below is real tool output or an honest
note; the ledgers beside this file validate against
`.scanning/findings-schema.json` (machine-checked via
`scripts/security/validate_findings.py`).

## The serve crate (build + gate proof)

- Standalone non-member crate (`crates/mitred-serve/Cargo.toml` owns its
  own `[workspace]` + `Cargo.lock`); root `cargo metadata --format-version 1`
  stays green (the root manifest/lock untouched by this wave).
- Build: `cargo build --manifest-path crates/mitred-serve/Cargo.toml --locked`
  (dev) and `… --release --locked` — both clean.
- Battery: 13/13 crate tests green (`two boots render the same bytes`,
  adapter/accept/reject matrix, ledger bounds, body limit, mutation
  total-ness loop, raw-socket integration), `cargo clippy … --all-targets
  --locked -- -D warnings` clean, `RUSTDOCFLAGS=-D warnings cargo doc
  --no-deps` clean, `cargo deny check` clean (advisories/bans/licenses/sources;
  only root-config "not-encountered" warnings), `cargo machete` silent.
- Power-of-Ten audit: zero `unwrap()`/`expect()`/`panic!` outside
  `#[cfg(test)]` (the only non-test uses are total `unwrap_or` fallbacks).
- Pinned release binary sha256 (local of record):
  `0b686605098afcb076ff60eea81f358081bc037a20e2ef43093d31e7e3ef4271`.

## Boot + the two-run determinism gate (external, curl)

Booted at 2026-12-15T21:47 (log line: `mitred-serve: serving the serve seam
on http://127.0.0.1:8857`). Two runs of every rendered route, byte-for-byte:

| route | run-1 == run-2 sha256 |
|-------|------------------------|
| `/interchange/summary` | `579f3bb1ba5e45fcd541b00ba188bd1716ede3ec6ea6b328b887044fd4f10716` (×2) |
| `/heat/mitred` | `28219e2b1b53bd959fbfd16dd3eb1753a86969f6947d8218b20286a453b787a8` (×2) |
| `/healthz` | `ac7c72f756570a09e87fbd421d42bac6a6172f6e60220f8b7ef1333911a4bfd6` (×2) |

No clock reaches a rendered response; the same surface renders the same
number across boots (`fnv1a-32 mod 101`, `/heat/mitred` → `12`, band `low`).

## Nuclei (real run)

- Tool of record: `nuclei 3.11.1` (`~/.local/bin/nuclei`).
- Template gate: `nuclei -t templates/nuclei -validate` → *All templates
  validated successfully* (rc 0).
- Scan: `nuclei -t templates/nuclei -u http://127.0.0.1:8857 -exclude-tags
  dos,fuzz -rl 50 -rld 1s -timeout 10 -retries 1 -j -o … -silent -stats -duc`
  → rc 0, 63 requests, 0 errors, 2 matches — exactly the two AUTHORED
  info-severity contract probes:
  - `mitred-serve-contract` matched at `/healthz` (the documented shape)
  - `mitred-serve-heat-surface` matched at `/heat/scan-probe` (the
    parameterized surface live and rendering)
- The exposure/misconfig/vuln classes (error-based-sql-injection,
  generic-env, git-config, directory-listing, crlf-injection-generic,
  cors-misconfig, basic-auth-detect): ZERO matches — the honest no-finding
  evidence on this surface.
- Raw output committed: `findings-mitred-serve-nuclei.json` (normalized;
  2 observations, info=2). Raw JSONL (5,840 bytes) sha256
  `8dbfef33c33f28974b4920f19f20f145b31e7f72e30fa45d618ef4db13d6fa49`
  (kept in the run snapshot, not committed — the two ledger rows are the
  evidence of record).

## sqlmap (real run — the honest no-database record)

- Tool of record: local `sqlmap 1.10.12.28#dev`; driven by the byte-faithful
  `scripts/security/run_sqlmap.sh` (copied from directus-rs@31c4031) with
  the 600 s whole-run budget.
- Targets = the serve seam's parameterized surface (same files the CI lane
  derives): `GET /heat/scan-probe*` (path param), `GET /healthz`,
  `GET /findings`, and `POST /ingest/findings` with a valid findings/v1
  probe artifact (11 JSON parameters enumerated).
- HONEST OUTCOME (real log lines, extract committed):
  `URI parameter '#1*' does not seem to be injectable` · all 11 POST JSON
  parameters (`schema`, `generated_at`, `tool`, `scan_kind`, `target_ref`,
  `note`, `id`, `title`, `tool_id`, `severity`, `confidence`)
  `do(es) not seem to be injectable` · `all tested parameters do not appear
  to be injectable` (both passes) · the target's typed-grammar rejections
  recorded by sqlmap itself: `HTTP error codes detected: 400 (Bad Request)
  — 579 times` (URI pass) and `— 4053 times` (POST pass). NO DATABASE
  exists on the target and none was fabricated: the probes and their
  rejections ARE the evidence (`findings-mitred-serve-sqlmap.json` carries
  the clean empty row with the honest note in scan_meta).
- Full log sha256 `9e71819b0353d9a22444a0705d54ddab68f6ff88d85c3ce1edd469c56cea7035`
  (61,876 bytes, 765 lines — run snapshot; the extract at
  `fixtures/scanning/sqlmap-log-extract.txt` is committed real output).

## ZAP (real run, pinned image)

- Tool of record: the PINNED ZAP image `ghcr.io/zaproxy/zaproxy`
  `@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c`
  (ZAP 2.17.0) driven exactly like the zaproxy action's invocation
  (`--network=host`, `zap-baseline.py -t …-J report_json.json -c
  .zap/baseline-rules.conf -T 6`) under podman with `--userns=keep-id`.
- Result: **FAIL-NEW: 0 · WARN-NEW: 1 · INFO: 0 · PASS: 67**, exit code 2
  (the WARN threshold met — the baseline POSTURE is warnings-not-failures;
  the STRICT weekly gate is `baseline_diff` vs `.zap/baseline-full.json`).
- The single real alert: **10049 "Storable and Cacheable Content" —
  WARN-NEW ×3 on the loud 404s** (`/`, `/robots.txt`, `/sitemap.xml` —
  ZAP's spider guess-probes of the fallback route). The normalized
  mapping (report riskcode) reads it as **info**; no high/medium alerts.
  This is an honest hygiene note on the fallback shape, not a silenced
  finding: it is recorded in the ledger AND stays absent from the strict
  baseline only until triage decides (baseline extends by reviewed commit).
- Committed real output: `zap-report-mitred-serve.json` (the raw report)
  + `zap-baseline-summary.txt` (the rule-by-rule result table).

## The uv directive (user-issued 2026-12-15) — recorded

- uv of record (local): **`uv 0.13.15 (x86_64-unknown-linux-gnu)`**; CI
  installs via the astral script (latest stable) and echoes its version
  string in the run log.
- No bare `pip install` anywhere in the lane (workflows or local run):
  sqlmap's CI bootstrap is GIT-based (`tag 1.10.12`, ssh-signed; resolves
  to commit `0e3c13741aecc42dce4536d8a11d832c074d0fb5`, asserted at
  bootstrap) and it executes through a uv venv
  (`uv venv --python 3.12`). sqlmap ships ZERO third-party Python deps
  (verified) — there is NO requirements lock by design: inventing one
  would fabricate a dependency. The lane's python
  (`scripts/security/*`) is stdlib-only; nuclei needs no Python at all.

## The loop-closing proof (scanner → findings v1 → the workspace CLI)

- Aggregate: `python3 scripts/security/aggregate_findings.py …` →
  `findings-mitred-serve-all.json` — schema-validated
  (validate_findings: OK, tool=aggregate).
- The workspace CLI built from the LANDED PIN (`9b498fa`, via a fresh
  `git worktree` at that commit — the live wave's dirty files untouched;
  `cargo build --release --locked -p mitred`, binary sha256
  `900cccde747e45d8eab69b3c72bff2c9a3bfe278ef74b0afa01295c8a0b76d3c`).
- `mitred ingest-findings --findings findings-mitred-serve-all.json
  --interchange fixtures/interchange/mitred-self.json …` → the CLI parsed
  the ledger, emitted the graph + consumer document; its loud stats line,
  verbatim:
  ```
  - TESTED_BY: (scan-run provenance edges); consumer rows kept/dropped 0/1
    (the origin row names the scanned loopback origin — not an interchange
     surface — and is RECORDED as dropped, never promoted)
  - EXPLOITS: 2 qualified observation(s), 0 anchor edge(s) — the gate is
    active + severity >= high + confidence high + request evidence
  - cross-references: 0 known / 1 unknown (of 1)
    unknown (recorded, never invented): CWE-524
  - consumer document: 3 finding(s), 0 tested-by row(s); 0
    unlabelled-unknown observation(s) recorded, not labelled
  - observed paths: /healthz, /heat/scan-probe
  wrote … (4 nodes, 2 edges) and … (3 findings, 0 tested-by rows)
  ```
- `mitred report attack-surface --findings … --out
  attack-surface-mitred-serve.md` → 31 surface rows, 10,483 bytes;
  TWO-run determinism re-verified with `cmp` on two fresh renders
  (byte-identical, sha256 `5f713643560b1e0b32879373600d2c12745cdbe0196c70b43beb04e397988a98`)
  — the report is a pure function of its inputs, and the readout's
  severity rows stay honest (the three observations render
  `informational`, weight 0).

## Recorded findings + escalations

1. **Serve seam live**: the reserved 8857 target of record now serves;
   the per-week scanner lane (`.github/workflows/security.yml`) exercises
   it; `findings-mitred-self.json`'s escalation is superseded by the
   serve-seam posture (deliberately left as the historical record).
2. **Latent workspace contract bug surfaced by the loop** (NOT fixed here —
   parser files are live-wave territory): in
   `crates/mitred-scanners/src/findings.rs`, `Severity` derives `Ord` by
   declaration order (`Critical < High < Medium < Low < Info < Unknown`),
   but the exploit gate treats higher-indexed as ≥ high. Observed on this
   run: the two INFO observations at high confidence were counted
   `exploit_qualified: 2` (they anchored 0 EXPLOITS edges — no mapped
   weaknesses — and render `informational` with weight 0 in the report,
   so the harm stays textual); the SAME semantics would make `critical`
   NOT qualify and `unknown` qualify. Escalated for the scanners wave to
   fix the ordering + its comment ("unknown ranks lowest") together.
3. **Fixture near-miss, fixed in-stage**: a copy step briefly overwrote
   two byte-faithful upstream fixtures
   (`findings-nuclei.json`, `findings-sqlmap.json`); restored from git and
   re-verified byte-identical to directus-rs@31c4031 upstream
   (sha256 `e1cf4288…` / `2a2bc97f…`). Evidence files are now namespaced
   `findings-mitred-serve-*` so collisions are structurally impossible.
4. **ZAP rules-file format gotcha (documented here for the next wave)**:
   ZAP 2.17's rules config requires TAB-separated triplets
   (`pluginid<TAB>action<TAB>url-regex`); a space-separated config is
   rejected with exit 3 (`.zap/baseline-rules.conf` carries real tabs).
5. **Nuclei `-tl` count quirk**: `-tl` lists one flow-based template
   (directory-listing) oddly (a header + trailing blank inflate the count);
   the CI sanity gate asserts the COMMITTED file count (9) + `-validate`
   instead — the pin of record is the directory, not `-tl` rendering.
