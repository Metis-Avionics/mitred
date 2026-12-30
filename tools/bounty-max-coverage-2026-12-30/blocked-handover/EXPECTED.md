# EXPECTED — what each script returns, and what it settles

All times are **ESTIMATE**s, derived from harness shape (clone size / build weight), not measured.
"Success" = the script finishes with `overall: COMPLETED` (or `COMPLETED_WITH_FAILURES` with the
failed steps named) in `out/<handle>/result.txt`, a `commits.txt` with a captured HEAD (or pin) per
repo, and the grep/OSV/inventory files listed. "Failure" = a step names itself in `failed_steps:`
(clone blocked by network, toolchain missing, build error) — the evidence files that did land still
ship in the archive; a failure is a recorded result, not a silent gap.
Source basis per programme: **[analysis]** = fresh `analysis/<handle>/execution-owed.md` existed at
pack build and the script implements it; **[lane-record]** = derived-from-lane-record (no analysis
file existed at pack build).

## Re-entry group (reentry-code-1)

### files — ESTIMATE 20–40 min — [analysis: F-E1/F-E2]
- Clones: Files-com SDKs go/javascript/python/ruby/java/php/dotnet (default-branch HEAD captured;
  no commit was recorded). MCP repo **not cloned** — its repo name is unconfirmed in the records;
  that F-E1 leg stays open, flagged in the script, no guessing.
- Success: OSV dumps per package (npm `@files/files-sdk` + alt name, PyPI `files_sdk`, RubyGems
  `files.com`, Go module), path/URL/API-key and ZIP-extraction grep files per SDK, the crafted
  traversal ZIP fixture in `out/files/f-e2-crafted.zip`, Go SDK test run.
- Settles: **F-C2** — F-E1 closes its Gate D record (OSV hit list or 0-hit per package);
  F-E2's fixture + extraction-sink evidence is the path-escape leg. The full mock-API driver
  confirmation (file listing outside `LocalPath`, off-origin header capture) settles only if the
  SDK download wiring runs as-is; if it records FAILED, F-C2 stays open_debt on that leg — named,
  not hidden.

### stripe — ESTIMATE 45–90 min — [analysis: S-E1/S-E2/S-E3]
- Clones: `stripe/munkisrv` **pinned to `39d609b46363d4d534a3c7fdb57f6e23b9fb9496`** (HEAD as read
  2026-12-30; pin failure is recorded and the run continues on HEAD with the delta flagged), plus
  stripe-go/-python/-ruby/-php/-java at HEAD (captured) for the sibling lane.
- Success: `go build ./...` + `go build ./cmd/munkisrv`, handler greps for `/repo/pkgs/*` and
  `/repo/*`, signed-URL/auth/dot-segment grep files, throwaway RSA keypair generated, OSV dumps for
  munkisrv + all five sibling SDKs + stripe-node control.
- Settles: **S-C3** (munkisrv signed-URL hypothesis — Gate D formally closed by S-E1; the
  signing/traversal evidence leg of S-E2 ships; live loopback probes with the throwaway keypair are
  attempted only as far as the binary's config wiring allows, FAILED recorded otherwise) and
  **S-C4** (sibling-SDK dot-segment variant of disclosed H1 #1575014 — per-SDK path-escaping grep
  evidence + OSV control).

### mongodb — ESTIMATE 60–120 min — [analysis: M-E1..M-E4]
- Clones: sibling drivers (Rust, Node, Java, Ruby, PHP library), Go driver (pattern source),
  `mongodb/bson-rust`, `mongodb/js-bson`, `evergreen-ci/evergreen`, mongodb-mcp-server — all at
  HEAD, captured (no commits recorded).
- Success: BSON validate/decode grep files per driver, the malformed-element BSON corpus in
  `out/mongodb/corpus/` (control + len-zero / negative / overrun / truncated), `cargo test` for
  bson-rust, `npm ci` + `npm test` for js-bson, Evergreen inventory + authz greps, OSV dumps
  (crates `mongodb`/`bson`, npm `mongodb`/`bson`, Go driver, PyMongo, Evergreen module).
- Settles: **M-C5**, split in the analysis as **M-C5c** (sibling-driver BSON iteration-panic —
  Rust/Node legs; a panic on a malformed corpus file vs a clean `Err` is the settling table) and
  **M-C5d** (Evergreen — enumeration debt only, no candidate pre-claimed; this run produces its
  first inventory/authz evidence). M-E1 formally closes Gate D for both.

### bitwarden — ESTIMATE 45–90 min — [analysis: B-E1/B-E2/B-E3] (VDP — no bounties; survivors would be VDP drafts only)
- Clone: `bitwarden/server` at HEAD, captured at clone time (per B-E1), plus the latest release
  tag list (`release-tags.txt`).
- Success: sibling-authz grep files for the anchor areas (provider clients B-C1, admin
  auth-requests B-C2, `IntegrationTemplateProcessor.ReplaceTokens` B-C3), the B-E1
  endpoint/guard matrix (`endpoint-guard-matrix.txt`: per-controller Authorize/route counts,
  EF vs non-EF backend grep), the three B-E2 line-cited check files for the **current**
  `IconFetchingService.cs` (redirect re-validation, IP-literal/169.254/0.0.0.0 rejection,
  favicon second-fetch), and a `dotnet build` attempt of `src/Api` (FAILED recorded if the
  .NET toolchain is absent).
- Settles: **B-C6c** (sibling-authz — B-E1 matrix: an endpoint with a demonstrably missing guard
  becomes a named candidate; uniform coverage kills it on evidence) and **B-C6b** (icons SSRF —
  B-E2: all-pass kills it on evidence; any fail becomes a candidate). **B-E3** (self-hosted
  two-organisation loopback replay) is **not** run by the script: it only exists if B-E1/B-E2
  produce a named candidate, and the script says so in its log rather than starting an instance
  speculatively.

## Enumeration group (candidates-code — all [analysis] + lane-record)

Common shape: the prior clone was a `.git`-only tree (20 files, no working tree) and enumeration
returned **0 files**. Each script makes a **fresh** clone (never reuses the blocked clone) of the
recorded repo/branch, **pins the commit named in `analysis/<handle>/execution-owed.md`** (pin
failure recorded, run continues on branch HEAD with the delta flagged), inventories the working
tree, runs pattern-class greps, and pulls OSV. Success = inventory count ≫ 0 (vs the banked 0),
grep/OSV files present, pin line in `commits.txt`. What it settles: the enumeration leg **and**
the named candidate's evidence leg below — candidates that need a live local instance are called
out explicitly; the script does not pretend an unattended grep settles an instance replay.

### defectdojo — ESTIMATE 20–40 min — pin `49676ee666f1a0053df6ef4d72f0f90dad8bf50a`, branch `master`
Repo `DefectDojo/django-DefectDojo`. Banked P1: prior corpus in `cycles/defectdojo`.
Settles: **DD-C2** (DD-E1, permission/API paths adjacent to CVE-2023-48171) and **DD-C3** (DD-E2,
scanner-importer XXE/zip-slip/deserialisation) — the script ships the DD-E2 fixtures
(`out/defectdojo/fixtures/`) + importer locations; the two-account local-instance matrix itself
needs Docker/Podman on the Kali box and stays open_debt if no container runtime is present
(recorded in the script log, not passed over).

### ruby — ESTIMATE 2–4 h — pin `01b99842a907236d81c09fb829d9cb8da91cd8cc`, branch `master`
Repo `ruby/ruby`. Banked P1: OSV 0 ids. Script runs autogen + configure + `make` (timeout-bounded),
then the R-E1 timed parser fixtures (10×-scaling nested-array inputs, timing captured per size)
and safe-load/Marshal fixtures against the built interpreter.
Settles: **R-C2 / R-C3** (R-E1) — super-linear timing curve on a named reachable entry point, or
linear timing + safe-load rejection (kills the lead). If the build fails, that leg records
SKIPPED and the candidates stay open — named in `result.txt` via the build step.

### valve — ESTIMATE 20–40 min — pin `93cc9fd08e7fcf31c91429bedf205f4d369eadea`, branch `master`
Repo `ValveSoftware/source-sdk-2013`. Banked P1: OSV 0 ids.
Settles: the enumeration leg of **V-C2** only. V-E1's build + ASan fuzz leg needs the legacy
VPC/Steam toolchain — the script records it SKIPPED-BY-DESIGN in its log; V-C2 stays open on
that leg. Anyone claiming V-C2 settled from this run alone is overclaiming.

### nodejs — ESTIMATE 2–5 h — pin `f7dbea40715e2f1ef30827af360d32c48adc0031`, branch `main`
Repo `nodejs/node`. Banked P1: OSV 1 id. Script runs configure + `make` (timeout-bounded), then
the N-E1 permission-model fixtures against the built binary (`--allow-fs-read` on a granted tree;
reads of `/etc/passwd` and a `../` escape captured in `n-e1-permission.txt`).
Settles: **N-C2** (N-E1 — READ-OK outside the granted tree confirms; uniform READ-DENIED kills).
**N-C3** (N-E2, loopback TLS hostname-variant/session-resumption) needs the built binary plus
generated certs; if the build leg fails it stays open_debt, recorded in the script log.

### automattic — ESTIMATE 45–90 min — pin `045d9bf6eed0b4c018c240bbcd63891aea495104`, branch `trunk`
Repo `Automattic/jetpack`. Banked P1: OSV 1 id. Greps scoped to `projects/` (capability/nonce,
REST routes, remote fetch, unserialize).
Settles: the enumeration/authz-evidence leg of **A-C2** (A-E1, SSO/connection flows adjacent to
#2037902). The wp-env local-instance replay needs Docker/Podman; absent that, A-C2 stays open
on the instance leg (recorded in the script log).

### concretecms — ESTIMATE 30–60 min — pin `27150636784869995251b763c2371679a57891cb`, branch `9.5.x`
Repo `concretecms/concretecms`. Banked P1: **121 OSV ids** — the most duplicate-rich of the seven.
Settles: the enumeration leg of **CC-C2 / CC-C3** (CC-E1: unserialize, SSRF-validator, CSRF/IDOR
fixtures) plus Gate D adjudication material against the 121-id map. The local install
(PHP + MariaDB containers, low-privilege editor) replay needs Docker/Podman; absent that, the
instance leg stays open (recorded in the script log).

### discourse — ESTIMATE 30–60 min — pin `ccc95e30402a68c62a5116201c82c96de003789b`, branch `main`
Repo `discourse/discourse`. Banked P1: OSV 0 ids. Greps: Guardian authz, Onebox/SSRF
(`FinalDestination`), uploads, deserialisation, controller authz filters.
Settles: the enumeration leg of **D-C2 / D-C3** (D-E1: sibling upload-conversion paths, sibling
ID/synonym endpoints). The local Discourse replay needs Docker/Podman; absent that, the instance
leg stays open (recorded in the script log).

## Totals (ESTIMATE)
Sequential wall-clock for `bash run-all.sh`: roughly **8–16 hours**, dominated by the ruby and
nodejs builds and the mongodb/jetpack/node clones. Disk: plan for tens of GB under `out/`.
Every script is idempotent — re-running one replaces only its own `out/<handle>/work/` and
refreshes its outputs. Where a candidate needs a live local instance (DefectDojo, Jetpack,
Concrete, Discourse, Bitwarden B-E3), the archive settles the code/enumeration evidence and
names the instance leg as still owed — that is the honest scope of an unattended pack.
