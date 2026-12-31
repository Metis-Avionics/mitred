# Run 52838047442 — run record and adjudication of the 17 execution-pending candidates

Date: 2026-12-30. Adjudicator lane: ci-harness adjudication (sandbox).
Nothing was submitted. Nothing in this record was executed in the
sandbox; all execution evidence is the CI run's own output.

## 1. Run record (from the GitHub Actions API, read 2026-12-30 21:02–21:08 UTC)

- Run: https://github.com/Metis-Avionics/mitred/actions/runs/52838047442
  (`blocked-handover-harness`, run #9, workflow_dispatch by
  RAliane-REBORN, branch `snapshot/finishing-2026-12-25` @
  `1e081149d4c9d0181f6f1091821d3a0eff970d0a8ec01701097a757b4da7581d`)
- Status: **completed**, conclusion: **success**.
  Created 2026-12-30T20:54:33Z, finished 21:05:31Z (10m58s wall).
- All 13 jobs completed with conclusion `success`:

| Job | Job ID | Started (UTC) | Completed (UTC) | Duration |
|---|---|---|---|---|
| prepare (matrix from registry triples) | 163564303766 | 20:54:42 | 20:54:48 | 6s |
| factory (example · EXAMPLE) — not executed by design | 163564414363 | 20:54:55 | 20:55:02 | 7s |
| factory (files · Files.com) | 163564414270 | 20:54:55 | 20:55:16 | 21s |
| factory (django-defectdojo · DefectDojo) | 163564414377 | 20:54:55 | 20:55:17 | 22s |
| factory (jetpack · Automattic) | 163564414353 | 20:54:55 | 20:55:27 | 32s |
| factory (source-sdk-2013 · Valve) | 163564414417 | 20:54:56 | 20:55:32 | 36s |
| factory (stripe · Stripe) | 163564414325 | 20:54:56 | 20:55:48 | 52s |
| factory (concretecms · Concrete CMS) | 163564414326 | 20:55:07 | 20:55:23 | 16s |
| factory (discourse · Discourse) | 163564414227 | 20:55:02 | 20:55:33 | 31s |
| factory (bitwarden-server · Bitwarden) | 163564414368 | 20:54:56 | 20:56:46 | 1m50s |
| factory (mongodb · MongoDB) | 163564414383 | 20:55:03 | 20:57:50 | 2m47s |
| factory (ruby · Ruby) | 163564414319 | 20:54:54 | 21:01:20 | 6m26s |
| factory (node · Node.js) | 163564414469 | 20:54:56 | 21:05:30 | 10m34s |

- 11 artefacts uploaded (one per real leg; the EXAMPLE leg uploads
  none by design). Names, IDs, sizes and digests are in
  `ARTEFACT-INVENTORY.md` in this directory (node's ID/size/digest
  not captured — unauthenticated API rate-limited at 403 before a
  fresh list could be read; its upload step is recorded successful
  in job 163564414469).

**Job `success` is not candidate evidence.** Each script records its
own failed steps inside `out/<handle>/result.txt` / `run.log` and
exits in a way that lets the workflow job succeed; what each leg
actually produced can only be read from its artefact.

## 1b. Re-adjudication from artefact contents (2026-12-30, later — supersedes §3 verdicts)

The 11 artefacts were fetched via the signed-in browser route and
the small evidence files (result.txt, run.log, commits.txt,
osv-*.json, grep-*.txt, leg-specific outputs) were extracted to
`extracted/<leg>/` in this directory and read. Nothing from the
artefacts was executed. Verdicts below replace the STILL-PENDING
placeholders in §3; §3 is retained as the pre-read record.

**Outcome: KILLED 2 (S-C3, B-C6b) · SURVIVORS 0 · STILL-PENDING 17.**
No submission draft was prepared (no survivor) and nothing was
submitted. Ledger entries for all 19 candidates were appended to
the pack `ledger-entries.jsonl` with source_route
`ci-harness-run-52838047442-adjudication-evidence`.

### KILLED

- **S-C3 (Stripe / munkisrv, narrowed traversal framing) — KILLED,
  Gate C / verification, on evidence.** At the pinned commit
  `39d609b`, `cmd/munkisrv/main.go:122` rejects any `/repo/pkgs/*`
  path containing a `..` segment before signing (sign at :135,
  redirect at :140); the vendor test suite (`main_test.go`) contains
  the exact encoded-traversal probes
  (`/repo/pkgs/apps/%2E%2E/%2E%2E/secret`, `/repo/pkgs/..%2Fsecret`)
  and `munkisrv-go-test` passed in CI; `/repo/*` is served via
  `http.FileServerFS` over the embed FS with `path.Clean`
  (main.go:101/109). Gate D: `osv-munkisrv-go.json` = `{}` (0 hits),
  intel DB holds 0 munkisrv records, disclosed corpus 0. Signing a
  non-existent same-prefix path is a design property — a signed URL
  for a 404 object on the configured distribution grants nothing.
  Named residual: the bespoke S-E2 live-probe redirect table was
  not produced (the script generated the throwaway keypair and
  stopped); this kill rests on handler code + vendor tests executed
  in CI, not on that table.
- **B-C6b (Bitwarden / Icons residuals) — KILLED, verification
  (B-E2), on evidence.** All three checks pass at HEAD `927625a`:
  (1) redirect re-validation — a dedicated
  `src/Libraries/SsrfProtection/` library exists;
  `HttpClientBuilderSsrfExtensions.cs:18` documents blocking
  internal/private/reserved ranges "including those reached via
  HTTP redirects", and `src/Icons/Models/IconHttpResponse.cs:45`
  re-checks the final post-redirect RequestUri host for IP
  literals; (2) IP-literal/encoded hosts — `IconUri.cs:21` rejects
  IP-literal hosts, `UriService.cs:94-96` (`DetermineIp`) handles
  literals, `SsrfProtectionHandler.cs:195-198` (`ResolveHostAsync`)
  covers direct IPs, and `IPAddressExtensions.cs` blocks
  0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
  192.0.0/24 and the TEST-NETs; (3) favicon second fetch —
  `IconFetchingService.cs:91` routes the favicon.ico fallback
  through `IconLink.FetchAsync` with the same `_uriService`
  validated path. `server-dotnet-build` passed in CI. Bitwarden is
  a VDP (no bounty) in any case.

### STILL-PENDING — evidence read, exact missing leg named

- **F-C2 (Files.com)** — Gate D OSV leg (F-E1) closed for
  Go/npm/PyPI/RubyGems (all dumps `{}`, 0 hits); Maven/Packagist/
  NuGet dumps absent from the artefact and the MCP-repo leg open
  (repo name unconfirmed, per the script itself). Missing: **F-E2
  mock-API download execution** (script ships `f-e2-crafted.zip` +
  greps; it does not run the SDK). Kali.
- **S-C4 (Stripe sibling SDKs)** — OSV leg (S-E1) closed (all
  sibling dumps `{}`; the stripe-node control is also `{}`,
  consistent with H1 #1575014 having no OSV record — MongoDB dumps
  in the same run returned real records, so the query path works).
  Missing: **S-E3 loopback mock-API raw-path execution** per SDK;
  dotseg greps are indicative only. Kali.
- **M-C5c (MongoDB BSON iteration panic)** — Gate D OSV leg
  (M-E1) closed with no match: `osv-rust-bson.json` `{}`;
  `osv-node-bson.json` returns only CVE-2019-2391, CVE-2018-13863
  (ReDoS), CVE-2020-7610 — none an element-length iteration panic;
  intel DB BSON-panic records cover Go (CVE-2026-107324/107325)
  and PyMongo (CVE-2026-106435) only. Verification unsettled:
  `bson-rust-cargo-test` FAILED on a harness workspace error
  (rc=101) and js-bson's own suite passed without feeding the
  corpus. Missing: **bespoke M-E2/M-E3 Err-vs-panic tables** over
  the shipped `corpus/` — no such table exists in the artefact.
  Kali.
- **M-C5d (Evergreen)** — enumeration advanced only:
  `inventory-evergreen.txt` (2,945 files), `grep-evergreen-authz`
  (6,288 lines), OSV `{}`. No candidate surfaced or adjudicated.
  Missing: **candidate-level authz analysis (M-E4 completion)**.
- **B-C6c (Bitwarden sibling authz)** — `endpoint-guard-matrix`
  produced (116 controllers); no endpoint with a demonstrably
  missing guard identified and no per-endpoint adjudication vs
  the B-C7 cluster performed; `grep-ef-backends` SKIPPED (target
  missing), so the EF-vs-non-EF leg did not run. This run's
  bitwarden OSV file is an error response (`invalid ecosystem`) —
  the OSV leg was not closed by this run; the prior map stands.
  Missing: **per-endpoint matrix adjudication + EF enumeration**;
  B-E3 only if a candidate emerges. VDP.
- **DD-C2 / DD-C3 (DefectDojo)** — enumeration read (greps,
  inventory, pin confirmed; OSV `{}`; DD-C3 fixtures shipped:
  `fixtures/xxe.xml`, `deser.bin`, `zipslip.zip`). Missing:
  **DD-E1 / DD-E2 local-instance legs** (no Docker on GitHub
  runners). Kali.
- **R-C2 (Ruby ReDoS)** — build succeeded (autogen/configure/make
  OK) but the timing evidence is invalid, not a kill:
  `r-e1-timing.txt` records 0.00 s at every scale with
  "RubyGems were not loaded" — the fixture did not demonstrably
  exercise a parser. Missing: **a working R-E1 timing run**. Kali.
- **R-C3 (Ruby deserialisation)** — `r-e1-deser` FAILED before
  testing: `r-e1-deser.txt` shows `LoadError: cannot load such
  file -- yaml` from `fixtures/deser.rb:1`. Missing: **a working
  R-E1 deser run** with default gems loadable. Kali.
- **V-C2 (Valve)** — enumeration leg read and closed as far as CI
  takes it (greps, inventory, pin confirmed; no OSV dump exists in
  the valve artefact; no specific parser faulted). Missing:
  **V-E1 build/ASan leg, SKIPPED-BY-DESIGN** (legacy toolchain).
  Toolchain host.
- **N-C2 / N-C3 (Node.js)** — build leg FAILED (`node-make`
  rc=2); no `out/Release/node`, and the script explicitly records
  the N-E1/N-E2 fixtures SKIPPED. This run's node OSV file is an
  error response (`invalid ecosystem`) — OSV leg not closed; the
  analysis map stands. Missing: **successful build + N-E1
  (N-C2) / N-E2 (N-C3) fixtures**. Kali or a longer CI build.
- **A-C2 (Automattic/Jetpack)** — enumeration read (greps scoped
  to `projects/`; OSV `{}`). Missing: **A-E1 instance leg**
  (WordPress + Jetpack, SSO enabled). Kali.
- **CC-C2 / CC-C3 (Concrete CMS)** — fresh OSV dump returns
  exactly the banked 121 records (every banked GHSA ID present;
  no new advisory, no new candidate); Gate D reference set
  unchanged. Missing: **CC-E1 local-install low-privilege-editor
  replay**. Kali. Code asset is bounty-ineligible (VDP)
  regardless.
- **D-C2 / D-C3 (Discourse)** — enumeration read (guardian /
  onebox / upload / deser / authz greps; OSV `{}`). Missing:
  **D-E1 local-instance replay**. Kali.

## 2. Why no candidate was adjudicated KILLED or SURVIVOR in the first record

The artefacts could not be downloaded from this environment:

- The GitHub connector (official MCP) exposes **no Actions artefact
  or log operation** (live tool list checked 2026-12-30).
- The unauthenticated REST artefact-archive URL returns **HTTP 403**
  (artefact downloads require authentication even on a public repo).
- Job logs have the same restriction.

Per the adjudication brief, the fallback applies: this record stops
at a precise artefact inventory (see `ARTEFACT-INVENTORY.md`) for
the parent agent to fetch via the signed-in browser route, and every
candidate is adjudicated **STILL-PENDING** with the exact missing
evidence named. Inventing verdicts from job conclusions would repeat
exactly the error this programme's gates exist to prevent: Gate D
needs the OSV dumps inside the artefacts, Gate C / verification
needs the harness outputs inside the artefacts.

## 3. Per-candidate adjudication — pre-read record (superseded by §1b)

Count note: the brief says 17 execution-pending candidates. The pack
records name **19** (Group 1: F-C2, S-C3, S-C4, M-C5c, M-C5d, B-C6b,
B-C6c = 7; Group 2: DD-C2, DD-C3, R-C2, R-C3, V-C2, N-C2, N-C3,
A-C2, CC-C2, CC-C3, D-C2, D-C3 = 12). 17 is reached if B-C6b/B-C6c
count as one combined ledger entry (as they appear in the Group-1
ledger) and N-C3 is excluded as conditional on the node build leg.
All 19 are adjudicated below; none is dropped.

For every candidate: **verdict STILL-PENDING — harness evidence
produced but not yet read.** "To settle" names what must be read in
the artefact (all paths are inside that leg's artefact under
`out/<handle>/`), plus any leg that no CI run can settle.

### Files.com (artefact `files-source-code`, ID 18275753706)

- **F-C2** (Gate D record F-E1 OSV leg + F-E2 path-escape evidence
  leg). To settle: read `osv-*.json` per SDK package (Gate D: any
  hit matching the path/URL hypothesis kills at Gate D; clean dumps
  close the OSV leg of Gate D — the disclosed-corpus leg was already
  negative and the intel DB leg is superseded by these fresh OSV
  dumps for the named packages; the Files.com MCP repo leg stays
  open — repo name unconfirmed, script records this itself),
  `grep-*-path.txt` / `grep-*-urlbuild.txt` / `grep-*-apikey.txt` /
  `grep-*-zipextract.txt` per SDK, `commits.txt` (pins), and
  `result.txt` failed_steps. NOT settled by this run regardless:
  the F-E2 mock-API download execution (Downloader against a mock
  API serving traversal entries + off-origin URI header capture) —
  the script ships the crafted ZIP fixture and greps, it does not
  run the SDK against a mock API. That leg remains owed (Kali).

### Stripe (artefact `stripe-source-code`, ID 18276861880)

- **S-C3** (Gate D closure S-E1 + signing/traversal evidence S-E2).
  To settle: read `osv-*.json` (incl. the stripe-node control),
  `grep-signed-url.txt`, `grep-auth-check.txt`, `grep-dotseg.txt`,
  `grep-munkisrv-handlers.txt`, the `munkisrv-go-build` /
  `munkisrv-go-test` / `munkisrv-cmd-build` outcomes in `run.log`,
  `commits.txt` (pin 39d609b… confirmation). NOT settled by this run
  regardless: the S-E2 live loopback probes (signed-URL minting for
  non-repo / out-of-tree paths with the throwaway keypair) — the
  script generates the keypair and ships static handler evidence;
  if the probes did not run, S-C3's execution leg remains owed.
- **S-C4** (sibling-SDK variant of H1 #1575014). To settle: read
  `grep-{stripe-go,stripe-python,stripe-ruby,stripe-php,stripe-java}-dotseg.txt`
  + the S-E1 OSV dumps. NOT settled by this run regardless: the
  S-E3 loopback mock-API raw-path execution per SDK — grep evidence
  on escaping/normalisation is indicative only; the settling output
  is the raw path a mock API receives.

### MongoDB (artefact `mongodb-source-code`, ID 18276547272)

- **M-C5c** (BSON element-length panic on iteration, Rust bson +
  Node js-bson). To settle: read the `bson-rust-cargo-test` and
  `js-bson-npm-ci`/`js-bson-npm-test` outcomes in `run.log`, the
  shipped `corpus/` (control + 4 malformed-element documents), the
  `grep-*-bson-validate.txt` / `grep-*-bson-decode.txt` files, and
  the M-E1 OSV dumps (`osv-*.json` for crates.io bson/mongodb, npm
  bson/mongodb). Caveat recorded by the script itself: the bespoke
  M-E2/M-E3 drivers (feeding the corpus to RawDocument iteration
  under catch_unwind / BSON.deserialize and tabulating Err-vs-panic)
  are the settling table; the test-suite legs + corpus ship with
  the run. If the artefact shows no bespoke-driver outcome table,
  M-C5c remains pending on that table.
- **M-C5d** (Evergreen first inventory). To settle: read the
  Evergreen inventory + `grep-evergreen-authz.txt` and the OSV dump
  for the evergreen Go module. Any candidate the inventory surfaces
  starts Gate D/C from scratch — none is pre-claimed.

### Bitwarden (artefact `bitwarden-server-source-code`, ID 18277435948) — VDP, no bounties

- **B-C6b** (current Icons service residuals). To settle: read the
  three B-E2 line-cited check files for `IconFetchingService.cs` at
  the cloned HEAD (`commits.txt` + `release-tags.txt`): redirect
  re-validation, IP-literal/encoded-host rejection, favicon
  second-fetch path. All-pass = killed on evidence; any fail =
  candidate for B-E3.
- **B-C6c** (unpublished sibling-authz endpoints). To settle: read
  `endpoint-guard-matrix.txt`, `grep-provider-authz.txt`,
  `grep-auth-requests.txt`, `grep-template-injection.txt`,
  `grep-sibling-authz.txt`, `grep-ef-backends.txt`, and the
  `server-dotnet-build` outcome in `run.log`. Any endpoint with a
  demonstrably missing guard (checked against the B-C7 published
  cluster first) becomes a named candidate for B-E3; everything
  else is killed on evidence. NOT settled by this run regardless:
  B-E3 (self-hosted two-org loopback replay) if a candidate emerges.

### DefectDojo (artefact `django-defectdojo-source-code`, ID 18276674369)

- **DD-C2** (priv-esc variant adjacent to CVE-2023-48171). To
  settle the enumeration leg: read `grep-authz.txt`, inventory,
  OSV dumps, `commits.txt` pin confirmation. NOT settled by this
  run regardless: DD-E1 — the local-instance two-account replay
  (low-priv user reaching a forbidden permission action vs a clean
  403 matrix). GitHub-hosted runners have no Docker; the script
  records the instance leg as open debt. DD-C2 cannot be killed or
  confirmed without it.
- **DD-C3** (importer parser handling). To settle: read `fixtures/`
  (DD-E2 XXE / zip-slip / deserialisation fixtures as shipped),
  `grep-importers.txt`, `grep-deser.txt`, `grep-archive.txt`,
  `grep-ssrf-url.txt`, `grep-upload.txt`. NOT settled by this run
  regardless: DD-E2's instance leg — feeding the fixtures through
  the importers in a local instance and reading parser traces /
  rejection logs.

### Ruby (artefact `ruby-source-code`, ID 18277326400)

- **R-C2** (ReDoS / resource consumption in an unnamed stdlib
  parser) and **R-C3** (unsafe deserialisation in a sibling stdlib
  path). To settle: read `result.txt` / `run.log` for the build
  outcome (`ruby-autogen`, `ruby-configure`, `ruby-make` — job ran
  6m26s, harness step ~5m46s) and, if the build produced a binary,
  `r-e1-timing.txt` (super-linear blow-up on a named reachable
  entry point = confirmed direction; linear timing = kill) and
  `r-e1-deser.txt` (safe-load rejections vs unsafe acceptance),
  plus `grep-deser.txt`, `grep-archive.txt`, `grep-tls-off.txt`,
  `grep-path.txt` and the OSV dumps. If the build failed or the
  fixtures were skipped (script records SKIPPED explicitly), both
  candidates remain pending on the build leg.

### Valve (artefact `source-sdk-2013-source-code`, ID 18275889278)

- **V-C2** (enumeration leg only — by design). To settle the
  enumeration leg: read `grep-unsafe-copy.txt`, `grep-netmsg.txt`,
  `grep-path.txt`, inventory, OSV dumps, `commits.txt` pin
  confirmation. NOT settled by this run, by the registry's own
  terms: the build/ASan leg (V-E1) is SKIPPED-BY-DESIGN (legacy
  VPC/Steam toolchain); V-C2 stays open on that leg until a
  toolchain host runs it.

### Node.js (artefact `node-source-code`, ID not captured — see inventory)

- **N-C2** (Permission Model adjacent variant). To settle: read
  `n-e1-permission.txt` — READ-OK outside the granted tree =
  confirmed direction; uniform READ-DENIED = killed — plus the
  build outcome in `run.log` (job ran 10m34s; harness step
  20:55:01→21:04:28Z; if `out/Release/node` was not produced, the
  script records the fixtures SKIPPED and N-C2 stays open),
  `grep-permission.txt`, `grep-fs-path.txt`, OSV dumps, pin
  confirmation in `commits.txt`.
- **N-C3** (TLS hostname-verification incomplete-fix variant;
  conditional on the build leg). To settle: N-E2 loopback TLS
  fixtures (mismatched / fullwidth / NUL-variant hostnames,
  session resumption across secureContexts) — the script runs
  these only if the build produced a binary and records them as
  open debt otherwise. Read `run.log` + any N-E2 output file in
  the artefact; absent that output, N-C3 remains pending.

### Automattic (artefact `jetpack-source-code`, ID 18275584617)

- **A-C2** (SSO / auth-state variant adjacent to #2037902;
  enumeration/authz-evidence leg A-E1). To settle the enumeration
  leg: read `grep-authz.txt`, `grep-rest-routes.txt`,
  `grep-ssrf.txt`, `grep-deser.txt` (all scoped to `projects/`),
  inventory, OSV dumps, pin confirmation. NOT settled by this run
  regardless: the A-E1 instance leg — local WordPress + Jetpack
  with SSO enabled, unauthenticated SSO/connection flows (needs a
  container host; recorded open in the script itself).

### Concrete CMS (artefact `concretecms-source-code`, ID 18275663732)

- **CC-C2** (unserialize/object-injection or SSRF-validation
  variant) and **CC-C3** (CSRF/IDOR variant). To settle the
  enumeration leg: read `grep-deser.txt`, `grep-upload.txt`,
  `grep-sql.txt`, `grep-authz.txt`, `grep-xss-echo.txt`, and the
  OSV dumps adjudicated against the banked 121-id map (any
  candidate matching a banked ID dies at Gate D; the dumps are the
  fresh check). NOT settled by this run regardless: CC-E1 — the
  local-install low-privilege-editor fixture replay (needs PHP +
  MariaDB containers; recorded open in the script itself).

### Discourse (artefact `discourse-source-code`, ID 18276389834)

- **D-C2** (upload-processing sibling variant) and **D-C3**
  (per-object authz sibling variant). To settle the enumeration
  leg: read `grep-guardian.txt`, `grep-ssrf-onebox.txt`,
  `grep-upload.txt`, `grep-deser.txt`, `grep-authz-routes.txt`,
  inventory, OSV dumps, pin confirmation. NOT settled by this run
  regardless: D-E1 — the local-instance replay (crafted image
  fixtures on sibling upload-conversion paths; sibling
  ID/synonym endpoints with low-privilege accounts).

## 4. What happens next (parent / Leo)

1. Parent fetches the 11 artefacts via the signed-in browser route
   (inventory in `ARTEFACT-INVENTORY.md`; ~1.2 GB + node) and
   extracts them here. The small files (`result.txt`, `run.log`,
   `commits.txt`, `osv-*.json`, `grep-*.txt`, leg-specific outputs)
   carry the adjudication evidence; the `work/` trees are bulk.
2. Re-adjudication from the artefact contents: per candidate,
   KILLED (gate + reason) or SURVIVOR (draft for Leo — never
   submitted by the lane) or STILL-PENDING with the remaining leg
   named (the instance/toolchain legs listed above are the known
   residue: F-E2 mock run, S-E2 probes, S-E3 mock run, M-E2/M-E3
   bespoke tables if absent, B-E3 if triggered, DD-E1/DD-E2
   instance, A-E1 instance, CC-E1 instance, D-E1 instance, V-E1
   toolchain, N-E2 if unrun, R-E1 if the build failed).
3. Artefacts expire 2027-01-29 — fetch before then.

## 5. Ledger / status updates made with this record

- `ledger-entries.jsonl`: one entry per candidate (19) + one
  run-level entry, lane `ci-harness-run-52838047442-adjudication`,
  outcome unchanged as pending with the run's evidence state named
  (no candidate marked settled, killed or confirmed by this record).
- `ci-harness/PUSH-STATUS.md`: new top section for run 9 /
  52838047442 (first completed run; root causes #1–#5 all behind
  it) and this adjudication's outcome.
