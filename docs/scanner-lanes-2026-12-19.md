# Scanner lanes run — feroxbuster, Dalfox, plessor (2026-12-19)

Leo approved the three design/evaluate-only lanes (2026-12-19 00:46
GMT) and named Podman as fallback (00:47 GMT). All runs loopback
only, proof not harm, detection/discovery only, rate-limited,
fixtures cleaned up after. Lane code: `mitred-native::external`
(scope guard → constrained argv plan → findings-v1 normalisation),
runner `examples/external_lanes.rs`, native baseline
`examples/native_baseline.rs`. Raw outputs and artifacts archived in
`~/workspace/metis/finish/scanner-lanes/results/`.

## Fixtures

- **mitred-serve** `http://127.0.0.1:8857` — Leo's own deterministic
  fixture (5 routes + fallback). Known-clean for XSS/SQLi; two
  curated templates are positive controls for it.
- **Synthetic** `http://127.0.0.1:8899` — controlled known-vulnerable
  surface: `/search?q=` unescaped reflection, `/safe?q=` escaped,
  `/hidden-admin` + `/old-backup.sql` wordlist-discoverable only if
  named. Wordlist pin: 91 words, sha256 `58669cd0…47dc4` (contains
  `admin`/`backup`/`search`/`safe`, not the exact hidden names).

## Install evidence

| Tool | Pin | Route | Evidence |
|---|---|---|---|
| Dalfox | 3.3.0 (MIT) | `cargo install --locked` native | Installed, 9m55s compile; binary sha256 `15444a7c…57442`. First attempt failed: `/tmp` tmpfs (512M) filled by cargo-install; TMPDIR on disk fixed it. Yanked transitive pins warned (pin-project-lite, serde 1.0.229), install still succeeded. |
| feroxbuster | 2.14.0 (MIT) | Upstream release tarball | Tarball sha256 `3ab2cefd…ee96`, binary sha256 `fc370a80…d906`, `--version` 2.14.0. Source compile (`cargo install --locked`) was stopped after >13 min unfinished (vendored OpenSSL, memory-saturated sandbox) — prebuilt pinned binary is the lane route; source build cost is itself recorded evidence against embedding. |
| plessor | v0.1.42 toolchain (Apache-2.0), engine 0.0.32 | Upstream release tarball | Tarball sha256 verified against published `SHA256SUMS` (`3c3101dc…d9aa` OK); binary sha256 `2eaf2b32…5aa9`. Daemon on 127.0.0.1:4445. |
| Postgres (plessor state) | 16 | Podman **failed**, native worked | Podman 4.9.3 present and image pull works, but containers cannot run in this sandbox: fuse-overlayfs (no /dev/fuse), netavark invalid version, crun keyring EPERM — all three recorded. Native PostgreSQL 16.16 cluster on 127.0.0.1:4440 (trust, db `crossfyre`) served instead. On Leo's Kali box the Podman route is expected to work; here it is a sandbox closure, not a tool verdict. |

## Measurements

### feroxbuster — content discovery (enumerate stage)

- mitred-serve: **5 endpoints** in ~3.2s (91-word list, 10 threads,
  rate 50/s): `/healthz`, `/findings`, `/interchange/summary`,
  `/heat/mitred`, `/ingest/findings` (405). That is every GET-able
  route the fixture has. Native enumerate is scaffold (0); this is
  coverage mitred did not have.
- Synthetic: **3 endpoints** (`/healthz`, `/search`, `/safe`) in
  ~4.2s. `/hidden-admin` and `/old-backup.sql` **missed** — not in
  the wordlist pin. Honest wordlist-bound false negatives; discovery
  quality is wordlist quality, recorded as such.
- Normalised as `info` enumeration evidence, schema-valid artifact.

### Dalfox — XSS oracle

- Synthetic `/search?q=`: **1 finding, type V, DOM-verified**, 21
  requests, 235ms. Native reflected-marker also Observed (raw
  reflection, execution explicitly not claimed). Agreement on the
  candidate; Dalfox settles the execution claim native cannot.
- Synthetic `/safe?q=`: **0 findings**, 532 requests, 12.4s. Clean
  true negative; the cost asymmetry (fast confirm, slow clear) is
  the lane's price.
- mitred-serve `/heat/mitred?surface=`: **0 findings**, 36 requests,
  744ms, agreeing with native marker NotObserved (400 rejection).
- Campaign context: native anonymous scan produced 3 candidates on
  directus-rs (CSP/frame posture noise + XCTO); sqlmap hit the 403
  wall. Dalfox was not run against directus-rs in this pass
  (authenticated surface; closure below).

### plessor — template oracle

- Curated corpus: **9/9 templates accepted and executed** (121 checks
  with `--templates` vs 112 without; delta exactly 9), against the
  native executor's **3/9 supported, 6 Unsupported-with-reason**.
- mitred-serve: both positive-control templates matched
  (`mitred-serve-contract`, `mitred-serve-heat-surface`), agreeing
  with native executor matches. Plus 3 built-in header findings
  (missing CSP low, frame/XCTO info).
- Synthetic: same 3 header findings, no curated matches (correct:
  no `.git/config`, no `.env`, contract templates don't apply).
- Divergence, named: plessor grades CSP/frame posture on JSON
  responses; native passive deliberately does not (HTML-only checks,
  posture honesty). On mitred-serve native reported XCTO only.
  Plessor's CSP/frame hits here are the same false-positive-leaning
  posture noise the campaign recorded for native on directus-rs —
  agreement that the headers are absent, disagreement that it
  matters on this surface. Severity/confidence in mitred artifacts
  stays capped at `medium` confidence until agreement is measured
  over a larger corpus.
- Plessor refused one built-in template itself
  (`mass-assignment-privilege-escalation`, destructive method) and
  said so in a `log` event: untested, not clean. That is the right
  fail-closed shape, recorded in its favour.

## Verdicts

- **feroxbuster: adopt** as pinned subprocess lane (prebuilt binary
  pin + sha256; scope guard + constrained argv in
  `mitred-native::external`). Wordlist pin is part of the lane;
  discovery results are enumeration evidence, never vulnerabilities.
- **Dalfox: adopt** as pinned XSS oracle (source or prebuilt pin).
  Native marker stays candidate generator; Dalfox settles execution.
  Budget for slow clears (532 requests / 12.4s on a clean parameter).
- **plessor: evaluate further, promising.** 9/9 curated execution and
  positive-control agreement earn a larger differential run
  (sampled upstream corpus vs nuclei vs native, §4 harness) before
  adoption. Risks unchanged: ~3 months old, daemon + Postgres state,
  open/paid feature split, header-posture noise on JSON surfaces.
  Do not embed; subprocess only.

## Closures

- Podman containers cannot run in this sandbox (fuse/netavark/crun
  evidence above); Postgres ran natively. Re-prove Podman route on
  Kali/CI.
- Dalfox/plessor/feroxbuster not run against directus-rs
  (authenticated API surface) in this pass; fixture-token lane is
  the next measurement.
- Agreement numbers are fixture-scope (2 fixtures, 1 XSS parameter
  pair, 9 templates), not corpus statistics. Candidates stay
  candidates; confusion-matrix claims wait for the differential
  corpus.
- feroxbuster source-build route unproven in sandbox (stopped
  >13 min); prebuilt pin is the recorded route.
