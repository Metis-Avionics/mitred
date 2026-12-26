# Fail-open sweep — mitred, 2026-12-19

Local only. Nothing pushed, merged to GitHub, published, or
bundle-regenerated.

## Base chosen and why

Branch `failopen/mitred-2026-12-19`, worktree
`~/workspace/metis/finish/mitred-failopen`.

- Base `bb036c2` (`disposition/mitred-2026-12-19`): most complete
  main-line tip — superset of the lanes tip `27a969a` plus scaffold
  dispositions (enumerate/graph/teams/disclosure discarded).
- Merged in the other local tips so the sweep covered the most
  complete combined tree: unhappy-path `a4c02b1`, hypergraph
  `b7c8487`, round5 lane-b `942b964`, oscp `62deee9`.
- Imported the uncommitted gate work from `finish/mitred` verbatim as
  `45b7d18` (diff applied cleanly; original tree untouched).
- Fail-open fixes are the commit(s) after `45b7d18` on this branch.

Method: grep-driven production inventory (excluding tests/examples/
benches and `#[cfg(test)]` modules): `let _ =` 82, `.ok()` 32,
`unwrap_or` 227, `unwrap_or_default` 28, `unwrap_or_else` 44,
production `.unwrap()` 2 (both internally guarded), production
`.expect(` 53 (mostly internal invariants / serve tests),
`debug_assert` 16, `todo!`/`unimplemented!` 1+1 (marker strings, not
code paths), `#[ignore]` 5 (all documented, see closures),
`serde(default` 324, `deny_unknown_fields` 22 before the sweep.

## Severity counts (inventory)

- Critical: 2 (scope gate never called; scan default target)
- High: 9
- Medium: 17
- Low / closure: 14

## Fixed

| # | Location (pre-fix) | Issue | Sev | Fix / named test |
|---|---|---|---|---|
| 1 | `crates/mitred-scope` + CLI | `validate_run` had zero production callers; campaign/scan touched arbitrary targets | Critical | CLI `scan`/`campaign` call `validate_run` (active probes require `test_only`); scope tests below |
| 2 | `crates/mitred/src/main.rs` scan | defaulted to unlisted `http://127.0.0.1:8080` | Critical | no scoped test-instance ⇒ `MitredError::Scope` |
| 3 | `crates/mitred/src/main.rs` prove | fabricated all-true checklist + finding `F-1` | High | typed `Scaffold` refusal; no hardcoded attestation |
| 4 | `crates/mitred-campaign` default config + CLI | active param template + `directus` intel + fixed timestamp by default | High | defaults `None`/`None`/empty; `--recorded-at` required; `failopen_default_config_has_no_active_probes_or_invented_provenance` |
| 5 | `crates/mitred-scope/src/lib.rs` | empty `allowed_types` = any; `scope_urls` unchecked; empty/invented basis; bounty without program; exact-string out-of-scope; duplicate targets; unknown kind/shape | High | all refused/normalised; tests `failopen_empty_basis_is_refused`, `failopen_bounty_basis_without_program_is_refused`, `failopen_empty_allowed_types_allows_nothing`, `failopen_target_outside_program_scope_urls_is_refused`, `failopen_out_of_scope_trailing_slash_cannot_be_slipped`, `failopen_duplicate_target_is_refused`, `failopen_unknown_target_kind_is_refused` |
| 6 | `crates/mitred-config/src/lib.rs` | unknown fields silently dropped (typo drops restriction); `schema_version` unvalidated; gate thresholds unchecked | High | `deny_unknown_fields` everywhere, version==1, basis/shape/threshold validation; `failopen_unknown_config_field_is_refused`, `failopen_unknown_top_level_section_is_refused` |
| 7 | `crates/mitred-gates/src/lib.rs` | no baseline ⇒ G2–G5 pass + auto-record baseline; G6 hardcoded true; `{}` artifacts load as empty; empty report `all_pass` | High | explicit `--record-baseline` only; `cwe_validated` evidence field; required artifact fields + deny-unknown; non-empty all-pass; `failopen_first_run_without_baseline_fails`, `failopen_g6_without_cwe_evidence_fails`, `failopen_empty_gate_report_is_not_a_pass`, `failopen_surface_stats_missing_fields_refused` |
| 8 | `crates/mitred-analysis/src/lib.rs` | empty analysis `gates_pass()` true; ignored DB findings | Medium | non-empty + no DB findings; `failopen_empty_analysis_does_not_pass_gates`; `analyse` typed Scaffold (no enumeration input) |
| 9 | `crates/mitred-analysis/src/hypergraph.rs` | infallible build: missing root/unreadable/unparseable files dropped to empty/partial graph; symlinks followed | High | `Result` build, refuses missing/non-dir root, empty module set, unreadable/unparseable files, symlinks; hostile-input test updated to expect `Err` |
| 10 | `crates/mitred-campaign/src/lib.rs` | dir-entry errors dropped; unreadable source skipped; routes/probe paths truncated; native errors green; replay mismatch green | High | errors propagate; caps refuse; `native_errors` counted, CLI non-green; replay mismatch hard error; `failopen_unreadable_source_file_refuses_enumeration` |
| 11 | `crates/mitred-native/src/nuclei.rs` | empty matchers + AND vacuously match; empty http/paths; wrong-type method/bools dropped to defaults; non-string entries dropped; empty word matches all; status 0; digit-scavenged CWE ids | High | strict typed refusals; `failopen_empty_matchers_never_vacuously_match`, `failopen_empty_http_and_empty_word_and_string_negative_refused` |
| 12 | `crates/mitred-native/src/external.rs` | ferox status default 0; dalfox `{}` invents candidate; plessor finding without template skipped; dalfox path controls | Medium | typed `MalformedResponse` refusals |
| 13 | `crates/mitred-oscp/src/service.rs` | read error ⇒ empty banner `Unknown` success | Medium | `OscpError::Transport` propagates |
| 14 | `crates/mitred-agent/src/gateway.rs` | `args_digest` serialisation failure hashes empty (approval retargeting); empty/cross-namespace registration overwrites key | Medium | Debug-form fallback digest; empty id/key and cross-namespace collision refused |
| 15 | `crates/mitred-live/src/event_log.rs` | empty hash on serialise failure; `debug_assert`-only seq/linkage | Medium | typed `Result` both paths, release-build enforcement |
| 16 | `crates/mitred-live/src/webhook.rs` | present-but-wrong-type fields silently ignored/defaulted | Medium | `opt_str` + typed refusals for merged/arrays |
| 17 | `crates/mitred-verify/src/lib.rs` | status class 0 could pass | Low | status must be 100..=599 |
| 18 | `crates/mitred-economics` | empty `all_pass`; missing MC curve assert-panic/zero; missing sigma ⇒ zero volatility | Medium | non-empty all-pass (`failopen_empty_economic_gate_report_is_not_a_pass`); typed errors |
| 19 | `crates/mitred-pdf` schema/board_paper | nested unknown fields tolerated; audience defaulted to Board | Medium | `deny_unknown_fields` on nested structs; audience required |
| 20 | `crates/mitred-pdf/src/render.rs` | security-lead triage present but unenforced at render | Medium | `verify_security_lead_report` enforced when present |
| 21 | `crates/mitred-pdf/src/main.rs` clarity-check | parse-sniffing reinterpreted malformed board paper; no validation before scoring | Medium | `schema_version` discriminator; validate before scoring; unknown schema refused |
| 22 | `crates/mitred-pdf/src/clarity.rs` | `owner_present` true for empty actions | Low | non-empty actions required |
| 23 | `crates/mitred-ingest` attack/capec | reachable `assert!` panics on feed input; non-bool deprecated defaulted false; CAPEC related weaknesses dropped | Medium | typed `InvalidInput`; strict arrays/strings |
| 24 | `crates/mitred-intel` record/nvd | `is_iso_datetime` multibyte slice panic; wrong-type metrics dropped; non-bool CPE `vulnerable` ⇒ false | Medium | byte-based check; typed refusals |
| 25 | `crates/mitred-evolve/src/promotion.rs` | negative/non-finite margin/tolerance weaken gate; incumbent floors unchecked; empty snapshot hashes | Medium | config validated; incumbent floors; empty hashes refused |
| 26 | `crates/mitred-report/src/readout.rs` | counts incoherent (severity sum ≠ total, exploit-qualified > total); empty oracle/reason rendered | Medium | consistency validation in `normalized` |
| 27 | `crates/mitred-serve/src/findings.rs` | empty `template_id`/`remediation_ref` passed | Low | empty refused (standalone crate, not workspace member) |
| 28 | `docs/guardrails.md` | claimed scaffolded/not enforced, nothing runs | Medium | updated to enforced state + closures pointer |

## Typed closures (not fixed, with reason)

- Agent gateway approval max-TTL and unbounded seen-nonce/spent sets:
  closure — bounded by process lifetime in current deployment shape;
  needs a persistence/retention design decision, not a local patch.
  Enumerate tool not approval-gated: read-only, executor scope layer
  is the boundary.
- Live event log empty chain verifies `Ok`: closure — legitimate
  initial state; callers that require history must check head/seq.
  Duplicate webhook headers first-wins: closure, signature header
  duplication is rejected upstream by HMAC mismatch in practice;
  recorded as residual.
- Campaign SPARQL non-solutions output ⇒ 0 rows: closure — recorded
  in artifacts; making it a hard error needs a query-shape contract.
- Ports lane banner read/write errors ignored: closure — open-port
  fact remains correct; banner is advisory.
- Economics severity rows missing CWE/score render empty/`0.0`:
  closure — labelled in report; evidence-label redesign owed.
  Matchgorithm unmapped-technique exposure 0 / tier defaults:
  internal invariants with asserts; closure.
- Ingest technique with unresolved kill-chain phase ⇒ `tactic: None`:
  closure — recorded as unmapped, not invented; unmapped-count
  surfacing owed. Intel Feb-30 date accepted: documented shape-only
  check; closure. NVD primary-CVSS fallback to first entry: documented
  choice; closure.
- Calibration label constructible/deserialisable as `Calibrated`:
  closure — label is an assertion; PDF validation requires non-empty
  evidence; `worst_of([])` correctly defaults Uncalibrated.
- Transport SSE unknown fields / retry parse ⇒ `None`: per SSE spec;
  closure. Passive checks duplicate HSTS first-wins, CSP substring:
  low; closure.
- Board render deadline binding with hand-built timeline: model
  construction only binds when present; closure.
- Serve unauthenticated POST: loopback fixture by design; closure.
- 5 `#[ignore]` tests: all documented (ATLAS real export env-gated,
  two heavy full-bundle ingest, live intel smoke, heavy matchgorithm
  corpus). Closure: heavy committed-data tests not wired into CI in
  this sweep; runtime under shared CPU made measurement unreliable.
- Production `.unwrap()` ×2: internally initialised map / preceding
  `Some` check; closure with evidence. `let _ = write!(String)`:
  benign; closure.

## Scoped verification (exact scope, no workspace-green claim)

- `cargo test -p mitred-scope -p mitred-config -p mitred-gates
  -p mitred-analysis -p mitred-campaign --locked`: pass —
  analysis 20, campaign 9, config 5, gates 36, scope 13 (lib tests;
  doc-tests 0 each).
- `cargo test -p mitred-native -p mitred-oscp -p mitred-agent
  -p mitred-live -p mitred-verify -p mitred-economics --locked`:
  pass (exit 0; per-binary counts in sweep log, largest 103).
- `cargo test -p mitred-pdf --locked` after gate-work import: pass
  (report 50, unhappy-path 4 visible).
- `cargo test -p mitred-pdf -p mitred-ingest -p mitred-intel
  -p mitred-evolve -p mitred-report -p mitred --locked`: pass —
  evolve 47, ingest 39 (+1 ignored; full-bundle 2 ignored), intel 45
  (+1 ignored live smoke), intel unhappy-path 1, pdf lib 19, pdf
  report 50, pdf unhappy-path 4, report 8, CLI binary 0 tests.
- Clippy: attempted scoped (`mitred-scope/config/gates/verify/
  evolve/report`, `-D warnings`), timed out at 240s under shared-CPU
  contention before completing; no warnings emitted up to the
  timeout. Clippy is therefore NOT claimed clean.
- `mitred-serve` is a standalone crate (not a workspace member); its
  one-line empty-ref fix was not compiled in this sweep.
- No workspace-wide test/clippy run; no workspace-green claim.

## Round two (2026-12-19, Leo rerun directive)

Round-one regression verification, executed: all 19 named
`failopen_*` tests pass (scope 7, gates 4, config 2, campaign 2,
native 2, analysis 1, economics 1; scoped run, doc-tests excluded
by filter). Owed items executed this round: mitred-serve
compile+test and clippy (outcomes below, exact scope).

### New findings fixed (High 2, Medium 5, Low 1)

| # | Location | Issue | Sev | Fix / named test |
|---|---|---|---|---|
| R2-1 | `mitred-scope` + CLI | `testing_type=None` bypassed `allowed_types`; CLI always passed `None`, so the round-one allowed-types gate was unenforced in production | High | non-read-only active-program runs require a testing type; CLI `scan`/`campaign --testing-type`; `failopen2_none_testing_type_does_not_bypass_allowed_types` |
| R2-2 | `mitred-serve` findings | mirror claim false: severity/confidence never validated (missing/invented accepted), unknown fields tolerated, `scan_meta` wrong type defaulted empty, `atlas_ids` unvalidated — accepted artifacts the consumer rejects | High | required contract enums, deny-unknown top+observation, typed scan_meta, atlas shape; `failopen2_serve_mirror_refuses_unvalidated_shapes`; golden zap unknown `obs` field removed |
| R2-3 | `mitred-scope`/`mitred-config` | basis prefix match: "written permission denied", "own repoX" authorised | Medium | exact basis match both crates; `failopen2_basis_prefix_is_not_authorisation` |
| R2-4 | `mitred-scope` | scheme stripped in matching: https scope entry authorised http target; traversal/userinfo/fragment/encoded-separator targets matched string-wise | Medium | scheme-aware matching (bare entry = https for scope, any-scheme for out-of-scope), suspicious-shape refusal; `failopen2_https_scope_entry_does_not_authorise_http`, `failopen2_traversal_and_userinfo_targets_refused` |
| R2-5 | `mitred-scope` | duplicate check exact-string: case/trailing-slash duplicate with differing `test_only` accepted | Medium | normalised duplicate identity; `failopen2_normalised_duplicate_target_refused` |
| R2-6 | `mitred-serve` ledger | same artifact id (tool+kind+instant) with different observations silently dropped as "duplicate" success — evidence loss | Medium | content comparison; differing content = 409 conflict; `failopen2_duplicate_id_with_different_evidence_is_refused_not_dropped` |
| R2-7 | `mitred-scanners` | `gate_passes` trusted hand-filled `blocking` vec: High ZAP finding + empty blocking passed; incoherent target/scanner passed | Medium | blocking derived from findings per documented rules, coherence required; `failopen2_blocking_severity_finding_cannot_pass_with_empty_blocking_vec` |
| R2-8 | `mitred-economics` gates + `mitred-serve` instant | empty-surface convergence gate: vacuous `all()` behind a reachable `assert!` panic on hand-built inputs; serve `valid_instant` accepted month/hour 99 | Low | empty = failed gate result; instant range/leap validation (in R2-2 test) |

### Round-two closures (typed, not fixed)

- Scan/Probe not requiring `test_only`: documented rule is
  red-team/PoC only; CLI scan selects a `test-instance` kind.
  Closure with that evidence; changing it is a policy decision.
- Library-level `run_campaign` / native active probes carry no
  scope config: CLI is the gated entry, native is loopback-IP
  literal only. Closure; a scope-token type is the design fix.
- Empty audit/provenance/event chains verify Ok: legitimate
  genesis state (round-one closure stands).
- 5 `#[ignore]` tests unchanged, documented heavy/env-gated.

### Round-two verification (exact scope)

- Round-one named tests: 19/19 pass (filter `failopen`, crates
  scope/config/gates/analysis/campaign/native/economics).
- Touched crates full: scope 18, config 5, scanners 38,
  economics 103, CLI 0, analysis 20 (after clippy collapsible-if
  fix) — counts as run; no workspace test claim.
- Clippy OWED ITEM CLOSED: `cargo clippy --locked --workspace
  --all-targets -- -D warnings` exit 0 (after 3 pre-existing
  collapsible-if fixes in mitred-analysis hypergraph).
- mitred-serve OWED ITEM CLOSED: standalone compile+test
  16 passed / 0 failed; serve clippy `--all-targets -D warnings`
  clean after fixes.
