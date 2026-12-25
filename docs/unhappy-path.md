# Unhappy-path coverage — audit and fills (2026-12-19)

Leo's programme rule: always walk the unhappy path — loom,
negative, fuzz, proptest, soak, contract. This file is the audit
of record for mitred at `integration/reconciled-2026-12-18`
(`7f06d00`) and the fills landed on
`unhappy-path/mitred-2026-12-19`. A test counts only if it
**executes** in the gate (`scripts/ci-battery.sh full`, mirrored
in `.github/workflows/ci.yml` job `gate`); existing-but-unexecuted
is recorded as a gap, not coverage. Local only; nothing pushed,
merged, or published.

## Coverage matrix — before → after

| Discipline | Before (evidence) | After (this branch) |
|---|---|---|
| Loom | **0.** `loom` appears only in prose (`PIPELINE_PARITY.md` loom-compile slot DEFERRED, governance-matrix label for directus-xtest, daf-* optional features). No loom in any `Cargo.toml`/`.rs`/`Cargo.lock`. | **0 loom, closure recorded** (below); real-thread replay race instead: `concurrent_replay_race_executes_exactly_once` (mitred-agent). |
| Negative / fail-closed | Strong: ~234 named refusal/rejection/tamper/replay tests across the workspace, all executed by `cargo test --workspace` (778 passed / 0 failed / 5 ignored at the reconciled tip). Audience gate, clarity gate, technique-name ban, agent gateway, scope guards, schema refusals all had named tests. | Same, plus three holes found by walking the path and closed with named tests (below): findings `scan_meta` panic, technique-name spelling variants, SPARQL `NOW ()` whitespace bypass; report/board schema unknown-field refusal. |
| Fuzz | **0 fuzz targets** (no cargo-fuzz/libFuzzer/arbitrary in lockfile). One fuzz-style battery: mitred-scanners findings proptest mutations (512 cases). Parsers for template YAML, intel feeds, SPARQL, report input, wire protocols had example-based negatives only. | Bounded deterministic mutation batteries (seeded splitmix64, reproducible, in-gate) for: Nuclei YAML + loopback target (mitred-native), KEV/NVD/OSV/Exploit-DB/VulnHub feeds (mitred-intel), SPARQL query/update (mitred-live), GraphQL-WS/SSE/stream/log wire parsers (mitred-transport), report-input JSON (mitred-pdf). 256–512 mutations per parser; total + deterministic verdict asserted. |
| Proptest | 4 crates (mitred-economics, mitred-lean, mitred-matchgorithm, mitred-scanners), executed in workspace gate. No Merkle/determinism proptest; MC serial=parallel was one example test. | + mitred-proof Merkle proptests (`merkle_root_is_insertion_order_independent`, `merkle_tampering_always_fails_closed`, 128 cases each; proptest already in lockfile — adopted). Determinism also asserted inside every mutation battery (verdict replay) and render soak. |
| Soak | **0.** No soak harness anywhere. | Cheap in-gate soaks: agent gateway 24 rounds distinct-nonce + replay-refusal (`gateway_soak_distinct_nonces_then_every_replay_refused`, scalable via `MITRED_SOAK_ROUNDS`; `ci-battery.sh unhappy` runs 256), PDF render 25× byte-identical (`render_soak_is_byte_identical`). |
| Contract | `validated_use_case` (interchange+findings) wired as battery step 8; `config_contract` in workspace run. Report schema had no unknown-field refusal. | + `report_input_unknown_top_level_field_is_refused`; `deny_unknown_fields` on `ReportInput` and `BoardPaperInput` (committed report inputs verified key-compatible). |
| Unexecuted batteries | **mitred-serve: 14 tests executed nowhere** (standalone non-member crate; CI only `cargo build`s it). **Python dogfood tests: 18 tests unwired.** Feature-gated batteries (`daf-agents`, `daf-six`, `prv-engine`) never run by the default gate. 5 `#[ignore]`d tests (heavy full-bundle ×3, live ATLAS, live intel feeds) — documented, data-dependent. | Serve tests, python tests, and the three feature batteries wired as battery steps 9–11 in `ci-battery.sh full` **and** mirrored in `ci.yml` gate. New `ci-battery.sh unhappy` scope runs those plus the 256-round soak. The 5 ignored tests stay ignored-with-reason (closure below). |

## Holes found walking the unhappy path (fixed, named tests)

1. **Findings parser could panic on attacker-shaped input.**
   `mitred-scanners` findings `parse()` bounded `scan_meta` records
   with `assert!(key.len() + value.len() <= 16_384)` — an oversize
   record panicked the ingest boundary instead of refusing typed.
   Fixed to a typed `InvalidInput` refusal;
   `oversize_scan_meta_record_is_typed_refusal_not_panic`.
2. **Technique-name ban was spelling-sensitive.**
   Clarity normalisation only folded `-`/`_`/dictionary brackets,
   so `Black–Scholes` (en dash), `Monte  Carlo` (double space) or
   `Monte\nCarlo` slipped the board-altitude ban. Normalisation now
   collapses every non-alphanumeric separator;
   `technique_name_spelling_variants_still_fail_board_gate`.
3. **SPARQL nondeterminism check was spelling-sensitive.**
   `reject_nondeterministic` scanned for `NOW(` etc.; SPARQL allows
   `NOW ()`, which would make event-log replay diverge from live.
   The scan now runs on a whitespace-stripped copy;
   `nondeterministic_sparql_refused_under_spelling_variants`.
4. **Merkle tree-bound verify accepted a wrong leaf count.**
   The new proptest shrank to a 3-leaf tree whose proof also
   verifies under a claimed count of 4 (identical path shape; the
   standalone limitation was documented, but `EvidenceTree::verify`
   knows its own count and did not check it). It now refuses any
   count but its own; regression seed committed in
   `crates/mitred-proof/tests/unhappy_path.proptest-regressions`;
   `merkle_tampering_always_fails_closed`.
5. **Report schema silently ignored unknown fields.**
   `ReportInput`/`BoardPaperInput` now `deny_unknown_fields`;
   `report_input_unknown_top_level_field_is_refused`.

## Adopt-vs-build (recorded, per "don't build if it's not worth it")

- **proptest: adopt.** Already in `Cargo.lock` (1.12.0) and the
  workspace dependency table; mitred-proof gained it as a
  dev-dependency (lockfile edge only, no new supply-chain node).
- **cargo-fuzz / libFuzzer: not adopted.** Not in the lockfile,
  needs a nightly toolchain + `fuzz/` crate outside the workspace
  gate; coverage-guided fuzzing would execute nowhere in CI as
  wired today. The seeded mutation batteries give reproducible
  in-gate parser coverage now; a cargo-fuzz lane is worth adopting
  when it can run scheduled (nightly) rather than per-push.
  Recorded as a closure, not silently skipped.
- **loom: not adopted.** Not in the lockfile. The only
  shared-mutable concurrency in mitred is `Arc<Mutex<…>>`
  (agent gateway, serve ledger) and rayon ordered reduction in
  mitred-mc (serial=parallel already tested bit-identical).
  Loom would require cfg-shimming std sync types across those
  crates to model a mutex — the real-thread replay race proves
  the property that matters (exactly-once execution) today.
  Revisit if lock-free/atomics code lands (the daf-adapter
  `AtomicU64` nonce counter is feature-gated and now executes
  under the `daf-agents` battery step).
- **Soak: build cheap.** No new deps; env-scaled rounds so the
  gate stays fast and a longer run is one command.

## Closures (honest zeros that remain)

- Loom model checking: **0** (rationale above).
- Coverage-guided fuzzing (cargo-fuzz): **0 targets** (above).
- 5 ignored tests remain unexecuted in the gate: heavy
  full-bundle parses (`mitred-ingest` ×2, `mitred-matchgorithm`
  ×1, ~49 MB data), live ATLAS export (needs
  `MITRED_ATLAS_JSON`), live intel feeds (needs downloaded feed
  files). Each carries its reason in the `#[ignore]` attribute;
  none is a fail-closed boundary left unproven — the same parsers
  are covered by the mutation batteries on fixture bytes.
- Nested report-schema structs still ignore unknown fields (only
  the top level denies); recorded here rather than churned.

## Verification (scoped, 2026-12-19, this branch)

- `cargo test --workspace --locked` — **795 passed / 0 failed /
  5 ignored, workspace scope** (reconciled tip was 778/0/5; +17
  new unhappy-path tests).
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
  — clean, workspace scope. `cargo fmt --all -- --check` — clean.
- `cargo test --manifest-path crates/mitred-serve/Cargo.toml
  --locked` — **14 passed / 0 failed, mitred-serve crate scope**
  (previously executed nowhere).
- `python3 -m unittest discover -s scripts/dogfood -p 'test_*.py'`
  — **18 tests OK, dogfood-scripts scope** (previously unwired).
- Feature batteries, per-crate scope: `mitred-agent --features
  daf-agents` 16 passed; `mitred-graph --features daf-six`
  5 passed; `mitred-economics --features prv-engine` 102 passed.
- Not run: full `ci-battery.sh full` end-to-end (deny/machete/
  rustdoc steps unchanged by this branch; every new/changed step
  was run individually above), and the 256-round soak scope
  (in-gate 24-round soak ran inside the workspace and daf-agents
  runs; ML-DSA sign/verify dominates its cost).
