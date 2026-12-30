# run_cycles Rust port — differential RESULTS (2026-12-30)

Port of `lane1-medallion/src/run_cycles.py` (466 lines, B1/B2/B3/B8
version) to Rust: `rust/run-cycles-rs/` (edition 2024, `cargo build
--offline`, deps from the local registry cache). The bronze→silver
quarantine gate is **reused, not rewritten**: path dependency on
`daf-medallion` (PR #76 stage crate,
`finish/thedaf-build-list-pr-2026-12-30/stage/crates/daf-medallion`),
calling `quarantine::to_silver` with a `ReceiptIndex` and an
HMAC-verification closure over the persisted prototype key.

## Gate field-shape check (asked for in the brief)

The daf-medallion gate's silver output shape is **identical** to the
Python `validate_stream` output shape — same key set per record
(`repo, stage, tenant, received_at, cycle_id, content_hash,
prev_hash, payload, lineage{bronze_hash}`), no field added, dropped or
renamed. The only addition is run_cycles' own: the typed `mode` stamp
(`full` / `ci_evidence`) applied after the gate returns, exactly as
the Python `to_silver` wrapper does. Quarantine entries (record +
`reason` + `invariant`) likewise match; the recorded dataset has none
to compare (0 records, both sides).

## Replay differential (the binding proof)

Fresh re-runs cannot be byte-identical (receipts carry wall-clock
`issued_at`; repos have moved), so the differential is REPLAY:
recorded `bronze.jsonl` + `receipts.jsonl` + `cycle_key.json` loaded,
`to_silver` + `to_gold` re-run in Rust, compared against the recorded
streams as **parsed-JSON record identity, positional, per stream**
(machine report: `replay-report.json`; replayed streams written as
`replay-*.jsonl` beside it).

Derivation of producer modes in replay (no live outcomes exist):
the `to_silver` mode map is derived from the **recorded silver
records' stamped `mode` per repo** (`full` → `full_local_static`,
`ci_evidence` → `ci_evidence_only`); the `to_gold` outcomes'
producer mode per repo is taken from the **recorded gold records'
`producer_mode`**.

| Stream | Recorded | Replayed | Compared | Identical | Divergences |
|---|---|---|---|---|---|
| silver | 81 | 81 | 81 | **81** | none |
| quarantine | 0 | 0 | 0 | 0 (both empty) | none |
| gold | 9 | 9 | 9 | **9** | none |

Gold identity extends the lane's recorded byte-identical-gold result
to full parsed-JSON identity on all three streams. `gold_refused`
replayed: 0 (recorded: 0).

### Verifications run in Rust on the recorded dataset

| Check | Result | Scope |
|---|---|---|
| Bronze hash chain (prev_hash linkage, GENESIS head) | **ok** | 81 records, recorded dataset |
| Receipts verified (hash + HMAC signature vs persisted key + unique bronze binding) | **81/81** | recorded dataset |
| Gate signature leg | `verified`, 0 unverifiable | recorded dataset |
| Gold ⊆ silver violations (`gold_lineage_violations`) | **0** | 9 gold / 81 silver, recorded dataset |
| cycle_id presence on bronze | **81/81** | recorded dataset |
| cycle_id recomputation (uuid5 over recorded `run_started` + scope-payload head / `no-local-clone`) | **9/9 repos** | recorded dataset |

## Live smoke run (labelled smoke scope — NOT the 9-repo differential)

Fixture: a scratch 2-commit git repo (`/tmp/smoke-repo`: Cargo.toml,
`src/lib.rs` with unwrap/TODO/`#[test]`, one workflow, a 1,100,000-byte
data file, one file under `target/`) plus one CI-evidence-only repo
with one recorded CI run. Full Rust pipeline end-to-end (outputs in
`smoke-run/`):

- bronze 18, silver 18, quarantine 0, gold 2, receipts 18 — smoke scope (2 repos × 9 stages)
- bronze_chain_ok: true; gold ⊆ silver violations: 0; gold refused: 0 — smoke scope
- enumerate: file_count 4, artefact 1 file / 9 bytes (the `target/` file, excluded from inventory), vendored_data 1 file / 1,100,000 bytes tagged — smoke scope
- scan: 3 files scanned; unwrap 1, todo 1, test_attr 1 — smoke scope
- gold typing: smoke-repo `full` report_ready=true; ci-only-repo `ci_evidence` report_ready=true — smoke scope
- ledger: both repos `cycle_completed`, settled=true — smoke scope

Bug found and fixed by the smoke run: the first key-generation
implementation read `/dev/urandom` unbounded (`fs::read` to EOF that
never comes) and was OOM-killed; fixed to `read_exact` on a 32-byte
buffer. The replay differential was unaffected (it loads the persisted
key).

## Tests

**10/10 passed, crate scope** (`rust/run-cycles-rs/tests/port.rs`):
uuid5 against the Python-computed value
`4dae9238-64de-5aa2-bfd9-a4f9dafba087` (for
`mitred-cycle|mitred|2026-12-30T00:00:00+00:00|abc123`);
cycle_substance (empty=false, file_count, pattern-leads, CI
`candidates` fallback); to_gold typing (full+substance, full empty →
`empty_cycle` with report_ready forced false, ci_evidence distinct
type with no `substance` key — mirroring the Python); gold refusal on
missing silver parent (via `gold_lineage_violations` +
`gold_from_silver` — the Python in-loop refusal is unreachable by
construction, as its own comment states); artefact-dir classification.

## Named divergences / port notes (live-run mode only; replay unaffected)

1. **Traversal order**: the Rust walker sorts directory entries;
   Python's `os.walk` order is filesystem-dependent. Every
   order-sensitive Python output is sorted downstream except the
   `workflows` list order and vendored-data tie order — live-run
   payloads may differ there from a Python run on the same tree.
   `inventory_hash` (over the sorted path list) is unaffected.
2. **Text decoding in scan**: Python reads with `errors="ignore"`;
   Rust uses lossy UTF-8 conversion. Pattern counts can differ on
   non-UTF-8 source files (none in the smoke fixture).
3. **`emit` content_hash**: computed via daf-medallion's
   Python-byte-compatible `canonical_sha256` (the producer `sha()`),
   so hashes match the Python producer's on shared payloads — this is
   what the replay identity above rests on.
4. **Live-run JSONL key order** follows serde_json map order, not the
   Python writer's insertion order; the binding claim is parsed-JSON
   identity (as in the policy-check port), not byte identity of live
   output files.
5. Clippy could not run in this environment (its driver fails
   compiling dependency crates `cpufeatures`/`cfg-if`/`memchr`/
   `typenum` before reaching this crate); `cargo build` and
   `cargo test` are clean with 0 warnings.

## Not done / not claimed

- No fresh 9-repo live re-run is claimed as a differential (repos
  have moved since the recorded run; receipts are wall-clock).
- The Python originals and the recorded dataset were not modified.
- Promotion into the owning repo (theDAF/mitred) is a follow-on, as
  with the policy-check port; nothing pushed or merged here.
