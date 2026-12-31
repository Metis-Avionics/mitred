# Build-queue lane A — DAG production wiring (2026-12-30)

Designed-not-built audit item 2, executed. The enforced `run_cycle`
DAG is now Rust, in the canonical mitred tree, with ML-DSA-65 signed
receipts — the Python prototype is no longer the only implementation,
and HMAC is demoted to a labelled legacy verifier.

## What landed (canonical tree `~/workspace/metis/mitred`)

1. **Crate lift** (detail: `LIFT-LOG.md`). From the Apalis worktree
   (`apalis-durable-postgres-2026-12-25` + receipts prototype pack),
   byte-identical except where the log names a change:
   - `crates/mitred-agent` — **standalone crate** (own `[workspace]`,
     listed under root `exclude`, NOT a workspace member — see
     Residue R1), `crates/mitred-jobs`, `crates/mitred-dag-receipts`
     (0.2.0), `crates/mitred-verify`, `crates/mitred-native`,
     `crates/mitred-mc` — workspace members.
   - Supporting root files the lifted crates reference:
     `templates/nuclei/` (9 curated templates + README) and the root
     README provenance section.
2. **ML-DSA ReceiptSigner** (`mitred-dag-receipts/src/signer.rs`,
   spec steps 10–17): `MlDsaReceiptSigner` over daf-crypto's
   `MlDsaSuite` (ML-DSA-65, domain `mitred/dag-receipt/v1`), public
   key pinned at construction, `Debug` redacted, zero `unsafe`.
   `signer = "ml-dsa-65"` on every receipt it signs.
   `HmacReceiptSigner` is `#[cfg(any(test, feature = "legacy-hmac"))]`
   and its output carries `signer = "hmac-sha256-prototype"` +
   `legacy = true`; `Receipt::verify` dispatches on the `signer`
   field, so archived HMAC receipts still verify through the labelled
   legacy path and nothing else can reach it. A test proves an
   HMAC-signed receipt is refused by an ML-DSA-only verifier.
3. **`run_cycle` wiring** (spec steps 1–9, 18–19):
   - `mitred-jobs::dag_lane`: `DagLaneExecutor` trait + `DagJob`
     Apalis envelope; `InProcessDagLane` (bounded, idempotent on
     `(tenant, idempotency_key)`, retryable-vs-terminal split) and
     `PostgresDagLane` behind the existing `postgres` feature
     (claim/lease, SKIP LOCKED via `claim_dag_job`).
   - `mitred-agent`: seventh tool `mitred.run_cycle`
     (`ToolKind::RunCycle`, typed args, allowlisted for `rig-worker`
     only), `MlDsaApprovalGate` (gate tokens bound to the exact gate
     receipt **and gate stage** — a `report` token cannot resume
     `submit`), `DagCycleExecutor` driving the DAG executor through
     the signed gateway: every stage executes as a signed tool call,
     pauses surface as typed `ApprovalRequired` errors carrying the
     paused cycle's receipt chain, resumes re-verify the whole chain
     before continuing. The gateway's FixtureExecutor gained a
     `run_cycle` arm delegating to the wired executor (no recursion —
     the cycle's own stages bypass the gateway tool).
   - mitred skill `SKILL.md` updated (seven tools, canonical-tree
     provenance, standalone-agent caveat).

## Fixture cycle — receipts verified end-to-end

`crates/mitred-agent/tests/run_cycle_fixture.rs`: one bounded cycle
against a fixture target, driven entirely through the signed gateway
with the real `DagExecutor` on the in-process lane.

- Run 1 pauses at `report:gate` with 9 receipts; run 2 (report token)
  pauses at `submit:gate` with 11; run 3 (submit token) completes:
  **12 receipts, submit `approved: false`, no submission.**
- Every receipt verifies under ML-DSA-65 (`receipts.verify_all`),
  `signer == "ml-dsa-65"` on all 12, chain links intact.
- Negative legs: tampered receipt refused (`BadSignature`); replayed
  report token refused (`UnknownOrReused`); a token minted for the
  report gate cannot resume submit (gate-stage binding — this caught
  a real defect during the build: the two gates of one cycle
  originally produced identical args digests; fixed by binding
  `resume_gate` into the token's args).
- Unhappy-path suite: unsigned call refused, non-allowlisted agent
  refused, replayed call refused, forged approval token refused.

## Gates (all scopes labelled)

| Gate | Result | Scope |
|---|---|---|
| `cargo test` mitred-agent (standalone manifest) | **19/19** (15 gateway + 2 fixture cycle + 2 unhappy path) | crate |
| `cargo test -p mitred-jobs` (default / `--features postgres`) | **27/27 + 5/5** | crate |
| `cargo test -p mitred-dag-receipts` | **9/9** | crate |
| `cargo test -p mitred-verify` | **68/68** | crate |
| `cargo test -p mitred-mc` | **22/22** | crate |
| `cargo test -p mitred-native` | **93/93** | crate |
| `cargo check --workspace` | **exit 0** (44.6 min, contended host) | workspace |
| `cargo test --workspace` | **NOT RUN** — multi-hour on this host; per-crate suites above are the evidence | — |
| clippy (receipts + jobs, all targets) | no errors; 2 pre-existing doc-lint warnings in lifted receipts `lib.rs` | crate |

Toolchain: rustc/cargo 1.101.0 throughout. Note: the sandbox's
sccache wrapper ICEs on the aws-lc-rs build script; all runs above
used `RUSTC_WRAPPER=""` — environment fact, not a code defect.

## Residue (named, not hidden)

- **R1 — mitred-agent is not a workspace member.** Its daf-crypto
  0.3.5 / daf-core 0.3.5 / thesix 0.6.2 pins conflict with the
  workspace's daf-core 0.3.1 / aws-lc-rs 1.19 / thesix 0.5.0 pins
  (two consecutive resolution failures, proven in `LIFT-LOG.md`).
  Leo already rejected the thesix 0.6.2 divergence (2026-12-29), so
  the crate rides standalone — exactly its designed mode — with its
  daf-crypto pin bumped 0.3.2 → `=0.3.4` (the 0.3.5 line was
  unresolvable in the canonical tree). Member promotion needs a
  workspace-wide foundation bump — **Leo's decision** (same F-1/F-5
  family as the composition audit).
- **R2 — `cargo test --workspace` not run** (see table). The P0
  unfused-tips state is untouched: nothing was merged, rebased or
  committed in the canonical repo; the lifted crates sit as new
  untracked trees + root manifest/README edits for Leo's fusion pass.
- **R3 — Apalis worker wiring for the DAG lane is trait-complete,
  not daemon-wired.** `DagJob` + `DagLaneExecutor` are implemented
  and tested on the in-process lane and the Postgres claim path; a
  long-running Apalis worker process hosting `DagCycleExecutor`
  belongs with the gateway daemon work, not this lane.
- **R4 — production signer custody unchanged.** The fixture cycle
  uses an ephemeral ML-DSA keypair generated in-test. Persisted
  keyring custody (OS keyring / HSM) remains Leo's gate, as before.
- **R5 — `daf_adapter.rs`** is retained in mitred-agent behind its
  `daf-agents` feature (default-off); it compiles only in the
  standalone crate's own resolution, not against the workspace's
  daf-core 0.3.1.

## Files

- `LIFT-LOG.md` — lift provenance, per-file diffs vs source, gate log.
- Canonical tree changes: `~/workspace/metis/mitred/crates/{mitred-agent,
  mitred-jobs, mitred-dag-receipts, mitred-verify, mitred-native,
  mitred-mc}`, root `Cargo.toml`, `README.md`, `templates/nuclei/`;
  skill: `~/workspace/custom-skills/mitred/SKILL.md`.
