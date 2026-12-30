# Lane E — DAG Rust receipts + x402 status consolidation (2026-12-29)

Local only. Nothing pushed, merged, published, sent or submitted.
No real funds, keys, wallet, facilitator account or chain transaction
were used or created in this lane.

## Verdict

**DAG receipts: prototype re-verified green on the pinned toolchain;
production wiring is still January work, spec'd concretely below
against the real trees. x402: prototype remains mock-only, re-verified
8/8 prototype-package scope; mainnet is blocked on five named human
gates (entity, tax, KYT, refunds, wallet custody), all Leo/legal —
none of them is an engineering task.**

Source packs read for this consolidation:

- `~/workspace/metis/finish/nplus1-blockers-fix-2026-12-26/` (Rust
  crate in `dag-rust/`, Python prototype in `dag/`)
- `~/workspace/metis/finish/unified-dag-enforced-2026-12-26/`
- `~/workspace/metis/finish/dag-directus-rs-run-2026-12-27/`
- `~/workspace/metis/finish/x402-agent-revenue-2026-12-27/`
- `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/`
  (Apalis/`DurableQueue` pack the wiring spec builds on)

---

## 1. Rust dag-receipts crate — re-run (task 1)

Crate source **is present**:
`nplus1-blockers-fix-2026-12-26/dag-rust/` — package
`mitred-dag-receipts` 0.1.0, edition 2024, `rust-version = "1.101.0"`,
single dependency `sha2 = "=0.10.9"`, one source file
`src/lib.rs` (477 lines), fat-LTO `dist` profile.

Re-run on 2026-12-29 with the toolchain actually installed:

- `rustc 1.101.0 (4fe83d837 2026-12-22)`,
  `cargo 1.101.0 (6b5fa4792 2026-12-16)` (`~/.cargo/bin`)
- Command: `cargo test` in `dag-rust/`, exit 0

**Result: 5 passed / 0 failed — crate scope only**
(`mitred-dag-receipts` unit tests; doc-tests 0). Test names:

1. `one_tool_surface_and_direct_stage_refused`
2. `cycle_scope_embeds_previous_terminal_hash`
3. `closed_lane_refuses_by_name`
4. `approval_token_single_use_and_context_bound`
5. `forged_predecessor_refused`

This matches the 2026-12-26 pack's claim of 5/5 crate scope. It is
**not** a workspace, repo, gateway or production result: signing is
still hand-rolled HMAC-SHA256 over `sha2` with an ephemeral key
derived in `Gateway::new` (from the policy string and a pointer
address — a prototype weakness, named here so it is never mistaken
for a key-management design), receipts live in in-memory `HashMap`s,
and parallel branches execute sequentially in topological order.
Build target from this re-run was removed afterwards, restoring the
pack directory to its prior state.

Related prior results, unchanged and separately scoped: Python DAG
prototype 9/9 prototype-package scope and bypass battery 5/5
(`unified-dag-enforced-2026-12-26`); one real `mitred.run_cycle` run
against the loopback directus-rs fixture, 22/22 bounded probes, 0
validated findings, submit gate deliberately not approved
(`dag-directus-rs-run-2026-12-27`, Python/HMAC prototype scope).

---

## 2. January wiring spec — receipts into the real mitred tree (task 2)

### 2.0 Ground truth about the trees (read before starting)

The canonical tree `~/workspace/metis/mitred` (workspace
`Cargo.toml`, 22 members) contains **none** of the three crates this
wiring joins up. Its members are: `mitred`, `mitred-core`,
`mitred-events`, `mitred-config`, `mitred-scope`, `mitred-enumerate`,
`mitred-osint`, `mitred-ingest`, `mitred-graph`, `mitred-analysis`,
`mitred-scanners`, `mitred-proof`, `mitred-gates`, `mitred-quantify`,
`mitred-economics`, `mitred-teams`, `mitred-report`,
`mitred-disclosure`, `mitred-evidence`, `mitred-dashboard`,
`mitred-blob`, `mitred-validation`.

The other two pieces live in finish worktrees:

- **Agent gateway:** `~/workspace/metis/finish/mitred/crates/mitred-agent/`
  — `src/gateway.rs` (`AgentGateway`, gate order fail-closed, every
  refusal audited), `src/tools.rs` (`ToolKind` with exactly 5 kinds —
  Enumerate, Scan, Analyse, Verify, Report — and `ToolArgs`),
  `src/daf_adapter.rs` (Rig/daf-agents adapters), `src/audit.rs`
  (hash-chained `AuditLog`).
- **Durable jobs:** `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/mitred-jobs/`
  — `src/lib.rs` (Apalis `=1.5.0`, `apalis-postgres =1.3.0` under the
  `postgres` feature), `src/durable.rs` (`DurableQueue`),
  `sql/durable_queue.sql` (`mitred_jobs_durable` +
  `mitred_evidence_ledger`, identity `(tenant, lane,
  idempotency_key)`, atomic evidence-insert + job-done commit,
  lease/heartbeat, typed shedding; proven 3/3 on real PostgreSQL
  16.16, pack scope).

Two signer seams exist and must not be conflated:

- `mitred-agent/src/gateway.rs` already signs with **ML-DSA-65 via
  daf-crypto 0.3.5's re-exported `Keyring`**
  (`Keyring::generate_with(.., MlDsa65, ..)`; upstream `generate`
  defaults to ML-DSA-87 and there is no verifier-only keyring — both
  recorded in that file's header). Its `ApprovalToken` is an
  approver's ML-DSA signature over canonical bytes binding
  (approver, agent, tool, args-digest, expiry), single-use.
- Canonical `mitred-evidence/src/signing.rs` has only the `RootSigner`
  trait + `NoSigner`, which **refuses** to sign/verify because
  daf-crypto "does not exist yet" in that tree. Receipt signing
  follows the mitred-agent seam (daf-crypto exists there), not this
  stub; reconciling the evidence-root signer is separate work and is
  not claimed by this spec.

### Step 0 — Consolidate the trees first (prerequisite, blocks all else)

1. Land `mitred-agent` and `mitred-jobs` into the canonical
   `~/workspace/metis/mitred` workspace as members
   (`crates/mitred-agent`, `crates/mitred-jobs`, entries in workspace
   `members` and `[workspace.dependencies]`), on the January union
   tip, with their existing scoped gates re-run and labelled.
   Do not start receipt wiring on three divergent worktrees.
2. Move `nplus1-blockers-fix-2026-12-26/dag-rust/` to
   `crates/mitred-dag-receipts/` in the same tree, as a third new
   member. Keep the crate name, the `DAG` stage table, the `Refused`
   enum variant names and the `Receipt` field set — the Python
   prototype, the directus-rs run pack and the tests all refer to
   them.

### Step 1 — Replace HMAC with an ML-DSA signer seam (in `mitred-dag-receipts`)

3. In `crates/mitred-dag-receipts/src/lib.rs`: delete
   `hmac_sha256_hex` from the production path and the ephemeral-key
   derivation in `Gateway::new`. Introduce

   ```rust
   pub trait ReceiptSigner {
       fn sign(&self, receipt_hash: &[u8; 32]) -> Result<Vec<u8>, Refused>;
       fn verify(&self, receipt_hash: &[u8; 32], signature: &[u8]) -> Result<bool, Refused>;
   }
   ```

   `Receipt::hash()` stays the single canonical digest (sorted
   predecessor hashes; fields as today). Change `Receipt.signature`
   from `String` (hex HMAC) to `Vec<u8>` and bump the receipt format
   to v2 — HMAC prototype receipts must fail v2 verification by
   version, not by accident.
4. Keep the HMAC implementation only behind
   `#[cfg(any(test, feature = "prototype-hmac"))]` so the five
   existing tests keep running unchanged in shape; the feature must
   not be in `default`.
5. In `crates/mitred-agent/src/gateway.rs`: implement
   `MlDsaReceiptSigner` on the existing daf-crypto 0.3.5 `Keyring`
   (explicit `MlDsa65`, as the gateway already does for tool calls),
   held host-side in `AgentGateway`, never inside the agent. The
   gateway's own unused signing seed / verifier-only-handle closure
   recorded in `gateway.rs` applies unchanged — do not invent a
   second key path for receipts.
6. Approval tokens: delete the prototype's SHA-256 nonce token
   (`paused: HashMap<String, Receipt>` keyed by
   `sha256(gate_hash:nonce)`). Human gates (`report`, `submit`)
   instead mint/consume `mitred-agent`'s existing `ApprovalToken`
   (ML-DSA, bound to agent + `ToolKind::RunCycle` + args-digest of
   the gate receipt hash + expiry, single-use, burned on attempt).
   Preserve the prototype semantics the tests assert: context
   mismatch refuses, reuse refuses
   (`ApprovalTokenUnknownOrReused` / `ApprovalTokenContextMismatch`
   map onto the gateway's existing refusal/audit outcomes), and
   resume re-runs predecessor validation inside the stage —
   approval cannot waive a missing, forged or expired predecessor.

### Step 2 — One-tool gateway surface (in `mitred-agent`)

7. `src/tools.rs`: add `ToolKind::RunCycle` (`name() ==
   "mitred.run_cycle"`) and `ToolArgs::RunCycle { target, cycle_hint:
   Option<u64> }`. The Rig-facing allowlist in `src/daf_adapter.rs`
   exposes **only** `RunCycle` to the agent; the existing five kinds
   (Enumerate, Scan, Analyse, Verify, Report) are removed from the
   agent allowlist and become internal `StageExecutor` dispatch
   inside the gateway — they stay as code, they stop being
   agent-callable. Direct stage calls keep refusing by name
   (`stage_not_agent_callable:use_mitred.run_cycle`).
8. Stage → executor/crate mapping for the `DAG` table in
   `mitred-dag-receipts` (executors are the existing stage crates in
   the canonical tree; this mapping is the wiring work, not a claim
   that each executor is DAG-ready today):
   `scope` → `mitred-scope`; `enumerate` → `mitred-enumerate`;
   `assess` → `mitred-analysis`; `intel` → `mitred-osint` +
   `mitred-ingest`; `framework` → `mitred-analysis` framework mapping
   (ATT&CK/ATLAS/D3FEND/CAPEC/CWE as recorded in the run pack);
   `scan` → `mitred-scanners`; `verify` → `mitred-proof` /
   `mitred-gates`; `quantify` → `mitred-quantify` +
   `mitred-economics`; `report` → `mitred-report`; `submit` →
   `mitred-disclosure` (executor side only — the human gate and
   Leo's submission gate are untouched by this wiring).
9. Every receipt minted and every `Refused` outcome is written to
   `mitred-agent/src/audit.rs`'s `AuditLog` (hash-chained) in the
   same call, mirroring how gateway refusals are already audited.

### Step 3 — Apalis durable payloads (in `mitred-jobs`)

10. New lane `dag-stage` on the existing `DurableQueue`
    (`src/durable.rs`, `postgres` feature; no new queue, no SQLite —
    SQLite is refused throughout that backend and is not a test
    substitute per Leo's ruling). Payload type (new file
    `crates/mitred-jobs/src/dag_lane.rs`, modelled on
    `verify_lane.rs` / `quantify_lane.rs`):

    ```rust
    pub struct DagStageJob {
        pub tenant: String, pub agent: String, pub target: String,
        pub cycle: u64, pub stage: String,
        pub predecessor_receipt_hashes: Vec<String>, // sorted
        pub previous_terminal_hash: String, // scope stage, cycle > 1 only; "" otherwise
        pub policy_hash: String,
    }
    ```

    Idempotency key = `(tenant, "dag-stage", sha256(cycle ‖ stage ‖
    sorted predecessor hashes))` — a re-delivered stage job dedupes
    exactly like the existing lanes; a different predecessor set is a
    different job, never a silent overwrite.
11. **Re-derivation at the handler** (the FindingPolicy pattern the
    earlier packs specify): the payload is a *request*, not a
    receipt. The handler (a) loads each predecessor receipt from
    `mitred_evidence_ledger`, (b) re-verifies every ML-DSA signature
    and the (tenant, agent, target, cycle, policy_hash) context,
    (c) runs the stage executor, (d) computes the evidence hash from
    the stage's actual output, (e) mints and signs the receipt, and
    (f) commits receipt-insert + job-`done` in the **one existing
    atomic transaction** in `durable.rs`. Any failure before (f)
    leaves no receipt; crash-mid-stage redelivers and re-derives —
    at-least-once delivery, dedupe-before-effect, never
    exactly-once claimed.
12. Parallel branches are separate jobs, not threads: `assess` ∥
    `intel` after `enumerate`; `framework` ∥ `scan` after their
    joins. A downstream stage job is only enqueued when **all** its
    predecessor receipts exist in the ledger; a missing predecessor
    at handler time is `MissingPredecessor` (dead-letter by name),
    not a retry loop. Lane closures (e.g. `intel`) refuse the join
    by name (`LaneClosed`) or are waived only by signed policy —
    never silently skipped.
13. Human-gate pause = job completes with outcome
    `PausedHumanGate { gate, gate_receipt_hash }` and **releases its
    lease** (no lease is held while waiting for a human). Resume is
    a new `dag-stage` job for the gated stage carrying the
    `ApprovalToken` digest; the handler consumes the token at the
    gateway (step 6) before executing.

### Step 4 — Cycle N+1 scope receipt embedding the previous terminal hash

14. Already implemented in the prototype and re-verified today
    (test 2 above): `Receipt.previous_terminal_hash` is set **only**
    on the `scope` receipt, only for cycle > 1;
    `run_cycle` derives cycle N+1 from the stored terminal
    (`submit`) receipt, validates it
    (`PreviousTerminalInvalid`), and `scope` refuses a missing hash
    on cycle > 1 (`ScopeMissingPreviousTerminalHash`).
15. Production change is persistence only: the terminal receipt per
    `(tenant, agent, target)` is read from `mitred_evidence_ledger`
    (latest `submit` receipt for the context) instead of the
    in-memory `terminal: HashMap<Ctx, Receipt>`; the hash is placed
    in the `scope` job's `DagStageJob.previous_terminal_hash`
    (step 10) and the handler re-derives it from the ledger row —
    a payload-supplied hash that does not match the ledger's
    terminal receipt refuses as `PreviousTerminalInvalid`. No other
    stage carries the field; posteriors/feedback enter cycle N+1
    only through this checked chain, never a side channel.

### Step 5 — Gates that must pass before this is called wired

16. Port the 5 prototype tests to the consolidated crate
    (ML-DSA signer, HMAC feature off) — same names, crate scope.
17. New named tests, each labelled with its scope when reported:
    ML-DSA sign/verify round-trip + forged-signature refusal;
    cross-tenant and cross-target receipt borrowing refused;
    approval-token reuse after a *successful* resume refused;
    durable crash-mid-stage test on real PostgreSQL 16.16 modelled
    on `mitred-jobs/tests/durable_postgres.rs` (claim → crash →
    lease expiry → reclaim → exactly one receipt in the ledger,
    stale-owner commit refused); cycle-3 chain test (scope receipts
    of cycles 2 and 3 each embed their predecessor terminal hash).
18. Full workspace gate on the union tip, clippy `-D warnings` and
    fmt on the three touched crates — reported with scope labels,
    per-crate counts never standing in for the workspace result.
19. Only after 16–18: update the mitred Rig skill `SKILL.md` to the
    one-tool contract as a description of wired mechanism (the
    unified-DAG pack already drafts this wording), and record the
    wiring in a finish pack. Until then the honest status is:
    **prototype proven (Python + Rust crate scope), production
    wiring not done.**

---

## 3. x402 — mainnet blockers and mock-only confirmation (task 3)

### Mock-only confirmation (re-verified 2026-12-29)

- Source `x402-agent-revenue-2026-12-27/src/x402_meter.py` states it
  in its own header: HMAC stands in for EIP-712/EIP-3009 signature
  recovery, the facilitator is an in-process mock, balances are
  in-process dicts, `payTo` is a placeholder dead address. No SDK,
  no chain client, no wallet, no facilitator account, no real key
  material anywhere in the pack.
- Tests re-run today: **8/8 passed, prototype-package scope**
  (`python3 tests/test_x402.py`, direct runner) — exact + `upto`
  metering, nonce-replay refusal, expiry, amount/requirements
  mismatch, insufficient balance, KYT-screened refusal,
  handler-failure-no-charge. Running the tests regenerates the
  pack's `evidence/run.json` benchmark (this re-run: 2,000 mock
  calls, 5,644 calls/s; original pack run: 12,732 calls/s) — an
  in-process figure excluding chain/facilitator latency, not a
  production throughput claim.
- Pricing in the pack ($0.01 / $0.05 / $5 ceiling / $25 routes) is
  an **uncalibrated hypothesis, not Leo-set**. Payment never buys
  scope, a finding, a verdict or submission — that rule is part of
  the design, not a launch detail.

### Human gates blocking mainnet (all Leo/legal — do not engineer around them)

1. **Entity** — which legal entity receives the revenue: Metis
   Avionics (planned Portuguese Unipessoal Lda, IP holdco) vs
   DeGoyle. This is the IP-boundary decision; it determines the
   `payTo` owner, the facilitator account holder and whose books
   the revenue lands on. Leo gate, with the Lda formation itself
   still pending.
2. **Tax / accounting** — VAT treatment of crypto-denominated
   receipts for services in Ireland/Portugal, EUR conversion
   timing and rate source, revenue recognition and record-keeping
   for the settlement ledger. Leo + professional advice; not legal
   advice from this pack.
3. **KYT / sanctions / AML** — screening policy and who carries the
   obligation: facilitator KYT helps but does not transfer Leo's
   obligations; EU MiCA CASP / PSD2 analysis for the exact
   receive-only posture vs a licensed partner; written
   sanctions/AML policy before the first screened payment, not
   after. Leo/legal gate.
4. **Refunds / terms** — `exact`/`upto` settlement is final: a
   refund is a new transfer, there is no chargeback. Needs a
   published refund policy, consumer terms and support route
   *before* listing; evaluate the `auth-capture` scheme
   (hold/capture/void/refund) for the report/DAG routes if
   facilitator support proves out. Leo gate on the policy text.
5. **Wallet custody** — receive-only address in config; the server
   holds **no** revenue private key; sweep/conversion from a
   cold/multisig wallet under Leo's control only. If an `upto`
   receiver-authorizer/voucher signer is ever needed, it is a
   separate low-value hot key in HSM/keyring custody, rotatable,
   never the treasury key. Key creation/custody is Leo's hands
   only — no agent-generated keys, ever.

Secondary gates (also Leo's, after the five above): facilitator
choice and account/KYC onboarding; Leo-set price book (signed,
versioned config) replacing the hypothesis prices; Base Sepolia
testnet end-to-end before any mainnet step; kill criterion from the
original pack stands — no paid agent calls after discovery + pilot
conversations ⇒ the rail stays an optional adapter, no further
build.

**Status: mock prototype only. No mainnet step is authorised,
prepared or pending an engineering fix — it is pending five human
decisions.**

---

## Files and provenance

- This pack: `README.md` only. No source code was modified in any
  source pack; the dag-rust build target created by the test re-run
  was removed, and the x402 test re-run regenerated that pack's
  `evidence/run.json` benchmark timings (test count unchanged, 8).
- Nothing pushed, merged, published, sent or submitted.
