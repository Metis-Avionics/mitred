# Consistency — ACID, CIA, SAGA, outbox/inbox, CAP

> **Correction 2026-12-25 (Leo): L5 claim corrected to evidence.** Promotion (`with_authority(TierId::L5)`) *replaces* L6; it does not run dual-authority. Live L5↔L6 reconciliation, quarantine and convergence are **roadmap (15–25d), not built** — pure reconcile semantics exist in-process in `mitred-events`, live wiring does not. HelixDB-as-authority when Postgres is unavailable is **AP-labelled authority with silent last-writer-wins conflicts until CAS exists, never CP-equivalent**. Design intent below is preserved and labelled design.


Status: **the model is stated here; the mitred-side mechanisms are
implemented** (`mitred-events`, `mitred-disclosure::saga`,
`[consistency]` in `mitred.toml`); **the store-side items are a
spec for the coordinator** (theDAF/theSix — see "Coordinator
handoff"). Nothing in this doc claims a guarantee that has no
proving test: each ruling names where it is enforced and what
would have to change to break it.

Why this doc exists: mitred is a multi-store, multi-party,
multi-tenant pipeline (enumerate → assess → pentest → report →
disclose → payout), and its output is *evidence*. Evidence that
can be half-written, double-delivered, or read from the wrong
tenant is worse than no evidence — it is evidence that lies. The
rulings below are the answer to that, stated before the code that
enforces them.

## Status

| Item | Status | Where |
|---|---|---|
| ACID transaction scope (rulings A1–A4) | **Stated**; process-local enforcement real, durable enforcement is coordinator-owned | `mitred-events`, this doc |
| CIA triad as a lens | **Stated**; C and A partial, I in flight | this doc |
| SAGA state machine (disclosure) | **Real**, tested | `mitred-disclosure::saga` |
| Outbox / inbox protocol | **Real**, tested (in-process) | `mitred-events` |
| Atomic evidence append | **Real** as a mechanism (`AppendBatch`); the tree it must wrap has landed (`EvidenceTree::from_artifacts`) — wiring is a named follow-up | `mitred-events::atomic` |
| L5 → L6 reconciliation semantics | **Real**, tested in-process (ordering, L6-wins, quarantine, convergence check, bounded retries); live wiring is coordinator-owned | `mitred-events::reconcile` |
| CAP per tier | **Stated** (table below); staleness bounds for L3/L5 unmeasured | `mitred-events::cap` |
| L6 transactions + tenant_id/RLS | **Spec** (coordinator) | "Coordinator handoff" |
| daf-messaging outbox/inbox | **Spec** (coordinator) | "Coordinator handoff" |

## ACID — the transaction scope

A "transaction" in mitred is a unit of work whose parts commit
together or not at all. The scope is deliberately narrow: only
the writes that must never be half-visible are transactional.
Everything else is at-most-once with idempotency keys, or
explicitly non-transactional.

| Ruling | Unit | Atomicity | Enforced by |
|---|---|---|---|
| **A1** | Evidence append: artifact record + hash record + tree-root record | One unit. A failed append leaves no partial tree. | `mitred-events::AppendBatch` (validate-first, then commit-all); durable form is a single L6 transaction (coordinator) |
| **A2** | Report publication: REPORT.md + findings.json + Merkle root publication | One unit. A report whose findings and whose root disagree is not published. | `mitred-report` + `mitred-evidence` integration — **follow-up**: the tree has landed (`EvidenceTree::from_artifacts`, wholesale build from the artifact list), but the report-publication wiring (build the candidate tree, validate, then commit the batch) is not yet wired in; the ruling is stated here so the integration has a target |
| **A3** | State change + outbox event | One unit, in-process (`OutboxLog::execute_atomic`): snapshot the state, run the op, append the event only on success; any failure restores the state and records no event. | `mitred-events::OutboxLog` (tested both orders: op failure, and append conflict after a successful op) |
| **A4** | Saga step + its outbox event | One unit, in-process: a step that cannot emit its event fails, and the saga compensates. | `mitred-disclosure::saga` (every step emits; emission failure is a step failure) |

What is **not** transactional, and what replaces it:

| Work | Why not transactional | Instead |
|---|---|---|
| Scanner runs (sqlmap, ZAP, Nuclei) | External binaries against a live target; no transaction spans a target | At-most-once per run id + idempotency keys on re-runs; a re-run with the same id returns the stored result |
| Browser captures (Chromium, Ladybird) | External browsers; a capture cannot be rolled back | At-most-once per capture id; a failed capture is recorded absent, never retried silently |
| PoC execution | By design non-repeatable in the general case (a PoC may change target state) | Proof-not-harm + cleanup record; the *record* of the PoC is transactional (A1), the PoC itself is not |
| Cross-tier writes (e.g. L3 + L6) | No transaction spans two stores | SAGA with compensating actions (below), never two-phase commit |

Two-phase commit is **rejected** everywhere in mitred: it does
not fit a multi-store, multi-party shape (the coordinator cannot
hold locks across a bounty program's API, a browser, and a
Postgres primary), and a blocked coordinator is worse than a
compensated saga. The ruling is: compensate, do not coordinate.

## CIA — the triad as an explicit lens

Confidentiality, Integrity, Availability — one leg each, mapped
to the work that provides it. The triad was never stated as a
lens before this doc; the work existed in pieces. Stating it
matters because a leg with no owner is a leg nobody defends.

| Leg | Provided by | Status | Gap |
|---|---|---|---|
| **Confidentiality** | PQC encryption at rest (ML-KEM) + in transit (TLS 1.3, hybrid X25519MLKEM768); signed identity (ML-DSA) | **Pending** — `daf-crypto` does not exist yet; the brief is with the coordinator (Phases 1–2) | No encryption at rest anywhere yet (team-analysis F-02: no TLS anywhere). Until it lands, confidentiality is a design, not a control. |
| **Integrity** | Merkle trees (`mitred-evidence`, sibling worker): artifact hashes, inclusion proofs, signed roots, transparency-log anchoring | **In flight** — tree + `mitred verify` being built; this doc's atomic-append ruling is its transaction half | Root signing is a stub trait until `daf-crypto` lands; Rekor anchoring is an optional feature, local anchoring first |
| **Availability** | Tier fallbacks: L0–L5 degrade in order; L5 promoted to authority when Postgres is absent; scope-gated runs fail closed rather than half-run | **Designed, not proven** — the fallback order is stated in the architecture; no availability test (partition injection) has run | No partition/fault-injection proof; the CAP table below states what each tier does under partition, and L3/L5 staleness is unmeasured |

A finding whose evidence violates any leg is not a finding:
confidentiality (evidence contains an unredacted secret),
integrity (artifact hash does not match the tree), availability
(the evidence cannot be retrieved) — each is a failed gate, not
a warning.

## SAGA — compensating transactions

### Ruling S1: every multi-step distributed workflow is a SAGA

Steps run in order; each step with side effects names its
compensating action; a failure runs the compensations in reverse
order. Saga state is itself an evidence artifact: the saga's
state hash (`DisclosureSaga::state_hash`) commits to its phase,
steps, disclosure and flags, so a tampered saga is detectable.

### The disclosure saga (implemented)

Flow: validate recipient → send report → start embargo →
schedule follow-ups → *(park: awaiting acknowledgement)* →
record acknowledgement → record payout. Payout is an `Option`:
a recorded fact, never a promise.

| Step | Side effect | Compensating action |
|---|---|---|
| ValidateRecipient | None (pure validation) | None — nothing to undo |
| SendReport | Report delivered via transport; status → Sent | Record-retraction: emit `DisclosureRetracted`, status back to Draft |
| StartEmbargo | Embargo clock running | Lift-embargo: embargo voided, clock cancelled |
| ScheduleFollowUps | Reminders scheduled | Cancel-follow-ups: scheduled reminders cancelled |
| RecordAcknowledgement | Status → Acknowledged | Retract-acknowledgement: status back to Sent |
| RecordPayout | Payout recorded | Void-payout: amount moved to `voided_payout`, preserved, never deleted |

The transport is the scaffold seam: `ScaffoldTransport`
refuses every delivery honestly, so a saga run against it fails
at the send step and compensates (nothing to compensate yet).
`RecordingTransport` is the test double. A real transport
(SMTP / HackerOne / Bugcrowd) implements the same trait and
returns `Ok` only on recipient acceptance.

Re-run rule: a saga may run from `NotStarted` or from
`Compensated` (after fixing the cause). Any other phase refuses
a re-run — a saga that already ran does not run twice. The step
log is append-only and never truncated, so a re-run's trail shows
both attempts.

### SAGA rules for future workflows (ruling S2)

Any new multi-step workflow in mitred (cross-tier writes,
multi-target scans with a shared report, the economics
governor's schedule application) must be written as a SAGA with
the same shape: named steps, named compensations, append-only
step log, state hash, outbox events per step. A workflow with a
step that cannot name its compensation is incomplete by
definition — the test `every_step_names_its_compensation` in
`mitred-disclosure::saga` pins this for the disclosure saga, and
the same test shape applies to any future saga.

## Outbox / inbox — reliable event delivery

### Ruling O1: delivery is at-least-once, never at-most-once

Disclosure events (sent, embargo, acknowledgement, payout)
must not be lost: the relay redelivers an unpublished event
until it is acknowledged. The effect is exactly-once because
delivery is guarded twice (see O2).

### Ruling O2: two lines of dedup

1. The inbox dedups on `dedup_key` — a redelivery is recognised
   and skipped before the handler runs.
2. The handler itself must be idempotent — `handle` returns
   `AlreadyApplied` when the effect already exists. This is the
   second line: a crash between `handle` and the inbox recording
   the receipt still redelivers, and the handler absorbs it.

The order inside one delivery is deliberate: check, then handle,
then record. Recording first would lose the event on a crash
between the record and the handle (at-most-once). Handling first
and recording second can double-deliver, which is why the handler
contract requires idempotency. A handler that cannot honour the
contract must not be used with the relay — say so in its docs, do
not pretend.

### Ruling O3: deterministic event identity

An event's id is the SHA-256 of its canonical bytes (kind,
tenant, dedup key, payload hash), so the same logical event
rebuilt after a crash or a retry has the *same* id. The dedup
key is stable per logical event (`saga:<id>:step:<step>`); the
same key with a different payload is a conflict and is refused,
in the outbox and in the inbox alike. A redelivery can never
silently rewrite history.

### Ruling O4: failures are reported, never dropped

An event that exhausts its attempts (default 5 across relay
passes, `[consistency] outbox_max_attempts`) stays unpublished
with its last error, and the relay report lists it. The relay
never deletes a failed event. A deployment that deletes failed
events is deleting evidence.

### Ruling O5: no broker (yet)

The log is local and append-only (`OutboxLog`, JSON-serializable
for persistence by the caller). A broker binding (NATS, Kafka,
Postgres LISTEN/NOTIFY) is a documented follow-up, not this
task — and any broker binding must preserve O1–O4, including
the dedup keys, or it is not a binding of this protocol.

## CAP — one ruling per tier

| Tier | Backend | Preference | Staleness | Ruling |
|---|---|---|---|---|
| L0 | in-memory | CP-ish | None (local) | Consistent within the node; gone on node loss. No durability, no cross-node availability. |
| L1 | LRU | CP-ish | None (local) | Same as L0; eviction is a local policy, not a consistency event. |
| L2 | Moka | CP-ish | None (local) | Same as L1; the backends differ, the trade-off does not. |
| L3 | Redis | AP-leaning | **Unknown** | Async replication, no quorum by default. A reader may see a write another reader cannot. Bound unmeasured. TLS (`rediss://`) pending. |
| L4 | Sled | CP-ish | None (local) | Durable local writes; unavailable on node loss. No replication, so no partition story — the node is the partition. |
| L5 | Oxigraph (in-process) | CP-ish | None (local) | Node-local Store; same ruling as the in-memory tiers. |
| L5 | HelixDB (server) | AP-leaning | **Unknown** | Distributed, async; reads may lag writes. Bound unmeasured. HTTP only in the current tier. **When promoted to authority (Postgres absent): the AP side — available under partition, eventually consistent with L6 (design intent — live reconciliation not built, see correction banner).** By design, transactions would reconcile to Postgres when it returns (L6-wins on conflict, losing L5 writes quarantined — see "L5 → L6 reconciliation" below), and convergence is verified by re-reading every reconciled key from L6. |
| L6 | Postgres | CP (anchor) | None (committed reads) | The consistency anchor. Unavailable when the primary is unreachable — that is the price. **Reconciliation target:** L5 transactions converge here when Postgres becomes available (eventual consistency — see below). **Known gap:** no `tenant_id` column, so no tenant-keyed RLS is expressible yet (coordinator-owned). |

The table is also code: `mitred-events::cap::CAP_RULINGS`,
with a test (`all_tiers_have_a_ruling`) that fails if any tier
has no ruling. "Unknown" is an honest ruling — the staleness
bound has not been measured, and the test
`unknowns_are_marked_unknown_not_bounded` pins it: when a bound
is measured, that test is the place that must change, with the
measurement cited.

### Ruling C5: L5-as-authority promotion is a CAP decision

When Postgres (L6) is absent, L5 is promoted to authority.
That is **availability over consistency**, and the ruling names
what is lost: single-writer authority, linearizable reads, and
tenant-keyed RLS enforcement (L5 stores have no RLS). A run
that promotes L5 must record the promotion as an evidence
artifact in its tree, so the report states which authority mode
it ran under — a report that does not state its authority mode
is incomplete. The deployment states its mode in
`[consistency] cap_authority_mode` (`"postgres"` or
`"l5-promoted"`); any other value refuses the config.

**And the promotion ends by reconciliation, not by fiat**
(Leo, 2026-12-11 01:39 — live testing with HelixDB as L5
authority exists for exactly this reason): when Postgres
becomes available, L5 transactions would reconcile to L6 by design (roadmap, not built) — eventual
consistency, not strong consistency across the two stores. The
semantics are in "L5 → L6 reconciliation" below, and the
mechanism is `mitred-events::reconcile`.

## L5 → L6 reconciliation

### The ruling, in one paragraph

L5-as-authority is the AP side: while Postgres is absent,
HelixDB at L5 is the authority and the system stays available.
When Postgres returns, the L5 transaction log converges to L6.
"Eventually" is bounded by a convergence check: after
reconciliation, every reconciled key is re-read from L6 and
compared to its expected value, and the run reports
reconciled / conflicted / unconverged counts. A run that has
not converged says so — it never silently passes.

### R1 — deterministic order

L5 transactions are ordered by `(lamport clock, origin node
id, event id)` before anything is applied. The same log replays
to the same report regardless of input order or thread count —
the Rayon determinism contract applies here too. For one key,
the latest transaction in that order is the one that
reconciles; earlier writes to the same key in the same log are
superseded (they were already overwritten in L5).

### R2 — L6-wins on conflict

When a key was written in both L5 and L6 with different values
while partitioned, the L6 value stands: L6 is the CP anchor and
the reconciliation target. The L5 write is **not** silently
overwritten — see R3.

### R3 — conflicts are quarantined, never deleted

The losing L5 write is preserved in the convergence report as
a `Conflict` (key, both value hashes, lamport, origin, event
id) and surfaced for operator resolution. A conflict is itself
an evidence artifact: it goes into the run's tree. The
reconciler never deletes or rewrites a conflicting
transaction. A report with an outstanding conflict is **not**
converged — it needs a human decision, and the run must say so.

### R4 — "eventually" is bounded

The convergence check (`verify_convergence`) re-reads every
reconciled key from L6 and compares it to the expected value
hash; it passes only when all match. A transient L6 read
failure is retried up to `DEFAULT_RECONCILE_ATTEMPTS` (3); a
key whose read still fails is reported **unconverged** — not
reconciled, not a conflict, unfinished work. A read failure is
a check failure, never a pass: the check fails closed. The
report carries all three counts, so "eventually" is a
measurable state (the check passed) rather than a hope.

### R5 — per-tenant

Reconciliation runs per tenant: every transaction in one call
must belong to the named tenant, and a transaction with an
empty tenant is refused. Cross-tenant reconciliation is a
fail-closed error, not a merge. (This is the same tenant
scoping as the saga and the evidence trees.)

### What the reconciler does not do

The pure semantics in `mitred-events::reconcile` do no I/O:
they take the L5 log and an L6 read function and return a
report. The live wiring — reading the L5 log out of HelixDB,
writing reconciled values into Postgres, running the
convergence check against the live L6 — is coordinator-owned
(handoff H5). The reconciliation value is carried as its hash,
never the plaintext, so the reconciler never needs the
plaintext value.

### Live tests — the proof mechanism

Reconciliation is a claim about live services, so it is proven
by live tests, not by the pure-function tests above (those prove
the semantics; the live tests prove the wiring). Both tests are
required, both run against live services, and neither may be
skipped:

* **(a) HelixDB as authority, Postgres absent.** A run with
  Postgres unreachable: the system works and stays available
  against HelixDB as L5 authority, writes land in HelixDB, and
  the run records the promotion as an evidence artifact. This
  is the established route: the L5 HelixDB tier already passed
  a live round-trip test against a Podman HelixDB container
  (image `ghcr.io/helixdb/helixdb:v0.0.22`, host networking,
  `THESIX_HELIX_URL=http://localhost:8080`, smoke via
  `POST /v2/cypher`) — the same route the authority test uses.
* **(b) Postgres becomes available afterwards.** The same
  deployment, with Postgres started after the L5-authority run:
  the L5 transaction log reconciles to L6, the convergence
  check passes (every reconciled key re-read from L6 matches),
  and any conflict is quarantined and reported, not silently
  dropped.

**Blocker, recorded honestly:** test (b) cannot run in this
sandbox yet, and test (a) as an *authority-mode* run cannot
either — the L6 Postgres backend does not exist yet and the
authority-mode switch lives in the coordinator's code (theDAF/
theSix). The pure reconciliation semantics are implemented and
tested in-process; the live tests are specified here and in
handoff H5 for the coordinator to run once the L6 backend
exists. No claim is made that reconciliation has been proven
live. When the live tests run, their results (service versions,
URLs, counts, convergence reports) must be recorded in the
readiness report — a live test without its numbers is not
evidence.

## Atomic evidence append (ruling E1)

An evidence append is three records — artifact, hash, tree
root — committed as one unit. Mechanism:
`mitred-events::AppendBatch` validates every staged record
first, then appends all of them; on any failure nothing is
appended. The test `invalid_third_record_commits_nothing`
pins the case that catches a naive append-one-by-one
implementation (a failure in the last record must not leave the
first two behind as a partial tree).

Integration with `mitred-evidence`'s tree is a **named
follow-up** — and now a precise one. The tree has landed
(`EvidenceTree::from_artifacts`, which builds wholesale from the
full artifact list and refuses empty lists, multi-tenant lists,
`"unknown"` tenants, and duplicate ids). The composition is:

1. Build the candidate artifact list (current artifacts + the
   new one) and call `from_artifacts` — this is the validation
   step; if it fails, nothing is committed.
2. Only then commit the `AppendBatch` of (artifact, hash, root)
   records as one unit.

The wiring belongs in the consumer (`mitred-evidence` or
`mitred-report`), not in `mitred-events`: the events crate is
the foundation layer and must not depend on the evidence crate
(the sibling's `mitred-evidence` already treats the outbox as
belonging to `mitred-events`). `[consistency]
require_atomic_evidence_append` (default `true`) declares the
requirement; its enforcement point is this wiring.

## Coordinator handoff — the store-side spec (NOT implemented here)

The items below belong to the theDAF/theSix coordinator, which
owns those branches and is in PR wrap-up. They are specified
here precisely enough to implement from; this worker did not
touch those repos.

### H1: L6 Postgres transaction discipline + tenant_id/RLS

- Add `tenant_id` to the `thesix_authority` table (the known
  gap: without the column, no tenant-keyed RLS policy can be
  expressed — threat-graph handoff `THESIX_L6_RLS_HANDOFF`,
  `daf-cache/src/rls.rs:62`).
- Enable row-level security on the authority tables, keyed on
  `tenant_id`, mirroring `daf-cache/src/rls.rs:44-50`.
- Transaction discipline: every multi-step authority write
  (evidence append, saga state + outbox event) runs in a single
  Postgres transaction. The in-process `OutboxLog::execute_atomic`
  in this workspace is the process-local form; the L6 transaction
  is the durable form. The two must agree on the unit of work
  (same records, same order) or the durability story is a lie.
- Tests required: cross-tenant direct SQL returns zero rows
  (live Postgres via Podman); a failed multi-step write leaves
  no partial rows; a transaction that commits is visible to the
  next read (no stale-authority reads).

### H2: daf-messaging outbox/inbox

`daf-messaging` is an intentionally empty shell. It is the home
for the durable form of the protocol in this doc:

- Outbox table + relay, preserving O1–O4 exactly, including
  the deterministic event ids and dedup keys defined in
  `mitred-events::envelope`. The relay must be a separate
  process/loop from the writers, so a writer crash cannot lose
  an event that was committed with its state change.
- Inbox table with the same dedup contract, and the handler
  idempotency contract in the crate docs (a handler that cannot
  be idempotent must say so and must not be wired to the relay).
- Delivery guarantees to state in the crate docs: at-least-once,
  never at-most-once; duplicate delivery is normal, not an error.
- Broker binding (if any) is a follow-up that must preserve the
  protocol, not replace it.

### H3: per-tier CAP guarantees as code

Each tier's CAP ruling (table above) must become a code-level
guarantee, not just a doc row:

- **Timeouts** on every tier call (no unbounded waits); the
  timeout value is config, and a timeout is a recorded failure,
  not a silent retry.
- **Retry bounds**: bounded retries with backoff; an exhausted
  retry is a reported failure, never an infinite loop.
- **Staleness reporting**: L3 and L5 (HelixDB) must report a
  staleness bound or keep reporting `Unknown` — and the
  `unknowns_are_marked_unknown_not_bounded` test in
  `mitred-events::cap` is the tripwire: when a bound is measured,
  it is recorded with the measurement, not asserted.
- **Promotion recording**: when L5 is promoted to authority,
  the promotion is recorded as an evidence artifact (ruling C5)
  — the coordinator owns the trigger, mitred owns the record.

### H5: L5 → L6 reconciliation — live tests

The pure reconciliation semantics live in
`mitred-events::reconcile` (ordering, L6-wins, quarantine,
convergence check — tested in-process). The live wiring and the
live tests are coordinator-owned:

- **L6 Postgres backend** (the reconciliation target) with the
  transaction discipline from H1 — reconciled writes land in
  the same L6 transactions as any other authority write.
- **The reconciler's live wiring**: read the L5 transaction log
  out of HelixDB, apply reconciled values to L6 in the
  deterministic order, run `verify_convergence` against live L6,
  and write conflicts into the run's evidence tree as artifacts.
- **Live test (a) — HelixDB as authority, Postgres absent.**
  Podman HelixDB (image `ghcr.io/helixdb/helixdb:v0.0.22`, host
  networking, `THESIX_HELIX_URL=http://localhost:8080`, smoke
  via `POST /v2/cypher` — the route the L5 tier already passed
  live). Postgres unreachable. Prove: the run works and stays
  available; writes land in HelixDB; the promotion is recorded
  as an evidence artifact; the report states `l5-promoted`.
- **Live test (b) — Postgres becomes available afterwards.**
  Same deployment, Postgres started after the L5-authority run.
  Prove: the L5 log reconciles to L6; the convergence check
  passes (every reconciled key re-read from L6 matches); any
  conflict is quarantined and reported, with both values
  preserved; no write is silently dropped. Record the counts
  (reconciled / conflicted / unconverged) in the readiness
  report.
- **Pass criteria**: (a) green with the promotion recorded;
  (b) green with `ConvergenceReport::converged()` true, or with
  conflicts explicitly listed and quarantined. A test that
  cannot run is recorded with its exact blocker — never
  skipped silently, never claimed green.

### H4: CIA legs the coordinator owns

- Confidentiality: `daf-crypto` (ML-KEM/ML-DSA) + TLS 1.3 in
  `daf-http`/`daf-messaging`/theSix backends — the encryption
  half of the CIA lens. Until it lands, no confidentiality claim
  may be made for any tier.
- Integrity: the `mitred-evidence` tree integration (sibling
  worker) plus the L6 transaction discipline in H1 — the tree
  proves the evidence did not change; the transaction proves the
  write was whole.

## What is real, what is design, what is follow-up

| Item | State |
|---|---|
| SAGA state machine (disclosure) | Real, tested (happy path, mid-flow failure + compensation, scaffold transport, payout void, hash determinism) |
| Outbox / inbox / relay | Real, tested in-process (atomicity both orders, dedup, flaky-handler retry, crash redelivery, exhausted attempts) |
| Atomic batch (evidence append mechanism) | Real, tested (invalid third record commits nothing) |
| CAP table as data + completeness test | Real, tested |
| `[consistency]` config + validation | Real, tested (repo config loads; unknown authority mode refused) |
| Transport (SMTP / HackerOne / Bugcrowd) | Scaffold (`ScaffoldTransport` refuses honestly) |
| Tree integration for atomic append | Follow-up (tree landed as `EvidenceTree::from_artifacts`; wiring `AppendBatch` + tree build into the consumer is not done) |
| L5 → L6 reconciliation semantics | Real, tested in-process (deterministic order, L6-wins, quarantine, convergence check, bounded retries) |
| L5 → L6 live tests (a) + (b) | **Blocked, specified** — L6 Postgres backend does not exist yet (coordinator-owned); see handoff H5 |
| Rekor anchoring / ML-DSA root signing | Follow-up (Merkle worker owns both; signing is a stub trait until `daf-crypto` lands) |
| L6 transactions, tenant_id/RLS, daf-messaging | Coordinator spec (H1–H5 above) |
| Broker binding for the outbox | Follow-up (must preserve O1–O4) |
| Staleness bounds for L3 / L5-HelixDB | Open measurement (pinned as `Unknown` by test) |

## Follow-ups (named, not lost)

1. **Tree integration**: wire `AppendBatch` + `EvidenceTree::from_artifacts`
   into the consumer (`mitred-evidence` / `mitred-report`):
   validate the candidate tree first, then commit the batch.
   The mechanism is ready; the wiring is not.
2. **Transport**: implement one real transport (email via SMTP
   first — smallest scope) behind the `Transport` trait; the
   saga must not change when it lands.
3. **Staleness measurement**: measure L3 Redis and L5 HelixDB
   read staleness under partition and record the bounds (with
   the measurement) in `CAP_RULINGS`.
4. **Broker binding**: if a broker is ever wanted, bind it to
   the outbox protocol without changing the protocol.
5. **Inbox TTL enforcement**: the in-memory `Inbox` does not
   expire dedup keys; the persisted inbox must honour
   `[consistency] inbox_dedup_ttl_days` (default 30).
6. **Saga retry limit**: `saga_retry_limit` is reserved for the
   durable form (L6 + real transport); in-process compensations
   are infallible by construction. Enforce the bound when the
   durable form lands.
7. **L5 → L6 live tests (a) + (b)**: blocked on the L6 Postgres
   backend (coordinator-owned). Specified in handoff H5; run
   once the backend exists, and record the counts.
8. **Coordinator items H1–H5**: tracked by the coordinator, not
   by this crate.
