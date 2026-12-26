# Multi-instance coherence — design slice (2026-12-25)

Status: DESIGN + existing building blocks; NOT built/proven as a
multi-instance deployment. Nothing here may be sold as HA.

## Problem
CAP matrix: multi-instance control plane is de facto AP —
invalidation TTL-bounded, largest silent exposure. Two mitred
instances must never both claim CP authority over the same
tenant/lane, and a partitioned instance must shrink its claim,
not weaken it.

## Ruling applied
- CP where a claim is made, AP only where a labelled copy is served.
- L6 Postgres = CP anchor (generation CAS, stale refused).
- HelixDB L5 authority when Postgres unavailable = AP-labelled
  authority, silent-winner conflicts until CAS/reconciliation —
  never CP-equivalent.
- Standalone single instance remains the primary product; coherence
  is an optional lane, absence closes only that lane.

## Design (buildable slices, in order)
1. **Lease-fenced authority**: durable queue lease/heartbeat
   (`mitred-jobs::durable`, proven crash recovery) is the fencing
   primitive. Every authority act carries (tenant, lane, lease
   owner, generation); stale-owner commit already refused
   fail-closed. Extend the same fence to policy/trust mutation and
   evidence-root signing (signer presents lease generation;
   signed root binds it — follow-up field, not yet built).
2. **Single-writer per (tenant,lane)**: claim via
   `FOR UPDATE SKIP LOCKED`; second instance queues or sheds typed,
   never dual-executes. Dedupe identity `(tenant,lane,idempotency_key)`
   already prevents cross-instance double-effect after commit.
3. **Read copies labelled**: hypergraph/ontology copies carry
   `FreshnessStamp` (digest+built_at); stale => labelled degraded,
   interval widens; invalid digest/clock => refused as current.
4. **Recon lane**: verify/quantify/native already route through the
   durable generic queue by lane name. Recon handler does NOT yet:
   it needs a live Rust `L6Store` Postgres CAS implementation
   (SQL contract exists in `mitred-events/sql/`); a snapshot-payload
   shortcut would weaken the CP claim and is refused by design.
   Build order: PgL6Store (cas_put/quarantine/read, tenant-scoped)
   -> recon lane payload {tenant, l5_log} -> handler reconciles
   against live L6 -> report committed as evidence in the same
   transaction as job done.
5. **Partition behaviour**: instance losing Postgres stops making
   CP claims (policy scoring, submission, signed attestation),
   serves labelled AP reads within freshness bound, queues intent
   locally only as uncommitted drafts. No split-brain promotion:
   HelixDB promotion is explicit, AP-labelled, reconciled on heal
   with quarantine, never silent overwrite.

## Proof owed before any HA claim
Two-instance Postgres test: concurrent claim single-winner, lease
expiry takeover, stale-owner refusal across instances, partition
heal quarantine count, freshness-labelled reads during partition.
None run yet — design only.
