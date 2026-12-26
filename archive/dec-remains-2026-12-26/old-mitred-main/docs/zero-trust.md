# Zero trust — the architecture this system already is

## The frame

Everything built for mitred, theDAF and theSix this session —
fail-closed scope, signed agent calls, tenant isolation, PQC
encryption, Merkle evidence, audit logging, allowlisted mutations —
adds up to one architecture, named by Leo in January 2026 —
**zero trust, implemented natively in Rust in the stack itself**,
not bolted on via a sidecar, proxy, or external policy engine.
The frame is not a discovery from tonight: Leo's
`How-To-Build-YOUR-AI-APPs` (January 2026) states it as the
"Superstack Architecture Rulebook — Deterministic · Zero-Trust ·
DB-First · Production-Ready", with the principles "Zero-trust by
default", "Determinism over convenience", "Databases are the
source of truth", "Design for failure, not demos" and "Own your
stack end-to-end". Tonight's work is the implementation of that
frame across mitred, theDAF and theSix — the naming predates it
by eleven months.

This document names it, maps every principle to the piece that
provides it, and — as importantly — lists what is still missing.
**Zero trust is not achieved.** A principle with no proving test is
a GAP, not a pass. This document states what is proven, what is in
flight, and what is missing, so the claim can never outrun the
evidence.

Status key: **REAL** = implemented and tested (named test/gate);
**IN FLIGHT** = being built now (worker named); **PENDING** =
designed, blocked on something named; **GAP** = not designed or not
proven. Statuses are as of 2026-12-11; the stub-fix worker
dispatched 2026-12-11 01:45 ("fix the stubs, missing claims, and
anything else that needs to be implemented and augmented — prove
and certify while verifying and cross checking") is auditing the
whole workspace, and any status here that its audit contradicts
must be corrected to match the audit.

## Principles, as rulings

1. **Never trust, always verify.** No identity, session, tool call
   or artifact is trusted because of where it came from. Every one
   is verified — signature, session, authorisation, hash — at the
   point of use, every time, including on cache hits.
2. **Least privilege.** Every actor, tool and tenant gets the
   minimum access its job needs: tenant-scoped data, allowlisted
   mutations, read-only tools first, minimal PoC evidence.
3. **Assume breach.** The design assumes an attacker is already
   inside some boundary: data is encrypted at rest, evidence is
   tamper-evident, denials are logged, and a compromised tier must
   not yield another tenant's data.
4. **Micro-segmentation.** Tenants, tiers, stages and tools are
   separate segments with enforced boundaries — a breach of one
   segment does not cross into another by default.
5. **Continuous verification.** Verification is not a one-time
   login: sessions, keys and tool calls are re-verified, replayed
   calls are rejected, and expired or rotated keys stop working.
6. **Fail closed everywhere.** Any check that cannot be performed
   refuses. No scope, no auth, no signature, tampered ciphertext,
   missing blob, unmapped surface — all refuse, never degrade to a
   weaker mode, and never silently pass.

## Mapping — principle × piece × status × proof

| Principle | Piece | Status | Proving test / gate |
|---|---|---|---|
| Never trust, always verify | Fail-closed scope gate (`mitred-scope`: allowlist, expiry, test-only, program out-of-scope) | REAL | `mitred-scope` tests; `mitred scope` CLI exit 0/1 (workspace 6ee11fd, 72 tests) |
| Never trust, always verify | ML-DSA-signed agent tool calls, replay rejection (`daf-agents`, designed) | PENDING | No test — blocked on `daf-crypto` (coordinator) |
| Never trust, always verify | Re-authorisation on cache hit | IN FLIGHT | Reference in daf-ts; Rust side with coordinator |
| Never trust, always verify | Session verification (BetterAuth, both backends) | PENDING | No test — both backends unbuildable (`even-better-auth` missing `http` dep; `better-auth` needs system ICU) |
| Never trust, always verify | Evidence hash + Merkle inclusion proof + root (`mitred-evidence`) | REAL | `mitred-evidence` tests; `mitred verify` |
| Never trust, always verify | Blob read re-hashes bytes against the key (`mitred-blob`) | REAL | `tampered_blob_is_detected_not_served`; `stored_blob_passes_verification` |
| Least privilege | Tenant-scoped everything: per-tenant Merkle trees, per-tenant blob prefixes, tenant-scoped GraphQL resolvers | REAL / IN FLIGHT | Trees + blobs REAL (cross-tenant tests in both crates); resolvers IN FLIGHT (dashboard worker) |
| Least privilege | Mutation tools allowlisted; read-only tools first (`daf-agents` design) | PENDING | No test — `daf-agents` does not exist yet |
| Least privilege | PoC proof-not-harm: minimal evidence, non-destructive, cleanup recorded (`mitred-proof`) | IN FLIGHT | Screenshot worker; proof checklist tests (stub-fix audit pending) |
| Assume breach | PQC encryption at rest (ML-KEM, persisted tiers L3–L6) | PENDING | No test — `daf-crypto` does not exist; blob encryption also PENDING (see docs/blob-storage.md) |
| Assume breach | Merkle tamper evidence (per-tenant trees, signed root, Rekor anchor) | REAL (tree/proofs) / PENDING (signing, anchor) | Tree + proof tests REAL; ML-DSA signing stubbed (refused, never faked); Rekor live submission not made (needs Leo's go-ahead) |
| Assume breach | Denied-access audit logging (closes finding F-12) | IN FLIGHT | Dashboard worker (dashboard surface only); no central audit log — see gaps |
| Assume breach | Postgres RLS, tenant-keyed (L6 authority) | GAP | Proof model only — L6 table has no `tenant_id`, no tenant-keyed RLS is expressible (handoff `THESIX_L6_RLS_HANDOFF`) |
| Micro-segmentation | Per-tenant blob storage (`mitred-blob`) | REAL | `cross_tenant_read_is_refused`; `put_artifact_refuses_another_tenants_artifact` |
| Micro-segmentation | Per-tenant evidence trees; cross-tenant proof fails (`mitred-evidence`) | REAL | Cross-tenant verification failure test |
| Micro-segmentation | Tier boundaries L0–L6 + L5-as-authority promotion (CAP decision) | IN FLIGHT | HelixDB L5 live round-trip passed (dirty branch); consistency worker's CAP table + reconciliation tests |
| Continuous verification | Replay rejection, key rotation/expiry handling (designed) | PENDING | No test — needs `daf-crypto` + auth backends |
| Continuous verification | TLS 1.3 + QUIC, hybrid X25519MLKEM768, 0-RTT ruling | IN FLIGHT | Dashboard worker (QUIC transport); TLS 1.3 listener PENDING (coordinator) |
| Continuous verification | Verification cadence / device identity | GAP | Not designed — see gaps |
| Fail closed everywhere | Scope, auth, signature, ciphertext, blob, gate failures all refuse | REAL (scope/blob/gates) / PENDING (auth/signature/TLS) | Scope + blob + gates G1–G6 tests; auth/signature/TLS await their implementations |
| Fail closed everywhere | Security headers (CSP, HSTS-over-TLS, nosniff, frame DENY, etc.) | REAL (headers) / PENDING (HSTS) | Headers PASS live (security-gates run 2026-12-11); HSTS untestable until the TLS listener lands |
| Fail closed everywhere | IDOR/BOLA: cross-tenant access refused at the data layer | REAL (test server) | IDOR/BOLA 17/17 PASS live (security-gates run 2026-12-11, post-fix) |
| Fail closed everywhere | Scanner gates: SQLMap / ZAP / Nuclei thresholds | REAL (SQLMap, Nuclei) / BLOCKED (ZAP) | SQLMap 3/3 PASS, Nuclei 0 findings (2026-12-11); ZAP blocked in this sandbox — Java TCP intercepted (needs the `other_tcp` toggle or an off-sandbox run) |

## How the pieces fit under the frame

- **Dashboard** (Dioxus 0.7.9): the visibility plane. It shows
  findings, gates, heatmaps, evidence and per-tenant compliance —
  but only through tenant-scoped GraphQL resolvers, over QUIC/TLS
  1.3, with auth on every route except `/health`/`/ready`, and
  denied access audit-logged. A dashboard that leaked across
  tenants would break the frame; the resolvers are where that is
  enforced.
- **GraphQL + QUIC**: the access plane. GraphQL is the query
  surface (introspection off in production, depth/complexity
  limits); QUIC mandates TLS 1.3 and carries the hybrid PQC group.
  The health endpoint is plain REST and reveals nothing.
- **Blob storage** (`mitred-blob`): the data plane for evidence
  bytes. Content-addressed, tenant-isolated, hash-verified on read,
  written before the tree references it. It is the assume-breach
  leg for artifacts: a tampered blob is detected, not served.
- **Merkle evidence** (`mitred-evidence`): the integrity plane.
  One tree per (tenant, run); the root is the tamper-evidence
  commitment; the anchor is the trust root. It proves nothing
  changed since the root was computed — it does not prove the
  evidence was true when captured.
- **Consistency** (SAGA, outbox/inbox, CAP): the reliability plane
  under the frame. SAGA compensations keep multi-step workflows
  (report → disclose → payout) from leaving half-done state;
  outbox/inbox makes disclosure events at-least-once with
  idempotent handlers; the CAP table states per-tier trade-offs,
  with L5-as-authority as AP-labelled authority replacing L6 (live reconciliation to L6 is roadmap, not built — correction 2026-12-25).
- **CI gates** (`mitred-gates` G1–G6, PoC threat-graph gates):
  the enforcement plane. Unmapped surface, new hubs/cycles,
  uncovered clusters and scanner High/Critical findings fail the
  build. Zero trust is enforced in CI, not just documented.

## Gap list — what is still missing for the claim to be complete

Owner in brackets. Nothing here is a pass until its proving test
exists.

1. **`daf-crypto` does not exist** [coordinator]. Blocks:
   ML-DSA agent signatures, PQC encryption at rest (all tiers +
   blobs), key rotation/expiry handling, replay rejection tests.
   This is the single largest gap: two principles (assume breach,
   continuous verification) are mostly pending on it.
2. **Real L6 `tenant_id` + RLS** [coordinator]. The L6 authority
   table has no `tenant_id` column; no tenant-keyed RLS policy can
   be expressed. Until it lands, tenant isolation at the authority
   tier is a proof model, and the micro-segmentation claim for L6
   is a GAP. (Handoff `THESIX_L6_RLS_HANDOFF`.)
3. **TLS 1.3 listener** [coordinator]. Blocks HSTS, auth over
   anything but plaintext, and the QUIC/TLS transport story. Until
   it lands, the transport leg is pending.
4. **BetterAuth backends** [coordinator]. Both unbuildable
   (`even-better-auth` missing `http` dep; `better-auth` needs
   system ICU). Blocks session verification, session-replay tests,
   cookie-flag gates, and the authentication leg of "always verify".
5. **`daf-agents` does not exist** [coordinator]. Blocks signed
   tool calls, the allowlist, and the `daf_screenshot` tool. The
   agent surface is currently designed, not built.
6. **No central audit log** [mitred — follow-up]. Denied access is
   logged per-surface (dashboard) but there is no central,
   tamper-evident audit log as the control plane's record. Design:
   audit events as evidence artifacts (hashed into the per-tenant
   tree) via the outbox — needs the consistency worker's outbox
   and a decision on retention.
7. **Continuous verification cadence / device identity** [design
   gap]. No ruling exists on how often a session or key is
   re-verified, or on device identity (a device is not a second
   factor today). Needs a design decision before implementation.
8. **Policy decision point vs policy enforcement point split**
   [design gap]. Authorisation is currently enforced where it is
   decided (handlers, stores). A zero-trust architecture names the
   PDP (what the policy says) separately from the PEP (where it is
   enforced) so the policy can be audited independently. The split
   is a design task for the coordinator's `daf-http`/`daf-agents`
   work (see handoff spec below).
9. **ZAP live verification** [environment]. Blocked in this
   sandbox (Java TCP intercepted). Needs the `other_tcp` toggle or
   an off-sandbox run before the active-scan gate can pass.
10. **Live Postgres verification** [coordinator]. No live Postgres
    run has happened; RLS was verified from code and DDL only.
    SQLMap against the Postgres-backed instance is still owed.
11. **Fuzz coverage** [coordinator]. Fuzz targets exist but have
    never run here (no nightly toolchain, no cargo-fuzz). No fuzz
    claim may be made until they run.
12. **S3 live verification for blobs** [this worker — open]. The
    S3 backend is implemented and feature-compiled, but live
    verification against MinIO is still to be attempted (see
    docs/blob-storage.md). Until then it is code-verified only.
13. **Stub-fix audit** [stub-fix worker, running]. The 2026-12-11
    01:45 direction — audit-first, then implement in priority
    order, correct claims that cannot be made true, certify with
    evidence. Any zero-trust mapping row whose piece turns out to
    be a stub must be downgraded to GAP here.

## Precedent: theMQL and the earlier lineage (published proof the disciplines work)

The disciplines in this document are not new to Leo's work — and
the zero-trust frame itself was stated eleven months ago (see the
intro). Two precedents matter:

- **theMQL 0.2.0** (published on crates.io 2026-10-07):
  `Metis-Avionics/theMQL` (The Message Query Language, native Rust
  message-query runtime) is already public on GitHub and published:
  20 crates, 305 unit tests passing, with the same cache hierarchy
  (L1 lru / L2 moka / L3 redis / L4 storage), spec-as-TOML source
  of truth, cargo-deny/machete/CI gates, and better-auth
  per-request authorisation with distinct error codes (`NotFound`
  vs `AuthorizationError` vs `Conflict`, separate from `CacheMiss`
  — the same fail-closed distinction as the 403-vs-404 existence
  rule). The avionics→cyber bridge is real: same hierarchy, same
  transports, same EKF math as `prv-filter`, same gate discipline.
- **Hades (January 2026)** — "A Deterministic GraphQL Backend
  Engine": replace Hasura + Redis in Rust, Hot Cache / Warm Cache /
  Canonical State via SQLx, GraphQL codegen, promotion rules,
  audit — and a Dioxus badge in the README. The hot/warm/canonical
  model is the cache hierarchy in embryo, and it is the direct
  ancestor of theSix's tier ladder, the L5-promotion rules, and
  tonight's Dioxus dashboard.

theMQL is the public proof that this way of building works — in
contrast to tonight's theSix/theDAF/mitred work, which is still
local-only pending the push. The zero-trust claim for *this*
system stands or falls on the mapping table above, not on the
earlier repos' record.

## Coordinator handoff spec — the framework-level home

These items live in theDAF/theSix, not in mitred. Implement them
there; this section is the spec, not the work.

### `daf-blob`: a leaf crate in theDAF

- Same trait and backends as `mitred-blob` (object_store 0.14.2;
  local filesystem default, S3-compatible behind an `s3` feature,
  in-memory for tests). `mitred-blob` becomes its first consumer
  (re-export or thin wrapper — do not maintain two key schemes).
- Key scheme `<tenant>/<kind>/<sha256>` is the contract; the kind
  strings match `mitred_evidence::EvidenceKind::as_str`.
- Tenant-prefix enforcement at the API layer, hash verification on
  read, blob-before-tree ordering — all as specified in
  docs/blob-storage.md.
- Credentials from environment variables only, never config/logs.
- Encryption hook: the `BlobEncryptor` trait shape, wired to
  `daf-crypto` when it lands; until then the status is
  `UnencryptedPending` and must be reported, never hidden.
- Tests required: the same five as `mitred-blob` (round-trip,
  cross-tenant refusal, tamper detection, missing-blob
  verification failure, hash-mismatch refusal) plus the MinIO live
  test.

### Zero-trust items in `daf-http` / `daf-agents`

- **PDP vs PEP split:** define the policy decision point
  (evaluates `Subject` + resource + operation + environment
  against the policy) as a separate component from the policy
  enforcement points (HTTP handlers, cache tiers, blob store,
  agent tools). The PEP must fail closed when the PDP is
  unreachable — never fail open, never cache an allow decision
  past its stated TTL.
- **Session verification as the authentication leg:** a verified
  BetterAuth session maps to `daf-core::Subject`; unverified,
  expired or revoked sessions fail closed to 403; auth routes are
  served only over the TLS 1.3 listener. Session-replay and
  fixation tests for both backends.
- **Continuous verification:** state the re-verification cadence
  for sessions and keys, and the key-rotation/expiry handling, as
  contract clauses with proving tests — not as documentation.
- **Audit events:** every denial (authn, authz, scope, signature,
  tenant) emits a structured audit event; the event sink is
  pluggable, and mitred consumes it as evidence artifacts via the
  outbox (gap 6 above).

## What this document is not

- Not a certification. It is an architecture statement with a gap
  list. Production readiness is a separate verdict (publish-gate),
  and it is currently NOT_READY.
- Not proof of security. Scanner passes, gate passes and live
  test results are evidence at a stated tool, version, date,
  target and config — not proof of absence.
- Not a replacement for the threat model, the hardening inventory,
  or the publish-gate checklist. It frames them; it does not
  subsume them.
