# Agentic mitred — signed tool calls, approval gates, ATLAS surface

Status: `crates/mitred-agent` (standalone non-member crate, own
`[workspace]`, same pattern as `mitred-verify`), 2026-12-18. Fixture
executor only; no real target is touched by this crate yet. Every
capability below names the test that refuses its abuse case
(`crates/mitred-agent/tests/agent_gateway.rs`); anything without such a
test is listed under Closures, not claimed.

## Upstream verification (theDAF @ `3e24dea`, read-only, 2026-12-18)

Checked in source at `~/workspace/metis/finish/theDAF` HEAD `3e24dea`
and against crates.io (`cargo search` / `cargo info`, plus the
downloaded registry sources):

| Crate | Source version | crates.io | Notes |
|---|---|---|---|
| daf-agents | 0.1.0 | **0.1.0 published** | Rig bridge; see below |
| daf-crypto | 0.3.5 | **0.3.5 published** (also in local cargo cache) | ML-DSA identity + keyring |
| daf-six | 0.3.4 (workspace version) | 0.3.4 | Brief said 0.3.2 — source and index both say **0.3.4** |
| daf-http | 0.3.4 | 0.3.4 | rustls `=0.23.49`, no `tls12` feature in the library build (TLS 1.3-only), `prefer-post-quantum` |
| daf-messaging | 0.3.4 | 0.3.4 | optional `loom` feature, off by default |
| daf-resilience | 0.1.0 | 0.1.0 | optional `token-bucket` / `loom`, off by default |

**daf-agents API** (`crates/daf-agents/src/{lib,tool,rig,access,builder}.rs`):
`Tool` trait — `name()`, `description()`, async
`call(&Value, &ToolAccess, &Subject) -> Result<Value, ToolError>`;
`ToolAccess` exposes only the four DataAccess operations (the
data-access invariant: tools reach data only through DataAccess);
`RigTool<T>` adapts a tool into rig-core's `Tool` (pinned
`=0.48.0-rc.2`, default features off), ignoring rig's `ToolContext`;
`AgentBuilder` wires tools + access, fail-closed with no access wired.
**There is no signing, allowlist, replay or approval surface in
daf-agents** (grep-verified), and no feature gates in either daf-agents
or daf-crypto. Published 0.1.0 source matches the local tree in API
shape (local tree has extra doc/assert lines; published `lib.rs` also
carries `#![forbid(unsafe_code)]`).

**daf-crypto identity/ML-DSA** (`crates/daf-crypto/src/{lib,identity,keyring}.rs`):
`MlDsa65KeyPair` + `InternalCa` (ML-DSA-65 certs via rcgen/aws-lc,
PKCS8/SPKI/PEM codecs, chain verification), and `DafKeyring` over the
re-exported thesix `Keyring` with `sign` / `verify` /
`verifying_key_bytes`. The re-exported `Keyring` additionally offers
`generate_with(.., MlDsaSuite, ..)`, `trust_verifying_key` and
`verify_trusted(key_id, msg, sig)` — the multi-identity verify path
this crate uses. Two upstream shapes to know: `DafKeyring::generate`
defaults to **ML-DSA-87** (identity certs are ML-DSA-65), and there is
**no verifier-only keyring** — a verifying gateway still generates and
holds a signing seed it never uses.

## Adopt-vs-build decision

- **daf-crypto `=0.3.5`: adopted.** It is real, published, cached, and
  its `Keyring` gives exactly the sign/trust/verify primitives needed.
  Tool calls and approval tokens are ML-DSA-65 signed through it. No
  home-grown scheme, no HMAC test double.
- **daf-agents `=0.1.0`: adopted as an optional adapter, not as the
  authority.** It is real and published, but its `Tool` trait is
  DataAccess-only with JSON in/out and no security gates; mitred tools
  are not DataAccess operations. So the signed gateway in this crate
  is the authority, and daf-agents/Rig support is the default-off
  `daf-agents` feature: host-side adapters
  (`src/daf_adapter.rs`) parse typed args, sign with the host-held
  agent identity, and submit through the same gateway. The LLM never
  holds the signing key; `ToolAccess`/`Subject` are deliberately
  unused so the DataAccess seam cannot widen the surface.

## Design

Tools (typed args/results, plain data, `src/tools.rs`):
`mitred.enumerate`, `mitred.scan` (passive/active), `mitred.analyse`,
`mitred.verify`, `mitred.report` (draft/send), each with a definition
(name, contract, JSON parameter schema, approval gate). Argument
structs are `deny_unknown_fields`; a tool/args mismatch is refused,
never coerced. The only executor is `FixtureExecutor`, labelled
FIXTURE in every emitted string.

Gateway (`src/gateway.rs`) gate order, fail-closed, every decision
audited: unknown agent → unsigned → ML-DSA signature → expiry/TTL
(≤300s, 60s skew) → args shape → **per-agent allowlist** → **replay**
(nonce) → **human approval** → execute. Nonce and approval token are
burned when execution is attempted, so executor failure cannot be
retried by replay.

Approval tokens are approver-signed (ML-DSA-65) grants bound to
agent + tool + exact args digest + expiry, single-use at the gateway.
Consequential = active scan, verify probe, report send (recipient is
inside the approved digest). Passive scan, report draft,
enumerate and analyse are not gated. The agent cannot mint a token
(no approver key) or retarget one (grant is inside the signed bytes;
the call signature covers the token digest).

Audit (`src/audit.rs`): SHA-256 hash-chained entries for executed and
refused decisions; `verify()` / `verify_entries()` detect edits and
reordering. Truncation needs an externally anchored `head_hash()` —
closure below.

Prompt-injection defence: finding/tool text is `UntrustedText`, a
newtype with no conversion into policy, allowlists, approvals or tool
arguments. Results are typed data; there is no instruction channel
back into the gateway.

## MITRE ATLAS mapping

Ids verified 2026-12-18 against `data/samples/atlas-sample.json`
(authored sample checked against ATLAS 2026.11, from the mitred-ingest
workstream) — no id invented here. Quad emission into
`urn:mitred:graph:atlas`, technique IRIs `urn:mitred:atlas:AML.T####`
(same scheme as `crates/mitred-ingest/src/quads.rs`);
`emit_finding_quads` refuses technique ids outside the verified set.

| Surface | Technique | Tactic | Mitigations | Control here |
|---|---|---|---|---|
| tool-result text | AML.T0051 LLM Prompt Injection | AML.TA0005 Execution | AML.M0030 | `UntrustedText` boundary |
| target-controlled content | AML.T0051.001 Indirect | AML.TA0005 | AML.M0030 | typed args, `deny_unknown_fields` |
| tool invocation / misuse | AML.T0053 AI Agent Tool Invocation | AML.TA0005, AML.TA0012 Privilege Escalation | AML.M0029, AML.M0030 | signed calls + allowlist + replay/expiry |
| privilege escalation via agent | AML.T0053 | AML.TA0012 | AML.M0029 Human In-the-Loop | approval token for consequential calls |
| report-send exfiltration | AML.T0086 Exfiltration via AI Agent Tool Invocation | AML.TA0010 Exfiltration | AML.M0029, AML.M0030 | send gated; recipient in approved digest |

## Named abuse tests (scope: this crate, fixture executor)

`cargo test --manifest-path crates/mitred-agent/Cargo.toml`
(and `--features daf-agents` for the adapter build):

- `unsigned_call_refused`, `bad_signature_refused`,
  `unknown_agent_refused`
- `replayed_call_refused`, `expired_call_refused` (incl. over-long TTL)
- `non_allowlisted_tool_refused`
- `approval_gate_bypass_refused_for_consequential_calls` (active scan,
  verify, report send; draft ungated)
- `approval_token_bound_single_use_and_unforgeable` (spent,
  retargeted, agent-minted)
- `injection_in_finding_text_cannot_escalate` (poisoned finding text
  changes neither allowlist nor approval; injected fields don't parse)
- `audit_tamper_detected` (edit + reorder)
- happy paths: `signed_allowlisted_passive_call_executes_and_audits`,
  `atlas_surface_ids_verified_and_quads_land_in_atlas_graph`,
  `tool_definitions_cover_pipeline_with_gates_named`
- with `--features daf-agents`:
  `rig_adapter_submits_through_signed_gateway_and_approval_still_gates`
  (adapter passive scan executes; active scan without approval is
  refused through the Rig/daf-agents `Tool` trait)

## Closures (not claimed)

- **Real executors unwired.** Enumerate/scan/analyse/verify/report run
  against `FixtureExecutor` only. Wiring mitred-enumerate / scanners /
  verify / report behind `ToolExecutor` (with scope enforcement at
  that layer) is the next step; until then no real target is touched.
- **Workspace membership.** Standalone crate with its own
  `[workspace]`; joining the mitred workspace (root `Cargo.toml` /
  `Cargo.lock`) is a deliberate later step, not done here.
- **Identity provisioning.** Agent/approver keys are generated in
  process (`generate_identity`); enrolment, rotation, revocation and
  binding agent identity to a daf-crypto `InternalCa` certificate are
  not built. The gateway's verifier keyring holds an unused signing
  seed (no verifier-only upstream handle).
- **Audit anchoring.** Hash chain detects edit/reorder; truncation
  detection needs `head_hash()` anchored externally (transparency log
  / signed report) — not wired.
- **Rig runtime.** The adapter compiles against daf-agents/rig-core
  and submits through the gateway, but no LLM provider is wired and
  no live Rig agent loop is claimed. Adapter nonce counter is
  per-process; a restarted host must not reuse nonces for the same
  agent id (gateway replay state is also in-memory only).
- **Persistence.** Policies, replay state, spent approvals and audit
  log are in-memory; durable storage (theSix tiers) is future work.
