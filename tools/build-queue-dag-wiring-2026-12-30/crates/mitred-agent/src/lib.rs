//! PROVENANCE (2026-12-30): lifted by copy (source not moved) from
//! `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/mitred-agent`
//! into canonical mitred `~/workspace/metis/mitred/crates/mitred-agent`.
//! Deviations from the source copy, if any, are recorded in
//! `~/workspace/metis/finish/build-queue-dag-wiring-2026-12-30/LIFT-LOG.md`.
//!
//! mitred-agent — agents driving mitred tools, fail-closed.
//!
//! An agent (Rig or otherwise) reaches mitred's enumerate / scan /
//! analyse / verify / report tools only through [`AgentGateway`], which
//! arbitrates every call:
//!
//! * **Signed tool calls** — ML-DSA-65 via daf-crypto 0.3.5 (adopted,
//!   published; see docs/agentic-mitred.md for the upstream verification
//!   and the adopt-vs-build decision). Unsigned or badly signed calls
//!   are refused.
//! * **Allowlist per agent identity** — a tool not on the agent's list
//!   is refused even when correctly signed.
//! * **Replay protection** — nonce + expiry window (TTL capped); a
//!   replayed or expired call is refused.
//! * **Human approval gates** — consequential calls (active scan,
//!   verify probe, report send) need an approver-signed, single-use
//!   approval token bound to agent + tool + exact arguments.
//! * **Hash-chained audit log** — executed and refused decisions alike.
//! * **Prompt-injection defence** — tool results are typed data
//!   ([`UntrustedText`]); there is no path from result text into policy,
//!   allowlists or approvals (MITRE ATLAS AML.T0051 / AML.T0051.001).
//! * **ATLAS surface mapping** — [`atlas_surface`] maps each exposure to
//!   verified ATLAS technique/mitigation ids and emits quads into
//!   `urn:mitred:graph:atlas`.
//!
//! The only executor in-crate is [`FixtureExecutor`], labelled FIXTURE;
//! wiring real mitred executors is a recorded closure. The daf-agents /
//! Rig adapter is behind the default-off `daf-agents` feature and can
//! only submit through this gateway.
//!
//! No capability is claimed without a named test refusing its abuse
//! case: see `tests/agent_gateway.rs` (unsigned, replayed, expired,
//! non-allowlisted, approval-bypass, injection-escalation and
//! audit-tamper refusals, plus the happy paths they guard).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod atlas;
pub mod audit;
#[cfg(feature = "daf-agents")]
pub mod daf_adapter;
pub mod gateway;
pub mod run_cycle;
pub mod tools;

pub use atlas::{
    ATLAS_GRAPH_NAME, AtlasMapping, Quad, atlas_surface, emit_finding_quads, emit_surface_quads,
    known_technique_ids, to_nquads,
};
pub use audit::{AuditEntry, AuditLog, AuditOutcome, verify_entries};
pub use gateway::{
    AgentGateway, ApprovalToken, MAX_CALL_TTL_SECS, MAX_CLOCK_SKEW_SECS, Refusal, SignedToolCall,
    args_digest, generate_identity, mint_approval,
};
pub use run_cycle::{
    DagCycleExecutor, MlDsaApprovalGate, MlDsaReceiptSigner, fixture_executor, receipt_chain_json,
};
pub use tools::{
    AGENT_ALLOWLIST, AnalyseArgs, EnumerateArgs, Finding, FixtureExecutor, ReportArgs, ReportMode,
    RunCycleArgs, ScanArgs, ScanMode, SubmitArgs, SubmitMode, ToolArgs, ToolDefinition,
    ToolExecutor, ToolKind, ToolResult, UntrustedText, VerifyArgs, definitions,
};

/// Lowercase hex encoding (no `hex` dependency for two call sites).
#[must_use]
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
