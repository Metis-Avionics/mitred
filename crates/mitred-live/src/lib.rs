//! mitred-live — the live knowledge graph (workstream 7, Leo directive
//! 2026-12-18).
//!
//! The ontology updates in realtime through SPARQL quads/triples,
//! event-driven via a webhook watcher: a live graph of the codebase, its
//! database, and potential vulnerabilities/exploits, fitting theSix's L5
//! Oxigraph tier. This crate is that core, transport-agnostic and
//! hermetically testable:
//!
//! - [`LiveGraph`] wraps an Oxigraph [`Store`](oxigraph::store::Store)
//!   (in-memory, or on-disk via the event log — see the `RocksDB` closure
//!   below). Quads land in named graphs per source
//!   (`urn:mitred:graph:{codebase,database,attack,d3fend,capec,cwe,
//!   atlas,intel,findings,verification,threat}`) so provenance is
//!   structural: the same subject asserted by two sources lives in two
//!   graphs and neither overwrites the other.
//! - Every mutation is a [`GraphEvent`] in an append-only, SHA-256
//!   hash-chained JSONL log. [`LiveGraph::replay`] rebuilds the graph
//!   deterministically from the log; a tampered log is detected and
//!   rejected fail-closed before anything is applied.
//! - [`LiveGraph::handle_webhook`] is the webhook watcher core: HMAC-SHA256
//!   signature verification (GitHub `X-Hub-Signature-256` shape), then
//!   deterministic translation of push / pull-request / intel-feed /
//!   verification-outcome events into quads. Unknown event kinds are
//!   recorded as ignored-with-reason, never silently dropped.
//! - Unknown stays unknown: [`LiveGraph::assert_unverified_candidate`]
//!   records a candidate whose intel lookup found nothing as an explicit
//!   `unverified` node. Absence of a known-vuln match is evidence, not
//!   absence of risk.
//!
//! Fail-closed throughout: malformed quads, unknown graph IRIs, blank
//! nodes (non-deterministic identity), malformed or non-deterministic
//! SPARQL (`NOW()`/`RAND()`/`UUID()`/`BNODE()` would break replay), bad
//! webhook signatures and malformed payloads are all rejected with typed
//! errors and nothing applied. Batches are atomic: every quad is
//! validated first, then applied inside one Oxigraph transaction.
//!
//! Closures (recorded, not papered over — see `docs/live-graph.md`):
//! - No live HTTP server. Transport is the caller's (CI / webhook relay);
//!   the core is proven hermetically. "Realtime" here means
//!   event-driven updates applied as events arrive, not a proven
//!   network listener.
//! - No `RocksDB`. `oxigraph` is pinned `=0.5.11` with
//!   `default-features = false` (theSix's ruling: the default feature
//!   compiles `RocksDB`'s C++). Oxigraph's on-disk `Store::open` therefore
//!   does not exist in this build; [`LiveGraph::open_disk`] persists via
//!   the hash-chained event log in a directory and replays it on open.
//! - SPARQL UPDATE is privileged: it can write outside the named-graph
//!   provenance discipline. It is recorded verbatim in the event log so
//!   replay reproduces it, but callers must treat update access as
//!   operator-level, unlike quad batches which are graph-checked.

#![forbid(unsafe_code)]

mod event_log;
mod graph;
mod webhook;

pub use event_log::{EventLog, EventPayload, GENESIS_HASH, GraphEvent};
pub use graph::{
    LiveGraph, QuadBatch, QuadInput, QueryOutput, SourceGraph, TermInput,
    unverified_candidate_quads,
};
pub use webhook::{WebhookAction, translate_webhook, verify_signature};

use std::fmt;

/// Typed failures. Every variant is a refusal: nothing was applied.
#[derive(Debug)]
pub enum LiveError {
    /// A quad (or batch) failed validation; the batch was not applied.
    InvalidQuad(String),
    /// SPARQL failed to parse or evaluate; nothing was applied.
    Sparql(String),
    /// SPARQL UPDATE uses a non-deterministic function; replay would
    /// diverge, so it is refused.
    NonDeterministicUpdate(String),
    /// The event log failed chain verification (tamper, gap, reorder).
    LogIntegrity(String),
    /// Webhook signature missing or wrong; the delivery is refused and
    /// nothing is recorded (unauthenticated input must not pollute the
    /// log).
    BadSignature(String),
    /// Webhook payload malformed or missing required fields.
    InvalidPayload(String),
    /// Caller supplied an empty source / timestamp / identifier.
    InvalidInput(String),
    /// Storage or filesystem failure.
    Storage(String),
}

impl fmt::Display for LiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidQuad(m) => write!(f, "invalid quad: {m}"),
            Self::Sparql(m) => write!(f, "sparql: {m}"),
            Self::NonDeterministicUpdate(m) => {
                write!(f, "non-deterministic sparql update refused: {m}")
            }
            Self::LogIntegrity(m) => write!(f, "event log integrity: {m}"),
            Self::BadSignature(m) => write!(f, "webhook signature: {m}"),
            Self::InvalidPayload(m) => write!(f, "webhook payload: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Storage(m) => write!(f, "storage: {m}"),
        }
    }
}

impl std::error::Error for LiveError {}

/// Crate result type.
pub type Result<T> = std::result::Result<T, LiveError>;

pub(crate) fn require_non_empty<'a>(value: &'a str, what: &str) -> Result<&'a str> {
    if value.trim().is_empty() {
        Err(LiveError::InvalidInput(format!("{what} must not be empty")))
    } else {
        Ok(value)
    }
}

/// Lowercase hex encoding (hashes, signatures).
pub(crate) fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
