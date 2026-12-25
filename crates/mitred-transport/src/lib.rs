//! mitred-transport — the transport core (Leo direction 2026-12-18:
//! get off webhooks; QUIC + GraphQL, maybe GraphQL-WS; SSE or similar).
//!
//! Shape of the platform this crate is the plain-data core for:
//!
//! - **Webhooks are quarantined at the ingress edge.** GitHub offers
//!   webhooks/polling, no SSE, so an isolated signature-validating
//!   receiver (mitred-live's HMAC core) or a poller is the only place
//!   a webhook exists. It republishes into the internal event log via
//!   [`ingress::Republisher`]; webhooks are never internal
//!   architecture and nothing downstream speaks webhook.
//! - **One replayable, sequence-numbered, hash-chained event log**
//!   ([`SequencedEventLog`]) underneath everything, in the same
//!   spirit as mitred-live's `GraphEvent` chain. Every consumer —
//!   internal QUIC stream, GraphQL subscription, SSE client — is a
//!   cursor over this log, so resume/replay semantics are defined
//!   once, here, not per transport.
//! - **Internal graph updates over QUIC streams** ([`stream`]):
//!   length-prefixed canonical-JSON frames, one stream per graph,
//!   hello/resume handshake, heartbeat carrying the head sequence.
//!   This crate proves the framing and resume logic; the quinn wire
//!   itself is wiring (see the QUIC closure below).
//! - **External consumers via GraphQL subscriptions over
//!   graphql-ws** ([`graphql_ws`]: validated message shapes + a
//!   fail-closed session state machine) **and/or SSE**
//!   ([`sse`]: frame encoder/decoder, `Last-Event-ID` resume).
//!
//! Fail-closed throughout: gaps, future cursors, duplicates,
//! out-of-order protocol messages, unvalidated ingress and oversize
//! frames are typed refusals, never silent drops or best-effort
//! delivery. Deterministic: no wall clock, no randomness, canonical
//! JSON (`serde_json` without `preserve_order`, so object keys sort),
//! caller-supplied timestamps.
//!
//! Closures (recorded, not papered over — see `docs/transport.md`):
//! - **No sockets, no async runtime, no quinn/async-graphql/axum
//!   dependency.** This is the proven protocol core; mounting it on
//!   quinn (internal) and axum/async-graphql (external) is wiring.
//! - **QUIC loopback is NOT proven here.** quinn =0.11.12 is in the
//!   local cargo cache, but UDP send in the sandbox is `EPERM`
//!   (bind succeeds, sendto is refused), so a loopback QUIC
//!   stream test cannot pass here and is not faked. Exact evidence
//!   and the Kali/CI step that closes it are in `docs/transport.md`.
//! - **Auth is a boundary, not an implementation.** Sessions refuse
//!   to proceed until the caller authorises init/subscription; who
//!   the caller is and how it checks (mTLS, session, token) is the
//!   wiring layer's. No secret ever enters the log or a frame.

#![forbid(unsafe_code)]

pub mod graphql_ws;
pub mod ingress;
pub mod log;
pub mod sse;
pub mod stream;

pub use ingress::{IngressError, Provenance, RepublishOutcome, Republisher, ValidatedIngress};
pub use log::{
    CursorError, GENESIS_HASH, LogError, ReplayError, SequencedEvent, SequencedEventLog,
    SubscriberCursor,
};

use std::fmt;

/// Shared validation for short label fields (stream, kind, source,
/// provider, event type): non-empty, bounded, no control characters.
/// Labels land in SSE `event:` lines and log lines, so a newline in
/// one would be frame injection; refuse it at the boundary.
pub(crate) fn validate_label(value: &str, what: &str, max_len: usize) -> Result<(), LabelError> {
    if value.trim().is_empty() {
        return Err(LabelError(format!("{what} must not be empty")));
    }
    if value.len() > max_len {
        return Err(LabelError(format!(
            "{what} is {} bytes, over the {max_len}-byte bound",
            value.len()
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(LabelError(format!(
            "{what} contains control characters (frame/log injection refused)"
        )));
    }
    Ok(())
}

/// A label field failed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelError(pub String);

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for LabelError {}

/// Lowercase hex encoding (hashes).
pub(crate) fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
