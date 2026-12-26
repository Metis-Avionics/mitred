//! Append-only, SHA-256 hash-chained event log (JSONL).
//!
//! Each [`GraphEvent`] hashes its predecessor: `hash = SHA256(prev_hash
//! || canonical_json(event_without_hash))`. Verification recomputes the
//! whole chain — sequence, linkage and hashes — before replay applies
//! anything, so tampering, truncation-in-the-middle, reordering and
//! forgery are all detected fail-closed. (Truncation of the tail is
//! indistinguishable from a shorter honest log without an external
//! anchor; anchoring the head hash — e.g. in a transparency log, per
//! mitred's evidence design — is the caller's job and is recorded as a
//! closure in `docs/live-graph.md`.)

use crate::graph::QuadBatch;
use crate::{LiveError, Result, hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;

/// `prev_hash` of the first event.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// What an event did. Serialised into the log line and covered by the
/// event hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "payload_kind", rename_all = "snake_case")]
pub enum EventPayload {
    /// Canonical quad batch plus its rendered N-Quads (insert lines,
    /// then `- ` prefixed delete lines, each sorted). The rendering is
    /// redundant by design: human-auditable in the JSONL, and replay
    /// checks it matches the quads.
    Quads {
        batch: QuadBatch,
        nquads: Vec<String>,
    },
    /// SPARQL UPDATE recorded verbatim; replay re-executes it.
    /// Non-deterministic functions are refused at the gate.
    SparqlUpdate { update: String },
    /// Authenticated event with no handler: recorded with its reason,
    /// no quads. Never silently dropped.
    Ignored { event_type: String, reason: String },
}

impl EventPayload {
    pub(crate) fn quads(batch: QuadBatch) -> Result<Self> {
        let nquads = Self::render_nquads(&batch)?;
        Ok(Self::Quads { batch, nquads })
    }

    pub(crate) fn render_nquads(batch: &QuadBatch) -> Result<Vec<String>> {
        let mut lines = Vec::with_capacity(batch.insert.len() + batch.delete.len());
        for q in &batch.insert {
            lines.push(q.to_nquads_line()?);
        }
        for q in &batch.delete {
            lines.push(format!("- {}", q.to_nquads_line()?));
        }
        Ok(lines)
    }

    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Quads { .. } => "quad_batch",
            Self::SparqlUpdate { .. } => "sparql_update",
            Self::Ignored { .. } => "ignored",
        }
    }
}

/// One log entry. `recorded_at` is caller-supplied (the core reads no
/// wall clock); `source` names the producer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEvent {
    /// Format version, hashed with the event.
    pub v: u32,
    pub seq: u64,
    pub recorded_at: String,
    pub source: String,
    pub kind: String,
    pub payload: EventPayload,
    pub prev_hash: String,
    pub hash: String,
}

impl GraphEvent {
    fn compute_hash(&self) -> Result<String> {
        // Canonical preimage: the event serialised with `hash` blanked.
        // Struct field order is fixed by serde, payload batches are
        // canonicalised before logging, so this is deterministic.
        let mut blanked = self.clone();
        blanked.hash = String::new();
        let json = serde_json::to_string(&blanked)
            .map_err(|e| LiveError::Storage(format!("event serialise: {e}")))?;
        let mut hasher = Sha256::new();
        hasher.update(self.prev_hash.as_bytes());
        hasher.update(b"\n");
        hasher.update(json.as_bytes());
        Ok(hex(&hasher.finalize()))
    }

    /// One JSONL line.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn to_jsonl_line(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| LiveError::Storage(format!("event serialise: {e}")))
    }
}

/// In-memory view of the log plus chain operations.
#[derive(Debug, Default)]
pub struct EventLog {
    events: Vec<GraphEvent>,
}

impl EventLog {
    #[must_use]
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub(crate) fn from_verified(events: Vec<GraphEvent>) -> Self {
        Self { events }
    }

    #[must_use]
    pub fn events(&self) -> &[GraphEvent] {
        &self.events
    }

    #[must_use]
    pub fn head_hash(&self) -> &str {
        self.events.last().map_or(GENESIS_HASH, |e| e.hash.as_str())
    }

    /// Build the next event (seq + chain + hash) without appending.
    pub(crate) fn next_event(
        &self,
        payload: EventPayload,
        source: &str,
        recorded_at: &str,
    ) -> Result<GraphEvent> {
        let mut event = GraphEvent {
            v: 1,
            seq: self.events.len() as u64,
            recorded_at: recorded_at.to_owned(),
            source: source.to_owned(),
            kind: payload.kind().to_owned(),
            payload,
            prev_hash: self.head_hash().to_owned(),
            hash: String::new(),
        };
        // Hash failure is a typed refusal, never an empty hash
        // chained into the log.
        event.hash = event.compute_hash()?;
        Ok(event)
    }

    pub(crate) fn push_verified(&mut self, event: GraphEvent) -> Result<()> {
        // Release-build enforcement, not debug_assert: seq/linkage
        // are checked on every push.
        if event.seq != self.events.len() as u64 || event.prev_hash != self.head_hash() {
            return Err(LiveError::LogIntegrity(format!(
                "push_verified: seq {} / prev_hash does not extend the chain head",
                event.seq
            )));
        }
        self.events.push(event);
        Ok(())
    }

    /// Verify sequence, linkage, kind/payload agreement and every hash.
    /// Any failure refuses the whole log.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn verify_chain(events: &[GraphEvent]) -> Result<()> {
        let mut prev = GENESIS_HASH.to_owned();
        for (i, event) in events.iter().enumerate() {
            if event.v != 1 {
                return Err(LiveError::LogIntegrity(format!(
                    "event {i}: unsupported format version {}",
                    event.v
                )));
            }
            if event.seq != i as u64 {
                return Err(LiveError::LogIntegrity(format!(
                    "event {i}: seq {} breaks the sequence (gap or reorder)",
                    event.seq
                )));
            }
            if event.prev_hash != prev {
                return Err(LiveError::LogIntegrity(format!(
                    "event {i}: prev_hash does not match predecessor hash"
                )));
            }
            if event.kind != event.payload.kind() {
                return Err(LiveError::LogIntegrity(format!(
                    "event {i}: kind {:?} disagrees with payload",
                    event.kind
                )));
            }
            let recomputed = event.compute_hash()?;
            if recomputed != event.hash {
                return Err(LiveError::LogIntegrity(format!(
                    "event {i}: hash mismatch (tampered payload or metadata)"
                )));
            }
            prev.clone_from(&event.hash);
        }
        Ok(())
    }

    /// Parse JSONL text into events and verify the chain. Blank lines
    /// are refused (a blank line is not an event; tolerating it would
    /// hide truncation damage), except a single trailing newline.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn parse_jsonl(text: &str) -> Result<Vec<GraphEvent>> {
        let mut events = Vec::new();
        let body = text.strip_suffix('\n').unwrap_or(text);
        if !body.is_empty() {
            for (i, line) in body.lines().enumerate() {
                if line.trim().is_empty() {
                    return Err(LiveError::LogIntegrity(format!(
                        "line {}: blank line in event log",
                        i + 1
                    )));
                }
                let event: GraphEvent = serde_json::from_str(line).map_err(|e| {
                    LiveError::LogIntegrity(format!("line {}: malformed event: {e}", i + 1))
                })?;
                events.push(event);
            }
        }
        Self::verify_chain(&events)?;
        Ok(events)
    }

    /// Serialise events as JSONL (trailing newline per line).
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn to_jsonl(events: &[GraphEvent]) -> Result<String> {
        let mut out = String::new();
        for event in events {
            out.push_str(&event.to_jsonl_line()?);
            out.push('\n');
        }
        Ok(out)
    }

    /// Append one event line to the on-disk log and fsync before
    /// returning, so a committed transaction never lacks its event.
    pub(crate) fn append_to_file(path: &Path, event: &GraphEvent) -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| LiveError::Storage(format!("open {}: {e}", path.display())))?;
        file.write_all(event.to_jsonl_line()?.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(|e| LiveError::Storage(format!("append {}: {e}", path.display())))
    }
}
