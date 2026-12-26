//! The sequenced, hash-chained event log every transport reads from.
//!
//! Compatible in spirit with mitred-live's `GraphEvent` chain:
//! `hash = SHA256(prev_hash || "\n" || canonical_json(event with hash
//! blanked))`, sequence from 0, genesis `prev_hash` all zeroes,
//! caller-supplied `recorded_at` (no wall clock in the core).
//! Differences, deliberate: the payload is a plain JSON object (this
//! log carries transport events, not quad batches) and every event
//! names its `stream` (graph/topic) so one log serves many streams
//! while sequence/resume stay global and unambiguous.
//!
//! Retention: [`SequencedEventLog::prune_before`] drops a prefix and
//! raises the floor. A resume cursor older than the floor is a typed
//! [`ReplayError::Gap`] refusal — the consumer must resync from a
//! snapshot, it is never silently fast-forwarded past events it
//! missed. Tail truncation remains indistinguishable from a shorter
//! honest log without an external anchor (same closure as
//! mitred-live); [`SequencedEventLog::head_hash`] exposes the anchor
//! point.

use crate::{hex, validate_label};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;

/// `prev_hash` of the first event (seq 0).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Format version written into every event and covered by its hash.
pub const EVENT_FORMAT_VERSION: u32 = 1;

/// Bounds on label fields, enforced at append.
const MAX_STREAM_LEN: usize = 256;
const MAX_KIND_LEN: usize = 256;
const MAX_SOURCE_LEN: usize = 256;
const MAX_RECORDED_AT_LEN: usize = 64;

/// One log entry. `payload` must be a JSON object (extensible,
/// self-describing); `seq` is global across streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencedEvent {
    /// Format version, hashed with the event.
    pub v: u32,
    /// Global sequence number, from 0, no gaps in a verified log.
    pub seq: u64,
    /// Stream (graph/topic) this event belongs to, e.g.
    /// `graph/codebase` or `ingress/github`.
    pub stream: String,
    /// Event kind within the stream, e.g. `quad_batch`,
    /// `ingress.github.push`.
    pub kind: String,
    /// Caller-supplied timestamp (opaque to the core; deterministic
    /// replay requires the caller, not a wall clock, to own it).
    pub recorded_at: String,
    /// Producer identity label (never a secret).
    pub source: String,
    /// JSON object payload.
    pub payload: Value,
    /// Hash of the predecessor event, or [`GENESIS_HASH`] at seq 0.
    pub prev_hash: String,
    /// SHA-256 chain hash of this event (see module docs).
    pub hash: String,
}

impl SequencedEvent {
    fn compute_hash(&self) -> Result<String, LogError> {
        // Canonical preimage: the event serialised with `hash`
        // blanked. Struct field order is fixed by serde and payload
        // object keys sort (serde_json without preserve_order), so
        // this is deterministic across processes and replays.
        let mut blanked = self.clone();
        blanked.hash = String::new();
        let json = serde_json::to_string(&blanked)
            .map_err(|e| LogError::Serialise(format!("event serialise: {e}")))?;
        let mut hasher = Sha256::new();
        hasher.update(self.prev_hash.as_bytes());
        hasher.update(b"\n");
        hasher.update(json.as_bytes());
        Ok(hex(&hasher.finalize()))
    }

    /// Recompute and check this event's own hash.
    ///
    /// # Errors
    /// [`LogError::Integrity`] if the stored hash does not match the
    /// recomputed one (tampered payload or metadata).
    pub fn verify_self(&self) -> Result<(), LogError> {
        if self.v != EVENT_FORMAT_VERSION {
            return Err(LogError::Integrity(format!(
                "seq {}: unsupported format version {}",
                self.seq, self.v
            )));
        }
        if !self.payload.is_object() {
            return Err(LogError::Integrity(format!(
                "seq {}: payload is not a JSON object",
                self.seq
            )));
        }
        let recomputed = self.compute_hash()?;
        if recomputed != self.hash {
            return Err(LogError::Integrity(format!(
                "seq {}: hash mismatch (tampered payload or metadata)",
                self.seq
            )));
        }
        Ok(())
    }

    /// One JSONL line.
    ///
    /// # Errors
    /// [`LogError::Serialise`] if serialisation fails.
    pub fn to_jsonl_line(&self) -> Result<String, LogError> {
        serde_json::to_string(self)
            .map_err(|e| LogError::Serialise(format!("event serialise: {e}")))
    }
}

/// Append-only sequenced log with a retention floor.
#[derive(Debug, Default)]
pub struct SequencedEventLog {
    events: Vec<SequencedEvent>,
    /// Sequence number of `events[0]`; 0 until pruned. When the log
    /// is empty after pruning everything, this is the next seq.
    floor_seq: u64,
    /// Hash of the last pruned event (the anchor the retained
    /// segment chains from); [`GENESIS_HASH`] until pruned.
    floor_prev_hash: String,
}

impl SequencedEventLog {
    #[must_use]
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            floor_seq: 0,
            floor_prev_hash: GENESIS_HASH.to_owned(),
        }
    }

    /// Number of retained events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Retained events, in sequence order.
    #[must_use]
    pub fn events(&self) -> &[SequencedEvent] {
        &self.events
    }

    /// First retained sequence number. Resuming from before
    /// `floor_seq - 1` is a gap refusal.
    #[must_use]
    pub const fn floor_seq(&self) -> u64 {
        self.floor_seq
    }

    /// Sequence number the next appended event will carry.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.floor_seq + self.events.len() as u64
    }

    /// Sequence number of the newest event, if any was ever appended
    /// (retained or pruned).
    #[must_use]
    pub fn head_seq(&self) -> Option<u64> {
        self.next_seq().checked_sub(1)
    }

    /// Hash of the newest event, or the floor anchor / genesis hash
    /// when nothing is retained. The external-anchor point.
    #[must_use]
    pub fn head_hash(&self) -> &str {
        self.events
            .last()
            .map_or(self.floor_prev_hash.as_str(), |e| e.hash.as_str())
    }

    /// Append one event; returns it with seq and chain hash filled.
    ///
    /// # Errors
    /// [`LogError::Invalid`] for empty/oversize/control-char labels
    /// or a non-object payload; nothing is appended on error.
    pub fn append(
        &mut self,
        stream: &str,
        kind: &str,
        recorded_at: &str,
        source: &str,
        payload: Value,
    ) -> Result<&SequencedEvent, LogError> {
        validate_label(stream, "stream", MAX_STREAM_LEN).map_err(|e| LogError::Invalid(e.0))?;
        validate_label(kind, "kind", MAX_KIND_LEN).map_err(|e| LogError::Invalid(e.0))?;
        validate_label(recorded_at, "recorded_at", MAX_RECORDED_AT_LEN)
            .map_err(|e| LogError::Invalid(e.0))?;
        validate_label(source, "source", MAX_SOURCE_LEN).map_err(|e| LogError::Invalid(e.0))?;
        if !payload.is_object() {
            return Err(LogError::Invalid(
                "payload must be a JSON object".to_owned(),
            ));
        }
        let mut event = SequencedEvent {
            v: EVENT_FORMAT_VERSION,
            seq: self.next_seq(),
            stream: stream.to_owned(),
            kind: kind.to_owned(),
            recorded_at: recorded_at.to_owned(),
            source: source.to_owned(),
            payload,
            prev_hash: self.head_hash().to_owned(),
            hash: String::new(),
        };
        event.hash = event.compute_hash()?;
        self.events.push(event);
        // The push above guarantees a last element; the fallback is
        // a typed refusal rather than a panic if that ever breaks.
        self.events
            .last()
            .ok_or_else(|| LogError::Serialise("append lost the event".to_owned()))
    }

    /// Drop retained events with `seq < before_seq`, raising the
    /// floor. Pruning is how retention is bounded; consumers older
    /// than the floor get a typed gap refusal, not silent loss.
    /// Pruning at or below the current floor is a no-op; pruning
    /// past the head empties the log but keeps seq/hash continuity
    /// for the next append.
    pub fn prune_before(&mut self, before_seq: u64) {
        // Never prune past the head: the floor must not invent
        // sequence numbers that were never appended.
        let before_seq = before_seq.min(self.next_seq());
        if before_seq <= self.floor_seq {
            return;
        }
        let drop_count = usize::try_from(before_seq - self.floor_seq)
            .unwrap_or(usize::MAX)
            .min(self.events.len());
        if drop_count > 0 {
            self.floor_prev_hash
                .clone_from(&self.events[drop_count - 1].hash);
            self.events.drain(..drop_count);
        }
        self.floor_seq = before_seq;
    }

    /// Verify the retained segment: contiguous sequence from the
    /// floor, linkage from the floor anchor, every hash.
    ///
    /// # Errors
    /// [`LogError::Integrity`] on any mismatch; the whole segment is
    /// refused, never partially trusted.
    pub fn verify(&self) -> Result<(), LogError> {
        verify_segment(&self.events, self.floor_seq, &self.floor_prev_hash)
    }

    /// Verify a standalone event slice as a complete log from seq 0.
    ///
    /// # Errors
    /// [`LogError::Integrity`] on gap, reorder, broken linkage or
    /// hash mismatch.
    pub fn verify_chain(events: &[SequencedEvent]) -> Result<(), LogError> {
        verify_segment(events, 0, GENESIS_HASH)
    }

    /// Events after `after_seq` (the resume primitive every
    /// transport shares). `None` replays everything retained.
    /// Optionally restrict to one stream; sequence numbers stay
    /// global, so a filtered replay legitimately skips seqs.
    ///
    /// # Errors
    /// [`ReplayError::Gap`] if `after_seq` is older than the
    /// retention floor (events the consumer missed are gone — it
    /// must resync, not fast-forward); [`ReplayError::FutureCursor`]
    /// if `after_seq` is ahead of the head (cursor from another log
    /// or forged — refused, never clamped).
    pub fn replay_from(
        &self,
        after_seq: Option<u64>,
        stream: Option<&str>,
    ) -> Result<Vec<&SequencedEvent>, ReplayError> {
        if let Some(after) = after_seq {
            if after >= self.next_seq() {
                return Err(ReplayError::FutureCursor {
                    cursor: after,
                    head_seq: self.head_seq(),
                });
            }
            // Consumer needs events from after+1; if the floor has
            // moved past that, the missed range is unrecoverable.
            if after + 1 < self.floor_seq {
                return Err(ReplayError::Gap {
                    cursor: after,
                    floor_seq: self.floor_seq,
                });
            }
        }
        Ok(self
            .events
            .iter()
            .filter(|e| after_seq.is_none_or(|after| e.seq > after))
            .filter(|e| stream.is_none_or(|s| e.stream == s))
            .collect())
    }

    /// Serialise retained events as JSONL (trailing newline per line).
    ///
    /// # Errors
    /// [`LogError::Serialise`] if serialisation fails.
    pub fn to_jsonl(&self) -> Result<String, LogError> {
        let mut out = String::new();
        for event in &self.events {
            out.push_str(&event.to_jsonl_line()?);
            out.push('\n');
        }
        Ok(out)
    }

    /// Parse JSONL text into a log and verify the chain before
    /// trusting any of it. Blank lines are refused (a blank line is
    /// not an event; tolerating it would hide truncation damage),
    /// except a single trailing newline. The parsed log is a
    /// complete log from seq 0; a pruned segment must be re-anchored
    /// by the caller, not silently accepted as complete.
    ///
    /// # Errors
    /// [`LogError::Integrity`] on malformed lines or chain failure.
    pub fn parse_jsonl(text: &str) -> Result<Self, LogError> {
        let mut events = Vec::new();
        // Exactly one trailing newline is the line terminator; a
        // second one is a blank line and is refused below.
        let body = text.strip_suffix('\n').unwrap_or(text);
        if body.ends_with('\n') {
            return Err(LogError::Integrity(
                "blank line in event log (double trailing newline)".to_owned(),
            ));
        }
        if !body.is_empty() {
            for (i, line) in body.lines().enumerate() {
                if line.trim().is_empty() {
                    return Err(LogError::Integrity(format!(
                        "line {}: blank line in event log",
                        i + 1
                    )));
                }
                let event: SequencedEvent = serde_json::from_str(line).map_err(|e| {
                    LogError::Integrity(format!("line {}: malformed event: {e}", i + 1))
                })?;
                events.push(event);
            }
        }
        Self::verify_chain(&events)?;
        Ok(Self {
            events,
            floor_seq: 0,
            floor_prev_hash: GENESIS_HASH.to_owned(),
        })
    }
}

fn verify_segment(
    events: &[SequencedEvent],
    floor_seq: u64,
    floor_prev_hash: &str,
) -> Result<(), LogError> {
    let mut prev = floor_prev_hash.to_owned();
    for (i, event) in events.iter().enumerate() {
        let expected_seq = floor_seq + i as u64;
        if event.seq != expected_seq {
            return Err(LogError::Integrity(format!(
                "event at position {i}: seq {} breaks the sequence (expected {expected_seq}; gap or reorder)",
                event.seq
            )));
        }
        if event.prev_hash != prev {
            return Err(LogError::Integrity(format!(
                "seq {}: prev_hash does not match predecessor hash",
                event.seq
            )));
        }
        event.verify_self()?;
        prev.clone_from(&event.hash);
    }
    Ok(())
}

/// A subscriber's position in the log: the last seq it has durably
/// processed. This is the value SSE carries as `Last-Event-ID`, the
/// QUIC hello carries as `resume_after`, and a GraphQL subscription
/// resumes from. One definition, three transports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriberCursor {
    /// Stream filter, or `None` for all streams.
    pub stream: Option<String>,
    /// Last processed seq; `None` = nothing processed yet.
    pub last_seen: Option<u64>,
}

impl SubscriberCursor {
    #[must_use]
    pub fn new(stream: Option<String>) -> Self {
        Self {
            stream,
            last_seen: None,
        }
    }

    /// Resume from a known position (e.g. a persisted cursor or a
    /// client's `Last-Event-ID`).
    #[must_use]
    pub fn at(stream: Option<String>, last_seen: u64) -> Self {
        Self {
            stream,
            last_seen: Some(last_seen),
        }
    }

    /// The replay this cursor needs from `log` to catch up.
    ///
    /// # Errors
    /// Propagates [`ReplayError::Gap`] / [`ReplayError::FutureCursor`]
    /// from [`SequencedEventLog::replay_from`].
    pub fn replay<'a>(
        &self,
        log: &'a SequencedEventLog,
    ) -> Result<Vec<&'a SequencedEvent>, ReplayError> {
        log.replay_from(self.last_seen, self.stream.as_deref())
    }

    /// Record delivery of `event`. Returns `true` if the event is
    /// for this cursor's stream and advanced it, `false` if it was
    /// filtered out (cursor unchanged). Filtered seqs legitimately
    /// skip, so monotonicity — not contiguity — is the invariant
    /// here; gap detection lives at resume, against the floor.
    ///
    /// # Errors
    /// [`CursorError::DuplicateOrRegress`] if the event's seq is not
    /// strictly greater than `last_seen`: a duplicate or reordered
    /// delivery is refused loudly, never applied twice.
    pub fn observe(&mut self, event: &SequencedEvent) -> Result<bool, CursorError> {
        if let Some(stream) = &self.stream
            && event.stream != *stream
        {
            return Ok(false);
        }
        if let Some(last) = self.last_seen
            && event.seq <= last
        {
            return Err(CursorError::DuplicateOrRegress {
                seq: event.seq,
                last_seen: last,
            });
        }
        self.last_seen = Some(event.seq);
        Ok(true)
    }

    /// The `Last-Event-ID` wire form of this cursor, if it has a
    /// position. Plain decimal seq: global, unambiguous, no stream
    /// name to forge.
    #[must_use]
    pub fn last_event_id(&self) -> Option<String> {
        self.last_seen.map(|seq| seq.to_string())
    }
}

/// Parse a `Last-Event-ID` header value into a resume position.
/// Absent header = fresh subscriber (`Ok(None)`). Anything present
/// but not a plain decimal u64 — empty, signed, whitespace-padded,
/// overflowing, non-numeric — is refused: a malformed resume token
/// must not silently become "start from the beginning" (replay
/// storm) or "start from now" (silent loss).
///
/// # Errors
/// [`CursorError::MalformedLastEventId`] naming the refusal.
pub fn parse_last_event_id(header: Option<&str>) -> Result<Option<u64>, CursorError> {
    let Some(raw) = header else {
        return Ok(None);
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CursorError::MalformedLastEventId(raw.to_owned()));
    }
    // Leading zeroes are tolerated ("007" == 7): the value is what
    // matters and the digit check above already excluded signs,
    // spaces and separators.
    raw.parse::<u64>()
        .map(Some)
        .map_err(|_| CursorError::MalformedLastEventId(raw.to_owned()))
}

/// Log append/parse/verify refusals. Nothing was appended or trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogError {
    /// Label or payload failed validation at append.
    Invalid(String),
    /// Chain verification failed (tamper, gap, reorder, forgery).
    Integrity(String),
    /// Serialisation failed.
    Serialise(String),
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid event: {m}"),
            Self::Integrity(m) => write!(f, "event log integrity: {m}"),
            Self::Serialise(m) => write!(f, "event serialise: {m}"),
        }
    }
}

impl std::error::Error for LogError {}

/// Resume refusals: the consumer cannot be caught up from its cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// Cursor is older than the retention floor; the missed range
    /// is gone. Consumer must resync from a snapshot, then resume.
    Gap { cursor: u64, floor_seq: u64 },
    /// Cursor is ahead of the head: another log's cursor, or forged.
    FutureCursor { cursor: u64, head_seq: Option<u64> },
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gap { cursor, floor_seq } => write!(
                f,
                "resume gap: cursor {cursor} is older than retention floor {floor_seq}; resync from snapshot required"
            ),
            Self::FutureCursor { cursor, head_seq } => write!(
                f,
                "future cursor: {cursor} is ahead of log head {head_seq:?}; refused, not clamped"
            ),
        }
    }
}

impl std::error::Error for ReplayError {}

/// Cursor refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorError {
    /// Delivery did not advance the cursor (duplicate or reorder).
    DuplicateOrRegress { seq: u64, last_seen: u64 },
    /// `Last-Event-ID` was present but not a plain decimal seq.
    MalformedLastEventId(String),
}

impl fmt::Display for CursorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateOrRegress { seq, last_seen } => write!(
                f,
                "duplicate or regressed delivery: seq {seq} after last_seen {last_seen}"
            ),
            Self::MalformedLastEventId(raw) => {
                write!(f, "malformed Last-Event-ID {raw:?} refused")
            }
        }
    }
}

impl std::error::Error for CursorError {}
