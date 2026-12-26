//! Internal stream framing: the plain-data codec QUIC streams will
//! carry between mitred components.
//!
//! Design (full rationale in `docs/transport.md`):
//! - **One QUIC stream per graph/topic subscription**, so QUIC's
//!   per-stream flow control gives per-graph backpressure and one
//!   stalled graph never head-of-line-blocks another (the property
//!   TCP/WebSocket cannot offer). Streams, not datagrams: graph
//!   updates need reliable, ordered delivery; datagrams are for
//!   loss-tolerant telemetry, which this is not.
//! - **Frames are length-prefixed canonical JSON**
//!   (`u32` big-endian length + UTF-8 JSON). The same bytes could
//!   ride a TCP fallback unchanged; the codec does not care.
//! - **First frame is a hello** naming the stream and the resume
//!   position (`resume_after` = last processed global seq). The
//!   server answers with replay from the log, then live events, or
//!   a typed refusal frame (gap / future cursor / unauthorised) and
//!   closes the stream — never a silent fast-forward.
//! - **Heartbeats carry the log head seq**, so an idle subscriber
//!   can prove it is caught up instead of guessing from silence.
//! - **Slow consumers are disconnected, not buffered forever and
//!   never silently dropped-from**: the wiring layer bounds each
//!   subscriber queue; overflow closes the stream and the consumer
//!   resumes from its cursor. The log makes that safe.
//!
//! Closure: this module proves framing, handshake shape and resume
//! logic hermetically. It does not prove QUIC on the wire — UDP
//! send is blocked in the sandbox (`EPERM`; evidence and the
//! Kali/CI loopback step are recorded in `docs/transport.md`), and
//! no quinn dependency is taken until that proof can run.

use crate::log::{ReplayError, SequencedEvent, SequencedEventLog, SubscriberCursor};
use crate::validate_label;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Bound on one frame's JSON body. Oversize is a typed refusal at
/// the length prefix, before allocating for the body.
pub const MAX_STREAM_FRAME_BYTES: usize = 1024 * 1024;

const MAX_STREAM_LEN: usize = 256;
const MAX_AUTH_REF_LEN: usize = 256;

/// Messages on an internal stream. `hello` flows subscriber →
/// server; everything else flows server → subscriber.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamMessage {
    /// First frame on the stream: subscribe + resume position.
    Hello {
        /// Stream (graph/topic) requested, e.g. `graph/codebase`.
        stream: String,
        /// Last global seq the subscriber durably processed;
        /// `None` = replay everything retained for the stream.
        resume_after: Option<u64>,
        /// Opaque reference to the caller's authorisation (mTLS
        /// identity, token id — never the secret itself). The
        /// server authorises before replaying a single event.
        auth_ref: String,
    },
    /// One sequenced log event (hash included; the subscriber can
    /// verify the chain and must ack by advancing its cursor).
    Event { event: SequencedEvent },
    /// Idle keepalive carrying the current log head, so the
    /// subscriber can distinguish caught-up from lagging.
    Heartbeat { head_seq: Option<u64> },
    /// Typed refusal; the server closes the stream after sending.
    Refusal { code: String, detail: String },
}

impl StreamMessage {
    /// Construct a validated hello.
    ///
    /// # Errors
    /// [`StreamError::Invalid`] for empty/oversize/control-char
    /// stream or auth reference. An empty `auth_ref` is refused:
    /// anonymous internal subscriptions do not exist.
    pub fn hello(
        stream: &str,
        resume_after: Option<u64>,
        auth_ref: &str,
    ) -> Result<Self, StreamError> {
        validate_label(stream, "stream", MAX_STREAM_LEN).map_err(|e| StreamError::Invalid(e.0))?;
        validate_label(auth_ref, "auth_ref", MAX_AUTH_REF_LEN)
            .map_err(|e| StreamError::Invalid(e.0))?;
        Ok(Self::Hello {
            stream: stream.to_owned(),
            resume_after,
            auth_ref: auth_ref.to_owned(),
        })
    }

    fn validate(&self) -> Result<(), StreamError> {
        match self {
            Self::Hello {
                stream, auth_ref, ..
            } => {
                validate_label(stream, "stream", MAX_STREAM_LEN)
                    .map_err(|e| StreamError::Invalid(e.0))?;
                validate_label(auth_ref, "auth_ref", MAX_AUTH_REF_LEN)
                    .map_err(|e| StreamError::Invalid(e.0))?;
            }
            Self::Event { event } => {
                event
                    .verify_self()
                    .map_err(|e| StreamError::Invalid(e.to_string()))?;
            }
            Self::Heartbeat { .. } => {}
            Self::Refusal { code, detail } => {
                validate_label(code, "refusal code", 64).map_err(|e| StreamError::Invalid(e.0))?;
                validate_label(detail, "refusal detail", 512)
                    .map_err(|e| StreamError::Invalid(e.0))?;
            }
        }
        Ok(())
    }
}

/// Encode one message as `u32 BE length || canonical JSON`.
///
/// # Errors
/// [`StreamError::Invalid`] for an invalid message,
/// [`StreamError::FrameTooLarge`] over [`MAX_STREAM_FRAME_BYTES`],
/// [`StreamError::Serialise`] on serialisation failure.
pub fn encode_frame(message: &StreamMessage) -> Result<Vec<u8>, StreamError> {
    message.validate()?;
    let json = serde_json::to_vec(message)
        .map_err(|e| StreamError::Serialise(format!("frame serialise: {e}")))?;
    if json.len() > MAX_STREAM_FRAME_BYTES {
        return Err(StreamError::FrameTooLarge {
            len: json.len(),
            limit: MAX_STREAM_FRAME_BYTES,
        });
    }
    let len = u32::try_from(json.len()).map_err(|_| StreamError::FrameTooLarge {
        len: json.len(),
        limit: MAX_STREAM_FRAME_BYTES,
    })?;
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Incremental frame decoder: feed arbitrary chunks (QUIC stream
/// reads do not respect frame boundaries), get whole messages.
/// Event frames are hash-verified and sequence-checked as they
/// arrive: strictly increasing seq, duplicates/regressions refused.
/// Filtered streams legitimately skip seqs, so contiguity is not
/// required here — gap detection happens at hello/resume against
/// the log floor, where it can actually be known.
#[derive(Debug, Default)]
pub struct StreamFrameDecoder {
    buffer: Vec<u8>,
    last_event_seq: Option<u64>,
}

impl StreamFrameDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one chunk; returns messages completed by it.
    ///
    /// # Errors
    /// [`StreamError::FrameTooLarge`] the moment a length prefix
    /// exceeds the bound (before buffering the body),
    /// [`StreamError::Invalid`] for malformed JSON, invalid message
    /// shapes, hash-mismatched events, or duplicate/regressed seqs.
    /// On error the stream is dead by contract: close it and resume
    /// from the cursor; do not try to resync mid-stream.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<StreamMessage>, StreamError> {
        self.buffer.extend_from_slice(chunk);
        let mut messages = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes([
                self.buffer[0],
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
            ]) as usize;
            if len > MAX_STREAM_FRAME_BYTES {
                return Err(StreamError::FrameTooLarge {
                    len,
                    limit: MAX_STREAM_FRAME_BYTES,
                });
            }
            if len == 0 {
                return Err(StreamError::Invalid(
                    "zero-length stream frame refused".to_owned(),
                ));
            }
            if self.buffer.len() < 4 + len {
                break;
            }
            let body: Vec<u8> = self.buffer.drain(..4 + len).skip(4).collect();
            let message: StreamMessage = serde_json::from_slice(&body)
                .map_err(|e| StreamError::Invalid(format!("malformed stream frame: {e}")))?;
            message.validate()?;
            if let StreamMessage::Event { event } = &message {
                if let Some(last) = self.last_event_seq
                    && event.seq <= last
                {
                    return Err(StreamError::Invalid(format!(
                        "duplicate or regressed event seq {} after {last}",
                        event.seq
                    )));
                }
                self.last_event_seq = Some(event.seq);
            }
            messages.push(message);
        }
        Ok(messages)
    }

    /// Bytes buffered toward an incomplete frame (diagnostics /
    /// backpressure accounting in the wiring layer).
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.buffer.len()
    }
}

/// Server-side hello handling, as plain data: given a hello and the
/// log, produce the replay frames to send — or the refusal frame.
/// Authorisation is the caller's check on `auth_ref` **before**
/// calling this; `authorised: false` short-circuits to a refusal
/// without touching the log, so an unauthorised subscriber learns
/// nothing about head, floor, or contents.
///
/// # Errors
/// [`StreamError::Invalid`] if `hello` is not a hello message.
/// Replay gap/future-cursor outcomes are refusal **frames**, not
/// errors: they are protocol answers the subscriber must receive.
pub fn answer_hello(
    hello: &StreamMessage,
    authorised: bool,
    log: &SequencedEventLog,
) -> Result<Vec<StreamMessage>, StreamError> {
    let StreamMessage::Hello {
        stream,
        resume_after,
        ..
    } = hello
    else {
        return Err(StreamError::Invalid(
            "first frame on a stream must be hello".to_owned(),
        ));
    };
    if !authorised {
        return Ok(vec![StreamMessage::Refusal {
            code: "unauthorised".to_owned(),
            detail: "subscription not authorised".to_owned(),
        }]);
    }
    let cursor = SubscriberCursor {
        stream: Some(stream.clone()),
        last_seen: *resume_after,
    };
    match cursor.replay(log) {
        Ok(events) => Ok(events
            .into_iter()
            .map(|event| StreamMessage::Event {
                event: event.clone(),
            })
            .collect()),
        Err(ReplayError::Gap { cursor, floor_seq }) => Ok(vec![StreamMessage::Refusal {
            code: "resume_gap".to_owned(),
            detail: format!(
                "cursor {cursor} is older than retention floor {floor_seq}; resync from snapshot required"
            ),
        }]),
        Err(ReplayError::FutureCursor { cursor, head_seq }) => Ok(vec![StreamMessage::Refusal {
            code: "future_cursor".to_owned(),
            detail: format!(
                "cursor {cursor} is ahead of log head {head_seq:?}; refused, not clamped"
            ),
        }]),
    }
}

/// Stream codec refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    /// Malformed frame/message, or sequence violation.
    Invalid(String),
    /// Frame length over the bound.
    FrameTooLarge { len: usize, limit: usize },
    /// Serialisation failed.
    Serialise(String),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid stream frame: {m}"),
            Self::FrameTooLarge { len, limit } => {
                write!(
                    f,
                    "stream frame {len} bytes exceeds {limit}-byte bound; refused"
                )
            }
            Self::Serialise(m) => write!(f, "stream frame serialise: {m}"),
        }
    }
}

impl std::error::Error for StreamError {}
