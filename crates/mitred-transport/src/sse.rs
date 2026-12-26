//! Server-Sent Events frame codec (`text/event-stream`, WHATWG
//! HTML spec) for external consumers, with `Last-Event-ID` resume
//! over the sequenced log.
//!
//! Encoder: deterministic field order (`id`, `event`, `retry`,
//! `data`), LF line endings, multi-line data split into one `data:`
//! line per line. Event names and comment text carrying CR/LF are
//! refused — that would be frame injection into other consumers'
//! streams.
//!
//! Decoder: incremental (chunk-boundary safe, including a CRLF split
//! across chunks), spec-shaped: comment lines (`: heartbeat`) are
//! consumed silently, unknown fields ignored, `data:` lines joined
//! with `\n`, an event with no data is not dispatched, `retry:` only
//! honoured when all digits, an `id:` containing NUL ignored (spec).
//! One deliberate hardening beyond spec: a buffered partial frame
//! over [`MAX_FRAME_BYTES`] is a typed refusal, not unbounded memory
//! growth from a hostile or broken peer.

use crate::log::SequencedEvent;
use std::fmt;

/// Bound on one buffered (not yet dispatched) SSE frame.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Content type for the SSE endpoint (wiring layer sets the header).
pub const SSE_CONTENT_TYPE: &str = "text/event-stream";

/// One frame to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    /// Resume token; for log events this is the global seq, which
    /// the client returns as `Last-Event-ID` on reconnect.
    pub id: Option<u64>,
    /// Event name (`event:` line); `None` = default `message`.
    pub event: Option<String>,
    /// Payload; may contain newlines (split into `data:` lines).
    pub data: String,
    /// Reconnection delay hint (`retry:` line, milliseconds).
    pub retry_ms: Option<u64>,
}

impl SseFrame {
    /// Frame carrying one sequenced log event: `id` = seq,
    /// `event` = kind, `data` = canonical JSON of the whole event
    /// (hash included, so consumers can verify the chain themselves).
    ///
    /// # Errors
    /// [`SseError::Serialise`] if the event cannot serialise, or
    /// [`SseError::InvalidField`] if its kind cannot be an event name.
    pub fn for_event(event: &SequencedEvent) -> Result<Self, SseError> {
        let data = serde_json::to_string(event)
            .map_err(|e| SseError::Serialise(format!("event serialise: {e}")))?;
        let frame = Self {
            id: Some(event.seq),
            event: Some(event.kind.clone()),
            data,
            retry_ms: None,
        };
        frame.validate()?;
        Ok(frame)
    }

    fn validate(&self) -> Result<(), SseError> {
        if let Some(event) = &self.event {
            if event.is_empty() {
                return Err(SseError::InvalidField(
                    "event name must not be empty".to_owned(),
                ));
            }
            if event.chars().any(char::is_control) {
                return Err(SseError::InvalidField(format!(
                    "event name {event:?} contains control characters (frame injection refused)"
                )));
            }
        }
        Ok(())
    }

    /// Encode to wire bytes (UTF-8 text). Deterministic: same frame,
    /// same bytes, always.
    ///
    /// # Errors
    /// [`SseError::InvalidField`] for an unencodable event name.
    pub fn encode(&self) -> Result<String, SseError> {
        self.validate()?;
        let mut out = String::new();
        if let Some(id) = self.id {
            out.push_str("id: ");
            out.push_str(&id.to_string());
            out.push('\n');
        }
        if let Some(event) = &self.event {
            out.push_str("event: ");
            out.push_str(event);
            out.push('\n');
        }
        if let Some(retry) = self.retry_ms {
            out.push_str("retry: ");
            out.push_str(&retry.to_string());
            out.push('\n');
        }
        // split('\n') on "" yields one empty line, so empty data
        // still emits `data:` — a dispatched empty-data event is
        // distinguishable from no frame at all.
        for line in self.data.split('\n') {
            // A CR inside data would be read as a line ending by
            // spec decoders; strip a trailing CR per line so encode
            // then decode round-trips instead of corrupting.
            let line = line.strip_suffix('\r').unwrap_or(line);
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
        Ok(out)
    }
}

/// Heartbeat comment frame. Keeps intermediaries from timing the
/// connection out and lets the client distinguish "idle" from
/// "dead"; carries no id, so it never moves a resume cursor.
#[must_use]
pub fn heartbeat_frame() -> &'static str {
    ": heartbeat\n\n"
}

/// Encode an arbitrary comment frame (e.g. `: head 41` — the log
/// head at heartbeat time, so an idle consumer can prove it is
/// caught up rather than merely quiet).
///
/// # Errors
/// [`SseError::InvalidField`] if the text contains CR/LF.
pub fn comment_frame(text: &str) -> Result<String, SseError> {
    if text.contains(['\r', '\n']) {
        return Err(SseError::InvalidField(
            "comment text contains CR/LF (frame injection refused)".to_owned(),
        ));
    }
    Ok(format!(": {text}\n\n"))
}

/// One dispatched event from the decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Last `id:` seen (spec: persists across events until replaced;
    /// this is the value a client would send as `Last-Event-ID`).
    pub id: Option<String>,
    /// Event name; `message` when no `event:` line was present.
    pub event: String,
    /// Data lines joined with `\n` (trailing newline removed).
    pub data: String,
    /// `retry:` hint if a valid one was present in this frame.
    pub retry_ms: Option<u64>,
}

/// Incremental SSE decoder. Feed arbitrary chunks; get dispatched
/// events. Not a socket: the wiring layer owns reading.
#[derive(Debug, Default)]
pub struct SseDecoder {
    buffer: String,
    data_lines: Vec<String>,
    event_name: Option<String>,
    last_id: Option<String>,
    retry_ms: Option<u64>,
    /// Bytes held in the current undispatched frame, for the bound.
    frame_bytes: usize,
}

impl SseDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The last event id seen, i.e. the resume token a reconnect
    /// would present.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    /// Feed one chunk; returns events dispatched by it (possibly
    /// none, possibly several).
    ///
    /// # Errors
    /// [`SseError::FrameTooLarge`] if the undispatched frame exceeds
    /// [`MAX_FRAME_BYTES`]; the decoder is left unusable-by-contract
    /// (drop the connection — a peer sending unbounded frames is not
    /// a peer to resync with).
    pub fn push(&mut self, chunk: &str) -> Result<Vec<SseEvent>, SseError> {
        self.frame_bytes += chunk.len();
        if self.frame_bytes > MAX_FRAME_BYTES {
            return Err(SseError::FrameTooLarge {
                limit: MAX_FRAME_BYTES,
            });
        }
        self.buffer.push_str(chunk);
        let mut dispatched = Vec::new();
        while let Some(line) = self.take_line() {
            if line.is_empty() {
                // Frame boundary (dispatched or comment-only): the
                // size bound applies per frame, so heartbeats alone
                // never accumulate against it.
                if let Some(event) = self.dispatch() {
                    dispatched.push(event);
                }
                self.frame_bytes = self.buffer.len();
            } else {
                self.process_line(&line);
            }
        }
        Ok(dispatched)
    }

    /// Extract one complete line, handling LF, CRLF and bare CR
    /// endings. A trailing CR is held back: it may be half of a CRLF
    /// split across chunks, and guessing would invent a blank line
    /// (a phantom dispatch).
    fn take_line(&mut self) -> Option<String> {
        let bytes = self.buffer.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'\n' => {
                    let line: String = self.buffer.drain(..i).collect();
                    self.buffer.drain(..1); // the LF itself
                    return Some(line.strip_suffix('\r').unwrap_or(&line).to_owned());
                }
                b'\r' => {
                    if i + 1 == bytes.len() {
                        // Possibly a split CRLF; wait for more input.
                        return None;
                    }
                    let line: String = self.buffer.drain(..=i).collect();
                    return Some(line.strip_suffix('\r').unwrap_or(&line).to_owned());
                }
                _ => {}
            }
        }
        None
    }

    fn process_line(&mut self, line: &str) {
        if line.starts_with(':') {
            return; // comment / heartbeat: consumed, never dispatched
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "data" => self.data_lines.push(value.to_owned()),
            "event" => self.event_name = Some(value.to_owned()),
            "id" => {
                // Spec: an id containing NUL is ignored.
                if !value.contains('\0') {
                    self.last_id = Some(value.to_owned());
                }
            }
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                self.retry_ms = value.parse::<u64>().ok();
            }
            _ => {} // unknown field: ignored per spec
        }
    }

    fn dispatch(&mut self) -> Option<SseEvent> {
        let event_name = self.event_name.take();
        let retry_ms = self.retry_ms.take();
        if self.data_lines.is_empty() {
            // Spec: no data, no dispatch (event name buffer resets).
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        Some(SseEvent {
            id: self.last_id.clone(),
            event: event_name.unwrap_or_else(|| "message".to_owned()),
            data,
            retry_ms,
        })
    }
}

/// SSE codec refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseError {
    /// Field cannot be encoded without breaking framing.
    InvalidField(String),
    /// Undispatched frame exceeded the bound.
    FrameTooLarge { limit: usize },
    /// Event serialisation failed.
    Serialise(String),
}

impl fmt::Display for SseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(m) => write!(f, "invalid SSE field: {m}"),
            Self::FrameTooLarge { limit } => {
                write!(f, "SSE frame exceeds {limit}-byte bound; refused")
            }
            Self::Serialise(m) => write!(f, "SSE serialise: {m}"),
        }
    }
}

impl std::error::Error for SseError {}
