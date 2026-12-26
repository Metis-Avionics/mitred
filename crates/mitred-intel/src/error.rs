//! Typed rejections and skip accounting.
//!
//! Fail-closed split, applied uniformly by every parser in this crate:
//!
//! - **Document-level** structural failure (malformed JSON/CSV, wrong
//!   feed shape, count mismatch, unknown feed major version, missing
//!   provenance) rejects the whole ingest with [`IntelError`]. A
//!   snapshot is never built from a document whose shape is in doubt.
//! - **Record-level** failure (one entry with a bad CVE id, an unknown
//!   enum value, a missing required field) skips that record and
//!   records it in [`SkippedRecord`] accounting. Nothing is dropped
//!   silently: callers can always reconcile
//!   `records + skipped` against the feed's own count.

use std::fmt;

use crate::record::Source;

/// Whole-ingest rejection. The ingest produced no records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntelError {
    /// Caller supplied empty provenance (`recorded_at` or
    /// `origin_label`). Anonymous intel is refused: every snapshot
    /// must say where it came from and when it was recorded.
    EmptyProvenance(&'static str),
    /// Input exceeds the documented size cap.
    InputTooLarge {
        /// Actual input size in bytes.
        bytes: usize,
        /// Cap in bytes.
        cap: usize,
    },
    /// Input is not valid UTF-8 (CSV path; JSON is checked by
    /// `serde_json`).
    NotUtf8 {
        /// Source whose parser rejected the input.
        source: Source,
    },
    /// Input is not well-formed JSON for this source.
    MalformedJson {
        /// Source whose parser rejected the input.
        source: Source,
        /// Parser detail (position/message from `serde_json`).
        detail: String,
    },
    /// Input parsed but its document shape violates the feed
    /// contract (count mismatch, unknown version, wrong header…).
    DocumentRejected {
        /// Source whose parser rejected the input.
        source: Source,
        /// Human-readable reason naming the violated rule.
        reason: String,
    },
    /// A prior lookup was attempted with no query terms at all.
    /// Refused rather than answered with a meaningless `NoMatch`.
    EmptyQuery,
    /// A query term is malformed (e.g. not a CVE/CWE id shape).
    InvalidQuery(String),
}

impl fmt::Display for IntelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntelError::EmptyProvenance(field) => {
                write!(f, "empty provenance field refused: {field}")
            }
            IntelError::InputTooLarge { bytes, cap } => {
                write!(f, "input too large: {bytes} bytes exceeds cap {cap}")
            }
            IntelError::NotUtf8 { source } => {
                write!(f, "{} input is not valid UTF-8", source.as_str())
            }
            IntelError::MalformedJson { source, detail } => {
                write!(f, "{} input is malformed JSON: {detail}", source.as_str())
            }
            IntelError::DocumentRejected { source, reason } => {
                write!(f, "{} document rejected: {reason}", source.as_str())
            }
            IntelError::EmptyQuery => write!(f, "intel query has no terms"),
            IntelError::InvalidQuery(detail) => write!(f, "invalid intel query: {detail}"),
        }
    }
}

impl std::error::Error for IntelError {}

/// One record a parser refused, with the reason. Skip accounting is
/// part of every ingest result; a non-empty skip list is evidence,
/// not an error — but it is never hidden.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SkippedRecord {
    /// Source the record came from.
    pub source: Source,
    /// Zero-based index of the record within its document (array
    /// index for JSON feeds, data-row index for CSV).
    pub index: usize,
    /// Identifier if one could be read before rejection
    /// (e.g. the malformed CVE id), else `None`.
    pub identifier: Option<String>,
    /// Why the record was refused.
    pub reason: String,
}
