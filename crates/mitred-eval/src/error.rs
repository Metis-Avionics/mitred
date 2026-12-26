//! Typed, fail-closed errors. Every rejection path in the eval loop is one
//! of these; nothing is coerced, defaulted, or silently dropped.

use std::fmt;

/// Errors from constructing or applying eval-loop values.
#[derive(Debug, Clone, PartialEq)]
pub enum EvalError {
    /// Probability outside the open interval (0, 1), or non-finite.
    /// Certainty (0 or 1) is rejected by design: a prior or posterior of
    /// exactly 0/1 can never be moved by evidence (Cromwell's rule).
    InvalidProbability(f64),
    /// An identifier was empty or contained control characters.
    InvalidId { field: &'static str, value: String },
    /// A required text field was empty (after trimming).
    EmptyField { field: &'static str },
    /// Log-likelihood ratio was non-finite or beyond [`crate::MAX_ABS_LLR`].
    InvalidLlr(f64),
    /// The LLR's sign contradicts the evidence kind (e.g. a `Verified`
    /// outcome carrying negative evidence, or an `Inconclusive` outcome
    /// carrying non-zero evidence). Inconclusive evidence must move the
    /// posterior by exactly nothing; it is never coerced into a lean.
    InconsistentEvidence { reason: String },
    /// Evidence or resolution referenced an unregistered hypothesis.
    UnknownHypothesis(String),
    /// A hypothesis id was registered twice.
    DuplicateHypothesis(String),
    /// An evidence id was replayed with a *different* payload. Identical
    /// replay is recorded and ignored; conflicting replay is rejected.
    ConflictingEvidenceId(String),
    /// Resolution attempted on an already-resolved hypothesis.
    AlreadyResolved(String),
    /// Evidence recorded after resolution. The posterior at resolution is
    /// frozen for scoring; late evidence must open a new hypothesis.
    EvidenceAfterResolution(String),
    /// Verdict thresholds were not `0 < refuted < 0.5 < verified < 1`.
    InvalidThresholds { verified_at: f64, refuted_at: f64 },
    /// A JSON-lines event log line failed to parse or validate.
    JsonLine { line: usize, message: String },
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProbability(p) => {
                write!(f, "probability {p} is not in the open interval (0, 1)")
            }
            Self::InvalidId { field, value } => {
                write!(
                    f,
                    "{field} id {value:?} is empty or contains control characters"
                )
            }
            Self::EmptyField { field } => write!(f, "{field} must not be empty"),
            Self::InvalidLlr(llr) => write!(
                f,
                "log-likelihood ratio {llr} is non-finite or exceeds ±{}",
                crate::MAX_ABS_LLR
            ),
            Self::InconsistentEvidence { reason } => {
                write!(f, "evidence kind and LLR disagree: {reason}")
            }
            Self::UnknownHypothesis(id) => write!(f, "unknown hypothesis {id:?}"),
            Self::DuplicateHypothesis(id) => write!(f, "hypothesis {id:?} already registered"),
            Self::ConflictingEvidenceId(id) => {
                write!(f, "evidence id {id:?} replayed with a different payload")
            }
            Self::AlreadyResolved(id) => write!(f, "hypothesis {id:?} is already resolved"),
            Self::EvidenceAfterResolution(id) => {
                write!(f, "evidence for resolved hypothesis {id:?} rejected")
            }
            Self::InvalidThresholds {
                verified_at,
                refuted_at,
            } => write!(
                f,
                "thresholds must satisfy 0 < refuted ({refuted_at}) < 0.5 < verified ({verified_at}) < 1"
            ),
            Self::JsonLine { line, message } => {
                write!(f, "event log line {line}: {message}")
            }
        }
    }
}

impl std::error::Error for EvalError {}

/// Errors from scoring the loop against resolved outcomes. Scoring refuses
/// rather than fabricating a number: no NaN, no empty-set average, no
/// silently scoring a cherry-picked resolved subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScoringError {
    /// No resolved cases to score.
    Empty,
    /// The state still has open hypotheses; scoring now would bias the
    /// calibration picture toward whichever findings resolved first.
    /// Ids are sorted (deterministic).
    Unresolved { hypothesis_ids: Vec<String> },
    /// Reliability-bin count outside 1..=100.
    InvalidBinCount(usize),
}

impl fmt::Display for ScoringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "no resolved hypotheses to score"),
            Self::Unresolved { hypothesis_ids } => write!(
                f,
                "refusing to score: {} unresolved hypotheses: {}",
                hypothesis_ids.len(),
                hypothesis_ids.join(", ")
            ),
            Self::InvalidBinCount(n) => {
                write!(f, "reliability bin count {n} is outside 1..=100")
            }
        }
    }
}

impl std::error::Error for ScoringError {}
