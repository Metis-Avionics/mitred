//! Typed refusals. Fail-closed is a type-level habit here: a metric with a
//! zero denominator, a calibration suggestion from too few settled
//! candidates, or a malformed snapshot line is an `Err` the caller must
//! handle — never a NaN, never a fake 0.0, never a silently skipped row.

use std::fmt;

/// Which metric refused, so a report can name the gap instead of hiding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    Precision,
    Recall,
    F1,
    Specificity,
    FalsePositiveRate,
    FalseNegativeRate,
    Accuracy,
    InconclusiveRate,
    SettledRate,
    Density,
    MeanDegree,
    WilsonInterval,
}

impl Metric {
    pub fn as_str(self) -> &'static str {
        match self {
            Metric::Precision => "precision",
            Metric::Recall => "recall",
            Metric::F1 => "f1",
            Metric::Specificity => "specificity",
            Metric::FalsePositiveRate => "false_positive_rate",
            Metric::FalseNegativeRate => "false_negative_rate",
            Metric::Accuracy => "accuracy",
            Metric::InconclusiveRate => "inconclusive_rate",
            Metric::SettledRate => "settled_rate",
            Metric::Density => "density",
            Metric::MeanDegree => "mean_degree",
            Metric::WilsonInterval => "wilson_interval",
        }
    }
}

impl fmt::Display for Metric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A metric could not be computed from the counts at hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricError {
    /// Denominator was zero. The metric is undefined, not 0.
    ZeroDenominator { metric: Metric },
    /// successes > trials is not a proportion.
    SuccessesExceedTrials { successes: u64, trials: u64 },
    /// z must be finite and > 0.
    InvalidZ,
}

impl fmt::Display for MetricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetricError::ZeroDenominator { metric } => {
                write!(f, "{metric} is undefined: zero denominator")
            }
            MetricError::SuccessesExceedTrials { successes, trials } => {
                write!(f, "successes {successes} exceed trials {trials}")
            }
            MetricError::InvalidZ => write!(f, "Wilson z must be finite and > 0"),
        }
    }
}

impl std::error::Error for MetricError {}

/// Everything this crate can refuse.
#[derive(Debug, Clone, PartialEq)]
pub enum ComplexityError {
    /// A candidate field failed validation (empty id, empty framework, …).
    InvalidCandidate { field: &'static str, reason: String },
    /// Same candidate id twice in one candidate set (slice builder).
    DuplicateCandidate { candidate_id: String },
    /// Same candidate id, different payload, in the event log. State is
    /// left untouched; a settled record is never silently overwritten.
    ConflictingCandidate { candidate_id: String },
    /// Metric refusal (zero denominator etc.).
    Metric(MetricError),
    /// Calibration evidence refused: too few settled candidates to suggest
    /// any adjustment. No delta is invented from a tiny sample.
    InsufficientEvidence { settled: u64, required: u64 },
    /// Caller-supplied configuration is out of range.
    InvalidConfig { field: &'static str, reason: String },
    /// A snapshot / edge-list / JSONL line did not parse. 1-based line.
    Parse { line: usize, reason: String },
    /// Graph features refused: no nodes at all.
    EmptyGraph,
    /// A graph input (node id, edge endpoint) failed validation.
    InvalidGraphInput { reason: String },
}

impl fmt::Display for ComplexityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComplexityError::InvalidCandidate { field, reason } => {
                write!(f, "invalid candidate field {field}: {reason}")
            }
            ComplexityError::DuplicateCandidate { candidate_id } => {
                write!(
                    f,
                    "duplicate candidate id {candidate_id:?} in candidate set"
                )
            }
            ComplexityError::ConflictingCandidate { candidate_id } => {
                write!(
                    f,
                    "candidate id {candidate_id:?} already recorded with a different payload"
                )
            }
            ComplexityError::Metric(e) => write!(f, "{e}"),
            ComplexityError::InsufficientEvidence { settled, required } => write!(
                f,
                "insufficient evidence: {settled} settled candidates, {required} required; \
                 no calibration adjustment suggested"
            ),
            ComplexityError::InvalidConfig { field, reason } => {
                write!(f, "invalid config field {field}: {reason}")
            }
            ComplexityError::Parse { line, reason } => {
                write!(f, "parse error on line {line}: {reason}")
            }
            ComplexityError::EmptyGraph => write!(f, "graph has no nodes"),
            ComplexityError::InvalidGraphInput { reason } => {
                write!(f, "invalid graph input: {reason}")
            }
        }
    }
}

impl std::error::Error for ComplexityError {}

impl From<MetricError> for ComplexityError {
    fn from(e: MetricError) -> Self {
        ComplexityError::Metric(e)
    }
}
