//! Plain-data candidate records. No cross-crate dependency: the eval loop /
//! verification layer hand candidates over as these structs (or JSONL), and
//! this crate never reaches back into their state.
//!
//! A candidate is **settled** only when both sides are decisive:
//! the predicted verdict (from the Bayesian eval loop) is `Verified` or
//! `Refuted`, and the verification outcome (ground truth, oracle vs port)
//! is `Verified` or `Refuted`. If either side is `Inconclusive` the
//! candidate is tracked separately and **never** forced into the confusion
//! matrix — inconclusive is a first-class state, not a rounding error.

use serde::{Deserialize, Serialize};

use crate::error::ComplexityError;

/// What the eval loop predicted before settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredictedVerdict {
    /// Predicted real (posterior at/above the verified threshold).
    Verified,
    /// Predicted not real (posterior at/below the refuted threshold).
    Refuted,
    /// Posterior between thresholds. Tracked, never forced into the matrix.
    Inconclusive,
}

impl PredictedVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            PredictedVerdict::Verified => "verified",
            PredictedVerdict::Refuted => "refuted",
            PredictedVerdict::Inconclusive => "inconclusive",
        }
    }
}

/// Ground truth from the verification layer (oracle differential outcome).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    /// The finding is real.
    Verified,
    /// The finding is not real.
    Refuted,
    /// Verification could not decide. Tracked, never forced into the matrix.
    Inconclusive,
}

impl VerificationOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationOutcome::Verified => "verified",
            VerificationOutcome::Refuted => "refuted",
            VerificationOutcome::Inconclusive => "inconclusive",
        }
    }
}

/// Severity slice dimension. Plain data; ordering is declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Where the candidate came from. The GNN-vs-deterministic slice is the one
/// that tells Leo whether the learned proposer earns its keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateSource {
    /// Proposed by a GNN / learned model (e.g. MITRED-MATCHGORITHM).
    Gnn,
    /// Proposed by a deterministic scanner / rule / graph query.
    Deterministic,
    /// Anything else, labelled. Never silently bucketed as either above.
    Other(String),
}

impl CandidateSource {
    /// Canonical slice key: `gnn`, `deterministic`, or `other:<label>`.
    pub fn slice_key(&self) -> String {
        match self {
            CandidateSource::Gnn => "gnn".to_owned(),
            CandidateSource::Deterministic => "deterministic".to_owned(),
            CandidateSource::Other(label) => format!("other:{label}"),
        }
    }
}

/// Complexity band of the candidate's graph neighbourhood at prediction
/// time (see `graph` module for the documented, UNCALIBRATED thresholds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplexityBand {
    Low,
    Medium,
    High,
}

impl ComplexityBand {
    pub fn as_str(self) -> &'static str {
        match self {
            ComplexityBand::Low => "low",
            ComplexityBand::Medium => "medium",
            ComplexityBand::High => "high",
        }
    }
}

/// How a candidate lands relative to the confusion matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    TruePositive,
    FalsePositive,
    FalseNegative,
    TrueNegative,
    /// Predicted inconclusive, ground truth decisive.
    InconclusivePredicted,
    /// Predicted decisive, ground truth inconclusive.
    InconclusiveGroundTruth,
    /// Both sides inconclusive.
    InconclusiveBoth,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Classification::TruePositive => "true_positive",
            Classification::FalsePositive => "false_positive",
            Classification::FalseNegative => "false_negative",
            Classification::TrueNegative => "true_negative",
            Classification::InconclusivePredicted => "inconclusive_predicted",
            Classification::InconclusiveGroundTruth => "inconclusive_ground_truth",
            Classification::InconclusiveBoth => "inconclusive_both",
        }
    }

    /// True only for the four matrix cells.
    pub fn is_settled(self) -> bool {
        matches!(
            self,
            Classification::TruePositive
                | Classification::FalsePositive
                | Classification::FalseNegative
                | Classification::TrueNegative
        )
    }
}

/// One settled (or inconclusive) candidate, as plain data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettledCandidate {
    /// Stable candidate / finding id. Dedup and conflict key in the log.
    pub candidate_id: String,
    /// Eval-loop prediction before settlement.
    pub predicted: PredictedVerdict,
    /// Verification outcome: ground truth.
    pub ground_truth: VerificationOutcome,
    /// Framework slice, e.g. `attack`, `atlas`, `d3fend`, `capec`, `cwe`.
    /// Free plain string (the ontology owns the vocabulary), non-empty.
    pub framework: String,
    pub severity: Severity,
    pub source: CandidateSource,
    /// Complexity band at prediction time, if graph context existed.
    /// `None` is counted as unknown-band in slices — never guessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complexity_band: Option<ComplexityBand>,
    /// When settlement was recorded (opaque timestamp string, non-empty;
    /// this crate does not parse clocks).
    pub recorded_at: String,
    /// Provenance pointer (capture id, readout path, …), non-empty.
    pub provenance: String,
}

impl SettledCandidate {
    pub fn validate(&self) -> Result<(), ComplexityError> {
        for (field, value) in [
            ("candidate_id", &self.candidate_id),
            ("framework", &self.framework),
            ("recorded_at", &self.recorded_at),
            ("provenance", &self.provenance),
        ] {
            if value.trim().is_empty() {
                return Err(ComplexityError::InvalidCandidate {
                    field,
                    reason: "must be non-empty".to_owned(),
                });
            }
        }
        if let CandidateSource::Other(label) = &self.source
            && label.trim().is_empty()
        {
            return Err(ComplexityError::InvalidCandidate {
                field: "source",
                reason: "other-source label must be non-empty".to_owned(),
            });
        }
        Ok(())
    }

    /// Matrix cell, or which side was inconclusive. The whole point:
    /// inconclusive on either side never becomes a TP/FP/FN/TN.
    pub fn classification(&self) -> Classification {
        use PredictedVerdict as P;
        use VerificationOutcome as V;
        match (self.predicted, self.ground_truth) {
            (P::Verified, V::Verified) => Classification::TruePositive,
            (P::Verified, V::Refuted) => Classification::FalsePositive,
            (P::Refuted, V::Verified) => Classification::FalseNegative,
            (P::Refuted, V::Refuted) => Classification::TrueNegative,
            (P::Inconclusive, V::Inconclusive) => Classification::InconclusiveBoth,
            (P::Inconclusive, _) => Classification::InconclusivePredicted,
            (_, V::Inconclusive) => Classification::InconclusiveGroundTruth,
        }
    }

    pub fn is_settled(&self) -> bool {
        self.classification().is_settled()
    }
}
