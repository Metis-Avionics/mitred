//! # mitred-eval — the Bayesian eval loop
//!
//! Findings are hypotheses. Evidence updates them. The loop scores itself.
//!
//! - A [`Hypothesis`] is a claim ("this finding is real") with a validated
//!   prior in the open interval (0, 1) — certainty is not representable.
//! - [`EvidenceItem`]s carry a log-likelihood ratio (LLR), provenance, and
//!   a kind (verification outcome, oracle diff, intel verdict, scanner
//!   observation, manual). Updating is log-odds addition:
//!   `posterior_log_odds = prior_log_odds + Σ LLR`, applied in recorded
//!   order, deduplicated by evidence id (identical replay recorded and
//!   ignored; conflicting replay rejected).
//! - [`Verdict`] from posterior: `Verified` ≥ 0.95, `Refuted` ≤ 0.05,
//!   otherwise `Inconclusive` — a first-class state, never coerced.
//!   Inconclusive *evidence* carries LLR exactly 0.0, enforced by type
//!   validation, not convention.
//! - Priors are built from plain-data inputs (severity / confidence /
//!   intel verdict / framework mapping) with documented UNCALIBRATED
//!   constants and per-adjustment rationale strings; a known-exploited
//!   intel verdict raises the prior, a no-match lowers it and raises a
//!   novelty flag instead of closing the candidate.
//! - The loop scores itself with Brier score, log-loss, and reliability
//!   bins over resolved hypotheses — and refuses, with a typed error, to
//!   score an empty or still-unresolved set.
//! - Everything is event-sourced: [`EvalLog`] is append-only, serializes
//!   to JSON Lines, and replaying the events rebuilds identical state.
//!   That log is the evidence record.
//! - State projects deterministically to N-Quads in
//!   `urn:mitred:graph:findings` for the knowledge ontology.
//!
//! Fail-closed throughout: invalid priors/LLRs, sign-contradicting
//! evidence, evidence for unknown or resolved hypotheses, and conflicting
//! evidence-id replays are all typed errors that leave state untouched.

#![forbid(unsafe_code)]

pub mod calibration;
mod error;
mod log;
mod priors;
mod probability;
mod quads;
mod types;

pub use calibration::{
    CalibrationReport, DEFAULT_BIN_COUNT, ReliabilityBin, ResolvedCase, resolved_cases, score,
    score_cases, score_cases_with_bins, score_with_bins,
};
pub use error::{EvalError, ScoringError};
pub use log::{EvalEvent, EvalLog, EvalState, HypothesisRecord, RecordOutcome};
pub use priors::{
    Confidence, PriorAssessment, PriorInputs, Severity, assess_prior, prior_constants,
};
pub use probability::{MAX_LOG_ODDS, Probability};
pub use quads::{FINDINGS_GRAPH, to_n_quads, to_n_quads_with};
pub use types::{
    DEFAULT_REFUTED_THRESHOLD, DEFAULT_VERIFIED_THRESHOLD, EvidenceItem, EvidenceKind, Hypothesis,
    HypothesisState, IntelVerdict, MAX_ABS_LLR, Resolution, ResolutionOutcome, Thresholds, Verdict,
    VerificationVerdict, suggested_llr,
};
