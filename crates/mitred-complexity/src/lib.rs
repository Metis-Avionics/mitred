//! # mitred-complexity — the complexity engine
//!
//! Attached to the Bayesian eval loop (Leo directive 2026-12-18 01:04):
//! it tracks FP/FN/TP/TN over settled candidates, exports calibration
//! evidence as bounded plain-data suggestions, computes graph/code
//! complexity features, and carries an FN-risk hypothesis it is built
//! to be able to refute.
//!
//! - A candidate is **settled** only when the predicted verdict and the
//!   verification ground truth are both decisive (`Verified`/`Refuted`).
//!   `Inconclusive` on either side is tracked separately — count and
//!   rate beside every matrix — and **never** forced into a cell.
//! - Metrics (precision/recall/F1/FPR/FNR/specificity/…) refuse with a
//!   typed error on zero denominators. No NaN, no fake 0. Wilson score
//!   intervals accompany precision/recall/FNR; slice comparisons are
//!   made on intervals, not point estimates.
//! - Per-slice matrices: framework, severity, source (GNN vs
//!   deterministic vs labelled other), complexity band (unknown band
//!   counted, never guessed).
//! - Calibration export refuses below a configurable minimum settled
//!   count (default 30) with typed `InsufficientEvidence`; above it,
//!   suggestions are bounded log-odds deltas with rationale and basis
//!   counts, Beta-posterior rate estimates under a documented prior,
//!   and an **UNCALIBRATED** label that only measured adjustment
//!   outcomes can remove.
//! - Graph features from N-Quads snapshot text or a plain edge list:
//!   fan-in/fan-out, degree distribution, weakly connected components,
//!   edge/node ratio, cyclomatic-style number, banding by documented
//!   UNCALIBRATED thresholds.
//! - **FN-risk hypothesis, plainly:** complexity predicts where false
//!   negatives hide. Unproven. The band prior adjustment is an
//!   UNCALIBRATED constant, and [`assess_fn_risk`] returns `Refuted`
//!   when high-band FNR intervals separate *below* low-band — the
//!   engine can kill its own hypothesis with its own data.
//! - Event-sourced settled-candidate log: append-only JSONL, dedup by
//!   candidate id, conflicting replays rejected, deterministic replay
//!   and SHA-256 digest, mirroring the eval loop's discipline.
//! - Deterministic sorted N-Quads projection into
//!   `urn:mitred:graph:eval`; undefined metrics emit explicit
//!   `…Undefined` quads instead of silence.
//!
//! Plain data in, plain data out; no cross-crate dependency. The eval
//! loop decides what to apply. See `docs/complexity-engine.md`.

#![forbid(unsafe_code)]

pub mod calibration;
mod error;
pub mod graph;
mod log;
pub mod matrix;
mod quads;
mod types;

pub use calibration::{
    AdjustmentKind, AdjustmentSuggestion, BandFnr, BetaEstimate, CalibrationConfig,
    CalibrationEvidence, DEFAULT_BETA_PRIOR_ALPHA, DEFAULT_BETA_PRIOR_BETA,
    DEFAULT_MAX_ABS_DELTA_LOG_ODDS, DEFAULT_MIN_SETTLED, DEFAULT_REFERENCE_PRIOR,
    DEFAULT_TARGET_RATE, FnRiskAssessment, FnRiskVerdict, assess_fn_risk, beta_estimate,
    calibration_evidence,
};
pub use error::{ComplexityError, Metric, MetricError};
pub use graph::{
    BandThresholds, Edge, FN_RISK_HYPOTHESIS, FN_RISK_PRIOR_ADJUSTMENT_HIGH,
    FN_RISK_PRIOR_ADJUSTMENT_LOW, FN_RISK_PRIOR_ADJUSTMENT_MEDIUM, FnRiskPriorAdjustment,
    GraphFeatures, GraphSnapshot, fn_risk_prior_adjustment,
};
pub use log::{ComplexityEvent, ComplexityLog, RecordOutcome};
pub use matrix::{
    ConfusionMatrix, InconclusiveCounts, SliceReport, WilsonInterval, Z_95, wilson_interval,
};
pub use quads::{EVAL_GRAPH, graph_features_to_n_quads, log_to_n_quads};
pub use types::{
    CandidateSource, Classification, ComplexityBand, PredictedVerdict, SettledCandidate, Severity,
    VerificationOutcome,
};
