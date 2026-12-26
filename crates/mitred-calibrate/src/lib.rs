//! mitred-calibrate — do the Greeks self-calibrate? Now there is a
//! mechanism by which they *can*, with the evidence bar attached.
//!
//! Answer to the originating question (2026-12-18), verified in source
//! before this crate was written (see `docs/self-calibration.md`):
//! **no** — in `mitred-economics`, delta/vega are analytic functions of
//! asserted inputs (spot, strike, horizon, disclosed risk-free proxy,
//! loss-curve volatility), gamma/theta/rho do not exist, the implied
//! volatility solver recovers the volatility that was fed in (it inverts
//! the crate's own premium, so the round-trip is circular as evidence),
//! Almgren–Chriss λ/η are asserted tenant inputs, and `mitred-lean`'s
//! sigma level is computed from a supplied SPC baseline — none of them
//! consume settled outcomes. `mitred-eval` scores itself (Brier/log-loss)
//! and `mitred-complexity` can suggest calibration, but nothing feeds
//! back into the pricing/scheduling/lean parameters.
//!
//! This crate is that feedback path, plain-data only (no sibling deps):
//!
//! * [`bsm`] — price + all five Greeks (delta/gamma/vega/theta/rho),
//!   analytic, same conventions as `mitred-economics::bsm` (call on a
//!   lognormal loss process; S = residual loss exposure, K = mitigation
//!   cost, quarter horizon, disclosed risk-free proxy), plus an
//!   implied-volatility solver (Newton with bisection fallback,
//!   fail-closed `NoSolution`).
//! * [`state`] — [`state::ParameterState`]: every parameter carries
//!   `{value, calibration_state, evidence_count, last_updated, bounds}`.
//!   Below [`state::MIN_SETTLED_DEFAULT`] settled outcomes an update is
//!   **refused** and the parameter stays `UNCALIBRATED`. A fitted
//!   parameter is `FITTED_UNVERIFIED` until the held-out harness shows
//!   improvement; only then may it be labelled `HELD_OUT_VERIFIED`.
//! * [`ac`] — Almgren–Chriss λ (risk aversion), η (temporary impact),
//!   γ (permanent impact) updated from remediation outcomes
//!   (predicted vs realised disruption cost / accrual / duration),
//!   bounded per update, refused on thin data.
//! * [`lean`] — DPMO, defect rate and sigma level computed from a
//!   *measured* confusion matrix (both unshifted Z and the +1.5-shift
//!   convention, labelled as convention), DMAIC phase metrics from
//!   counts. Zero denominators refuse; no asserted sigma anywhere.
//! * [`harness`] — the falsifiability harness: fit on a train settled
//!   set, measure Brier / log-loss / expected-loss ranking accuracy on
//!   held-out settled cases against the uncalibrated baseline. The
//!   harness can and does return `NoImprovement`, and that closure is
//!   recorded in the report, not smoothed over.
//!
//! * [`substantiation`] — independent operational evidence that a
//!   remediation changed the outcome: expected-vs-substantiated
//!   mitigation at a checkpoint, fail-closed validation, named
//!   divergence, remaining-exposure repricing, and ingestion as
//!   settled outcomes under the same minimum-settled floor
//!   (inconclusive checkpoints carry no calibration weight).
//!
//! Honesty contract: the mapping from settled finding outcomes to an
//! "implied" hazard/volatility parameter is an **analogy** (documented
//! in [`state`]), not an identity — there is no traded premium to invert.
//! Every output carries its calibration state, and no real-data claim is
//! made until a settled-outcome corpus exists and beats baseline
//! held-out. Synthetic fixtures prove the harness mechanics only.

#![forbid(unsafe_code)]

pub mod ac;
pub mod bsm;
pub mod harness;
pub mod lean;
pub mod numeric;
pub mod state;
pub mod substantiation;

use serde::{Deserialize, Serialize};
use std::fmt;

/// Typed refusals. Fail-closed: an unprovable number is an error with a
/// reason, never a default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CalibrateError {
    /// Input outside its contracted domain (non-finite, non-positive
    /// spot/strike/time, probability outside [0, 1], ...).
    InvalidInput(String),
    /// Implied-volatility inversion has no solution in the modelled
    /// range (premium at/below the zero-vol floor, at/above the spot
    /// bound, or above the σ cap). Recorded, never clamped into range.
    NoSolution(String),
    /// Too few settled outcomes to adjust a parameter. The parameter is
    /// left untouched and stays UNCALIBRATED.
    InsufficientEvidence { settled: u64, required: u64 },
    /// A rate/sigma was requested over a zero denominator (or a yield of
    /// exactly 0/1, whose Z is infinite — an asserted ∞ sigma is refused).
    ZeroDenominator(String),
}

impl fmt::Display for CalibrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::NoSolution(m) => write!(f, "no solution: {m}"),
            Self::InsufficientEvidence { settled, required } => write!(
                f,
                "insufficient evidence: {settled} settled outcomes, {required} required; \
                 parameter left UNCALIBRATED and unadjusted"
            ),
            Self::ZeroDenominator(m) => write!(f, "zero denominator: {m}"),
        }
    }
}

impl std::error::Error for CalibrateError {}

pub(crate) fn invalid(msg: impl Into<String>) -> CalibrateError {
    CalibrateError::InvalidInput(msg.into())
}

pub(crate) fn require_finite(name: &str, v: f64) -> Result<f64, CalibrateError> {
    if v.is_finite() {
        Ok(v)
    } else {
        Err(invalid(format!("{name} must be finite, got {v}")))
    }
}
