//! [`Probability`]: a validated f64 in the open interval (0, 1), plus the
//! log-odds arithmetic the whole loop runs on.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::EvalError;

/// Saturation bound for posterior log-odds.
///
/// `sigmoid(36) ≈ 1 − 2.3e-16` is still representable below 1.0 in f64, and
/// `sigmoid(−36) ≈ 2.3e-16` is still above 0.0. Clamping the *displayed*
/// posterior at ±36 keeps [`Probability`]'s open-interval invariant true no
/// matter how much evidence accumulates: the loop never claims certainty.
/// The raw (unclamped) log-odds sum is retained in state; only the
/// probability projection saturates. Verdict thresholds (0.95/0.05) are far
/// inside the clamp, so saturation never changes a verdict.
pub const MAX_LOG_ODDS: f64 = 36.0;

/// A probability in the open interval (0, 1). Construction is the only way
/// in, and it validates — including on deserialization.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct Probability(f64);

impl Probability {
    /// Validate `p ∈ (0, 1)`, finite. 0 and 1 are rejected: certainty
    /// cannot be updated by evidence, so it is not representable here.
    pub fn new(p: f64) -> Result<Self, EvalError> {
        if p.is_finite() && p > 0.0 && p < 1.0 {
            Ok(Self(p))
        } else {
            Err(EvalError::InvalidProbability(p))
        }
    }

    pub fn get(self) -> f64 {
        self.0
    }

    /// `ln(p / (1 − p))`.
    pub fn log_odds(self) -> f64 {
        (self.0 / (1.0 - self.0)).ln()
    }

    /// Inverse of [`Probability::log_odds`], saturating at ±[`MAX_LOG_ODDS`]
    /// so the result is always in (0, 1). Non-finite input saturates to the
    /// corresponding bound rather than producing NaN; callers validate LLRs
    /// before they can reach here, so this is a belt-and-braces floor.
    pub fn from_log_odds(log_odds: f64) -> Self {
        let clamped = if log_odds.is_nan() {
            // Unreachable through validated evidence; fail toward maximum
            // uncertainty, never toward a verdict.
            0.0
        } else {
            log_odds.clamp(-MAX_LOG_ODDS, MAX_LOG_ODDS)
        };
        // Numerically stable sigmoid.
        let p = if clamped >= 0.0 {
            1.0 / (1.0 + (-clamped).exp())
        } else {
            let e = clamped.exp();
            e / (1.0 + e)
        };
        // p ∈ (0, 1) by the clamp; debug-assert rather than unwrap so a
        // future constant change fails loudly in tests, not in production.
        debug_assert!(p > 0.0 && p < 1.0, "sigmoid escaped (0,1): {p}");
        Self(p)
    }
}

impl Serialize for Probability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for Probability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let p = f64::deserialize(deserializer)?;
        Probability::new(p).map_err(serde::de::Error::custom)
    }
}

/// Validate an identifier: non-empty, no control characters. Other
/// characters (including `/` and `:` from upstream finding ids) are allowed;
/// the quad emitter percent-encodes them into IRIs deterministically.
pub(crate) fn validate_id(field: &'static str, value: &str) -> Result<(), EvalError> {
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        Err(EvalError::InvalidId {
            field,
            value: value.to_owned(),
        })
    } else {
        Ok(())
    }
}

/// Validate a required free-text field: non-empty after trimming.
pub(crate) fn validate_text(field: &'static str, value: &str) -> Result<(), EvalError> {
    if value.trim().is_empty() {
        Err(EvalError::EmptyField { field })
    } else {
        Ok(())
    }
}
