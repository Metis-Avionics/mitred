//! Parameter state and the outcome-feedback update rule.
//!
//! Every calibratable parameter is a [`ParameterState`]: value +
//! calibration state + evidence count + last-updated stamp + hard
//! bounds. The state machine is one-way and evidence-gated:
//!
//! ```text
//! UNCALIBRATED ──(≥ min settled outcomes, bounded update applied)──▶ FITTED_UNVERIFIED
//! FITTED_UNVERIFIED ──(held-out harness beats baseline)──▶ HELD_OUT_VERIFIED
//! ```
//!
//! Below the minimum settled count (default
//! [`MIN_SETTLED_DEFAULT`] = 30) an update is **refused**
//! ([`CalibrateError::InsufficientEvidence`]) and the parameter is left
//! bit-for-bit untouched — no bounded-but-labelled fudge on thin data.
//! Fitted is not verified: fitting train data is exactly what
//! overfitting looks like, so the label says so until
//! [`crate::harness`] promotes it.
//!
//! ## The settled-outcome → implied-parameter mapping (analogy, stated limits)
//!
//! There is no traded premium in cyber loss, so nothing here is an
//! implied vol in the market sense. The analogy is: *observed settled
//! outcomes imply the parameter that would have made the predictions
//! consistent with what happened*, the same inversion shape as
//! implied vol from an observed premium. Two documented rules:
//!
//! * **Implied hazard multiplier** `m = p̄_obs / p̄_pred`, where
//!   `p̄_obs` is the Beta(1,1)-smoothed realised rate
//!   `(hits+1)/(n+2)` and `p̄_pred` the mean predicted probability.
//!   `m > 1`: findings settle true more often than predicted — hazard
//!   was understated. Applied multiplicatively to a hazard-rate
//!   parameter, per-update factor bounded to [0.25, 4].
//! * **Implied volatility scale** `s = √(MSE / mean p(1−p))`, the ratio
//!   of realised prediction-error variance to the Bernoulli variance
//!   the predictions themselves imply. `s > 1`: outcomes are more
//!   dispersed than the predicted probabilities claim — σ was
//!   understated. Applied multiplicatively to σ, per-update factor
//!   bounded to [0.5, 2].
//!
//! Limits, honestly: settled findings are not iid draws from a
//! lognormal process; selection effects (which findings get verified),
//! correlated findings on one surface, and regime change all break the
//! analogy. That is why the parameter stays `FITTED_UNVERIFIED` — and
//! the whole mapping stays labelled UNCALIBRATED as a *claim* — until
//! held-out settled data shows the update actually improves Brier /
//! log-loss over the uncalibrated baseline ([`crate::harness`]).

use crate::{CalibrateError, invalid, require_finite};
use serde::{Deserialize, Serialize};

/// Default minimum settled outcomes before any parameter may move.
/// 30 is a floor for a rate estimate to mean anything at all, not a
/// sufficiency claim; callers may raise it, and the harness verdict —
/// not this count — is what verifies calibration.
pub const MIN_SETTLED_DEFAULT: u64 = 30;

/// Calibration state carried by every parameter and every output
/// computed from one. Serialised in the shouting form reports use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CalibrationState {
    /// Asserted input, or fitted on too little data (refused). No
    /// outcome evidence stands behind the value.
    Uncalibrated,
    /// Updated from ≥ minimum settled outcomes; held-out improvement
    /// NOT yet demonstrated. A fit, not a proof.
    FittedUnverified,
    /// The held-out harness measured improvement over the uncalibrated
    /// baseline on settled cases the fit never saw.
    HeldOutVerified,
}

impl CalibrationState {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Uncalibrated => "UNCALIBRATED",
            Self::FittedUnverified => "FITTED_UNVERIFIED",
            Self::HeldOutVerified => "HELD_OUT_VERIFIED",
        }
    }
}

/// One calibratable parameter with its evidence bookkeeping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParameterState {
    /// e.g. `"bsm_volatility"`, `"hazard_multiplier"`, `"ac_lambda"`.
    pub name: String,
    pub value: f64,
    pub calibration_state: CalibrationState,
    /// Settled outcomes that have been folded into `value` so far.
    pub evidence_count: u64,
    /// Caller-supplied timestamp of the last applied update (this crate
    /// owns no clock; determinism beats wall time). `None` = never updated.
    pub last_updated: Option<String>,
    /// Hard bounds the value may never leave, whatever outcomes say.
    pub lower_bound: f64,
    pub upper_bound: f64,
}

impl ParameterState {
    /// A fresh asserted parameter: UNCALIBRATED, zero evidence.
    pub fn asserted(
        name: impl Into<String>,
        value: f64,
        lower_bound: f64,
        upper_bound: f64,
    ) -> Result<Self, CalibrateError> {
        require_finite("value", value)?;
        require_finite("lower_bound", lower_bound)?;
        require_finite("upper_bound", upper_bound)?;
        if lower_bound > upper_bound || !(lower_bound..=upper_bound).contains(&value) {
            return Err(invalid(format!(
                "value {value} outside bounds [{lower_bound}, {upper_bound}]"
            )));
        }
        Ok(Self {
            name: name.into(),
            value,
            calibration_state: CalibrationState::Uncalibrated,
            evidence_count: 0,
            last_updated: None,
            lower_bound,
            upper_bound,
        })
    }

    /// Apply a bounded multiplicative update factor. Refuses (leaving
    /// `self` untouched) on thin evidence; clamps the factor to
    /// `[factor_lo, factor_hi]` and the result to the parameter bounds;
    /// records evidence and stamp; demotes a previously verified
    /// parameter back to FITTED_UNVERIFIED (new data, new fit — the old
    /// verification does not cover the new value).
    pub fn apply_bounded_factor(
        &mut self,
        factor: f64,
        settled_in_batch: u64,
        min_settled: u64,
        factor_lo: f64,
        factor_hi: f64,
        updated_at: &str,
    ) -> Result<UpdateRecord, CalibrateError> {
        require_finite("factor", factor)?;
        if settled_in_batch < min_settled {
            return Err(CalibrateError::InsufficientEvidence {
                settled: settled_in_batch,
                required: min_settled,
            });
        }
        let bounded = factor.clamp(factor_lo, factor_hi);
        let before = self.value;
        let after = (before * bounded).clamp(self.lower_bound, self.upper_bound);
        self.value = after;
        self.evidence_count += settled_in_batch;
        self.last_updated = Some(updated_at.to_string());
        self.calibration_state = CalibrationState::FittedUnverified;
        Ok(UpdateRecord {
            parameter: self.name.clone(),
            value_before: before,
            value_after: after,
            factor_requested: factor,
            factor_applied: if before != 0.0 {
                after / before
            } else {
                bounded
            },
            factor_was_bounded: (bounded - factor).abs() > 0.0
                || (after - before * bounded).abs() > 0.0,
            settled_in_batch,
            evidence_count_total: self.evidence_count,
            calibration_state: self.calibration_state,
            updated_at: updated_at.to_string(),
        })
    }

    /// Promote to HELD_OUT_VERIFIED. Only the harness verdict should
    /// call this, and only on measured held-out improvement; the
    /// parameter must already be fitted (promoting an asserted value
    /// would launder it).
    pub fn mark_held_out_verified(&mut self) -> Result<(), CalibrateError> {
        if self.calibration_state == CalibrationState::Uncalibrated {
            return Err(invalid(format!(
                "parameter {} is UNCALIBRATED; held-out verification cannot promote an unfitted value",
                self.name
            )));
        }
        self.calibration_state = CalibrationState::HeldOutVerified;
        Ok(())
    }
}

/// What one applied update did — the audit row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateRecord {
    pub parameter: String,
    pub value_before: f64,
    pub value_after: f64,
    pub factor_requested: f64,
    pub factor_applied: f64,
    pub factor_was_bounded: bool,
    pub settled_in_batch: u64,
    pub evidence_count_total: u64,
    pub calibration_state: CalibrationState,
    pub updated_at: String,
}

/// One settled finding outcome: what the loop predicted, what happened.
/// Plain data — the caller maps its eval-loop records into this shape.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SettledOutcome {
    /// Predicted probability the finding was real / would materialise,
    /// as recorded *before* settlement. In [0, 1].
    pub predicted_probability: f64,
    /// Did it settle true?
    pub occurred: bool,
}

fn validate_outcomes(outcomes: &[SettledOutcome]) -> Result<(), CalibrateError> {
    for (i, o) in outcomes.iter().enumerate() {
        require_finite("predicted_probability", o.predicted_probability)?;
        if !(0.0..=1.0).contains(&o.predicted_probability) {
            return Err(invalid(format!(
                "outcome {i}: predicted_probability {} outside [0, 1]",
                o.predicted_probability
            )));
        }
    }
    Ok(())
}

/// Implied hazard multiplier from settled outcomes (see module docs).
/// Pure measurement — applying it is [`ParameterState::apply_bounded_factor`]'s
/// job, with its thin-data refusal. This function itself refuses only
/// degenerate input (empty batch, all-zero predictions).
pub fn implied_hazard_multiplier(outcomes: &[SettledOutcome]) -> Result<f64, CalibrateError> {
    validate_outcomes(outcomes)?;
    if outcomes.is_empty() {
        return Err(CalibrateError::ZeroDenominator(
            "implied hazard multiplier over zero settled outcomes".to_string(),
        ));
    }
    let n = outcomes.len() as f64;
    let hits = outcomes.iter().filter(|o| o.occurred).count() as f64;
    let observed = (hits + 1.0) / (n + 2.0); // Beta(1,1) smoothing
    let predicted = outcomes
        .iter()
        .map(|o| o.predicted_probability)
        .sum::<f64>()
        / n;
    if predicted <= 0.0 {
        return Err(CalibrateError::ZeroDenominator(
            "mean predicted probability is zero; hazard ratio undefined".to_string(),
        ));
    }
    Ok(observed / predicted)
}

/// Implied volatility scale from settled outcomes (see module docs):
/// √(realised MSE / mean Bernoulli variance implied by predictions).
pub fn implied_volatility_scale(outcomes: &[SettledOutcome]) -> Result<f64, CalibrateError> {
    validate_outcomes(outcomes)?;
    if outcomes.is_empty() {
        return Err(CalibrateError::ZeroDenominator(
            "implied volatility scale over zero settled outcomes".to_string(),
        ));
    }
    let n = outcomes.len() as f64;
    let mse = outcomes
        .iter()
        .map(|o| {
            let y = if o.occurred { 1.0 } else { 0.0 };
            (y - o.predicted_probability).powi(2)
        })
        .sum::<f64>()
        / n;
    let implied_var = outcomes
        .iter()
        .map(|o| o.predicted_probability * (1.0 - o.predicted_probability))
        .sum::<f64>()
        / n;
    if implied_var <= 0.0 {
        return Err(CalibrateError::ZeroDenominator(
            "predictions are all 0/1; implied Bernoulli variance is zero".to_string(),
        ));
    }
    Ok((mse / implied_var).sqrt())
}

/// Convenience: fold a settled batch into a volatility parameter via
/// the implied-vol scale, bounded to [0.5, 2] per update, refused
/// below `min_settled`. Returns the audit record.
pub fn calibrate_volatility(
    sigma: &mut ParameterState,
    outcomes: &[SettledOutcome],
    min_settled: u64,
    updated_at: &str,
) -> Result<UpdateRecord, CalibrateError> {
    if (outcomes.len() as u64) < min_settled {
        return Err(CalibrateError::InsufficientEvidence {
            settled: outcomes.len() as u64,
            required: min_settled,
        });
    }
    let scale = implied_volatility_scale(outcomes)?;
    sigma.apply_bounded_factor(
        scale,
        outcomes.len() as u64,
        min_settled,
        0.5,
        2.0,
        updated_at,
    )
}

/// Convenience: fold a settled batch into a hazard parameter via the
/// implied hazard multiplier, bounded to [0.25, 4] per update.
pub fn calibrate_hazard(
    hazard: &mut ParameterState,
    outcomes: &[SettledOutcome],
    min_settled: u64,
    updated_at: &str,
) -> Result<UpdateRecord, CalibrateError> {
    if (outcomes.len() as u64) < min_settled {
        return Err(CalibrateError::InsufficientEvidence {
            settled: outcomes.len() as u64,
            required: min_settled,
        });
    }
    let m = implied_hazard_multiplier(outcomes)?;
    hazard.apply_bounded_factor(m, outcomes.len() as u64, min_settled, 0.25, 4.0, updated_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(n: usize, p: f64, hits: usize) -> Vec<SettledOutcome> {
        (0..n)
            .map(|i| SettledOutcome {
                predicted_probability: p,
                occurred: i < hits,
            })
            .collect()
    }

    #[test]
    fn calibration_refused_on_thin_data_parameter_untouched() {
        let mut sigma = ParameterState::asserted("bsm_volatility", 0.4, 0.01, 3.0).unwrap();
        let before = sigma.clone();
        // 29 settled: one short of the default floor.
        let err = calibrate_volatility(
            &mut sigma,
            &batch(29, 0.2, 20),
            MIN_SETTLED_DEFAULT,
            "2026-12-18",
        )
        .unwrap_err();
        assert_eq!(
            err,
            CalibrateError::InsufficientEvidence {
                settled: 29,
                required: 30
            }
        );
        assert_eq!(sigma, before, "refused update must not move the parameter");
        assert_eq!(sigma.calibration_state, CalibrationState::Uncalibrated);
    }

    #[test]
    fn implied_parameters_move_in_the_documented_direction() {
        // Predicted 0.2, realised 0.5 over 100: hazard understated.
        let outcomes = batch(100, 0.2, 50);
        let m = implied_hazard_multiplier(&outcomes).unwrap();
        // (51/102)/0.2 = 0.5/0.2 = 2.5 exactly.
        assert!((m - 2.5).abs() < 1e-12, "m={m}");
        // MSE = 0.5·0.64 + 0.5·0.04 = 0.34; implied var = 0.16;
        // scale = √(0.34/0.16) = √2.125 ≈ 1.4577.
        let s = implied_volatility_scale(&outcomes).unwrap();
        assert!((s - 2.125_f64.sqrt()).abs() < 1e-12, "s={s}");

        let mut sigma = ParameterState::asserted("bsm_volatility", 0.4, 0.01, 3.0).unwrap();
        let rec =
            calibrate_volatility(&mut sigma, &outcomes, MIN_SETTLED_DEFAULT, "2026-12-18").unwrap();
        assert!(sigma.value > 0.4, "under-dispersed predictions raise σ");
        assert_eq!(sigma.calibration_state, CalibrationState::FittedUnverified);
        assert_eq!(sigma.evidence_count, 100);
        assert_eq!(rec.calibration_state, CalibrationState::FittedUnverified);

        // Well-calibrated batch: predicted 0.5, realised 0.5 → scale 1.
        let calm = batch(100, 0.5, 50);
        assert!((implied_volatility_scale(&calm).unwrap() - 1.0).abs() < 1e-12);
        assert!((implied_hazard_multiplier(&calm).unwrap() - 1.0).abs() < 1e-12);
    }

    #[test]
    fn updates_are_bounded_and_verification_cannot_launder_asserted_values() {
        // Extreme batch: predicted 0.01, all occurred → huge raw scale,
        // per-update factor must clamp to 2.
        let outcomes = batch(100, 0.01, 100);
        let mut sigma = ParameterState::asserted("bsm_volatility", 0.4, 0.01, 3.0).unwrap();
        let rec = calibrate_volatility(&mut sigma, &outcomes, MIN_SETTLED_DEFAULT, "t").unwrap();
        assert!(rec.factor_requested > 2.0);
        assert!(rec.factor_was_bounded);
        assert!((sigma.value - 0.8).abs() < 1e-12);

        let mut asserted = ParameterState::asserted("hazard", 1.0, 0.1, 10.0).unwrap();
        assert!(asserted.mark_held_out_verified().is_err());
        sigma.mark_held_out_verified().unwrap();
        assert_eq!(sigma.calibration_state, CalibrationState::HeldOutVerified);
        // A fresh fit demotes: old verification doesn't cover new value.
        calibrate_volatility(&mut sigma, &batch(50, 0.5, 25), MIN_SETTLED_DEFAULT, "t2").unwrap();
        assert_eq!(sigma.calibration_state, CalibrationState::FittedUnverified);
    }
}
