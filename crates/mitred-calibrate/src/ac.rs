//! Almgren–Chriss parameter calibration from remediation outcomes.
//!
//! Upstream (`mitred-economics::ac`, verified in source): λ is the
//! tenant's asserted risk appetite, η is constructed as
//! `cutover_cost / exposure²`, and the permanent-impact analog is the
//! expected-loss accrual σ·x while exposure remains. None of them
//! learn from what remediation actually cost. This module is that
//! update, on plain data:
//!
//! * **η (temporary impact)** ← realised vs predicted *disruption*
//!   cost: `factor = mean(realised_disruption / predicted_disruption)`.
//!   Disruption costlier than modelled ⇒ η was understated ⇒ η rises,
//!   which (κ = √(λσ²/η)) smooths future schedules.
//! * **γ (permanent impact)** ← realised vs predicted *accrual*
//!   (expected loss while exposure remained): accrual worse than
//!   modelled ⇒ γ rises. (In upstream terms γ scales the σ accrual
//!   rate; it is kept as its own parameter here so the mapping is a
//!   deliberate integration choice, not a silent re-pricing of σ.)
//! * **λ (risk aversion)** ← realised vs predicted *duration*:
//!   remediation that overruns its schedule held exposure longer than
//!   planned ⇒ λ rises, front-loading future schedules (κ grows).
//!   This direction is a documented heuristic, not an identity —
//!   overruns have causes (scope, staffing) that risk aversion does
//!   not fix, which is exactly why λ stays FITTED_UNVERIFIED until
//!   held-out evidence says the change helped.
//!
//! Every factor is bounded per update to [0.5, 2], every parameter to
//! its hard bounds, and the whole batch is refused below the minimum
//! settled count — all-or-nothing, so a thin batch cannot half-move
//! the schedule shape.

use crate::state::{MIN_SETTLED_DEFAULT, ParameterState, UpdateRecord};
use crate::{CalibrateError, invalid, require_finite};
use serde::{Deserialize, Serialize};

/// The three AC parameters, each with calibration bookkeeping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcParameters {
    /// Risk aversion λ.
    pub lambda: ParameterState,
    /// Temporary-impact coefficient η.
    pub eta_temporary: ParameterState,
    /// Permanent-impact coefficient γ (accrual-rate scale).
    pub gamma_permanent: ParameterState,
}

impl AcParameters {
    /// Asserted starting point (all UNCALIBRATED). Bounds: λ ∈ [0, 10],
    /// η ∈ [1e-12, 1], γ ∈ [0.01, 100] — wide enough not to bind honest
    /// fits, tight enough to refuse runaway feedback.
    pub fn asserted(
        lambda: f64,
        eta_temporary: f64,
        gamma_permanent: f64,
    ) -> Result<Self, CalibrateError> {
        Ok(Self {
            lambda: ParameterState::asserted("ac_lambda", lambda, 0.0, 10.0)?,
            eta_temporary: ParameterState::asserted("ac_eta_temporary", eta_temporary, 1e-12, 1.0)?,
            gamma_permanent: ParameterState::asserted(
                "ac_gamma_permanent",
                gamma_permanent,
                0.01,
                100.0,
            )?,
        })
    }

    /// The AC decay rate κ = √(λ·σ²/η) for a given accrual volatility
    /// σ (upstream convention; γ applied to σ by the caller if the
    /// integration chooses). λ = 0 ⇒ κ = 0 (linear schedule upstream).
    pub fn kappa(&self, sigma_per_day: f64) -> Result<f64, CalibrateError> {
        require_finite("sigma_per_day", sigma_per_day)?;
        if sigma_per_day < 0.0 {
            return Err(invalid("sigma_per_day must be non-negative"));
        }
        if self.eta_temporary.value <= 0.0 {
            return Err(invalid("eta must be positive to form κ"));
        }
        Ok((self.lambda.value * sigma_per_day * sigma_per_day / self.eta_temporary.value).sqrt())
    }
}

/// One settled remediation: predicted vs realised, per cost component.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RemediationOutcome {
    pub predicted_disruption_cost: f64,
    pub realised_disruption_cost: f64,
    pub predicted_accrual_cost: f64,
    pub realised_accrual_cost: f64,
    pub predicted_duration_days: f64,
    pub realised_duration_days: f64,
}

fn mean_ratio(
    outcomes: &[RemediationOutcome],
    pick: impl Fn(&RemediationOutcome) -> (f64, f64),
    what: &str,
) -> Result<f64, CalibrateError> {
    let mut sum = 0.0;
    for (i, o) in outcomes.iter().enumerate() {
        let (predicted, realised) = pick(o);
        require_finite("predicted", predicted)?;
        require_finite("realised", realised)?;
        if predicted <= 0.0 {
            return Err(CalibrateError::ZeroDenominator(format!(
                "outcome {i}: predicted {what} {predicted} is not positive; ratio undefined"
            )));
        }
        if realised < 0.0 {
            return Err(invalid(format!(
                "outcome {i}: realised {what} {realised} is negative"
            )));
        }
        sum += realised / predicted;
    }
    Ok(sum / outcomes.len() as f64)
}

/// Fold a settled remediation batch into λ/η/γ. All-or-nothing:
/// validation and the thin-data refusal happen before any parameter
/// moves. Returns one audit record per parameter, in λ, η, γ order.
pub fn calibrate_ac(
    params: &mut AcParameters,
    outcomes: &[RemediationOutcome],
    min_settled: u64,
    updated_at: &str,
) -> Result<Vec<UpdateRecord>, CalibrateError> {
    if (outcomes.len() as u64) < min_settled {
        return Err(CalibrateError::InsufficientEvidence {
            settled: outcomes.len() as u64,
            required: min_settled,
        });
    }
    // Measure everything before mutating anything.
    let eta_factor = mean_ratio(
        outcomes,
        |o| (o.predicted_disruption_cost, o.realised_disruption_cost),
        "disruption cost",
    )?;
    let gamma_factor = mean_ratio(
        outcomes,
        |o| (o.predicted_accrual_cost, o.realised_accrual_cost),
        "accrual cost",
    )?;
    let lambda_factor = mean_ratio(
        outcomes,
        |o| (o.predicted_duration_days, o.realised_duration_days),
        "duration",
    )?;
    let n = outcomes.len() as u64;
    // λ can legitimately be 0 (linear schedule); a multiplicative update
    // cannot move 0. Refuse rather than pretend the update landed.
    if params.lambda.value == 0.0 && (lambda_factor - 1.0).abs() > 0.0 {
        return Err(invalid(
            "ac_lambda is 0; a multiplicative duration update cannot move it — set a positive asserted λ first",
        ));
    }
    Ok(vec![
        params
            .lambda
            .apply_bounded_factor(lambda_factor, n, min_settled, 0.5, 2.0, updated_at)?,
        params.eta_temporary.apply_bounded_factor(
            eta_factor,
            n,
            min_settled,
            0.5,
            2.0,
            updated_at,
        )?,
        params.gamma_permanent.apply_bounded_factor(
            gamma_factor,
            n,
            min_settled,
            0.5,
            2.0,
            updated_at,
        )?,
    ])
}

/// Default-minimum convenience wrapper.
pub fn calibrate_ac_default(
    params: &mut AcParameters,
    outcomes: &[RemediationOutcome],
    updated_at: &str,
) -> Result<Vec<UpdateRecord>, CalibrateError> {
    calibrate_ac(params, outcomes, MIN_SETTLED_DEFAULT, updated_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::CalibrationState;

    fn outcomes(
        n: usize,
        disruption_ratio: f64,
        accrual_ratio: f64,
        duration_ratio: f64,
    ) -> Vec<RemediationOutcome> {
        (0..n)
            .map(|_| RemediationOutcome {
                predicted_disruption_cost: 100.0,
                realised_disruption_cost: 100.0 * disruption_ratio,
                predicted_accrual_cost: 50.0,
                realised_accrual_cost: 50.0 * accrual_ratio,
                predicted_duration_days: 10.0,
                realised_duration_days: 10.0 * duration_ratio,
            })
            .collect()
    }

    #[test]
    fn ac_update_direction_and_bounds() {
        let mut params = AcParameters::asserted(1.0, 0.001, 1.0).unwrap();
        // Disruption 1.5× predicted, accrual 0.8×, duration 1.2×.
        let records =
            calibrate_ac_default(&mut params, &outcomes(40, 1.5, 0.8, 1.2), "2026-12-18").unwrap();
        assert_eq!(records.len(), 3);
        assert!(
            (params.lambda.value - 1.2).abs() < 1e-12,
            "overrun raises λ"
        );
        assert!(
            (params.eta_temporary.value - 0.0015).abs() < 1e-15,
            "costlier disruption raises η"
        );
        assert!(
            (params.gamma_permanent.value - 0.8).abs() < 1e-12,
            "cheaper accrual lowers γ"
        );
        for p in [
            &params.lambda,
            &params.eta_temporary,
            &params.gamma_permanent,
        ] {
            assert_eq!(p.calibration_state, CalibrationState::FittedUnverified);
            assert_eq!(p.evidence_count, 40);
        }
        // Extreme ratios clamp to the per-update [0.5, 2] factor bound.
        let mut params = AcParameters::asserted(1.0, 0.001, 1.0).unwrap();
        calibrate_ac_default(&mut params, &outcomes(40, 100.0, 0.001, 50.0), "t").unwrap();
        assert!((params.eta_temporary.value - 0.002).abs() < 1e-15);
        assert!((params.gamma_permanent.value - 0.5).abs() < 1e-12);
        assert!((params.lambda.value - 2.0).abs() < 1e-12);
    }

    #[test]
    fn ac_calibration_refuses_thin_data_and_zero_predictions() {
        let mut params = AcParameters::asserted(1.0, 0.001, 1.0).unwrap();
        let before = params.clone();
        assert!(matches!(
            calibrate_ac_default(&mut params, &outcomes(29, 2.0, 2.0, 2.0), "t"),
            Err(CalibrateError::InsufficientEvidence {
                settled: 29,
                required: 30
            })
        ));
        assert_eq!(params, before, "all-or-nothing: nothing moved");
        // Zero predicted cost in the batch: ratio undefined, refuse all.
        let mut batch = outcomes(40, 1.0, 1.0, 1.0);
        batch[3].predicted_disruption_cost = 0.0;
        assert!(matches!(
            calibrate_ac_default(&mut params, &batch, "t"),
            Err(CalibrateError::ZeroDenominator(_))
        ));
        assert_eq!(params, before);
    }
}
