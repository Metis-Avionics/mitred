//! Loss quantification — the loss-exceedance curve and the ALE
//! sanity gate.
//!
//! The Monte Carlo (mitred-quantify's compound FAIR-U convention) is
//! consumed by the convergence harness in `montecarlo`; this module
//! shapes its output into the reporting vocabulary: per-surface loss
//! curve parameters (mean, standard error, percentiles, the
//! method-of-moments lognormal fit on the quarterly exceedance
//! values), the annualized ALE, and the ALE ≤ asset-value sanity
//! gate — a surface whose expected loss exceeds the asset it sits on
//! has no honest loss model and the gate refuses the number rather
//! than report it.

use crate::montecarlo::McResult;
use crate::provenance::Provenance;
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// The loss-curve parameter set for one surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LossCurve {
    /// Surface of record.
    pub surface_id: String,
    /// Expected quarterly loss (the estimator mean).
    pub expected_quarterly_loss: f64,
    /// Standard error of the quarterly mean (the convergence CI).
    pub standard_error: f64,
    /// Quarterly percentiles, same order as `LOSS_PERCENTILES`.
    pub percentiles: Vec<(u32, f64)>,
    /// The annualized ALE: quarterly mean × 4 (uniform-rate quarter
    /// decomposition — the contracted assumption, mirrored from the
    /// horizon).
    pub ale: f64,
    /// Method-of-moments lognormal fit on the quarterly losses.
    pub lognormal_fit: LognormalFit,
    /// Exceedance points (threshold, P(loss ≥)).
    pub exceedance: Vec<crate::montecarlo::ExceedancePoint>,
    /// Whether the ALE ≤ asset-value sanity gate passed (the asset
    /// value it was checked against is recorded).
    pub ale_within_asset: bool,
    pub asset_value: f64,
    /// Currency label.
    pub currency: String,
    /// Provenance of the curve (the run it came from).
    pub provenance: Provenance,
}

/// Method-of-moments lognormal fit on the quarterly loss estimator
/// (documented: μ_ln and σ_ln from the sample mean/variance; the fit
/// is a reporting lens — the simulated percentiles stay the primary
/// curve, and fat tails are why).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LognormalFit {
    pub mean_quarterly: f64,
    pub variance_quarterly: f64,
    /// Fitted log-space mean (μ = ln(mean) − σ²/2 in the moments form).
    pub mu: f64,
    /// Fitted log-space sigma (σ² = ln(1 + var/mean²)).
    pub sigma: Option<f64>,
}

/// Build the loss curve for one surface result + its asset value and
/// the currency of record (checked at the tenant gate).
pub fn loss_curve(
    result: &McResult,
    asset_value: f64,
    currency: &str,
) -> Result<LossCurve, MitredError> {
    assert!(asset_value > 0.0, "asset value positive");
    assert!(!currency.is_empty(), "currency of record present");
    let mean = result.estimate.mean;
    let variance = result.estimate.variance;
    // Non-positive AND non-finite means are refused here — a NaN
    // never launders through the moments fit.
    if !mean.is_finite() || mean <= 0.0 {
        return Err(MitredError::Economics(format!(
            "surface {}: the loss estimator mean {mean} is non-positive — the loss model refuses",
            result.surface_id
        )));
    }
    // Moments fit (method of moments): σ²_ln = ln(1 + var/mean²);
    // the numerical σ² must be finite for the fit to be a fit.
    let rel_var = variance / (mean * mean);
    if !rel_var.is_finite() || rel_var < 0.0 {
        return Err(MitredError::Economics(format!(
            "surface {}: loss variance {variance} does not support a moments fit",
            result.surface_id
        )));
    }
    let sigma_sq = (1.0 + rel_var).ln();
    assert!(
        sigma_sq.is_finite() && sigma_sq >= 0.0,
        "log-space sigma squared"
    );
    let sigma = if sigma_sq > 0.0 {
        Some(sigma_sq.sqrt())
    } else {
        None
    };
    let mu = mean.ln() - sigma_sq / 2.0;
    assert!(mu.is_finite(), "log-space mean stays finite");
    let ale = result.ale();
    let ale_within_asset = ale <= asset_value;
    Ok(LossCurve {
        surface_id: result.surface_id.clone(),
        expected_quarterly_loss: mean,
        standard_error: result.estimate.stderr,
        percentiles: result.percentiles.clone(),
        ale,
        lognormal_fit: LognormalFit {
            mean_quarterly: mean,
            variance_quarterly: variance,
            mu,
            sigma,
        },
        exceedance: result.exceedance.clone(),
        ale_within_asset,
        asset_value,
        currency: currency.to_string(),
        provenance: result.provenance.clone(),
    })
}

/// The ALE ≤ asset-value sanity gate (per surface).
pub fn assert_ale_within_asset(curve: &LossCurve) -> Result<(), MitredError> {
    if !curve.ale_within_asset {
        return Err(MitredError::Economics(format!(
            "surface {}: ALE {:.0} exceeds the asset value {:.0} — the expected loss of the surface may not exceed the asset it sits on (refused, not reported)",
            curve.surface_id, curve.ale, curve.asset_value
        )));
    }
    assert!(
        curve.ale.is_finite() && curve.asset_value.is_finite(),
        "finite gate inputs"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::montecarlo::{LossInputs, McRunConfig, run_loss_monte_carlo};

    fn mc_inputs() -> LossInputs {
        LossInputs {
            surface_id: "phr-vault".to_string(),
            lef_median_year: 0.4,
            lef_sigma: 0.6,
            lm_min: 50_000.0,
            lm_mode: 400_000.0,
            lm_max: 1_200_000.0,
            currency: "EUR".to_string(),
        }
    }

    fn mc_config() -> McRunConfig {
        McRunConfig {
            base_seed: 42,
            batch_size: 2_048,
            batches: 2,
            antithetic: true,
            control_variate: true,
        }
    }

    #[test]
    fn loss_curve_shapes_the_mc_output() {
        let result = run_loss_monte_carlo(&mc_inputs(), &mc_config(), None).expect("run");
        let curve = loss_curve(&result, 1_800_000.0, "EUR").expect("curve");
        assert!(curve.expected_quarterly_loss > 0.0);
        assert!(curve.ale >= curve.expected_quarterly_loss);
        assert!(curve.ale_within_asset);
        assert_eq!(curve.percentiles.len(), 4);
        let p = curve.percentiles.clone();
        assert!(
            p[0].1 <= p[1].1 && p[1].1 <= p[2].1 && p[2].1 <= p[3].1,
            "percentiles ascend"
        );
        assert!(curve.lognormal_fit.mu.is_finite());
        assert!(curve.lognormal_fit.sigma.is_some());
        assert_eq!(curve.exceedance.len(), 4);
    }

    #[test]
    fn ale_above_the_asset_is_refused_by_the_sanity_gate() {
        let result = run_loss_monte_carlo(&mc_inputs(), &mc_config(), None).expect("run");
        let curve = loss_curve(&result, 100_000.0, "EUR").expect("curve builds");
        assert!(!curve.ale_within_asset);
        assert!(matches!(
            assert_ale_within_asset(&curve),
            Err(MitredError::Economics(msg)) if msg.contains("exceeds the asset value")
        ));
    }

    #[test]
    fn degenerate_loss_states_are_typed_refusals() {
        let mut result = run_loss_monte_carlo(&mc_inputs(), &mc_config(), None).expect("run");
        result.estimate.mean = 0.0;
        assert!(
            matches!(loss_curve(&result, 1.0, "EUR"), Err(MitredError::Economics(msg)) if msg.contains("non-positive"))
        );
        result.estimate.mean = f64::NAN;
        assert!(
            matches!(loss_curve(&result, 1.0, "EUR"), Err(MitredError::Economics(msg)) if msg.contains("non-positive"))
        );
    }
}
