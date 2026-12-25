//! The falsifiability harness: calibration must beat baseline on
//! held-out settled data, or the closure is recorded.
//!
//! Protocol: fit a one-parameter intercept shift on a **train** settled
//! set, apply it to a disjoint **held-out** settled set, and compare
//! against the uncalibrated baseline on the same held-out cases:
//! Brier score, log-loss, and expected-loss ranking accuracy. The
//! verdict is `Improvement` only if Brier **and** log-loss both
//! strictly improve; anything else is `NoImprovement` with the closure
//! written into the report. Thin train data refuses the fit entirely
//! (`InsufficientEvidence` verdict, baseline metrics still reported so
//! the record shows what was known).
//!
//! The calibrator: `p' = sigmoid(logit(p) + δ)` with
//! `δ = logit(p̄_obs) − logit(p̄_pred)` on train (Beta(1,1)-smoothed
//! observed rate), δ bounded to [−2, 2]. It is deliberately the weakest
//! useful calibrator — one degree of freedom, monotone, so it cannot
//! change expected-loss *ranking* (ranking accuracy is reported for
//! both arms and will match; a calibrator that claims ranking gains
//! needs more structure and its own held-out proof).
//!
//! Synthetic fixtures in the tests demonstrate both outcomes. They
//! prove the harness mechanics, nothing about real findings: the
//! real-data claim stays closed until a settled-outcome corpus exists
//! and this harness returns `Improvement` on it.

use crate::state::{CalibrationState, MIN_SETTLED_DEFAULT};
use crate::{CalibrateError, invalid, require_finite};
use serde::{Deserialize, Serialize};

/// Log-loss clipping bound: p is clipped to [ε, 1−ε] so a confident
/// miss is heavily penalised but finite. Documented, not hidden.
pub const LOG_LOSS_EPS: f64 = 1e-15;

/// One settled case with its loss exposure, for ranking.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SettledCase {
    pub predicted_probability: f64,
    pub occurred: bool,
    /// Loss if it occurs (currency); expected loss = p × this.
    pub loss_if_occurs: f64,
}

/// Scores for one arm (baseline or calibrated) on held-out cases.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArmMetrics {
    pub brier: f64,
    pub log_loss: f64,
    /// Pairwise concordance: of held-out pairs whose realised losses
    /// differ and whose expected-loss scores differ, the fraction the
    /// score ordered correctly. `None` when no comparable pair exists
    /// (reported, not faked as 0.5).
    pub ranking_accuracy: Option<f64>,
    pub comparable_pairs: u64,
}

/// Harness verdict. `NoImprovement` is a first-class outcome, not an
/// error — it is the closure that keeps calibration honest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HarnessVerdict {
    Improvement,
    NoImprovement,
    InsufficientEvidence,
}

/// Full harness report; serialisable for the evidence record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessReport {
    pub verdict: HarnessVerdict,
    pub train_count: u64,
    pub held_out_count: u64,
    /// Fitted intercept shift δ; `None` when the fit was refused.
    pub fitted_shift: Option<f64>,
    pub baseline: ArmMetrics,
    /// `None` when the fit was refused (thin train data).
    pub calibrated: Option<ArmMetrics>,
    /// Calibration state a parameter may claim after this run:
    /// HELD_OUT_VERIFIED only on Improvement, else UNCALIBRATED
    /// (a fit that didn't beat baseline earns no label).
    pub resulting_calibration_state: CalibrationState,
    /// The closure / basis line, always present.
    pub closure: String,
}

fn validate_cases(cases: &[SettledCase], what: &str) -> Result<(), CalibrateError> {
    for (i, c) in cases.iter().enumerate() {
        require_finite("predicted_probability", c.predicted_probability)?;
        require_finite("loss_if_occurs", c.loss_if_occurs)?;
        if !(0.0..=1.0).contains(&c.predicted_probability) {
            return Err(invalid(format!(
                "{what} case {i}: predicted_probability {} outside [0, 1]",
                c.predicted_probability
            )));
        }
        if c.loss_if_occurs < 0.0 {
            return Err(invalid(format!(
                "{what} case {i}: loss_if_occurs is negative"
            )));
        }
    }
    Ok(())
}

fn logit(p: f64) -> f64 {
    let p = p.clamp(LOG_LOSS_EPS, 1.0 - LOG_LOSS_EPS);
    (p / (1.0 - p)).ln()
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

/// Fit the intercept shift δ on train cases. Refuses thin data.
pub fn fit_intercept_shift(train: &[SettledCase], min_settled: u64) -> Result<f64, CalibrateError> {
    validate_cases(train, "train")?;
    if (train.len() as u64) < min_settled {
        return Err(CalibrateError::InsufficientEvidence {
            settled: train.len() as u64,
            required: min_settled,
        });
    }
    let n = train.len() as f64;
    let hits = train.iter().filter(|c| c.occurred).count() as f64;
    let observed = (hits + 1.0) / (n + 2.0);
    let predicted = train.iter().map(|c| c.predicted_probability).sum::<f64>() / n;
    Ok((logit(observed) - logit(predicted)).clamp(-2.0, 2.0))
}

/// Apply a fitted shift to one probability.
#[must_use]
pub fn apply_shift(p: f64, shift: f64) -> f64 {
    sigmoid(logit(p) + shift)
}

fn arm_metrics(cases: &[SettledCase], probabilities: &[f64]) -> ArmMetrics {
    let n = cases.len() as f64;
    let mut brier = 0.0;
    let mut log_loss = 0.0;
    for (c, &p) in cases.iter().zip(probabilities) {
        let y = if c.occurred { 1.0 } else { 0.0 };
        brier += (p - y).powi(2);
        let pc = p.clamp(LOG_LOSS_EPS, 1.0 - LOG_LOSS_EPS);
        log_loss += -(y * pc.ln() + (1.0 - y) * (1.0 - pc).ln());
    }
    // Expected-loss ranking concordance, O(n²) pairs — settled corpora
    // are small; exactness beats cleverness here.
    let scores: Vec<f64> = cases
        .iter()
        .zip(probabilities)
        .map(|(c, &p)| p * c.loss_if_occurs)
        .collect();
    let realised: Vec<f64> = cases
        .iter()
        .map(|c| if c.occurred { c.loss_if_occurs } else { 0.0 })
        .collect();
    let (mut comparable, mut concordant) = (0_u64, 0_u64);
    for i in 0..cases.len() {
        for j in (i + 1)..cases.len() {
            let ds = scores[i] - scores[j];
            let dr = realised[i] - realised[j];
            if ds != 0.0 && dr != 0.0 {
                comparable += 1;
                if (ds > 0.0) == (dr > 0.0) {
                    concordant += 1;
                }
            }
        }
    }
    ArmMetrics {
        brier: brier / n,
        log_loss: log_loss / n,
        ranking_accuracy: (comparable > 0).then(|| concordant as f64 / comparable as f64),
        comparable_pairs: comparable,
    }
}

/// Run the harness. Held-out must be non-empty (scoring nothing proves
/// nothing — refused). Train thinness is a verdict, not an error, so
/// the baseline record still lands.
pub fn run_harness(
    train: &[SettledCase],
    held_out: &[SettledCase],
    min_settled: u64,
) -> Result<HarnessReport, CalibrateError> {
    validate_cases(train, "train")?;
    validate_cases(held_out, "held-out")?;
    if held_out.is_empty() {
        return Err(CalibrateError::ZeroDenominator(
            "held-out set is empty; there is nothing to falsify against".to_string(),
        ));
    }
    let baseline_probs: Vec<f64> = held_out.iter().map(|c| c.predicted_probability).collect();
    let baseline = arm_metrics(held_out, &baseline_probs);

    let shift = match fit_intercept_shift(train, min_settled) {
        Ok(s) => s,
        Err(CalibrateError::InsufficientEvidence { settled, required }) => {
            return Ok(HarnessReport {
                verdict: HarnessVerdict::InsufficientEvidence,
                train_count: train.len() as u64,
                held_out_count: held_out.len() as u64,
                fitted_shift: None,
                baseline,
                calibrated: None,
                resulting_calibration_state: CalibrationState::Uncalibrated,
                closure: format!(
                    "CLOSED (insufficient evidence): {settled} train settled cases, {required} required; \
                     no calibration fitted, parameters remain UNCALIBRATED"
                ),
            });
        }
        Err(e) => return Err(e),
    };

    let calibrated_probs: Vec<f64> = baseline_probs
        .iter()
        .map(|&p| apply_shift(p, shift))
        .collect();
    let calibrated = arm_metrics(held_out, &calibrated_probs);
    let improved = calibrated.brier < baseline.brier - 1e-12
        && calibrated.log_loss < baseline.log_loss - 1e-12;
    let (verdict, state, closure) = if improved {
        (
            HarnessVerdict::Improvement,
            CalibrationState::HeldOutVerified,
            format!(
                "held-out improvement measured: Brier {:.6} → {:.6}, log-loss {:.6} → {:.6} \
                 on {} held-out settled cases (shift δ={shift:.4} fitted on {} train); \
                 parameters fitted this way may claim HELD_OUT_VERIFIED for this corpus",
                baseline.brier,
                calibrated.brier,
                baseline.log_loss,
                calibrated.log_loss,
                held_out.len(),
                train.len()
            ),
        )
    } else {
        (
            HarnessVerdict::NoImprovement,
            CalibrationState::Uncalibrated,
            format!(
                "CLOSED (no improvement): calibrated Brier {:.6} / log-loss {:.6} did not beat \
                 baseline {:.6} / {:.6} on {} held-out settled cases; calibration earns no label \
                 and parameters remain UNCALIBRATED",
                calibrated.brier,
                calibrated.log_loss,
                baseline.brier,
                baseline.log_loss,
                held_out.len()
            ),
        )
    };
    Ok(HarnessReport {
        verdict,
        train_count: train.len() as u64,
        held_out_count: held_out.len() as u64,
        fitted_shift: Some(shift),
        baseline,
        calibrated: Some(calibrated),
        resulting_calibration_state: state,
        closure,
    })
}

/// Default-minimum convenience wrapper.
pub fn run_harness_default(
    train: &[SettledCase],
    held_out: &[SettledCase],
) -> Result<HarnessReport, CalibrateError> {
    run_harness(train, held_out, MIN_SETTLED_DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic synthetic fixture: predicted p, realised rate
    /// `hits/n`, varying loss so ranking pairs exist.
    fn fixture(n: usize, p: f64, hits: usize) -> Vec<SettledCase> {
        (0..n)
            .map(|i| SettledCase {
                predicted_probability: p,
                occurred: i < hits,
                loss_if_occurs: 1_000.0 * (1.0 + (i % 7) as f64),
            })
            .collect()
    }

    #[test]
    fn held_out_harness_shows_improvement_when_systematically_underpredicted() {
        // SYNTHETIC labelled fixture: predictions say 0.2, reality
        // settles at 0.5 in both train and held-out. The shift fitted
        // on train must improve held-out Brier/log-loss.
        let train = fixture(200, 0.2, 100);
        let held_out = fixture(200, 0.2, 100);
        let report = run_harness_default(&train, &held_out).unwrap();
        assert_eq!(
            report.verdict,
            HarnessVerdict::Improvement,
            "{}",
            report.closure
        );
        assert_eq!(
            report.resulting_calibration_state,
            CalibrationState::HeldOutVerified
        );
        let cal = report.calibrated.unwrap();
        assert!(cal.brier < report.baseline.brier);
        assert!(cal.log_loss < report.baseline.log_loss);
        // Hand-check baseline Brier: 0.5·(0.8)² + 0.5·(0.2)² = 0.34.
        assert!((report.baseline.brier - 0.34).abs() < 1e-12);
        // Monotone shift cannot change ranking — reported, and equal.
        assert_eq!(cal.ranking_accuracy, report.baseline.ranking_accuracy);
        assert!(report.baseline.comparable_pairs > 0);
    }

    #[test]
    fn held_out_harness_shows_no_improvement_and_records_closure() {
        // SYNTHETIC labelled fixture: train is underpredicted (fit
        // shifts up) but held-out reality matches the original
        // predictions — calibration must NOT beat baseline, and the
        // closure must be recorded with no label earned.
        let train = fixture(200, 0.2, 100);
        let held_out = fixture(200, 0.2, 40); // realised 0.2 = predicted
        let report = run_harness_default(&train, &held_out).unwrap();
        assert_eq!(
            report.verdict,
            HarnessVerdict::NoImprovement,
            "{}",
            report.closure
        );
        assert_eq!(
            report.resulting_calibration_state,
            CalibrationState::Uncalibrated
        );
        assert!(report.closure.contains("CLOSED (no improvement)"));
        let cal = report.calibrated.unwrap();
        assert!(cal.brier > report.baseline.brier);
    }

    #[test]
    fn harness_refuses_thin_train_and_empty_held_out() {
        let report = run_harness_default(&fixture(29, 0.2, 15), &fixture(50, 0.2, 25)).unwrap();
        assert_eq!(report.verdict, HarnessVerdict::InsufficientEvidence);
        assert!(report.calibrated.is_none());
        assert!(report.closure.contains("CLOSED (insufficient evidence)"));
        assert!(run_harness_default(&fixture(100, 0.2, 50), &[]).is_err());
    }
}
