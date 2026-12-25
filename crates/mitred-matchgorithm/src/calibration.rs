//! Probability calibration for softmax choice grades — temperature
//! scaling, held-out gated (P1, 2026-12-25).
//!
//! Softmax is not calibration: [`crate::softmax`] turns scores into a
//! distribution at whatever temperature the caller picked, and nothing
//! in that stage says the resulting probabilities match observed
//! frequencies. A grade of 0.95 for choices that settle true 70% of
//! the time is overconfident, however clean the arithmetic.
//!
//! This module is the missing falsifiable step, mirroring the
//! protocol `mitred-calibrate`'s harness already enforces for binary
//! probabilities (fit on train settled cases, judge on disjoint
//! held-out settled cases, `NoImprovement` is a first-class closure):
//!
//! 1. [`fit_temperature`] fits one parameter — temperature `T` — by
//!    minimising mean negative log-likelihood (NLL) of the observed
//!    chosen index on **train** settled choices. One degree of
//!    freedom, monotone in the scores: it can sharpen or flatten the
//!    distribution but can never change the ranking / argmax, so it
//!    cannot manufacture ranking gains.
//! 2. [`evaluate_temperature_scaling`] scores baseline vs fitted `T`
//!    on **held-out** settled choices: NLL, multiclass Brier, and
//!    top-label expected calibration error (ECE, 10 fixed bins).
//!    The verdict is `Improvement` only when held-out NLL **and**
//!    Brier both strictly improve; anything else earns no label.
//! 3. [`TemperatureReport::usable_temperature`] is `Some` only on
//!    `Improvement`. Callers cannot quietly consume an unproven
//!    temperature: thin train data and no-improvement both close the
//!    surface and the state stays `UNCALIBRATED`.
//!
//! Synthetic fixtures in the tests prove the mechanics only. The
//! real-data claim stays closed until a settled-choice corpus exists
//! and this evaluation returns `Improvement` on it — there is no
//! such corpus in the tree at the time of writing (2026-12-25).

use crate::softmax::log_softmax;
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Minimum train settled choices before a fit is attempted. Mirrors
/// `mitred-calibrate`'s `MIN_SETTLED_DEFAULT` (30) so the binary and
/// multiclass calibrators share one evidence floor.
pub const MIN_SETTLED_DEFAULT: u64 = 30;
/// Temperature search bounds. Outside `[0.05, 20]` a fitted value is
/// a symptom (degenerate scores / labels), not a calibration.
pub const MIN_TEMPERATURE: f64 = 0.05;
/// See [`MIN_TEMPERATURE`].
pub const MAX_TEMPERATURE: f64 = 20.0;
/// Fixed ECE bin count (top-label confidence, equal-width bins).
pub const ECE_BINS: usize = 10;
/// Bounded-allocation cap on settled cases per arm.
pub const MAX_SETTLED_CASES: usize = 100_000;

/// One settled choice: the scores that were graded and the index
/// that actually settled. `scores.len() >= 2` — a single choice has
/// probability 1 at every temperature and carries no calibration
/// information, so it is refused rather than counted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettledChoice {
    pub scores: Vec<f64>,
    pub chosen: usize,
}

/// Scores for one arm (baseline or temperature-scaled) on held-out
/// settled choices. Lower is better for `nll`, `brier`, `ece`;
/// `accuracy` is reported to prove temperature scaling did not (and
/// cannot) change the argmax ranking.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ChoiceMetrics {
    /// Mean `-ln p(chosen)` — the proper scoring rule `T` is fit on.
    pub nll: f64,
    /// Mean multiclass Brier: `sum_k (p_k - y_k)^2` per case.
    pub brier: f64,
    /// Top-label ECE over [`ECE_BINS`] equal-width confidence bins.
    pub ece: f64,
    /// Fraction where argmax score == chosen index.
    pub accuracy: f64,
    pub cases: u64,
}

/// Evaluation verdict. `NoImprovement` and `InsufficientEvidence`
/// are closures, not errors — the baseline record still lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CalibrationVerdict {
    Improvement,
    NoImprovement,
    InsufficientEvidence,
}

/// Full evaluation report; serialisable for the evidence record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemperatureReport {
    pub verdict: CalibrationVerdict,
    pub train_count: u64,
    pub held_out_count: u64,
    pub baseline_temperature: f64,
    /// Fitted `T`; `None` when the fit was refused (thin train).
    /// Present-but-unusable on `NoImprovement` — see
    /// [`Self::usable_temperature`].
    pub fitted_temperature: Option<f64>,
    pub baseline: ChoiceMetrics,
    /// `None` when the fit was refused.
    pub calibrated: Option<ChoiceMetrics>,
    /// `HELD_OUT_VERIFIED` only on `Improvement`, else
    /// `UNCALIBRATED` — same label vocabulary as `mitred-calibrate`.
    pub calibration_state: String,
    /// The closure / basis line, always present.
    pub closure: String,
}

impl TemperatureReport {
    /// The only temperature a caller may apply downstream: the
    /// fitted value when held-out evidence earned it, otherwise
    /// `None` (fail-closed — keep the baseline and its
    /// `UNCALIBRATED` label rather than consuming an unproven fit).
    #[must_use]
    pub fn usable_temperature(&self) -> Option<f64> {
        match self.verdict {
            CalibrationVerdict::Improvement => self.fitted_temperature,
            CalibrationVerdict::NoImprovement | CalibrationVerdict::InsufficientEvidence => None,
        }
    }
}

fn validate_cases(cases: &[SettledChoice], what: &str) -> Result<(), MitredError> {
    if cases.len() > MAX_SETTLED_CASES {
        return Err(MitredError::InvalidInput(format!(
            "calibration: {what} has {} cases, cap {MAX_SETTLED_CASES}",
            cases.len()
        )));
    }
    for (i, case) in cases.iter().enumerate() {
        if case.scores.len() < 2 {
            return Err(MitredError::InvalidInput(format!(
                "calibration: {what} case {i} has {} score(s); a settled choice needs >= 2",
                case.scores.len()
            )));
        }
        if case.chosen >= case.scores.len() {
            return Err(MitredError::InvalidInput(format!(
                "calibration: {what} case {i} chosen {} out of range for {} scores",
                case.chosen,
                case.scores.len()
            )));
        }
        if let Some(bad) = case.scores.iter().find(|s| !s.is_finite()) {
            return Err(MitredError::InvalidInput(format!(
                "calibration: {what} case {i} score must be finite, got {bad}"
            )));
        }
    }
    Ok(())
}

fn validate_temperature(temperature: f64, what: &str) -> Result<(), MitredError> {
    if !temperature.is_finite() || temperature <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "calibration: {what} temperature must be finite and > 0, got {temperature}"
        )));
    }
    Ok(())
}

/// Mean NLL of the chosen index at `temperature`. The objective
/// [`fit_temperature`] minimises; exposed so a caller can audit the
/// fit against its own grid.
pub fn mean_nll(cases: &[SettledChoice], temperature: f64) -> Result<f64, MitredError> {
    validate_cases(cases, "nll")?;
    validate_temperature(temperature, "nll")?;
    if cases.is_empty() {
        return Err(MitredError::InvalidInput(
            "calibration: NLL over zero cases proves nothing".into(),
        ));
    }
    let mut total = 0.0;
    for case in cases {
        let logs = log_softmax(&case.scores, temperature)?;
        total -= logs[case.chosen];
    }
    let mean = total / cases.len() as f64;
    assert!(mean.is_finite() && mean >= 0.0, "NLL is finite, >= 0");
    Ok(mean)
}

/// Score settled choices at one temperature: NLL, multiclass Brier,
/// top-label ECE, argmax accuracy.
pub fn score_choices(
    cases: &[SettledChoice],
    temperature: f64,
) -> Result<ChoiceMetrics, MitredError> {
    validate_cases(cases, "score")?;
    validate_temperature(temperature, "score")?;
    if cases.is_empty() {
        return Err(MitredError::InvalidInput(
            "calibration: scoring zero held-out cases proves nothing".into(),
        ));
    }
    let (mut nll, mut brier, mut correct) = (0.0, 0.0, 0_u64);
    // Per-bin (count, confidence sum, correct count) for ECE.
    let mut bins = [(0_u64, 0.0_f64, 0_u64); ECE_BINS];
    for case in cases {
        let logs = log_softmax(&case.scores, temperature)?;
        nll -= logs[case.chosen];
        let mut case_brier = 0.0;
        let (mut argmax, mut confidence) = (0_usize, f64::NEG_INFINITY);
        for (k, log_p) in logs.iter().enumerate() {
            let p = log_p.exp();
            let y = if k == case.chosen { 1.0 } else { 0.0 };
            case_brier += (p - y) * (p - y);
            if p > confidence {
                confidence = p;
                argmax = k;
            }
        }
        brier += case_brier;
        let is_correct = argmax == case.chosen;
        correct += u64::from(is_correct);
        let bin = ((confidence * ECE_BINS as f64) as usize).min(ECE_BINS - 1);
        bins[bin].0 += 1;
        bins[bin].1 += confidence;
        bins[bin].2 += u64::from(is_correct);
    }
    let n = cases.len() as f64;
    let mut ece = 0.0;
    for (count, confidence_sum, bin_correct) in bins {
        if count > 0 {
            let bin_accuracy = bin_correct as f64 / count as f64;
            let bin_confidence = confidence_sum / count as f64;
            ece += (count as f64 / n) * (bin_accuracy - bin_confidence).abs();
        }
    }
    let metrics = ChoiceMetrics {
        nll: nll / n,
        brier: brier / n,
        ece,
        accuracy: correct as f64 / n,
        cases: cases.len() as u64,
    };
    assert!(metrics.nll.is_finite() && metrics.nll >= 0.0);
    assert!((0.0..=1.0).contains(&metrics.ece), "ECE in [0, 1]");
    Ok(metrics)
}

/// Fit temperature on train settled choices by deterministic
/// golden-section search over `ln T in [ln MIN, ln MAX]`, minimising
/// mean NLL. Refuses thin train data (`< min_settled`) typed, so the
/// caller records the closure instead of fitting noise. Same input
/// → same fitted value, bit for bit (no RNG anywhere in the fit).
pub fn fit_temperature(train: &[SettledChoice], min_settled: u64) -> Result<f64, MitredError> {
    validate_cases(train, "train")?;
    if (train.len() as u64) < min_settled {
        return Err(MitredError::InvalidInput(format!(
            "calibration: insufficient settled train cases: {} < {min_settled} required; \
             no temperature fitted, grades remain UNCALIBRATED",
            train.len()
        )));
    }
    assert!(!train.is_empty(), "min_settled floor passed");
    // Golden-section on ln T: NLL is unimodal in 1/T for temperature
    // scaling; searching ln T keeps the bracket scale-free.
    let inv_phi = (5.0_f64.sqrt() - 1.0) / 2.0;
    let (mut lo, mut hi) = (MIN_TEMPERATURE.ln(), MAX_TEMPERATURE.ln());
    let mut c = hi - inv_phi * (hi - lo);
    let mut d = lo + inv_phi * (hi - lo);
    let mut f_c = mean_nll(train, c.exp())?;
    let mut f_d = mean_nll(train, d.exp())?;
    // 200 iterations shrink the bracket far below f64 resolution on
    // ln T; bounded loop, no convergence flag to misread.
    for _ in 0..200 {
        if f_c < f_d {
            hi = d;
            d = c;
            f_d = f_c;
            c = hi - inv_phi * (hi - lo);
            f_c = mean_nll(train, c.exp())?;
        } else {
            lo = c;
            c = d;
            f_c = f_d;
            d = lo + inv_phi * (hi - lo);
            f_d = mean_nll(train, d.exp())?;
        }
    }
    let temperature = ((lo + hi) / 2.0)
        .exp()
        .clamp(MIN_TEMPERATURE, MAX_TEMPERATURE);
    assert!(
        (MIN_TEMPERATURE..=MAX_TEMPERATURE).contains(&temperature),
        "fitted temperature inside search bounds"
    );
    Ok(temperature)
}

/// Run the held-out evaluation: fit `T` on `train`, judge baseline
/// (`baseline_temperature`, typically 1.0) vs fitted on disjoint
/// `held_out`. Improvement requires held-out NLL **and** Brier to
/// both strictly improve — the same two-metric gate as
/// `mitred-calibrate`'s binary harness, so a fit cannot earn the
/// label by trading one proper score against the other. ECE and
/// accuracy are reported for both arms; accuracy must match exactly
/// (temperature scaling preserves argmax) and is asserted as such.
pub fn evaluate_temperature_scaling(
    train: &[SettledChoice],
    held_out: &[SettledChoice],
    baseline_temperature: f64,
    min_settled: u64,
) -> Result<TemperatureReport, MitredError> {
    validate_cases(train, "train")?;
    validate_cases(held_out, "held-out")?;
    validate_temperature(baseline_temperature, "baseline")?;
    if held_out.is_empty() {
        return Err(MitredError::InvalidInput(
            "calibration: held-out set is empty; there is nothing to falsify against".into(),
        ));
    }
    let baseline = score_choices(held_out, baseline_temperature)?;
    let fitted = match fit_temperature(train, min_settled) {
        Ok(t) => t,
        Err(e) if (train.len() as u64) < min_settled => {
            return Ok(TemperatureReport {
                verdict: CalibrationVerdict::InsufficientEvidence,
                train_count: train.len() as u64,
                held_out_count: held_out.len() as u64,
                baseline_temperature,
                fitted_temperature: None,
                baseline,
                calibrated: None,
                calibration_state: "UNCALIBRATED".into(),
                closure: format!(
                    "CLOSED (insufficient evidence): {e}; baseline held-out NLL {:.6} / \
                     Brier {:.6} / ECE {:.6} on {} cases recorded, no label earned",
                    baseline.nll,
                    baseline.brier,
                    baseline.ece,
                    held_out.len()
                ),
            });
        }
        Err(e) => return Err(e),
    };
    let calibrated = score_choices(held_out, fitted)?;
    assert_eq!(
        baseline.accuracy, calibrated.accuracy,
        "temperature scaling preserves argmax; accuracy cannot move"
    );
    let improved =
        calibrated.nll < baseline.nll - 1e-12 && calibrated.brier < baseline.brier - 1e-12;
    let (verdict, state, closure) = if improved {
        (
            CalibrationVerdict::Improvement,
            "HELD_OUT_VERIFIED",
            format!(
                "held-out improvement measured: NLL {:.6} -> {:.6}, Brier {:.6} -> {:.6}, \
                 ECE {:.6} -> {:.6} on {} held-out settled choices (T={fitted:.4} fitted \
                 on {} train, baseline T={baseline_temperature}); grades at this T may \
                 claim HELD_OUT_VERIFIED for this corpus",
                baseline.nll,
                calibrated.nll,
                baseline.brier,
                calibrated.brier,
                baseline.ece,
                calibrated.ece,
                held_out.len(),
                train.len()
            ),
        )
    } else {
        (
            CalibrationVerdict::NoImprovement,
            "UNCALIBRATED",
            format!(
                "CLOSED (no improvement): fitted T={fitted:.4} held-out NLL {:.6} / Brier \
                 {:.6} did not beat baseline T={baseline_temperature} NLL {:.6} / Brier \
                 {:.6} on {} held-out settled choices; calibration earns no label and \
                 grades remain UNCALIBRATED",
                calibrated.nll,
                calibrated.brier,
                baseline.nll,
                baseline.brier,
                held_out.len()
            ),
        )
    };
    Ok(TemperatureReport {
        verdict,
        train_count: train.len() as u64,
        held_out_count: held_out.len() as u64,
        baseline_temperature,
        fitted_temperature: Some(fitted),
        baseline,
        calibrated: Some(calibrated),
        calibration_state: state.into(),
        closure,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `n` settled cases with scores `[score, 0]`, the first
    /// `chosen_zero` of them settling on index 0. Deterministic
    /// fixture: observed frequency is exact, no RNG.
    fn binary_fixture(n: usize, chosen_zero: usize, score: f64) -> Vec<SettledChoice> {
        (0..n)
            .map(|i| SettledChoice {
                scores: vec![score, 0.0],
                chosen: usize::from(i >= chosen_zero),
            })
            .collect()
    }

    #[test]
    fn overconfident_softmax_is_flattened_and_verified_held_out() {
        // Scores say p(0)=0.953 at T=1; reality settles 70% on 0.
        // Optimal T solves 3/T = logit(0.7) => T ~= 3.54.
        let train = binary_fixture(100, 70, 3.0);
        let held_out = binary_fixture(100, 70, 3.0);
        let report = evaluate_temperature_scaling(&train, &held_out, 1.0, MIN_SETTLED_DEFAULT)
            .expect("evaluation runs");
        assert_eq!(report.verdict, CalibrationVerdict::Improvement);
        assert_eq!(report.calibration_state, "HELD_OUT_VERIFIED");
        let t = report.usable_temperature().expect("earned temperature");
        assert!((3.0..4.2).contains(&t), "fitted T {t} near 3.54");
        let calibrated = report.calibrated.expect("calibrated arm");
        assert!(calibrated.nll < report.baseline.nll);
        assert!(calibrated.brier < report.baseline.brier);
        assert!(calibrated.ece < report.baseline.ece, "ECE must fall too");
        assert_eq!(calibrated.accuracy, report.baseline.accuracy);
    }

    #[test]
    fn underconfident_softmax_is_sharpened() {
        // Scores say p(0)=0.525 at T=1; reality settles 90% on 0.
        let train = binary_fixture(100, 90, 0.1);
        let held_out = binary_fixture(100, 90, 0.1);
        let report = evaluate_temperature_scaling(&train, &held_out, 1.0, MIN_SETTLED_DEFAULT)
            .expect("evaluation runs");
        assert_eq!(report.verdict, CalibrationVerdict::Improvement);
        let t = report.usable_temperature().expect("earned temperature");
        assert!(t < 1.0, "underconfident fit sharpens, T {t}");
    }

    #[test]
    fn fit_that_fails_held_out_earns_no_label_and_no_usable_temperature() {
        // Train looks overconfident (70%); held-out settles 100% on
        // the confident choice, so flattening only hurts there.
        let train = binary_fixture(100, 70, 3.0);
        let held_out = binary_fixture(100, 100, 3.0);
        let report = evaluate_temperature_scaling(&train, &held_out, 1.0, MIN_SETTLED_DEFAULT)
            .expect("evaluation runs");
        assert_eq!(report.verdict, CalibrationVerdict::NoImprovement);
        assert_eq!(report.calibration_state, "UNCALIBRATED");
        assert!(report.fitted_temperature.is_some(), "fit recorded");
        assert_eq!(report.usable_temperature(), None, "but not consumable");
        assert!(report.closure.contains("CLOSED"));
    }

    #[test]
    fn thin_train_data_refuses_fit_but_records_baseline() {
        let train = binary_fixture(5, 3, 3.0);
        let held_out = binary_fixture(40, 28, 3.0);
        let report = evaluate_temperature_scaling(&train, &held_out, 1.0, MIN_SETTLED_DEFAULT)
            .expect("thin train is a verdict, not an error");
        assert_eq!(report.verdict, CalibrationVerdict::InsufficientEvidence);
        assert_eq!(report.fitted_temperature, None);
        assert_eq!(report.calibrated, None);
        assert_eq!(report.usable_temperature(), None);
        assert_eq!(report.baseline.cases, 40);
        assert!(fit_temperature(&train, MIN_SETTLED_DEFAULT).is_err());
    }

    #[test]
    fn invalid_inputs_refuse_typed() {
        let good = binary_fixture(40, 28, 1.0);
        assert!(
            evaluate_temperature_scaling(&good, &[], 1.0, 30).is_err(),
            "empty held-out"
        );
        assert!(
            evaluate_temperature_scaling(&good, &good, 0.0, 30).is_err(),
            "T=0 baseline"
        );
        assert!(score_choices(&good, f64::NAN).is_err(), "NaN temperature");
        let oob = vec![SettledChoice {
            scores: vec![1.0, 0.0],
            chosen: 2,
        }];
        assert!(score_choices(&oob, 1.0).is_err(), "chosen out of range");
        let single = vec![SettledChoice {
            scores: vec![1.0],
            chosen: 0,
        }];
        assert!(
            score_choices(&single, 1.0).is_err(),
            "single choice carries no signal"
        );
        let nan = vec![SettledChoice {
            scores: vec![f64::NAN, 0.0],
            chosen: 0,
        }];
        assert!(mean_nll(&nan, 1.0).is_err(), "NaN score");
    }

    #[test]
    fn metrics_match_hand_computed_values() {
        // One case, scores [0, 0] at T=1: p = [0.5, 0.5], chosen 0.
        // NLL = ln 2, Brier = 0.5, confidence 0.5 correct => ECE 0.5.
        let cases = vec![SettledChoice {
            scores: vec![0.0, 0.0],
            chosen: 0,
        }];
        let m = score_choices(&cases, 1.0).expect("scores");
        assert!((m.nll - std::f64::consts::LN_2).abs() < 1e-12);
        assert!((m.brier - 0.5).abs() < 1e-12);
        assert!((m.ece - 0.5).abs() < 1e-12);
        assert_eq!(m.accuracy, 1.0);
    }

    #[test]
    fn fit_is_deterministic_and_beats_baseline_nll_on_train() {
        let train = binary_fixture(100, 70, 3.0);
        let a = fit_temperature(&train, MIN_SETTLED_DEFAULT).expect("fit a");
        let b = fit_temperature(&train, MIN_SETTLED_DEFAULT).expect("fit b");
        assert_eq!(a.to_bits(), b.to_bits(), "same input, same T, bit for bit");
        let fitted_nll = mean_nll(&train, a).expect("fitted nll");
        let baseline_nll = mean_nll(&train, 1.0).expect("baseline nll");
        assert!(fitted_nll < baseline_nll);
        // Grid audit: no coarse-grid temperature beats the fit.
        for t in [0.1, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0] {
            assert!(fitted_nll <= mean_nll(&train, t).expect("grid nll") + 1e-9);
        }
    }

    #[test]
    fn multiclass_choices_calibrate_the_same_way() {
        // 3-way: scores favour 0 at p~=0.91 (T=1); settles 60/25/15.
        let mut cases = Vec::new();
        for i in 0..100 {
            let chosen = if i < 60 {
                0
            } else if i < 85 {
                1
            } else {
                2
            };
            cases.push(SettledChoice {
                scores: vec![2.2, 0.0, 0.0],
                chosen,
            });
        }
        let report = evaluate_temperature_scaling(&cases, &cases, 1.0, MIN_SETTLED_DEFAULT)
            .expect("evaluation runs");
        assert_eq!(report.verdict, CalibrationVerdict::Improvement);
        assert!(report.usable_temperature().expect("earned") > 1.0);
    }
}
