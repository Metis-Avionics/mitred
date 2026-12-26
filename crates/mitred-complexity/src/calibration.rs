//! Calibration evidence export: confusion matrix → prior/LLR adjustment
//! suggestions as plain data with rationale.
//!
//! Fail-closed rules:
//! - Below `min_settled` settled candidates (default 30) the export
//!   refuses with [`ComplexityError::InsufficientEvidence`]. No adjustment
//!   is invented from a tiny sample, however suggestive it looks.
//! - Every suggestion is bounded to ±`max_abs_delta_log_odds` and carries
//!   its raw (unclamped) delta, a `clamped` flag, basis counts, and a
//!   rationale string with the numbers in it.
//! - The export is labelled **UNCALIBRATED** even above the minimum:
//!   meeting the count makes a suggestion evidence-backed, not proven.
//!   It earns "calibrated" only when the adjustment's own outcomes are
//!   measured — that loop is future work, recorded as a closure in
//!   `docs/complexity-engine.md`, not assumed here.
//!
//! Estimates are Beta-posterior means under a documented prior
//! (default uniform Beta(1,1) — itself an UNCALIBRATED choice), with
//! Wilson intervals beside them. No credible-interval machinery is
//! faked: Wilson is the interval this crate can hand-verify.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::ComplexityError;
use crate::graph::FN_RISK_HYPOTHESIS;
use crate::matrix::{ConfusionMatrix, WilsonInterval, Z_95};

/// Default minimum settled candidates before any adjustment is suggested.
pub const DEFAULT_MIN_SETTLED: u64 = 30;
/// Default bound on any single suggested log-odds delta.
pub const DEFAULT_MAX_ABS_DELTA_LOG_ODDS: f64 = 1.0;
/// Default Beta prior (uniform). UNCALIBRATED choice, documented.
pub const DEFAULT_BETA_PRIOR_ALPHA: f64 = 1.0;
pub const DEFAULT_BETA_PRIOR_BETA: f64 = 1.0;
/// Default reference prior the prevalence shift is measured against.
/// UNCALIBRATED: 0.5 = "no base-rate opinion".
pub const DEFAULT_REFERENCE_PRIOR: f64 = 0.5;
/// Default target precision / NPV the LLR shifts are measured against,
/// mirroring the eval loop's 0.95 verified threshold. UNCALIBRATED.
pub const DEFAULT_TARGET_RATE: f64 = 0.95;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CalibrationConfig {
    /// Minimum settled candidates required. Must be ≥ 1.
    pub min_settled: u64,
    /// Bound applied to every suggested delta (log-odds). Finite, > 0.
    pub max_abs_delta_log_odds: f64,
    /// Beta prior α for rate estimates. Finite, > 0.
    pub beta_prior_alpha: f64,
    /// Beta prior β for rate estimates. Finite, > 0.
    pub beta_prior_beta: f64,
    /// Reference prior in (0, 1) for the prevalence/prior shift.
    pub reference_prior: f64,
    /// Target precision in (0, 1) for the verified-evidence LLR shift.
    pub target_precision: f64,
    /// Target negative predictive value in (0, 1) for the
    /// refuted-evidence LLR shift.
    pub target_npv: f64,
    /// z for reported Wilson intervals.
    pub wilson_z: f64,
}

impl Default for CalibrationConfig {
    fn default() -> Self {
        CalibrationConfig {
            min_settled: DEFAULT_MIN_SETTLED,
            max_abs_delta_log_odds: DEFAULT_MAX_ABS_DELTA_LOG_ODDS,
            beta_prior_alpha: DEFAULT_BETA_PRIOR_ALPHA,
            beta_prior_beta: DEFAULT_BETA_PRIOR_BETA,
            reference_prior: DEFAULT_REFERENCE_PRIOR,
            target_precision: DEFAULT_TARGET_RATE,
            target_npv: DEFAULT_TARGET_RATE,
            wilson_z: Z_95,
        }
    }
}

impl CalibrationConfig {
    pub fn validate(&self) -> Result<(), ComplexityError> {
        let bad = |field: &'static str, reason: &str| ComplexityError::InvalidConfig {
            field,
            reason: reason.to_owned(),
        };
        if self.min_settled == 0 {
            return Err(bad(
                "min_settled",
                "must be >= 1; zero would license adjustments from no evidence",
            ));
        }
        if !self.max_abs_delta_log_odds.is_finite() || self.max_abs_delta_log_odds <= 0.0 {
            return Err(bad("max_abs_delta_log_odds", "must be finite and > 0"));
        }
        if !self.beta_prior_alpha.is_finite() || self.beta_prior_alpha <= 0.0 {
            return Err(bad("beta_prior_alpha", "must be finite and > 0"));
        }
        if !self.beta_prior_beta.is_finite() || self.beta_prior_beta <= 0.0 {
            return Err(bad("beta_prior_beta", "must be finite and > 0"));
        }
        for (field, value) in [
            ("reference_prior", self.reference_prior),
            ("target_precision", self.target_precision),
            ("target_npv", self.target_npv),
        ] {
            if !value.is_finite() || value <= 0.0 || value >= 1.0 {
                return Err(bad(
                    field,
                    "must be in the open interval (0, 1); certainty is not representable",
                ));
            }
        }
        if !self.wilson_z.is_finite() || self.wilson_z <= 0.0 {
            return Err(bad("wilson_z", "must be finite and > 0"));
        }
        Ok(())
    }
}

/// Beta-posterior estimate of a binomial rate: posterior
/// Beta(α + successes, β + failures) under the configured prior.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BetaEstimate {
    pub successes: u64,
    pub trials: u64,
    pub prior_alpha: f64,
    pub prior_beta: f64,
    pub posterior_alpha: f64,
    pub posterior_beta: f64,
    /// Posterior mean (α+s)/(α+β+n). Always inside (0, 1): the prior
    /// keeps certainty unrepresentable even at s=0 or s=n.
    pub mean: f64,
    /// Posterior mode, `None` when α'≤1 or β'≤1 (mode on the boundary —
    /// reported as absent, not clamped into existence).
    pub mode: Option<f64>,
    pub variance: f64,
}

pub fn beta_estimate(
    successes: u64,
    trials: u64,
    prior_alpha: f64,
    prior_beta: f64,
) -> Result<BetaEstimate, ComplexityError> {
    if successes > trials {
        return Err(crate::error::MetricError::SuccessesExceedTrials { successes, trials }.into());
    }
    if !prior_alpha.is_finite()
        || prior_alpha <= 0.0
        || !prior_beta.is_finite()
        || prior_beta <= 0.0
    {
        return Err(ComplexityError::InvalidConfig {
            field: "beta_prior",
            reason: "alpha and beta must be finite and > 0".to_owned(),
        });
    }
    let a = prior_alpha + successes as f64;
    let b = prior_beta + (trials - successes) as f64;
    let mean = a / (a + b);
    let mode = if a > 1.0 && b > 1.0 {
        Some((a - 1.0) / (a + b - 2.0))
    } else {
        None
    };
    let variance = (a * b) / ((a + b) * (a + b) * (a + b + 1.0));
    Ok(BetaEstimate {
        successes,
        trials,
        prior_alpha,
        prior_beta,
        posterior_alpha: a,
        posterior_beta: b,
        mean,
        mode,
        variance,
    })
}

fn logit(p: f64) -> f64 {
    (p / (1.0 - p)).ln()
}

/// Which knob a suggestion turns. Plain data for the eval loop to apply
/// or ignore; this crate applies nothing itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdjustmentKind {
    /// Shift candidate priors toward the observed settled base rate.
    PriorLogOdds,
    /// Shift LLRs of Verified-direction evidence toward observed precision.
    VerifiedEvidenceLlr,
    /// Shift LLRs of Refuted-direction evidence toward observed NPV.
    /// This is the FN-sensitive knob: many FNs ⇒ low NPV ⇒ refutations
    /// get dampened.
    RefutedEvidenceLlr,
}

impl AdjustmentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AdjustmentKind::PriorLogOdds => "prior_log_odds",
            AdjustmentKind::VerifiedEvidenceLlr => "verified_evidence_llr",
            AdjustmentKind::RefutedEvidenceLlr => "refuted_evidence_llr",
        }
    }
}

/// One bounded adjustment suggestion with its working shown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdjustmentSuggestion {
    pub kind: AdjustmentKind,
    /// Delta after bounding — the number a consumer may apply.
    pub delta_log_odds: f64,
    /// Delta before bounding, so clamping is never silent.
    pub raw_delta_log_odds: f64,
    pub clamped: bool,
    /// Always `UNCALIBRATED` (see module docs).
    pub calibration_label: String,
    pub rationale: String,
}

/// The calibration-evidence export for one matrix (overall or one slice;
/// call per slice and each slice refuses independently below the minimum).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationEvidence {
    pub matrix: ConfusionMatrix,
    pub settled: u64,
    pub inconclusive_total: u64,
    /// Inconclusive / total; `None` only if total is 0, which the
    /// minimum-settled gate already excludes — kept as `Option` so the
    /// type never carries a fake rate.
    pub inconclusive_rate: Option<f64>,
    pub precision_beta: BetaEstimate,
    pub recall_beta: BetaEstimate,
    pub precision_wilson: WilsonInterval,
    pub recall_wilson: WilsonInterval,
    pub adjustments: Vec<AdjustmentSuggestion>,
    /// Always `UNCALIBRATED` (see module docs).
    pub calibration_label: String,
    pub config: CalibrationConfig,
}

fn suggestion(
    kind: AdjustmentKind,
    raw_delta: f64,
    bound: f64,
    rationale: String,
) -> AdjustmentSuggestion {
    let delta = raw_delta.clamp(-bound, bound);
    AdjustmentSuggestion {
        kind,
        delta_log_odds: delta,
        raw_delta_log_odds: raw_delta,
        clamped: delta != raw_delta,
        calibration_label: "UNCALIBRATED".to_owned(),
        rationale,
    }
}

/// Export calibration evidence for a matrix, or refuse.
///
/// Suggestion derivations (all deltas in log-odds, Beta-posterior means):
/// - **Prior**: `logit(prevalence) − logit(reference_prior)`, where
///   prevalence = (TP+FN)/settled — the observed base rate of real
///   findings among settled candidates.
/// - **Verified LLR**: `logit(precision) − logit(target_precision)` —
///   precision below target dampens Verified-direction evidence.
/// - **Refuted LLR**: `logit(NPV) − logit(target_npv)`, NPV = TN/(TN+FN)
///   — false negatives drag NPV down and dampen Refuted-direction
///   evidence, which is exactly the failure mode that hides bugs.
///
/// Zero denominators: precision/recall Wilson intervals refuse the whole
/// export typed (no partial record pretending a rate was measured). The
/// one knob that can be absent is Refuted LLR when TN+FN=0 — every
/// settled candidate was predicted verified, so there is no refutation
/// track record to calibrate from and none is invented. The matrix
/// counts travel inside the export, so the omission is checkable from
/// the export itself: a stated contract, not a silent drop.
pub fn calibration_evidence(
    matrix: &ConfusionMatrix,
    config: &CalibrationConfig,
) -> Result<CalibrationEvidence, ComplexityError> {
    config.validate()?;
    let settled = matrix.settled();
    if settled < config.min_settled {
        return Err(ComplexityError::InsufficientEvidence {
            settled,
            required: config.min_settled,
        });
    }
    let (alpha, beta) = (config.beta_prior_alpha, config.beta_prior_beta);
    let precision_beta = beta_estimate(matrix.tp, matrix.tp + matrix.fp, alpha, beta)?;
    let recall_beta = beta_estimate(matrix.tp, matrix.tp + matrix.fn_, alpha, beta)?;
    // Wilson intervals: a zero denominator here (e.g. TP+FP=0 with the
    // settled gate passed via TN/FN) refuses the export typed rather
    // than emitting a partial record that looks complete. The caller
    // can still read the matrix itself; what they cannot get is an
    // export pretending precision was measured.
    let precision_wilson = matrix.precision_wilson(config.wilson_z)?;
    let recall_wilson = matrix.recall_wilson(config.wilson_z)?;

    let mut adjustments = Vec::new();
    // Prior shift from prevalence — denominator is settled ≥ min ≥ 1.
    let prevalence = beta_estimate(matrix.tp + matrix.fn_, settled, alpha, beta)?;
    adjustments.push(suggestion(
        AdjustmentKind::PriorLogOdds,
        logit(prevalence.mean) - logit(config.reference_prior),
        config.max_abs_delta_log_odds,
        format!(
            "settled base rate (TP+FN)/settled = {}/{}; Beta({alpha},{beta}) posterior mean \
             {:.6}; logit shift vs reference prior {:.6}. UNCALIBRATED.",
            matrix.tp + matrix.fn_,
            settled,
            prevalence.mean,
            config.reference_prior
        ),
    ));
    adjustments.push(suggestion(
        AdjustmentKind::VerifiedEvidenceLlr,
        logit(precision_beta.mean) - logit(config.target_precision),
        config.max_abs_delta_log_odds,
        format!(
            "precision TP/(TP+FP) = {}/{}; Beta({alpha},{beta}) posterior mean {:.6}; \
             logit shift vs target precision {:.6}. Negative dampens Verified-direction \
             evidence. UNCALIBRATED.",
            matrix.tp,
            matrix.tp + matrix.fp,
            precision_beta.mean,
            config.target_precision
        ),
    ));
    // NPV knob: present only when TN+FN > 0. If zero, every settled
    // candidate was predicted verified; there is no refutation track
    // record to calibrate from, and none is invented.
    if matrix.tn + matrix.fn_ > 0 {
        let npv = beta_estimate(matrix.tn, matrix.tn + matrix.fn_, alpha, beta)?;
        adjustments.push(suggestion(
            AdjustmentKind::RefutedEvidenceLlr,
            logit(npv.mean) - logit(config.target_npv),
            config.max_abs_delta_log_odds,
            format!(
                "NPV TN/(TN+FN) = {}/{}; Beta({alpha},{beta}) posterior mean {:.6}; \
                 logit shift vs target NPV {:.6}. False negatives drag this down and \
                 dampen Refuted-direction evidence. UNCALIBRATED.",
                matrix.tn,
                matrix.tn + matrix.fn_,
                npv.mean,
                config.target_npv
            ),
        ));
    }

    Ok(CalibrationEvidence {
        matrix: *matrix,
        settled,
        inconclusive_total: matrix.inconclusive.total(),
        inconclusive_rate: matrix.inconclusive_rate().ok(),
        precision_beta,
        recall_beta,
        precision_wilson,
        recall_wilson,
        adjustments,
        calibration_label: "UNCALIBRATED".to_owned(),
        config: *config,
    })
}

/// Verdict on the FN-risk hypothesis from band slices. Three states,
/// never coerced: overlap or thin data is `InconclusiveEvidence`, and
/// separation in the wrong direction is `Refuted` — the engine can kill
/// its own hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FnRiskVerdict {
    /// High-band FNR interval entirely above low-band: hypothesis holds
    /// on this data (still not "calibrated" — one comparison).
    Supported,
    /// High-band FNR interval entirely below low-band: complexity does
    /// *not* predict where FNs hide on this data. Withdraw the prior
    /// adjustment.
    Refuted,
    /// Intervals overlap, a band is missing, or actual-positive counts
    /// are below the configured minimum. No claim either way.
    InconclusiveEvidence,
}

impl FnRiskVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            FnRiskVerdict::Supported => "supported",
            FnRiskVerdict::Refuted => "refuted",
            FnRiskVerdict::InconclusiveEvidence => "inconclusive_evidence",
        }
    }
}

/// Per-band FNR evidence inside an [`FnRiskAssessment`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BandFnr {
    pub band: String,
    pub fn_: u64,
    pub tp: u64,
    /// Actual positives FN+TP — the FNR denominator.
    pub actual_positives: u64,
    /// `None` when actual_positives is 0 (undefined, not 0).
    pub false_negative_rate: Option<f64>,
    pub wilson: Option<WilsonInterval>,
}

/// FN-risk hypothesis assessment over complexity-band slices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FnRiskAssessment {
    pub verdict: FnRiskVerdict,
    pub hypothesis: String,
    /// Always `UNCALIBRATED`: a verdict on the hypothesis is evidence,
    /// not a fitted constant.
    pub calibration_label: String,
    pub bands: Vec<BandFnr>,
    /// Why the verdict is what it is, with the numbers.
    pub rationale: String,
    /// Minimum actual positives required in each of low/high bands.
    pub min_actual_positives: u64,
}

/// Assess the FN-risk hypothesis from band slices (typically
/// `SliceReport::by_complexity_band`). Comparison is high vs low band
/// FNR Wilson intervals; medium is reported for monotonicity inspection
/// but does not decide the verdict.
pub fn assess_fn_risk(
    by_complexity_band: &BTreeMap<String, ConfusionMatrix>,
    min_actual_positives: u64,
    wilson_z: f64,
) -> Result<FnRiskAssessment, ComplexityError> {
    if min_actual_positives == 0 {
        return Err(ComplexityError::InvalidConfig {
            field: "min_actual_positives",
            reason: "must be >= 1".to_owned(),
        });
    }
    if !wilson_z.is_finite() || wilson_z <= 0.0 {
        return Err(ComplexityError::InvalidConfig {
            field: "wilson_z",
            reason: "must be finite and > 0".to_owned(),
        });
    }
    let mut bands = Vec::new();
    for band in ["low", "medium", "high"] {
        if let Some(matrix) = by_complexity_band.get(band) {
            bands.push(BandFnr {
                band: band.to_owned(),
                fn_: matrix.fn_,
                tp: matrix.tp,
                actual_positives: matrix.fn_ + matrix.tp,
                false_negative_rate: matrix.false_negative_rate().ok(),
                wilson: matrix.false_negative_rate_wilson(wilson_z).ok(),
            });
        }
    }
    let get = |band: &str| bands.iter().find(|b| b.band == band);
    let (verdict, rationale) = match (get("low"), get("high")) {
        (Some(low), Some(high))
            if low.actual_positives >= min_actual_positives
                && high.actual_positives >= min_actual_positives =>
        {
            // Both denominators ≥ min ≥ 1, so intervals exist.
            let (lw, hw) = (
                low.wilson.expect("interval"),
                high.wilson.expect("interval"),
            );
            if hw.lower > lw.upper {
                (
                    FnRiskVerdict::Supported,
                    format!(
                        "high-band FNR interval [{:.6}, {:.6}] (FN {}/{}) lies entirely above \
                         low-band [{:.6}, {:.6}] (FN {}/{}): complexity predicts FN hiding \
                         places on this data. Still UNCALIBRATED — one comparison, not a fit.",
                        hw.lower,
                        hw.upper,
                        high.fn_,
                        high.actual_positives,
                        lw.lower,
                        lw.upper,
                        low.fn_,
                        low.actual_positives
                    ),
                )
            } else if hw.upper < lw.lower {
                (
                    FnRiskVerdict::Refuted,
                    format!(
                        "high-band FNR interval [{:.6}, {:.6}] (FN {}/{}) lies entirely below \
                         low-band [{:.6}, {:.6}] (FN {}/{}): the FN-risk hypothesis is REFUTED \
                         on this data. Withdraw the band prior adjustment; do not defend it.",
                        hw.lower,
                        hw.upper,
                        high.fn_,
                        high.actual_positives,
                        lw.lower,
                        lw.upper,
                        low.fn_,
                        low.actual_positives
                    ),
                )
            } else {
                (
                    FnRiskVerdict::InconclusiveEvidence,
                    format!(
                        "high-band FNR interval [{:.6}, {:.6}] overlaps low-band \
                         [{:.6}, {:.6}]: no claim either way. More settled candidates, \
                         not stronger adjectives.",
                        hw.lower, hw.upper, lw.lower, lw.upper
                    ),
                )
            }
        }
        (Some(low), Some(high)) => (
            FnRiskVerdict::InconclusiveEvidence,
            format!(
                "actual positives below minimum {min_actual_positives} (low {}, high {}): \
                 no claim either way.",
                low.actual_positives, high.actual_positives
            ),
        ),
        _ => (
            FnRiskVerdict::InconclusiveEvidence,
            "low and/or high complexity band slice missing: no claim either way.".to_owned(),
        ),
    };
    Ok(FnRiskAssessment {
        verdict,
        hypothesis: FN_RISK_HYPOTHESIS.to_owned(),
        calibration_label: "UNCALIBRATED".to_owned(),
        bands,
        rationale,
        min_actual_positives,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matrix::InconclusiveCounts;

    /// Hand-computed fixture: TP=40, FP=10, FN=5, TN=45 (settled 100).
    /// Precision 40/50=0.8, Beta(1,1) mean 41/52≈0.788462,
    /// logit≈1.315677, vs target 0.95 (logit ln19≈2.944439) raw delta
    /// ≈−1.628762 → clamped to −1.0.
    /// Prevalence 45/100, Beta mean 46/102≈0.450980, logit≈−0.196710,
    /// vs reference 0.5 → delta ≈−0.196710 unclamped.
    /// NPV 45/50, Beta mean 46/52≈0.884615, logit≈2.036882,
    /// delta vs 0.95 ≈−0.907557 unclamped.
    /// Recall Beta mean 41/47≈0.872340.
    fn fixture() -> ConfusionMatrix {
        ConfusionMatrix {
            tp: 40,
            fp: 10,
            fn_: 5,
            tn: 45,
            inconclusive: InconclusiveCounts {
                predicted_only: 3,
                ground_truth_only: 2,
                both: 0,
            },
        }
    }

    #[test]
    fn calibration_evidence_hand_computed_bounded_and_labelled() {
        let evidence = calibration_evidence(&fixture(), &CalibrationConfig::default()).unwrap();
        assert_eq!(evidence.settled, 100);
        assert_eq!(evidence.inconclusive_total, 5);
        assert!((evidence.inconclusive_rate.unwrap() - 5.0 / 105.0).abs() < 1e-12);
        assert_eq!(evidence.calibration_label, "UNCALIBRATED");
        assert!((evidence.precision_beta.mean - 41.0 / 52.0).abs() < 1e-12);
        assert!((evidence.recall_beta.mean - 41.0 / 47.0).abs() < 1e-12);
        assert_eq!(evidence.precision_beta.posterior_alpha, 41.0);
        assert_eq!(evidence.precision_beta.posterior_beta, 11.0);

        let by_kind = |kind: AdjustmentKind| {
            evidence
                .adjustments
                .iter()
                .find(|a| a.kind == kind)
                .unwrap()
                .clone()
        };
        let prior = by_kind(AdjustmentKind::PriorLogOdds);
        assert!((prior.delta_log_odds - (-0.196_710_294_246_054_27)).abs() < 1e-12);
        assert!(!prior.clamped);

        let verified = by_kind(AdjustmentKind::VerifiedEvidenceLlr);
        assert!((verified.raw_delta_log_odds - (-1.628_762_185_260_502_3)).abs() < 1e-12);
        assert_eq!(verified.delta_log_odds, -1.0); // bounded
        assert!(verified.clamped);

        let refuted = by_kind(AdjustmentKind::RefutedEvidenceLlr);
        assert!((refuted.delta_log_odds - (-0.907_557_051_905_399_7)).abs() < 1e-12);
        assert!(!refuted.clamped);

        assert!(
            evidence
                .adjustments
                .iter()
                .all(|a| a.calibration_label == "UNCALIBRATED"
                    && a.rationale.contains("UNCALIBRATED"))
        );
    }

    #[test]
    fn insufficient_evidence_refusal_below_minimum_settled() {
        // Settled 20 < default minimum 30: typed refusal, no suggestion.
        let small = ConfusionMatrix {
            tp: 8,
            fp: 2,
            fn_: 1,
            tn: 9,
            ..Default::default()
        };
        assert_eq!(
            calibration_evidence(&small, &CalibrationConfig::default()),
            Err(ComplexityError::InsufficientEvidence {
                settled: 20,
                required: 30
            })
        );
        // Configurable minimum: 20 exactly passes the gate.
        let config = CalibrationConfig {
            min_settled: 20,
            ..Default::default()
        };
        assert!(calibration_evidence(&small, &config).is_ok());
        // Inconclusive candidates do not count toward the minimum.
        let padded = ConfusionMatrix {
            inconclusive: InconclusiveCounts {
                predicted_only: 50,
                ground_truth_only: 0,
                both: 0,
            },
            ..small
        };
        assert!(matches!(
            calibration_evidence(&padded, &CalibrationConfig::default()),
            Err(ComplexityError::InsufficientEvidence { settled: 20, .. })
        ));
        // Invalid config refuses before any arithmetic.
        let bad = CalibrationConfig {
            min_settled: 0,
            ..Default::default()
        };
        assert!(matches!(
            calibration_evidence(&fixture(), &bad),
            Err(ComplexityError::InvalidConfig {
                field: "min_settled",
                ..
            })
        ));
    }

    #[test]
    fn beta_estimate_documented_prior_and_boundary_mode() {
        // Uniform prior, 8/10: posterior Beta(9,3), mean 9/12=0.75,
        // mode (9−1)/(9+3−2)=0.8, variance 27/(144·13)=27/1872.
        let est = beta_estimate(8, 10, 1.0, 1.0).unwrap();
        assert!((est.mean - 0.75).abs() < 1e-12);
        assert!((est.mode.unwrap() - 0.8).abs() < 1e-12);
        assert!((est.variance - 27.0 / 1872.0).abs() < 1e-12);
        // 0/10: mean 1/12 (prior keeps it off 0), mode absent (α'=1).
        let zero = beta_estimate(0, 10, 1.0, 1.0).unwrap();
        assert!((zero.mean - 1.0 / 12.0).abs() < 1e-12);
        assert_eq!(zero.mode, None);
        assert!(beta_estimate(11, 10, 1.0, 1.0).is_err());
        assert!(beta_estimate(1, 10, 0.0, 1.0).is_err());
    }

    fn band_matrix(tp: u64, fn_: u64) -> ConfusionMatrix {
        ConfusionMatrix {
            tp,
            fn_,
            ..Default::default()
        }
    }

    #[test]
    fn fn_risk_hypothesis_supported_refuted_and_inconclusive() {
        // FNR Wilson (z=1.96): 30/40 → [0.598, 0.858]; 4/40 → [0.040, 0.231].
        // Disjoint. Which band carries which decides support vs refutation.
        let mut slices = BTreeMap::new();
        slices.insert("low".to_owned(), band_matrix(36, 4)); // FNR 4/40
        slices.insert("high".to_owned(), band_matrix(10, 30)); // FNR 30/40
        let supported = assess_fn_risk(&slices, 30, 1.96).unwrap();
        assert_eq!(supported.verdict, FnRiskVerdict::Supported);
        assert_eq!(supported.calibration_label, "UNCALIBRATED");

        let mut slices = BTreeMap::new();
        slices.insert("low".to_owned(), band_matrix(10, 30));
        slices.insert("high".to_owned(), band_matrix(36, 4));
        let refuted = assess_fn_risk(&slices, 30, 1.96).unwrap();
        assert_eq!(refuted.verdict, FnRiskVerdict::Refuted);
        assert!(refuted.rationale.contains("REFUTED"));

        // Overlapping intervals (10/40 vs 14/40): no claim.
        let mut slices = BTreeMap::new();
        slices.insert("low".to_owned(), band_matrix(30, 10));
        slices.insert("high".to_owned(), band_matrix(26, 14));
        assert_eq!(
            assess_fn_risk(&slices, 30, 1.96).unwrap().verdict,
            FnRiskVerdict::InconclusiveEvidence
        );

        // Thin data and missing band: no claim, however clean the split.
        let mut slices = BTreeMap::new();
        slices.insert("low".to_owned(), band_matrix(9, 1));
        slices.insert("high".to_owned(), band_matrix(1, 9));
        assert_eq!(
            assess_fn_risk(&slices, 30, 1.96).unwrap().verdict,
            FnRiskVerdict::InconclusiveEvidence
        );
        assert_eq!(
            assess_fn_risk(&BTreeMap::new(), 30, 1.96).unwrap().verdict,
            FnRiskVerdict::InconclusiveEvidence
        );
    }
}
