//! Confusion matrices over settled candidates, per slice.
//!
//! Reference pattern: the local `mitred-validation` harness matrix
//! (TP/FP/FN/TN with `None` on zero denominators). This module keeps the
//! shape and hardens the refusal: zero denominators are a typed
//! [`MetricError::ZeroDenominator`] naming the metric, because a report
//! that prints `precision: 0.0` for "never predicted positive" is lying
//! with extra steps. Inconclusive candidates are counted beside the
//! matrix, never inside it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{ComplexityError, Metric, MetricError};
use crate::types::{Classification, SettledCandidate};

/// z for a two-sided 95% Wilson interval (Φ⁻¹(0.975)).
pub const Z_95: f64 = 1.959_963_984_540_054;

/// Inconclusive candidates, broken down by which side could not decide.
/// Reported as count + rate alongside every matrix; never folded in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InconclusiveCounts {
    /// Predicted inconclusive, ground truth decisive.
    pub predicted_only: u64,
    /// Predicted decisive, ground truth inconclusive.
    pub ground_truth_only: u64,
    /// Both sides inconclusive.
    pub both: u64,
}

impl InconclusiveCounts {
    pub fn total(&self) -> u64 {
        self.predicted_only + self.ground_truth_only + self.both
    }

    fn add(&mut self, other: &InconclusiveCounts) {
        self.predicted_only += other.predicted_only;
        self.ground_truth_only += other.ground_truth_only;
        self.both += other.both;
    }
}

/// FP/FN/TP/TN over settled candidates only, plus the inconclusive
/// counts that were excluded to get them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfusionMatrix {
    pub tp: u64,
    pub fp: u64,
    /// Named `fn_` because `fn` is a keyword; serialized as `fn`.
    #[serde(rename = "fn")]
    pub fn_: u64,
    pub tn: u64,
    pub inconclusive: InconclusiveCounts,
}

impl ConfusionMatrix {
    /// Fold one candidate in. Caller validates first (the slice builder
    /// and the event log both do); classification itself cannot fail.
    pub fn add_candidate(&mut self, candidate: &SettledCandidate) {
        match candidate.classification() {
            Classification::TruePositive => self.tp += 1,
            Classification::FalsePositive => self.fp += 1,
            Classification::FalseNegative => self.fn_ += 1,
            Classification::TrueNegative => self.tn += 1,
            Classification::InconclusivePredicted => self.inconclusive.predicted_only += 1,
            Classification::InconclusiveGroundTruth => self.inconclusive.ground_truth_only += 1,
            Classification::InconclusiveBoth => self.inconclusive.both += 1,
        }
    }

    /// Add another matrix (e.g. merging slices back to the overall).
    pub fn add(&mut self, other: &ConfusionMatrix) {
        self.tp += other.tp;
        self.fp += other.fp;
        self.fn_ += other.fn_;
        self.tn += other.tn;
        self.inconclusive.add(&other.inconclusive);
    }

    /// Settled candidates in the matrix: TP+FP+FN+TN.
    pub fn settled(&self) -> u64 {
        self.tp + self.fp + self.fn_ + self.tn
    }

    /// Every candidate seen, settled + inconclusive.
    pub fn total(&self) -> u64 {
        self.settled() + self.inconclusive.total()
    }

    fn ratio(metric: Metric, numerator: u64, denominator: u64) -> Result<f64, MetricError> {
        if denominator == 0 {
            Err(MetricError::ZeroDenominator { metric })
        } else {
            Ok(numerator as f64 / denominator as f64)
        }
    }

    /// TP / (TP+FP). Refuses when nothing was predicted verified.
    pub fn precision(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::Precision, self.tp, self.tp + self.fp)
    }

    /// TP / (TP+FN). Refuses when ground truth had no positives.
    pub fn recall(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::Recall, self.tp, self.tp + self.fn_)
    }

    /// 2TP / (2TP+FP+FN) — the count form, so TP=0 with FP,FN > 0 is a
    /// genuine measured 0.0, while "no positives predicted or actual"
    /// (denominator 0) still refuses instead of inventing a score.
    pub fn f1(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::F1, 2 * self.tp, 2 * self.tp + self.fp + self.fn_)
    }

    /// TN / (TN+FP). Refuses when ground truth had no negatives.
    pub fn specificity(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::Specificity, self.tn, self.tn + self.fp)
    }

    /// FP / (FP+TN) = 1 − specificity, computed from counts.
    pub fn false_positive_rate(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::FalsePositiveRate, self.fp, self.fp + self.tn)
    }

    /// FN / (FN+TP) = 1 − recall, computed from counts. The FN-risk
    /// hypothesis is stated in terms of this rate per complexity band.
    pub fn false_negative_rate(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::FalseNegativeRate, self.fn_, self.fn_ + self.tp)
    }

    /// (TP+TN) / settled. Refuses on an empty matrix. Reported for
    /// completeness; on imbalanced slices it flatters, so it never
    /// travels without precision/recall beside it.
    pub fn accuracy(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::Accuracy, self.tp + self.tn, self.settled())
    }

    /// Inconclusive / total. Refuses when no candidates were seen at all.
    pub fn inconclusive_rate(&self) -> Result<f64, MetricError> {
        Self::ratio(
            Metric::InconclusiveRate,
            self.inconclusive.total(),
            self.total(),
        )
    }

    /// Settled / total. Refuses when no candidates were seen at all.
    pub fn settled_rate(&self) -> Result<f64, MetricError> {
        Self::ratio(Metric::SettledRate, self.settled(), self.total())
    }

    /// Wilson score interval for precision (successes TP, trials TP+FP).
    pub fn precision_wilson(&self, z: f64) -> Result<WilsonInterval, MetricError> {
        wilson_interval(self.tp, self.tp + self.fp, z)
    }

    /// Wilson score interval for recall (successes TP, trials TP+FN).
    pub fn recall_wilson(&self, z: f64) -> Result<WilsonInterval, MetricError> {
        wilson_interval(self.tp, self.tp + self.fn_, z)
    }

    /// Wilson score interval for the false-negative rate
    /// (successes FN, trials FN+TP). The FN-risk slice comparison
    /// is made on these intervals, not on point estimates.
    pub fn false_negative_rate_wilson(&self, z: f64) -> Result<WilsonInterval, MetricError> {
        wilson_interval(self.fn_, self.fn_ + self.tp, z)
    }
}

/// A Wilson score interval for a binomial proportion. Preferred over the
/// normal approximation here because slice counts are small and rates sit
/// near 0/1, exactly where Wald intervals misbehave.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WilsonInterval {
    pub successes: u64,
    pub trials: u64,
    pub z: f64,
    /// Point estimate successes/trials.
    pub estimate: f64,
    pub lower: f64,
    pub upper: f64,
}

impl WilsonInterval {
    /// True when the intervals do not overlap (touching counts as overlap:
    /// a shared endpoint is not evidence of separation).
    pub fn disjoint_from(&self, other: &WilsonInterval) -> bool {
        self.upper < other.lower || other.upper < self.lower
    }
}

/// Wilson score interval:
///
/// ```text
/// p̂ = s/n,  d = 1 + z²/n
/// centre = (p̂ + z²/2n) / d
/// half   = z·√(p̂(1−p̂)/n + z²/4n²) / d
/// interval = centre ∓ half, clamped to [0, 1]
/// ```
///
/// Refuses (typed) on zero trials, successes > trials, or invalid z.
pub fn wilson_interval(successes: u64, trials: u64, z: f64) -> Result<WilsonInterval, MetricError> {
    if !z.is_finite() || z <= 0.0 {
        return Err(MetricError::InvalidZ);
    }
    if trials == 0 {
        return Err(MetricError::ZeroDenominator {
            metric: Metric::WilsonInterval,
        });
    }
    if successes > trials {
        return Err(MetricError::SuccessesExceedTrials { successes, trials });
    }
    let n = trials as f64;
    let p = successes as f64 / n;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let centre = (p + z2 / (2.0 * n)) / denom;
    let half = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt() / denom;
    Ok(WilsonInterval {
        successes,
        trials,
        z,
        estimate: p,
        lower: (centre - half).clamp(0.0, 1.0),
        upper: (centre + half).clamp(0.0, 1.0),
    })
}

/// Overall matrix plus per-slice matrices. Slice keys are canonical
/// strings (framework as supplied; severity/source/band via `as_str` /
/// `slice_key`) in `BTreeMap`s, so iteration and serialization are
/// deterministic. Every slice matrix carries its own inconclusive counts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SliceReport {
    pub overall: ConfusionMatrix,
    pub by_framework: BTreeMap<String, ConfusionMatrix>,
    pub by_severity: BTreeMap<String, ConfusionMatrix>,
    pub by_source: BTreeMap<String, ConfusionMatrix>,
    pub by_complexity_band: BTreeMap<String, ConfusionMatrix>,
    /// Candidates with no complexity band. Counted, never guessed into a
    /// band; they still appear in overall/framework/severity/source.
    pub unknown_complexity_band: u64,
}

impl SliceReport {
    /// Build from a candidate set. Validates every candidate and refuses
    /// duplicate ids (the same settled candidate counted twice would
    /// quietly double-weight calibration evidence).
    pub fn from_candidates(candidates: &[SettledCandidate]) -> Result<Self, ComplexityError> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut report = SliceReport::default();
        for candidate in candidates {
            candidate.validate()?;
            if !seen.insert(candidate.candidate_id.as_str()) {
                return Err(ComplexityError::DuplicateCandidate {
                    candidate_id: candidate.candidate_id.clone(),
                });
            }
            report.overall.add_candidate(candidate);
            report
                .by_framework
                .entry(candidate.framework.clone())
                .or_default()
                .add_candidate(candidate);
            report
                .by_severity
                .entry(candidate.severity.as_str().to_owned())
                .or_default()
                .add_candidate(candidate);
            report
                .by_source
                .entry(candidate.source.slice_key())
                .or_default()
                .add_candidate(candidate);
            match candidate.complexity_band {
                Some(band) => {
                    report
                        .by_complexity_band
                        .entry(band.as_str().to_owned())
                        .or_default()
                        .add_candidate(candidate);
                }
                None => report.unknown_complexity_band += 1,
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        CandidateSource, ComplexityBand, PredictedVerdict, Severity, VerificationOutcome,
    };

    fn candidate(
        id: &str,
        predicted: PredictedVerdict,
        truth: VerificationOutcome,
    ) -> SettledCandidate {
        SettledCandidate {
            candidate_id: id.to_owned(),
            predicted,
            ground_truth: truth,
            framework: "attack".to_owned(),
            severity: Severity::High,
            source: CandidateSource::Deterministic,
            complexity_band: Some(ComplexityBand::Low),
            recorded_at: "2026-12-18T01:04:00Z".to_owned(),
            provenance: "fixture".to_owned(),
        }
    }

    /// Hand-computed fixture: TP=8, FP=2, FN=1, TN=9 (settled 20) plus
    /// inconclusive 1 predicted-only + 2 truth-only + 1 both (total 24).
    fn fixture_matrix() -> ConfusionMatrix {
        use PredictedVerdict as P;
        use VerificationOutcome as V;
        let mut m = ConfusionMatrix::default();
        let mut n = 0;
        let mut push = |m: &mut ConfusionMatrix, p: P, v: V, count: usize| {
            for _ in 0..count {
                n += 1;
                m.add_candidate(&candidate(&format!("c{n}"), p, v));
            }
        };
        push(&mut m, P::Verified, V::Verified, 8);
        push(&mut m, P::Verified, V::Refuted, 2);
        push(&mut m, P::Refuted, V::Verified, 1);
        push(&mut m, P::Refuted, V::Refuted, 9);
        push(&mut m, P::Inconclusive, V::Verified, 1);
        push(&mut m, P::Verified, V::Inconclusive, 2);
        push(&mut m, P::Inconclusive, V::Inconclusive, 1);
        m
    }

    #[test]
    fn matrix_metrics_hand_computed() {
        let m = fixture_matrix();
        assert_eq!((m.tp, m.fp, m.fn_, m.tn), (8, 2, 1, 9));
        assert_eq!(m.settled(), 20);
        assert_eq!(m.total(), 24);
        let eps = 1e-12;
        assert!((m.precision().unwrap() - 0.8).abs() < eps); // 8/10
        assert!((m.recall().unwrap() - 8.0 / 9.0).abs() < eps);
        assert!((m.f1().unwrap() - 16.0 / 19.0).abs() < eps); // 2·8/(16+2+1)
        assert!((m.specificity().unwrap() - 9.0 / 11.0).abs() < eps);
        assert!((m.false_positive_rate().unwrap() - 2.0 / 11.0).abs() < eps);
        assert!((m.false_negative_rate().unwrap() - 1.0 / 9.0).abs() < eps);
        assert!((m.accuracy().unwrap() - 0.85).abs() < eps); // 17/20
    }

    #[test]
    fn inconclusive_excluded_from_matrix_but_counted_with_rate() {
        let m = fixture_matrix();
        // 4 inconclusive candidates changed no matrix cell: settled is 20,
        // not 24, and the breakdown says which side could not decide.
        assert_eq!(m.inconclusive.predicted_only, 1);
        assert_eq!(m.inconclusive.ground_truth_only, 2);
        assert_eq!(m.inconclusive.both, 1);
        assert_eq!(m.inconclusive.total(), 4);
        assert!((m.inconclusive_rate().unwrap() - 4.0 / 24.0).abs() < 1e-12);
        assert!((m.settled_rate().unwrap() - 20.0 / 24.0).abs() < 1e-12);
    }

    #[test]
    fn wilson_interval_known_value() {
        // Hand-computed (z = 1.96 exactly): 8/10 → p̂=0.8, d=1.38416,
        // centre=0.716737…, half=0.226581… → [0.490157…, 0.943319…].
        let w = wilson_interval(8, 10, 1.96).unwrap();
        assert!((w.estimate - 0.8).abs() < 1e-12);
        assert!(
            (w.lower - 0.490_156_846_720_723_35).abs() < 1e-12,
            "lower {}",
            w.lower
        );
        assert!(
            (w.upper - 0.943_319_052_019_306_7).abs() < 1e-12,
            "upper {}",
            w.upper
        );
        // Precision Wilson on the fixture is the same 8/10.
        let m = fixture_matrix();
        assert_eq!(m.precision_wilson(1.96).unwrap(), w);
        // Recall Wilson: 8/9 → [0.564994…, 0.980110…] at z=1.96.
        let r = m.recall_wilson(1.96).unwrap();
        assert!((r.lower - 0.564_993_785_231_939_9).abs() < 1e-12);
        assert!((r.upper - 0.980_109_628_672_869_5).abs() < 1e-12);
    }

    #[test]
    fn zero_denominators_refuse_typed_never_nan_or_fake_zero() {
        // Only true negatives: precision/recall/F1/FNR are undefined.
        let m = ConfusionMatrix {
            tn: 5,
            ..Default::default()
        };
        assert_eq!(
            m.precision(),
            Err(MetricError::ZeroDenominator {
                metric: Metric::Precision
            })
        );
        assert_eq!(
            m.recall(),
            Err(MetricError::ZeroDenominator {
                metric: Metric::Recall
            })
        );
        assert_eq!(
            m.f1(),
            Err(MetricError::ZeroDenominator { metric: Metric::F1 })
        );
        assert_eq!(
            m.false_negative_rate(),
            Err(MetricError::ZeroDenominator {
                metric: Metric::FalseNegativeRate
            })
        );
        // …while specificity/FPR are genuinely measured here.
        assert_eq!(m.specificity().unwrap(), 1.0);
        assert_eq!(m.false_positive_rate().unwrap(), 0.0);
        // Empty matrix: rates refuse too.
        let empty = ConfusionMatrix::default();
        assert!(empty.inconclusive_rate().is_err());
        assert!(empty.accuracy().is_err());
        // Wilson refusals.
        assert!(wilson_interval(0, 0, Z_95).is_err());
        assert!(wilson_interval(3, 2, Z_95).is_err());
        assert!(wilson_interval(1, 2, f64::NAN).is_err());
        // TP=0 with FP,FN>0 is a measured F1 of exactly 0, not a refusal.
        let zero_tp = ConfusionMatrix {
            tp: 0,
            fp: 3,
            fn_: 2,
            tn: 5,
            ..Default::default()
        };
        assert_eq!(zero_tp.f1().unwrap(), 0.0);
        assert_eq!(zero_tp.precision().unwrap(), 0.0);
    }

    #[test]
    fn slice_matrices_sum_to_overall_and_unknown_band_counted() {
        use PredictedVerdict as P;
        use VerificationOutcome as V;
        let mut a = candidate("a", P::Verified, V::Verified); // TP attack/high/det/low
        let mut b = candidate("b", P::Verified, V::Refuted); // FP
        b.framework = "atlas".to_owned();
        b.severity = Severity::Critical;
        b.source = CandidateSource::Gnn;
        b.complexity_band = Some(ComplexityBand::High);
        let mut c = candidate("c", P::Refuted, V::Verified); // FN
        c.framework = "atlas".to_owned();
        c.source = CandidateSource::Gnn;
        c.complexity_band = None; // unknown band: counted, not guessed
        let mut d = candidate("d", P::Inconclusive, V::Verified); // inconclusive
        d.framework = "cwe".to_owned();
        a.severity = Severity::High;
        let report = SliceReport::from_candidates(&[a, b, c, d]).unwrap();

        assert_eq!(
            (
                report.overall.tp,
                report.overall.fp,
                report.overall.fn_,
                report.overall.tn
            ),
            (1, 1, 1, 0)
        );
        assert_eq!(report.overall.inconclusive.total(), 1);
        assert_eq!(report.by_framework["attack"].tp, 1);
        assert_eq!(report.by_framework["atlas"].fp, 1);
        assert_eq!(report.by_framework["atlas"].fn_, 1);
        assert_eq!(report.by_framework["cwe"].inconclusive.predicted_only, 1);
        assert_eq!(report.by_severity["critical"].fp, 1);
        assert_eq!(report.by_source["gnn"].settled(), 2);
        assert_eq!(report.by_source["deterministic"].tp, 1);
        assert_eq!(report.by_complexity_band["low"].tp, 1);
        assert_eq!(report.by_complexity_band["high"].fp, 1);
        assert_eq!(report.unknown_complexity_band, 1);
        // Framework slices merge back to the overall exactly.
        let mut merged = ConfusionMatrix::default();
        for slice in report.by_framework.values() {
            merged.add(slice);
        }
        assert_eq!(merged, report.overall);
    }

    #[test]
    fn slice_builder_refuses_duplicates_and_invalid_candidates() {
        use PredictedVerdict as P;
        use VerificationOutcome as V;
        let a = candidate("dup", P::Verified, V::Verified);
        let b = candidate("dup", P::Refuted, V::Refuted);
        assert_eq!(
            SliceReport::from_candidates(&[a, b]),
            Err(ComplexityError::DuplicateCandidate {
                candidate_id: "dup".to_owned()
            })
        );
        let mut bad = candidate("x", P::Verified, V::Verified);
        bad.framework = "  ".to_owned();
        assert!(matches!(
            SliceReport::from_candidates(&[bad]),
            Err(ComplexityError::InvalidCandidate {
                field: "framework",
                ..
            })
        ));
    }
}
