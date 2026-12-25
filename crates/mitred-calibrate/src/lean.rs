//! Lean Six Sigma from *measured* counts — no asserted sigma.
//!
//! Upstream (`mitred-lean`, verified in source) is a full Black Belt
//! suite: phase-gated DMAIC/DMADV, SPC charts, DOE, MSA, and capability
//! indices with a sigma level computed from a supplied SPC within-sigma
//! baseline. What it does not do is derive a sigma level from the
//! eval loop's own measured confusion matrix. That is this module:
//! defects are the classifier's own errors (FP + FN), opportunities
//! are the decisions it made, and the sigma level is whatever the
//! counts say — including refusing when the counts say nothing
//! (zero denominator) or too much (zero defects ⇒ yield 1 ⇒ Z = ∞,
//! an asserted infinite sigma, refused).
//!
//! Both sigma conventions are always reported together:
//! `sigma_unshifted = Φ⁻¹(yield)` (the measured Z) and
//! `sigma_with_1p5_shift = sigma_unshifted + 1.5`, the latter labelled
//! as the Motorola long-term-shift **convention**, not a measurement.
//! The classic table (3.4 DPMO ⇔ "6σ") only holds with the shift;
//! reporting one without the other is how sigma levels get inflated.

use crate::numeric::normal_quantile;
use crate::{CalibrateError, invalid};
use serde::{Deserialize, Serialize};

/// Measured confusion counts from settled findings. `fn_` because
/// `fn` is a keyword; serialises as `fn`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfusionMatrix {
    pub tp: u64,
    pub fp: u64,
    pub tn: u64,
    #[serde(rename = "fn")]
    pub fn_: u64,
}

impl ConfusionMatrix {
    #[must_use]
    pub fn total(&self) -> u64 {
        self.tp + self.fp + self.tn + self.fn_
    }
    /// Defects = wrong decisions.
    #[must_use]
    pub fn defects(&self) -> u64 {
        self.fp + self.fn_
    }
}

/// Sigma-level report computed from measured counts. Every field is
/// derived; the counts ride along so the claim is checkable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SigmaReport {
    pub counts: ConfusionMatrix,
    pub opportunities_per_unit: u64,
    /// defects / total decisions.
    pub defect_rate: f64,
    /// Defects per million opportunities.
    pub dpmo: f64,
    /// 1 − DPMO/1e6.
    pub yield_rate: f64,
    /// Φ⁻¹(yield) — the measured Z, no convention added.
    pub sigma_unshifted: f64,
    /// sigma_unshifted + 1.5. CONVENTION (Motorola 1.5σ long-term
    /// shift), not a measurement; labelled so it cannot be quoted
    /// as one.
    pub sigma_with_1p5_shift_convention: f64,
    /// Always-present honesty label.
    pub basis: String,
}

/// DPMO + sigma level from a measured confusion matrix.
///
/// `opportunities_per_unit` is how many defect opportunities each
/// decision carries (1 for a binary finding verdict; more only if the
/// caller can defend the count — inflating opportunities deflates
/// DPMO, which is the classic sigma-gaming move, so it is an explicit
/// parameter echoed in the report).
///
/// Refuses: zero total decisions, zero opportunities, zero defects
/// (yield 1, Z infinite — collect more data or report "no defects in
/// N", never "∞σ"), and all-defects (yield 0, Z = −∞).
pub fn sigma_from_confusion(
    counts: ConfusionMatrix,
    opportunities_per_unit: u64,
) -> Result<SigmaReport, CalibrateError> {
    let total = counts.total();
    if total == 0 {
        return Err(CalibrateError::ZeroDenominator(
            "sigma level over zero settled decisions".to_string(),
        ));
    }
    if opportunities_per_unit == 0 {
        return Err(CalibrateError::ZeroDenominator(
            "opportunities_per_unit is zero; DPMO undefined".to_string(),
        ));
    }
    let defects = counts.defects();
    if defects == 0 {
        return Err(CalibrateError::ZeroDenominator(format!(
            "zero defects in {total} decisions: yield is 1 and Z is infinite — \
             report 'no defects in {total}', not an asserted sigma level"
        )));
    }
    let opportunities = total as f64 * opportunities_per_unit as f64;
    let dpmo = defects as f64 / opportunities * 1e6;
    let yield_rate = 1.0 - dpmo / 1e6;
    if yield_rate <= 0.0 {
        return Err(CalibrateError::ZeroDenominator(
            "every opportunity defective: yield is 0 and Z is −∞ — no sigma level to report"
                .to_string(),
        ));
    }
    let sigma_unshifted = normal_quantile(yield_rate);
    Ok(SigmaReport {
        counts,
        opportunities_per_unit,
        defect_rate: defects as f64 / total as f64,
        dpmo,
        yield_rate,
        sigma_unshifted,
        sigma_with_1p5_shift_convention: sigma_unshifted + 1.5,
        basis: format!(
            "measured: {} defects (FP {} + FN {}) in {} settled decisions × {} opportunities/unit; \
             unshifted Z is the measurement, +1.5 is convention",
            defects, counts.fp, counts.fn_, total, opportunities_per_unit
        ),
    })
}

/// Classifier quality metrics from the same measured counts (the
/// Analyze-phase numbers). Any zero denominator refuses the whole
/// report — a precision with no positive predictions is undefined,
/// not 0 and not 1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassificationMetrics {
    pub counts: ConfusionMatrix,
    pub accuracy: f64,
    pub precision: f64,
    pub recall: f64,
    pub specificity: f64,
    pub f1: f64,
}

pub fn classification_metrics(
    counts: ConfusionMatrix,
) -> Result<ClassificationMetrics, CalibrateError> {
    let denom = |name: &str, d: u64| -> Result<f64, CalibrateError> {
        if d == 0 {
            Err(CalibrateError::ZeroDenominator(format!(
                "{name} denominator is zero for counts {counts:?}"
            )))
        } else {
            Ok(d as f64)
        }
    };
    let total = denom("accuracy", counts.total())?;
    let precision = counts.tp as f64 / denom("precision (TP+FP)", counts.tp + counts.fp)?;
    let recall = counts.tp as f64 / denom("recall (TP+FN)", counts.tp + counts.fn_)?;
    let specificity = counts.tn as f64 / denom("specificity (TN+FP)", counts.tn + counts.fp)?;
    if precision + recall == 0.0 {
        return Err(CalibrateError::ZeroDenominator(
            "F1 undefined: precision and recall are both zero".to_string(),
        ));
    }
    Ok(ClassificationMetrics {
        counts,
        accuracy: (counts.tp + counts.tn) as f64 / total,
        precision,
        recall,
        specificity,
        f1: 2.0 * precision * recall / (precision + recall),
    })
}

/// Counts for one DMAIC phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseCounts {
    pub planned: u64,
    pub completed: u64,
    /// Defects found in this phase's work (rework, gate failures, ...).
    pub defects: u64,
}

/// DMAIC phase counts, Define → Control.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmaicCounts {
    pub define: PhaseCounts,
    pub measure: PhaseCounts,
    pub analyze: PhaseCounts,
    pub improve: PhaseCounts,
    pub control: PhaseCounts,
}

/// Computed metrics for one phase.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhaseMetrics {
    pub phase: String,
    pub counts: PhaseCounts,
    /// completed / planned.
    pub completion_rate: f64,
    /// defects / completed (defects per completed unit of phase work).
    pub defect_rate: f64,
}

/// DMAIC phase metrics computed from counts. Refuses on any phase with
/// zero planned or zero completed — a phase with no work has no rate,
/// and inventing one is how DMAIC theatre starts. (Phase *gating* —
/// no Improve without Measure baseline + MSA — is mitred-lean's job;
/// this is only the measured arithmetic.)
pub fn dmaic_phase_metrics(counts: &DmaicCounts) -> Result<Vec<PhaseMetrics>, CalibrateError> {
    let phases = [
        ("define", counts.define),
        ("measure", counts.measure),
        ("analyze", counts.analyze),
        ("improve", counts.improve),
        ("control", counts.control),
    ];
    let mut out = Vec::with_capacity(phases.len());
    for (phase, c) in phases {
        if c.planned == 0 {
            return Err(CalibrateError::ZeroDenominator(format!(
                "DMAIC phase {phase}: planned is zero; completion rate undefined"
            )));
        }
        if c.completed == 0 {
            return Err(CalibrateError::ZeroDenominator(format!(
                "DMAIC phase {phase}: completed is zero; defect rate undefined"
            )));
        }
        if c.completed > c.planned {
            return Err(invalid(format!(
                "DMAIC phase {phase}: completed {} exceeds planned {}",
                c.completed, c.planned
            )));
        }
        out.push(PhaseMetrics {
            phase: phase.to_string(),
            counts: c,
            completion_rate: c.completed as f64 / c.planned as f64,
            defect_rate: c.defects as f64 / c.completed as f64,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigma_level_for_known_dpmo_values() {
        // Classic table, constructed as counts: DPMO 3.4 ⇔ 34 defects
        // in 10,000,000 opportunities. Unshifted Z ≈ 4.4999; the famous
        // "6σ" appears only after the +1.5 convention.
        let counts = ConfusionMatrix {
            tp: 4_999_983,
            fp: 17,
            tn: 4_999_983,
            fn_: 17,
        };
        let r = sigma_from_confusion(counts, 1).unwrap();
        assert!((r.dpmo - 3.4).abs() < 1e-9, "dpmo {}", r.dpmo);
        assert!((r.sigma_unshifted - 4.499_854_470_025_836).abs() < 1e-6);
        assert!((r.sigma_with_1p5_shift_convention - 5.999_854_470_025_836).abs() < 1e-6);

        // 6,210 DPMO ⇔ "4σ" shifted, 2.5 unshifted: 621 defects / 100k.
        let counts = ConfusionMatrix {
            tp: 49_689,
            fp: 311,
            tn: 49_690,
            fn_: 310,
        };
        let r = sigma_from_confusion(counts, 1).unwrap();
        assert!((r.dpmo - 6210.0).abs() < 1e-9);
        assert!((r.sigma_unshifted - 2.499_980_907_091_549_3).abs() < 1e-6);
        assert!((r.defect_rate - 0.00621).abs() < 1e-12);

        // Half the decisions wrong: yield 0.5, Z = 0, shifted 1.5.
        let counts = ConfusionMatrix {
            tp: 25,
            fp: 25,
            tn: 25,
            fn_: 25,
        };
        let r = sigma_from_confusion(counts, 1).unwrap();
        assert!(r.sigma_unshifted.abs() < 1e-12);
        assert!((r.sigma_with_1p5_shift_convention - 1.5).abs() < 1e-12);
    }

    #[test]
    fn sigma_refuses_zero_denominators_and_perfect_counts() {
        assert!(matches!(
            sigma_from_confusion(ConfusionMatrix::default(), 1),
            Err(CalibrateError::ZeroDenominator(_))
        ));
        // Zero defects: refuse the infinite sigma.
        let perfect = ConfusionMatrix {
            tp: 50,
            fp: 0,
            tn: 50,
            fn_: 0,
        };
        assert!(matches!(
            sigma_from_confusion(perfect, 1),
            Err(CalibrateError::ZeroDenominator(_))
        ));
        let some = ConfusionMatrix {
            tp: 40,
            fp: 10,
            tn: 40,
            fn_: 10,
        };
        assert!(matches!(
            sigma_from_confusion(some, 0),
            Err(CalibrateError::ZeroDenominator(_))
        ));
    }

    #[test]
    fn classification_and_dmaic_metrics_from_counts() {
        // TP=80 FP=20 TN=90 FN=10: precision .8, recall 80/90, spec 90/110.
        let m = classification_metrics(ConfusionMatrix {
            tp: 80,
            fp: 20,
            tn: 90,
            fn_: 10,
        })
        .unwrap();
        assert!((m.accuracy - 0.85).abs() < 1e-12);
        assert!((m.precision - 0.8).abs() < 1e-12);
        assert!((m.recall - 80.0 / 90.0).abs() < 1e-12);
        assert!((m.specificity - 90.0 / 110.0).abs() < 1e-12);
        // No positive predictions: precision undefined, refuse.
        assert!(
            classification_metrics(ConfusionMatrix {
                tp: 0,
                fp: 0,
                tn: 90,
                fn_: 10
            })
            .is_err()
        );

        let counts = DmaicCounts {
            define: PhaseCounts {
                planned: 10,
                completed: 10,
                defects: 1,
            },
            measure: PhaseCounts {
                planned: 10,
                completed: 8,
                defects: 2,
            },
            analyze: PhaseCounts {
                planned: 5,
                completed: 5,
                defects: 0,
            },
            improve: PhaseCounts {
                planned: 4,
                completed: 3,
                defects: 1,
            },
            control: PhaseCounts {
                planned: 2,
                completed: 2,
                defects: 0,
            },
        };
        let phases = dmaic_phase_metrics(&counts).unwrap();
        assert_eq!(phases.len(), 5);
        assert!((phases[1].completion_rate - 0.8).abs() < 1e-12);
        assert!((phases[1].defect_rate - 0.25).abs() < 1e-12);
        let mut bad = counts;
        bad.control.planned = 0;
        assert!(matches!(
            dmaic_phase_metrics(&bad),
            Err(CalibrateError::ZeroDenominator(_))
        ));
    }
}
