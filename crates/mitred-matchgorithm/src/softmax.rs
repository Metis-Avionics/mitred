//! Softmax grading — stage 1 of Leo's recalled Matchgorithm pipeline
//! (softmax grades previous choices → hard constraints → gradient
//! boosting → genetic algorithm; verified absent 2026-12-19, built
//! under the scaffold/partial disposition, docs/disposition-2026-12-19.md).
//!
//! Each previous choice carries a score (a logit: higher = chosen
//! more / graded better). [`grade_choices`] turns scores into
//! probabilities with temperature: `p_i ∝ exp(score_i / T)`. Low `T`
//! sharpens toward the best previous choice; high `T` flattens
//! toward uniform. Computed through log-softmax with max-subtraction,
//! so extreme scores (e.g. ±1000) stay finite instead of overflowing
//! `exp`.
//!
//! [`run_pipeline`] connects the stages that exist in this crate:
//! softmax grading → hard constraints ([`crate::constraints`], the
//! native OR-Tools replacement: infeasible choices are zeroed and
//! the remainder renormalised) → optional GBDT correction
//! ([`crate::boosting`]: the model's prediction adjusts each feasible
//! choice's log-probability, then renormalises). The genetic stage
//! lives in `mitred-evolve` (feasibility-checked there); it is not
//! reimplemented here.

use crate::boosting::BoostModel;
use crate::constraints::{ConstraintResult, Domain, HardConstraint, solve_constraints};
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Hard cap on choices per grading (bounded-allocation discipline).
pub const MAX_CHOICES: usize = 10_000;

/// One previous choice to grade.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Choice {
    /// Choice name (unique within a grading, caller's contract).
    pub name: String,
    /// Previous-choice score (logit). Must be finite.
    pub score: f64,
    /// Optional hard-constraint assignment: `(variable, value)` this
    /// choice would set. Checked against the tightened domains in
    /// [`run_pipeline`]; `None` = unconstrained by the hard stage.
    pub assignment: Option<(String, i64)>,
    /// Feature row for the optional GBDT correction. Ignored when no
    /// model is supplied; must match the model's dimension otherwise.
    pub features: Vec<f64>,
}

/// One graded choice: softmax probability before/after the pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChoiceGrade {
    pub name: String,
    pub score: f64,
    /// Stage-1 softmax probability (all choices, pre-constraint).
    pub softmax_probability: f64,
    /// `ln(softmax_probability)`, computed stably (never via `ln(p)`
    /// on an underflowed `p`).
    pub log_probability: f64,
    /// False when the hard-constraint stage zeroed this choice.
    pub feasible: bool,
    /// Probability after constraints (+ GBDT correction if applied).
    /// Infeasible choices are exactly 0; feasible ones sum to 1.
    pub final_probability: f64,
}

/// The connected pipeline result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineResult {
    pub grades: Vec<ChoiceGrade>,
    /// The hard-constraint solve (feasibility, witness, tightened
    /// domains, violations) — recorded, never hidden.
    pub constraints: ConstraintResult,
    /// True when a GBDT correction was applied.
    pub gbdt_applied: bool,
    /// Temperature the softmax stage ran at.
    pub temperature: f64,
}

fn validate_scores(scores: &[f64], temperature: f64) -> Result<(), MitredError> {
    if scores.is_empty() {
        return Err(MitredError::InvalidInput(
            "softmax: no choices to grade".into(),
        ));
    }
    if scores.len() > MAX_CHOICES {
        return Err(MitredError::InvalidInput(format!(
            "softmax: {} choices exceeds cap {MAX_CHOICES}",
            scores.len()
        )));
    }
    if !temperature.is_finite() || temperature <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "softmax: temperature must be finite and > 0, got {temperature}"
        )));
    }
    if let Some(bad) = scores.iter().find(|s| !s.is_finite()) {
        return Err(MitredError::InvalidInput(format!(
            "softmax: score must be finite, got {bad}"
        )));
    }
    Ok(())
}

/// Log-softmax with temperature, max-subtracted for stability:
/// `log p_i = score_i/T − logsumexp(score/T)`. Finite for any finite
/// scores/temperature whose ratio does not overflow; a ratio that
/// overflows is a typed refusal, not an infinity.
pub fn log_softmax(scores: &[f64], temperature: f64) -> Result<Vec<f64>, MitredError> {
    validate_scores(scores, temperature)?;
    // Rayon ordered map via mitred-compute; ordered collection +
    // serial ordered sum below keep serial==parallel bit-identical.
    let (scaled, _backend) =
        mitred_compute::map_ordered(scores, mitred_compute::Preference::Auto, |s| {
            s / temperature
        });
    if scaled.iter().any(|s| !s.is_finite()) {
        return Err(MitredError::InvalidInput(
            "softmax: score/temperature overflowed; raise the temperature".into(),
        ));
    }
    let max = scaled.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    assert!(max.is_finite(), "validated finite scaled scores");
    let (exps, _backend) =
        mitred_compute::map_ordered(&scaled, mitred_compute::Preference::Auto, |s| {
            (s - max).exp()
        });
    let sum_exp: f64 = exps.iter().sum(); // single ordered reduction
    assert!(sum_exp >= 1.0, "the max term contributes exp(0) = 1");
    let log_denom = max + sum_exp.ln();
    let (out, _backend) =
        mitred_compute::map_ordered(&scaled, mitred_compute::Preference::Auto, |s| s - log_denom);
    assert!(
        out.iter().all(|l| l.is_finite() && *l <= 0.0),
        "log-probabilities are finite and non-positive"
    );
    Ok(out)
}

/// Softmax probabilities with temperature. Sums to 1 (within float
/// rounding); order-preserving: a higher score never grades lower.
pub fn softmax(scores: &[f64], temperature: f64) -> Result<Vec<f64>, MitredError> {
    let logs = log_softmax(scores, temperature)?;
    let (out, _backend) =
        mitred_compute::map_ordered(&logs, mitred_compute::Preference::Auto, |l| l.exp());
    assert!(
        out.iter().all(|p| (0.0..=1.0).contains(p)),
        "probabilities in [0, 1]"
    );
    Ok(out)
}

/// Grade previous choices: softmax probabilities + stable
/// log-probabilities, in input order. `final_probability` starts as
/// the softmax probability and `feasible` as true — the pipeline
/// stages refine both.
pub fn grade_choices(
    choices: &[Choice],
    temperature: f64,
) -> Result<Vec<ChoiceGrade>, MitredError> {
    let scores: Vec<f64> = choices.iter().map(|c| c.score).collect();
    let logs = log_softmax(&scores, temperature)?;
    let grades: Vec<ChoiceGrade> = choices
        .iter()
        .zip(&logs)
        .map(|(c, &log_p)| ChoiceGrade {
            name: c.name.clone(),
            score: c.score,
            softmax_probability: log_p.exp(),
            log_probability: log_p,
            feasible: true,
            final_probability: log_p.exp(),
        })
        .collect();
    assert_eq!(grades.len(), choices.len(), "one grade per choice");
    Ok(grades)
}

/// Run the connected pipeline: softmax → hard constraints → GBDT
/// correction (when `gbdt` is `Some((model, weight))`).
///
/// Hard stage: the constraint set is solved exactly
/// ([`solve_constraints`]); an infeasible constraint set refuses the
/// whole run (fail-closed — no grading over an impossible domain).
/// A choice whose `assignment` falls outside its variable's
/// tightened domain (or names an unknown variable) is infeasible:
/// final probability exactly 0, recorded in `feasible`. Feasible
/// probabilities renormalise to sum to 1. If every choice is
/// infeasible the run refuses rather than inventing a distribution.
///
/// GBDT stage: each feasible choice's log-probability is adjusted by
/// `weight × model.predict(features)` (the boosting model as a
/// residual corrector on the logit), then renormalised through
/// softmax at temperature 1. `weight` must be finite; feature rows
/// must be finite and cover the model's stump dimensions — checked
/// here so `predict`'s assertions cannot fire on caller input.
pub fn run_pipeline(
    choices: &[Choice],
    temperature: f64,
    domains: &BTreeMap<String, Domain>,
    hard: &[HardConstraint],
    gbdt: Option<(&BoostModel, f64)>,
) -> Result<PipelineResult, MitredError> {
    let mut grades = grade_choices(choices, temperature)?;
    let constraints = solve_constraints(domains, hard);
    if !constraints.feasible {
        return Err(MitredError::InvalidInput(format!(
            "pipeline: hard constraints infeasible: {}",
            constraints.violations.join("; ")
        )));
    }
    for (choice, grade) in choices.iter().zip(&mut grades) {
        if let Some((variable, value)) = &choice.assignment {
            grade.feasible = constraints
                .tightened
                .get(variable)
                .is_some_and(|d| (d.lo..=d.hi).contains(value));
        }
    }
    if grades.iter().all(|g| !g.feasible) {
        return Err(MitredError::InvalidInput(
            "pipeline: every choice is infeasible under the hard constraints".into(),
        ));
    }
    // Renormalise over the feasible subset in log space, keeping
    // log-final-probabilities so a feasible-but-tiny grade never
    // underflows through ln(0) in the GBDT stage.
    let feasible_logs: Vec<f64> = grades
        .iter()
        .filter(|g| g.feasible)
        .map(|g| g.log_probability)
        .collect();
    let log_final = log_softmax(&feasible_logs, 1.0)?;
    let mut iter = log_final.iter();
    let mut log_finals: Vec<Option<f64>> = Vec::with_capacity(grades.len());
    for grade in &mut grades {
        if grade.feasible {
            let lf = *iter
                .next()
                .expect("one renormalised value per feasible grade");
            grade.final_probability = lf.exp();
            log_finals.push(Some(lf));
        } else {
            grade.final_probability = 0.0;
            log_finals.push(None);
        }
    }
    let gbdt_applied = match gbdt {
        None => false,
        Some((model, weight)) => {
            if !weight.is_finite() {
                return Err(MitredError::InvalidInput(format!(
                    "pipeline: GBDT correction weight must be finite, got {weight}"
                )));
            }
            let dims = model
                .stumps
                .iter()
                .map(|s| s.feature + 1)
                .max()
                .unwrap_or(0);
            let mut adjusted: Vec<f64> = Vec::new();
            for ((choice, _grade), log_final) in choices.iter().zip(&grades).zip(&log_finals) {
                let Some(log_final) = log_final else {
                    continue;
                };
                if choice.features.len() < dims || choice.features.iter().any(|f| !f.is_finite()) {
                    return Err(MitredError::InvalidInput(format!(
                        "pipeline: choice {} feature row must be finite and cover {dims} model dimensions",
                        choice.name
                    )));
                }
                let correction = weight * model.predict(&choice.features);
                if !correction.is_finite() {
                    return Err(MitredError::InvalidInput(format!(
                        "pipeline: GBDT correction for {} is not finite",
                        choice.name
                    )));
                }
                adjusted.push(log_final + correction);
            }
            let corrected = softmax(&adjusted, 1.0)?;
            let mut iter = corrected.iter();
            for grade in &mut grades {
                if grade.feasible {
                    grade.final_probability =
                        *iter.next().expect("one corrected value per feasible grade");
                }
            }
            true
        }
    };
    let total: f64 = grades.iter().map(|g| g.final_probability).sum();
    assert!(
        (total - 1.0).abs() < 1e-9,
        "final probabilities sum to 1, got {total}"
    );
    Ok(PipelineResult {
        grades,
        constraints,
        gbdt_applied,
        temperature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boosting::{BoostParams, train};
    use crate::constraints::Op;

    fn choice(name: &str, score: f64) -> Choice {
        Choice {
            name: name.into(),
            score,
            assignment: None,
            features: vec![],
        }
    }

    #[test]
    fn equal_scores_grade_uniform() {
        let p = softmax(&[1.0, 1.0, 1.0, 1.0], 1.0).unwrap();
        assert!(p.iter().all(|&x| (x - 0.25).abs() < 1e-12));
    }

    #[test]
    fn known_values_and_temperature_direction() {
        // softmax([1,0]) = [e/(e+1), 1/(e+1)].
        let p = softmax(&[1.0, 0.0], 1.0).unwrap();
        assert!((p[0] - std::f64::consts::E / (std::f64::consts::E + 1.0)).abs() < 1e-12);
        // Lower temperature sharpens; higher flattens.
        let sharp = softmax(&[1.0, 0.0], 0.1).unwrap();
        let flat = softmax(&[1.0, 0.0], 10.0).unwrap();
        assert!(sharp[0] > p[0] && p[0] > flat[0] && flat[0] > 0.5);
    }

    #[test]
    fn extreme_scores_stay_finite() {
        let logs = log_softmax(&[1000.0, 999.0, -1000.0], 1.0).unwrap();
        assert!(logs.iter().all(|l| l.is_finite()));
        let p = softmax(&[1000.0, 999.0, -1000.0], 1.0).unwrap();
        assert!((p.iter().sum::<f64>() - 1.0).abs() < 1e-12);
        assert!(p[0] > p[1] && p[1] > p[2]);
        // Shift invariance: adding a constant changes nothing.
        let q = softmax(&[2.0, 1.0, -998.0], 1.0).unwrap();
        assert!(p.iter().zip(&q).all(|(a, b)| (a - b).abs() < 1e-12));
    }

    #[test]
    fn invalid_inputs_refuse_typed() {
        assert!(softmax(&[], 1.0).is_err());
        assert!(softmax(&[1.0], 0.0).is_err());
        assert!(softmax(&[1.0], -1.0).is_err());
        assert!(softmax(&[f64::NAN], 1.0).is_err());
        assert!(softmax(&[f64::INFINITY], 1.0).is_err());
        assert!(softmax(&[1e308], 1e-308).is_err()); // ratio overflow
    }

    #[test]
    fn pipeline_zeroes_infeasible_and_renormalises() {
        let mut choices = vec![choice("a", 2.0), choice("b", 1.0), choice("c", 0.0)];
        choices[0].assignment = Some(("budget".into(), 500)); // over the hard cap
        choices[1].assignment = Some(("budget".into(), 50));
        let domains = BTreeMap::from([("budget".to_string(), Domain { lo: 0, hi: 1000 })]);
        let hard = vec![HardConstraint {
            variable: "budget".into(),
            op: Op::Le,
            rhs: 100,
        }];
        let result = run_pipeline(&choices, 1.0, &domains, &hard, None).unwrap();
        assert!(!result.gbdt_applied);
        assert!(!result.grades[0].feasible);
        assert_eq!(result.grades[0].final_probability, 0.0);
        // The best softmax grade was infeasible; b now leads c.
        assert!(result.grades[1].final_probability > result.grades[2].final_probability);
        let total: f64 = result.grades.iter().map(|g| g.final_probability).sum();
        assert!((total - 1.0).abs() < 1e-12);
        // Stage-1 grades are preserved for the record.
        assert!(result.grades[0].softmax_probability > result.grades[1].softmax_probability);
    }

    #[test]
    fn pipeline_refuses_infeasible_constraints_and_all_infeasible_choices() {
        let domains = BTreeMap::from([("x".to_string(), Domain { lo: 0, hi: 10 })]);
        let hard = vec![HardConstraint {
            variable: "x".into(),
            op: Op::Ge,
            rhs: 20,
        }];
        assert!(run_pipeline(&[choice("a", 1.0)], 1.0, &domains, &hard, None).is_err());
        let mut only = choice("a", 1.0);
        only.assignment = Some(("unknown".into(), 1));
        assert!(run_pipeline(&[only], 1.0, &domains, &[], None).is_err());
    }

    #[test]
    fn pipeline_gbdt_correction_moves_probability_toward_model() {
        // Train a model that predicts high for feature 10, low for 0.
        let features: Vec<Vec<f64>> = (0..20).map(|i| vec![i as f64]).collect();
        let labels: Vec<f64> = (0..20).map(|i| i as f64 / 10.0).collect();
        let model = train(&features, &labels, &BoostParams::build(20, 0.5, 7).unwrap()).unwrap();
        let mut choices = vec![choice("low", 0.0), choice("high", 0.0)];
        choices[0].features = vec![0.0];
        choices[1].features = vec![19.0];
        let plain = run_pipeline(&choices, 1.0, &BTreeMap::new(), &[], None).unwrap();
        assert!((plain.grades[0].final_probability - 0.5).abs() < 1e-12);
        let corrected =
            run_pipeline(&choices, 1.0, &BTreeMap::new(), &[], Some((&model, 1.0))).unwrap();
        assert!(corrected.gbdt_applied);
        assert!(corrected.grades[1].final_probability > 0.5);
        assert!(corrected.grades[0].final_probability < 0.5);
        // Bad feature row refuses typed, never panics in predict.
        choices[1].features = vec![];
        assert!(run_pipeline(&choices, 1.0, &BTreeMap::new(), &[], Some((&model, 1.0))).is_err());
    }
    #[test]
    fn softmax_rayon_path_bit_identical_to_serial_oracle() {
        // 10k scores exercise the Rayon ordered map; oracle is plain
        // serial arithmetic in index order. Bit equality, not tolerance.
        let scores: Vec<f64> = (0..10_000)
            .map(|i| ((i * 37) % 101) as f64 / 7.0 - 7.0)
            .collect();
        let got = log_softmax(&scores, 1.3).unwrap();
        let scaled: Vec<f64> = scores.iter().map(|s| s / 1.3).collect();
        let max = scaled.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let sum_exp: f64 = scaled.iter().map(|s| (s - max).exp()).sum();
        let log_denom = max + sum_exp.ln();
        for (g, s) in got.iter().zip(&scaled) {
            assert_eq!(g.to_bits(), (s - log_denom).to_bits());
        }
    }
}
