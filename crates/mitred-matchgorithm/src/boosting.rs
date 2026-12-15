//! Gradient-boosted trees — XGBoost semantics, pure Rust.
//!
//! Ported scope: `XGBoostEngine` in the old FastAPI service
//! (`fastapi_xgboost_optimizer/app/optimization/xgboost_engine.py`)
//! trained `xgboost.DMatrix` models (`reg:linear` style, squared loss)
//! with `xgb.train(parameters, dtrain, num_boost_round=100)` — but the
//! repository ships **no model file**, so the live code path was the
//! `_fallback_scoring` weighted-decreasing-sum function.
//!
//! Porting choice (recorded in the crate README and
//! docs/survey/reference-survey.md): a **pure-Rust gradient-boosted
//! decision-stump ensemble** under squared loss — stage-wise fitting
//! of one depth-1 tree per round against the residuals, leaf values by
//! the mean residual (the Newton step for squared loss), shrinkage by
//! `learning_rate`. This mirrors `num_boost_round` semantics without
//! the Python runtime or the xgboost shared library, and nothing old
//! is lost: no old model file existed to stay bit-compatible with.
//!
//! [`xgboost_fallback_score`] is the exact parity port of the old
//! `_fallback_scoring` (`score += feature * 1/(i+1)`, clamped [0, 1]),
//! kept for the recorded deviation trail.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Hard caps — bounded-loop/allocation discipline.
pub const MAX_STAGES: u32 = 1_000;
pub const MAX_SAMPLES: usize = 10_000;
pub const MAX_FEATURES: usize = 64;

/// Boost hyper-parameters.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoostParams {
    /// Boosting rounds (old `num_boost_round = 100`), clamped to
    /// [`MAX_STAGES`].
    pub n_stages: u32,
    /// Shrinkage per stage (XGBoost `eta`; default `0.1`).
    pub learning_rate: f64,
    /// Reserved for deterministic row subsampling; the current port
    /// uses the full sample set every stage (recorded deviation).
    pub seed: u64,
}

impl BoostParams {
    /// Validate + build with `n_stages = 100`, `learning_rate = 0.1`.
    /// `MAX_STAGES` clamps `n_stages` (bounded-loop discipline).
    pub fn new(seed: u64) -> BoostParams {
        BoostParams {
            n_stages: 100,
            learning_rate: 0.1,
            seed,
        }
    }

    /// Explicit constructor validating `learning_rate`
    /// (finite, in (0, 1]; `0.0` is rejected up front).
    pub fn build(n_stages: u32, learning_rate: f64, seed: u64) -> Result<BoostParams, MitredError> {
        if !(0.0..=1.0).contains(&learning_rate) || learning_rate == 0.0 {
            return Err(MitredError::InvalidInput(format!(
                "boosting: learning_rate must be in (0, 1], got {learning_rate}"
            )));
        }
        Ok(BoostParams {
            n_stages: n_stages.min(MAX_STAGES),
            learning_rate,
            seed,
        })
    }
}

/// One depth-1 regression tree (stump): split feature + threshold,
/// with a fitted residual mean per side.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stump {
    /// Split feature index.
    pub feature: usize,
    /// Split threshold: `<=` goes left.
    pub threshold: f64,
    /// Mean residual of the left leaf.
    pub left_value: f64,
    /// Mean residual of the right leaf.
    pub right_value: f64,
}

/// The trained ensemble: base score + shrinkage-weighted stumps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoostModel {
    /// Base score `F₀` — the mean label (XGBoost `base_score`
    /// under squared loss for a zeroth round).
    pub base: f64,
    /// Stage-wise stumps, `n_stages` of them (each a depth-1 tree).
    pub stumps: Vec<Stump>,
    /// Shrinkage recorded with the model so prediction is complete.
    pub learning_rate: f64,
}

/// Train the GBDT on `(features, labels)` under squared loss.
/// Fails closed on shape mismatches, non-finite values, or oversized
/// inputs; deterministic (no RNG in the fitting path — `seed` is
/// recorded but reserved for subsampling, see [`BoostParams`]).
pub fn train(
    features: &[Vec<f64>],
    labels: &[f64],
    params: &BoostParams,
) -> Result<BoostModel, MitredError> {
    validate_training_input(features, labels, params)?;
    let dims = features[0].len();
    assert!((1..=MAX_FEATURES).contains(&dims), "validated dimension");
    let n = labels.len();
    // F₀ = mean label: the squared-loss minimiser of the constant model.
    let total: f64 = labels.iter().sum();
    let base = total / n as f64;
    assert!(base.is_finite(), "base score must be finite");
    let mut residuals: Vec<f64> = labels.iter().map(|y| *y - base).collect();
    let mut stumps: Vec<Stump> = Vec::with_capacity(params.n_stages as usize);
    for _ in 0..params.n_stages {
        let best = best_stump(features, &residuals, dims);
        match best {
            Some(stump) => {
                // Apply the shrunked step to the running prediction.
                apply_stump(features, &stump, params.learning_rate, &mut residuals);
                stumps.push(stump);
            }
            None => break, // zero residuals everywhere: converged early
        }
    }
    assert!(
        stumps.len() as u32 <= params.n_stages,
        "stage cap must hold"
    );
    Ok(BoostModel {
        base,
        stumps,
        learning_rate: params.learning_rate,
    })
}

impl BoostModel {
    /// Predict one row: `F₀ + Σ η·stumpₘ(x)` — inherent form the
    /// ranking code uses; the free function delegates to this.
    #[must_use]
    pub fn predict(&self, features: &[f64]) -> f64 {
        assert!(
            !features.is_empty() || self.stumps.is_empty(),
            "predicting on a stump-bearing model needs the full row"
        );
        boosting_predict_inner(self, features)
    }
}

/// Free-function form of [`BoostModel::predict`].
#[must_use]
pub fn predict(model: &BoostModel, features: &[f64]) -> f64 {
    model.predict(features)
}

/// Implementation body shared by both predict forms.
fn boosting_predict_inner(model: &BoostModel, features: &[f64]) -> f64 {
    assert!(model.learning_rate <= 1.0, "shrinkage recorded in range");
    let mut out = model.base;
    for stump in &model.stumps {
        assert!(
            stump.feature < features.len(),
            "row has the model dimension"
        );
        let leaf = if features[stump.feature] <= stump.threshold {
            stump.left_value
        } else {
            stump.right_value
        };
        out += model.learning_rate * leaf;
        assert!(out.is_finite(), "prediction must stay finite");
    }
    out
}

/// Training mean-squared-error — the recorded quality metric.
#[must_use]
pub fn training_mse(model: &BoostModel, features: &[Vec<f64>], labels: &[f64]) -> f64 {
    assert!(!labels.is_empty(), "mse over a non-empty sample set");
    let mut acc = 0.0_f64;
    for (i, label) in labels.iter().enumerate() {
        let p = predict(model, &features[i]);
        let e = p - *label;
        acc += e * e;
    }
    let mse = acc / labels.len() as f64;
    assert!(mse >= 0.0, "mse is non-negative");
    mse
}

/// Parity port of the old `_fallback_scoring`: decreasing weights
/// `1/(i+1)`, sum clamped to [0, 1]. Name kept explicit for the
/// provenance trail.
#[must_use]
pub fn xgboost_fallback_score(features: &[f64]) -> f64 {
    let mut score = 0.0_f64;
    for (i, f) in features.iter().enumerate() {
        assert!(f.is_finite(), "parity scorer demands finite features");
        let weight = 1.0 / (i + 1) as f64; // decreasing weights, as before
        score += *f * weight;
    }
    score.clamp(0.0, 1.0)
}

/// Validation: shapes, finiteness, caps.
fn validate_training_input(
    features: &[Vec<f64>],
    labels: &[f64],
    params: &BoostParams,
) -> Result<(), MitredError> {
    assert!(params.n_stages <= MAX_STAGES, "stage cap asserted here too");
    if features.is_empty() || labels.is_empty() {
        return Err(MitredError::InvalidInput(
            "boosting: empty training set".to_string(),
        ));
    }
    if features.len() != labels.len() {
        return Err(MitredError::InvalidInput(format!(
            "boosting: {} feature rows vs {} labels",
            features.len(),
            labels.len()
        )));
    }
    if features.len() > MAX_SAMPLES {
        return Err(MitredError::InvalidInput(format!(
            "boosting: {} samples exceeds the {} cap",
            features.len(),
            MAX_SAMPLES
        )));
    }
    let dims = features[0].len();
    if dims == 0 || dims > MAX_FEATURES {
        return Err(MitredError::InvalidInput(format!(
            "boosting: {dims} features out of range 1..={MAX_FEATURES}"
        )));
    }
    for row in features {
        if row.len() != dims {
            return Err(MitredError::InvalidInput(
                "boosting: inconsistent feature widths".to_string(),
            ));
        }
        for v in row {
            if !v.is_finite() {
                return Err(MitredError::InvalidInput(
                    "boosting: non-finite feature value".to_string(),
                ));
            }
        }
    }
    for y in labels {
        if !y.is_finite() {
            return Err(MitredError::InvalidInput(
                "boosting: non-finite label".to_string(),
            ));
        }
    }
    Ok(())
}

/// The stump that best fits the residuals: scan features × threshold
/// midpoints, minimise sum of squared errors of the two leaf means.
/// Returns `None` when residuals are already all zero (converged).
/// Deterministic: fixed scan order, strict `<` keeps the first best.
fn best_stump(features: &[Vec<f64>], residuals: &[f64], dims: usize) -> Option<Stump> {
    assert!(!features.is_empty(), "validated non-empty training set");
    let mut all_zero = true;
    for r in residuals {
        assert!(r.is_finite(), "residuals stay finite");
        if *r != 0.0 {
            all_zero = false;
        }
    }
    if all_zero {
        return None;
    }
    let mut best_sse = f64::INFINITY;
    let mut best: Option<Stump> = None;
    for feature in 0..dims {
        let mut values: Vec<f64> = features.iter().map(|r| r[feature]).collect();
        values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        // Candidate thresholds: midpoints of adjacent distinct values.
        for w in 1..values.len() {
            if values[w - 1] == values[w] {
                continue;
            }
            let threshold = (values[w - 1] + values[w]) / 2.0;
            assert!(threshold.is_finite(), "midpoint stays finite");
            let stats = leaf_stats(features, residuals, feature, threshold);
            if stats.2 < best_sse {
                best_sse = stats.2;
                best = Some(Stump {
                    feature,
                    threshold,
                    left_value: stats.0,
                    right_value: stats.1,
                });
            }
        }
    }
    best.inspect(|stump| {
        assert!(
            stump.left_value.is_finite() && stump.right_value.is_finite(),
            "leaf values stay finite"
        );
    })
}

/// Leaf means and SSE for one candidate split:
/// `((left_mean, right_mean, sse))`.
fn leaf_stats(
    features: &[Vec<f64>],
    residuals: &[f64],
    feature: usize,
    threshold: f64,
) -> (f64, f64, f64) {
    let (mut ls, mut lc, mut rs, mut rc) = (0.0_f64, 0usize, 0.0_f64, 0usize);
    for (i, row) in features.iter().enumerate() {
        assert!(feature < row.len(), "feature index inside row");
        if row[feature] <= threshold {
            ls += residuals[i];
            lc += 1;
        } else {
            rs += residuals[i];
            rc += 1;
        }
    }
    let lm = if lc > 0 { ls / lc as f64 } else { 0.0 };
    let rm = if rc > 0 { rs / rc as f64 } else { 0.0 };
    let mut sse = 0.0_f64;
    for (i, row) in features.iter().enumerate() {
        let leaf = if row[feature] <= threshold { lm } else { rm };
        let e = residuals[i] - leaf;
        sse += e * e;
    }
    (lm, rm, sse)
}

/// Apply the shrunked stump to the running residuals (in place).
fn apply_stump(features: &[Vec<f64>], stump: &Stump, lr: f64, residuals: &mut [f64]) {
    assert!(lr > 0.0 && lr <= 1.0, "validated shrinkage");
    for (i, row) in features.iter().enumerate() {
        let leaf = if row[stump.feature] <= stump.threshold {
            stump.left_value
        } else {
            stump.right_value
        };
        residuals[i] -= lr * leaf;
        assert!(residuals[i].is_finite(), "residuals stay finite");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// y = 10 when x₀ > 0 else −10 (single decisive feature + noise
    /// feature the booster must learn to ignore).
    fn step_data() -> (Vec<Vec<f64>>, Vec<f64>) {
        let features = vec![
            vec![1.0, 0.0],
            vec![2.0, 0.1],
            vec![3.0, 0.9],
            vec![-1.0, 0.0],
            vec![-2.0, 0.1],
            vec![-3.0, 0.9],
        ];
        let labels = vec![10.0, 10.0, 10.0, -10.0, -10.0, -10.0];
        (features, labels)
    }

    #[test]
    fn boosting_reduces_squared_error_stage_by_stage() {
        let (features, labels) = step_data();
        let params = BoostParams::build(20, 0.5, 42).expect("valid");
        let model = train(&features, &labels, &params).expect("trains");
        let mse = training_mse(&model, &features, &labels);
        // The mean-only baseline has mse = 100; a stump on the decisive
        // feature drops it immediately.
        assert!(mse < 40.0, "boosted mse {mse} must beat the baseline 100");
    }

    #[test]
    fn prediction_is_deterministic_and_finite() {
        let (features, labels) = step_data();
        let params = BoostParams::new(7);
        let a = train(&features, &labels, &params).expect("trains");
        let b = train(&features, &labels, &params).expect("trains");
        assert_eq!(a, b, "no RNG in the fitting path");
        for row in &features {
            let p = predict(&a, row);
            assert!(p.is_finite());
        }
    }

    #[test]
    fn fallback_score_matches_the_old_python_formula() {
        // Python: score = Σ feature[i] * 1/(i+1), clamped [0, 1].
        // features = [2.0, 2.0, 2.0] → 2/1 + 2/2 + 2/3 = 3.666… → 1.0
        assert_eq!(xgboost_fallback_score(&[2.0, 2.0, 2.0]), 1.0);
        // features = [-5.0] → −5 → clamp to 0.0
        assert_eq!(xgboost_fallback_score(&[-5.0]), 0.0);
        // features = [0.25] → 0.25 stays.
        assert_eq!(xgboost_fallback_score(&[0.25]), 0.25);
    }

    #[test]
    fn training_input_fails_closed() {
        let (features, labels) = step_data();
        let params = BoostParams::new(1);
        assert!(train(&features, &[], &params).is_err());
        assert!(train(&features[..5], &labels, &params).is_err());
        let nan = vec![vec![f64::NAN, 0.0]; labels.len()];
        assert!(train(&nan, &labels, &params).is_err());
        let empty: Vec<Vec<f64>> = vec![];
        assert!(train(&empty, &[], &params).is_err());
        assert!(BoostParams::build(10, 0.0, 1).is_err());
        assert!(BoostParams::build(10, 1.5, 1).is_err());
        assert!(BoostParams::build(10, f64::NAN, 1).is_err());
    }

    #[test]
    fn constant_labels_converge_immediately() {
        let features = vec![vec![0.0], vec![1.0], vec![2.0]];
        let labels = vec![5.0, 5.0, 5.0];
        let params = BoostParams::build(10, 0.5, 1).expect("valid");
        let model = train(&features, &labels, &params).expect("trains");
        assert!(model.stumps.is_empty(), "zero residuals → no stumps");
        assert_eq!(training_mse(&model, &features, &labels), 0.0);
    }

    #[test]
    fn stage_cap_is_respected() {
        let (features, labels) = step_data();
        let params = BoostParams::build(3, 0.9, 1).expect("valid");
        let model = train(&features, &labels, &params).expect("trains");
        assert!(model.stumps.len() as u32 <= params.n_stages);
    }
}
