//! Advanced ML pipeline slice (2026-12-25): gradient-descent softmax
//! regression (with SAM-style sharpness-aware perturbation and SWA
//! tail averaging) -> temperature calibration (existing
//! [`crate::calibration`]) -> exact multi-variable hard-constraint
//! selection (CP-SAT-shaped grammar, native branch-and-bound; the
//! OR-Tools FFI cost stays unjustified for the standalone binary) ->
//! gradient-boosting residual refinement ([`crate::boosting`]) ->
//! loss-valley diagnostics (Hessian trace/diagonal, sharpness,
//! linear mode-connectivity barrier) and split-conformal prediction
//! sets.
//!
//! Discipline, unchanged from the rest of mitred: the learner
//! proposes, verification arbitrates. Nothing here suppresses a
//! finding (`suppression_allowed` is `false` in every report),
//! provenance/missingness features are refused by name (leakage
//! guard), and calibration is judged held-out only. Synthetic
//! fixtures prove mechanics; with the current corpus (111 published
//! advisories vs mostly internal negatives, privilege known for only
//! a minority of negatives) any real-data learner would learn
//! provenance, so the learner stays parked behind the hard gate.

use crate::boosting::{self, BoostModel, BoostParams};
use crate::calibration::{self, SettledChoice};
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

pub const MAX_ROWS: usize = 100_000;
pub const MAX_FEATURES: usize = 64;
pub const MAX_CLASSES: usize = 16;
pub const MAX_EPOCHS: usize = 5_000;
pub const MAX_SELECTION_ITEMS: usize = 24;

/// Feature names that encode record provenance / missingness rather
/// than vulnerability semantics. Training on these is the leakage
/// failure the negative-corpus audit measured (empty boundary, absent
/// CVSS and unknown privilege separated classes by construction).
pub const LEAKAGE_FEATURES: &[&str] = &[
    "source",
    "provenance",
    "has_cvss",
    "cvss_present",
    "boundary_present",
    "privilege_unknown",
    "is_published_advisory",
    "record_origin",
    "missingness_count",
];

fn err(msg: impl Into<String>) -> MitredError {
    MitredError::InvalidInput(format!("valley: {}", msg.into()))
}

/// One labelled row. `label` is a class index in `0..classes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub features: Vec<f64>,
    pub label: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GdParams {
    pub epochs: usize,
    pub learning_rate: f64,
    pub l2: f64,
    /// SAM neighbourhood radius; 0 disables sharpness-aware steps.
    pub sam_rho: f64,
    /// Fraction of final epochs averaged into the SWA weights.
    pub swa_tail_fraction: f64,
}

impl GdParams {
    pub fn build(
        epochs: usize,
        learning_rate: f64,
        l2: f64,
        sam_rho: f64,
        swa_tail_fraction: f64,
    ) -> Result<Self, MitredError> {
        if epochs == 0 || epochs > MAX_EPOCHS {
            return Err(err(format!("epochs must be in 1..={MAX_EPOCHS}")));
        }
        if !learning_rate.is_finite() || learning_rate <= 0.0 || learning_rate > 10.0 {
            return Err(err("learning_rate must be finite in (0, 10]"));
        }
        if !l2.is_finite() || l2 < 0.0 || !sam_rho.is_finite() || sam_rho < 0.0 {
            return Err(err("l2 and sam_rho must be finite and >= 0"));
        }
        if !(0.0..=0.9).contains(&swa_tail_fraction) {
            return Err(err("swa_tail_fraction must be in [0, 0.9]"));
        }
        Ok(Self {
            epochs,
            learning_rate,
            l2,
            sam_rho,
            swa_tail_fraction,
        })
    }
}

/// Refuse leakage features by name (case-insensitive substring).
pub fn leakage_guard(feature_names: &[String]) -> Result<(), MitredError> {
    for name in feature_names {
        let lower = name.to_ascii_lowercase();
        if LEAKAGE_FEATURES.iter().any(|bad| lower.contains(bad)) {
            return Err(err(format!(
                "leakage feature refused: {name} encodes provenance/missingness, not semantics"
            )));
        }
    }
    Ok(())
}

fn validate_rows(rows: &[Row], classes: usize) -> Result<usize, MitredError> {
    if rows.is_empty() || rows.len() > MAX_ROWS {
        return Err(err("rows empty or over cap"));
    }
    if !(2..=MAX_CLASSES).contains(&classes) {
        return Err(err("classes must be in 2..=16"));
    }
    let dim = rows[0].features.len();
    if dim == 0 || dim > MAX_FEATURES {
        return Err(err("feature dimension out of bounds"));
    }
    for row in rows {
        if row.features.len() != dim || row.label >= classes {
            return Err(err("ragged features or label out of range"));
        }
        if row.features.iter().any(|v| !v.is_finite()) {
            return Err(err("non-finite feature"));
        }
    }
    Ok(dim)
}

/// Softmax regression weights: `weights[class][feature]`, plus bias.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftmaxModel {
    pub weights: Vec<Vec<f64>>,
    pub bias: Vec<f64>,
    pub classes: usize,
    pub dim: usize,
    /// Train mean NLL at the returned (SWA) weights.
    pub train_nll: f64,
    /// Train mean NLL at the final-epoch (non-averaged) weights.
    pub final_epoch_nll: f64,
}

impl SoftmaxModel {
    pub fn logits(&self, features: &[f64]) -> Vec<f64> {
        self.weights
            .iter()
            .zip(&self.bias)
            .map(|(w, b)| b + w.iter().zip(features).map(|(wi, xi)| wi * xi).sum::<f64>())
            .collect()
    }
    pub fn probabilities(&self, features: &[f64]) -> Vec<f64> {
        let logits = self.logits(features);
        let max = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let exps: Vec<f64> = logits.iter().map(|l| (l - max).exp()).collect();
        let sum: f64 = exps.iter().sum();
        exps.iter().map(|e| e / sum).collect()
    }
}

fn loss_and_grad(
    rows: &[Row],
    weights: &[Vec<f64>],
    bias: &[f64],
    l2: f64,
) -> (f64, Vec<Vec<f64>>, Vec<f64>) {
    let classes = weights.len();
    let dim = weights[0].len();
    let mut grad_w = vec![vec![0.0; dim]; classes];
    let mut grad_b = vec![0.0; classes];
    let mut nll = 0.0;
    let probe = SoftmaxModel {
        weights: weights.to_vec(),
        bias: bias.to_vec(),
        classes,
        dim,
        train_nll: 0.0,
        final_epoch_nll: 0.0,
    };
    for row in rows {
        let probs = probe.probabilities(&row.features);
        nll -= probs[row.label].max(1e-300).ln();
        for (c, p) in probs.iter().enumerate() {
            let delta = p - if c == row.label { 1.0 } else { 0.0 };
            grad_b[c] += delta;
            for (g, x) in grad_w[c].iter_mut().zip(&row.features) {
                *g += delta * x;
            }
        }
    }
    let n = rows.len() as f64;
    let mut penalty = 0.0;
    for c in 0..classes {
        grad_b[c] /= n;
        for d in 0..dim {
            penalty += weights[c][d] * weights[c][d];
            grad_w[c][d] = grad_w[c][d] / n + l2 * weights[c][d];
        }
    }
    (nll / n + 0.5 * l2 * penalty, grad_w, grad_b)
}

pub fn mean_nll(model: &SoftmaxModel, rows: &[Row]) -> Result<f64, MitredError> {
    validate_rows(rows, model.classes)?;
    let total: f64 = rows
        .iter()
        .map(|r| -model.probabilities(&r.features)[r.label].max(1e-300).ln())
        .sum();
    Ok(total / rows.len() as f64)
}

/// Full-batch gradient descent with optional SAM perturbation and SWA
/// tail averaging. Deterministic: zero init, fixed order, no RNG.
pub fn train_softmax_gd(
    rows: &[Row],
    classes: usize,
    feature_names: &[String],
    params: &GdParams,
) -> Result<SoftmaxModel, MitredError> {
    leakage_guard(feature_names)?;
    let dim = validate_rows(rows, classes)?;
    if feature_names.len() != dim {
        return Err(err("feature_names length must match feature dimension"));
    }
    let mut weights = vec![vec![0.0; dim]; classes];
    let mut bias = vec![0.0; classes];
    let swa_start = ((1.0 - params.swa_tail_fraction) * params.epochs as f64).floor() as usize;
    let mut swa_w = vec![vec![0.0; dim]; classes];
    let mut swa_b = vec![0.0; classes];
    let mut swa_count = 0usize;
    for epoch in 0..params.epochs {
        let (_, grad_w, grad_b) = loss_and_grad(rows, &weights, &bias, params.l2);
        let (step_w, step_b) = if params.sam_rho > 0.0 {
            // SAM: ascend to the sharpest nearby point, descend there.
            let norm = grad_w
                .iter()
                .flatten()
                .chain(grad_b.iter())
                .map(|g| g * g)
                .sum::<f64>()
                .sqrt()
                .max(1e-12);
            let scale = params.sam_rho / norm;
            let pert_w: Vec<Vec<f64>> = weights
                .iter()
                .zip(&grad_w)
                .map(|(w, g)| w.iter().zip(g).map(|(wi, gi)| wi + scale * gi).collect())
                .collect();
            let pert_b: Vec<f64> = bias
                .iter()
                .zip(&grad_b)
                .map(|(b, g)| b + scale * g)
                .collect();
            let (_, gw, gb) = loss_and_grad(rows, &pert_w, &pert_b, params.l2);
            (gw, gb)
        } else {
            (grad_w, grad_b)
        };
        for c in 0..classes {
            bias[c] -= params.learning_rate * step_b[c];
            for d in 0..dim {
                weights[c][d] -= params.learning_rate * step_w[c][d];
            }
        }
        if epoch >= swa_start {
            swa_count += 1;
            for c in 0..classes {
                swa_b[c] += bias[c];
                for d in 0..dim {
                    swa_w[c][d] += weights[c][d];
                }
            }
        }
    }
    let final_model = SoftmaxModel {
        weights: weights.clone(),
        bias: bias.clone(),
        classes,
        dim,
        train_nll: 0.0,
        final_epoch_nll: 0.0,
    };
    let final_nll = mean_nll(&final_model, rows)?;
    let (out_w, out_b) = if swa_count > 0 {
        let inv = 1.0 / swa_count as f64;
        (
            swa_w
                .iter()
                .map(|w| w.iter().map(|v| v * inv).collect())
                .collect(),
            swa_b.iter().map(|v| v * inv).collect(),
        )
    } else {
        (weights, bias)
    };
    let mut model = SoftmaxModel {
        weights: out_w,
        bias: out_b,
        classes,
        dim,
        train_nll: 0.0,
        final_epoch_nll: final_nll,
    };
    model.train_nll = mean_nll(&model, rows)?;
    Ok(model)
}

/// Loss-valley diagnostics at a model: Hessian diagonal/trace of the
/// softmax NLL (exact for multinomial logistic regression), SAM-style
/// sharpness (worst loss rise inside an L2 ball, first-order probe),
/// and the linear mode-connectivity barrier to a second model.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ValleyDiagnostics {
    pub nll: f64,
    pub hessian_trace: f64,
    pub hessian_max_diagonal: f64,
    /// Loss rise under the gradient-aligned perturbation of radius rho.
    pub sharpness_rho: f64,
    pub rho: f64,
}

pub fn valley_diagnostics(
    model: &SoftmaxModel,
    rows: &[Row],
    rho: f64,
) -> Result<ValleyDiagnostics, MitredError> {
    validate_rows(rows, model.classes)?;
    if !rho.is_finite() || rho < 0.0 {
        return Err(err("rho must be finite and >= 0"));
    }
    // Hessian diagonal: mean over rows of p_c(1-p_c) * x_d^2 (+bias term p_c(1-p_c)).
    let mut diag = vec![vec![0.0; model.dim]; model.classes];
    let mut diag_bias = vec![0.0; model.classes];
    for row in rows {
        let probs = model.probabilities(&row.features);
        for c in 0..model.classes {
            let curvature = probs[c] * (1.0 - probs[c]);
            diag_bias[c] += curvature;
            for (diag_d, x) in diag[c].iter_mut().zip(&row.features) {
                *diag_d += curvature * x * x;
            }
        }
    }
    let n = rows.len() as f64;
    let trace: f64 = diag.iter().flatten().sum::<f64>() / n + diag_bias.iter().sum::<f64>() / n;
    let max_diag = diag
        .iter()
        .flatten()
        .chain(diag_bias.iter())
        .copied()
        .fold(0.0, f64::max)
        / n;
    let (_, grad_w, grad_b) = loss_and_grad(rows, &model.weights, &model.bias, 0.0);
    let norm = grad_w
        .iter()
        .flatten()
        .chain(grad_b.iter())
        .map(|g| g * g)
        .sum::<f64>()
        .sqrt()
        .max(1e-12);
    let scale = rho / norm;
    let pert = SoftmaxModel {
        weights: model
            .weights
            .iter()
            .zip(&grad_w)
            .map(|(w, g)| w.iter().zip(g).map(|(wi, gi)| wi + scale * gi).collect())
            .collect(),
        bias: model
            .bias
            .iter()
            .zip(&grad_b)
            .map(|(b, g)| b + scale * g)
            .collect(),
        ..model.clone()
    };
    let base = mean_nll(model, rows)?;
    Ok(ValleyDiagnostics {
        nll: base,
        hessian_trace: trace,
        hessian_max_diagonal: max_diag,
        sharpness_rho: (mean_nll(&pert, rows)? - base).max(0.0),
        rho,
    })
}

/// Linear mode-connectivity barrier between two same-shape models:
/// max midpoint excess loss over the endpoint mean, sampled on the
/// segment. Near zero = same valley; large = separated basins.
pub fn mode_connectivity_barrier(
    a: &SoftmaxModel,
    b: &SoftmaxModel,
    rows: &[Row],
    samples: usize,
) -> Result<f64, MitredError> {
    if a.classes != b.classes || a.dim != b.dim {
        return Err(err("models must share shape"));
    }
    if !(3..=101).contains(&samples) {
        return Err(err("samples must be in 3..=101"));
    }
    let endpoints = 0.5 * (mean_nll(a, rows)? + mean_nll(b, rows)?);
    let mut barrier = 0.0f64;
    for i in 1..samples - 1 {
        let t = i as f64 / (samples - 1) as f64;
        let mid = SoftmaxModel {
            weights: a
                .weights
                .iter()
                .zip(&b.weights)
                .map(|(wa, wb)| {
                    wa.iter()
                        .zip(wb)
                        .map(|(x, y)| (1.0 - t) * x + t * y)
                        .collect()
                })
                .collect(),
            bias: a
                .bias
                .iter()
                .zip(&b.bias)
                .map(|(x, y)| (1.0 - t) * x + t * y)
                .collect(),
            ..a.clone()
        };
        barrier = barrier.max(mean_nll(&mid, rows)? - endpoints);
    }
    Ok(barrier.max(0.0))
}

/// Split-conformal prediction sets: calibrate the nonconformity
/// quantile `1 - p(label)` on a held-out calibration split, then a
/// test set contains every class with `1 - p(class) <= qhat`.
/// Marginal coverage `>= 1 - alpha` under exchangeability — a
/// distribution-free statement, unlike softmax confidence.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ConformalCalibrator {
    pub qhat: f64,
    pub alpha: f64,
    pub calibration_rows: usize,
}

pub fn conformal_calibrate(
    model: &SoftmaxModel,
    calibration_rows: &[Row],
    alpha: f64,
) -> Result<ConformalCalibrator, MitredError> {
    validate_rows(calibration_rows, model.classes)?;
    if !(0.0..1.0).contains(&alpha) {
        return Err(err("alpha must be in (0, 1)"));
    }
    let mut scores: Vec<f64> = calibration_rows
        .iter()
        .map(|r| 1.0 - model.probabilities(&r.features)[r.label])
        .collect();
    scores.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
    let n = scores.len();
    let rank = (((n + 1) as f64) * (1.0 - alpha)).ceil() as usize;
    let qhat = if rank >= n { 1.0 } else { scores[rank - 1] };
    Ok(ConformalCalibrator {
        qhat,
        alpha,
        calibration_rows: n,
    })
}

pub fn conformal_set(
    model: &SoftmaxModel,
    calibrator: &ConformalCalibrator,
    features: &[f64],
) -> Vec<usize> {
    model
        .probabilities(features)
        .iter()
        .enumerate()
        .filter(|(_, p)| 1.0 - *p <= calibrator.qhat)
        .map(|(c, _)| c)
        .collect()
}

/// Mondrian (class-conditional) conformal: one calibrator per label
/// class, so marginal coverage cannot hide failure on the rare
/// true-positive class. A class with too few calibration rows gets
/// `qhat = 1.0` (every class included -> human review), never a
/// silently borrowed marginal quantile.
pub fn conformal_calibrate_mondrian(
    model: &SoftmaxModel,
    calibration_rows: &[Row],
    alpha: f64,
    min_rows_per_class: usize,
) -> Result<Vec<ConformalCalibrator>, MitredError> {
    validate_rows(calibration_rows, model.classes)?;
    let mut out = Vec::with_capacity(model.classes);
    for class in 0..model.classes {
        let subset: Vec<Row> = calibration_rows
            .iter()
            .filter(|r| r.label == class)
            .cloned()
            .collect();
        if subset.len() < min_rows_per_class.max(1) {
            out.push(ConformalCalibrator {
                qhat: 1.0,
                alpha,
                calibration_rows: subset.len(),
            });
        } else {
            out.push(conformal_calibrate(model, &subset, alpha)?);
        }
    }
    Ok(out)
}

pub fn conformal_set_mondrian(
    model: &SoftmaxModel,
    calibrators: &[ConformalCalibrator],
    features: &[f64],
) -> Vec<usize> {
    model
        .probabilities(features)
        .iter()
        .enumerate()
        .filter(|(c, p)| {
            calibrators
                .get(*c)
                .map(|cal| 1.0 - *p <= cal.qhat)
                .unwrap_or(true)
        })
        .map(|(c, _)| c)
        .collect()
}

/// Exact multi-variable hard-constraint selection — the CP-SAT-shaped
/// stage the single-variable grammar could not express: choose a
/// subset maximising total value subject to a budget (knapsack
/// coupling), a cardinality cap, and pairwise exclusions
/// (all-different style conflicts). Solved exactly by bounded
/// branch-and-bound; `MAX_SELECTION_ITEMS` keeps it honest — larger
/// problems are refused, not approximated silently.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelectionItem {
    pub name: String,
    pub value: f64,
    pub cost: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelectionResult {
    pub chosen: Vec<String>,
    pub total_value: f64,
    pub total_cost: i64,
    /// Always false: constraint selection routes work, never suppresses.
    pub suppression_allowed: bool,
}

pub fn exact_selection(
    items: &[SelectionItem],
    budget: i64,
    max_cardinality: usize,
    exclusions: &[(usize, usize)],
) -> Result<SelectionResult, MitredError> {
    if items.len() > MAX_SELECTION_ITEMS {
        return Err(err(format!(
            "selection over exact-solver cap {MAX_SELECTION_ITEMS}; refused, not approximated"
        )));
    }
    if budget < 0 || items.iter().any(|i| !i.value.is_finite() || i.cost < 0) {
        return Err(err("budget/costs must be >= 0 and values finite"));
    }
    for &(a, b) in exclusions {
        if a >= items.len() || b >= items.len() || a == b {
            return Err(err("exclusion index out of range"));
        }
    }
    // Suffix value bound for pruning (positive values only).
    let mut suffix = vec![0.0; items.len() + 1];
    for i in (0..items.len()).rev() {
        suffix[i] = suffix[i + 1] + items[i].value.max(0.0);
    }
    #[allow(clippy::too_many_arguments)]
    fn search(
        idx: usize,
        items: &[SelectionItem],
        budget: i64,
        max_cardinality: usize,
        exclusions: &[(usize, usize)],
        suffix: &[f64],
        chosen: &mut Vec<usize>,
        cost: i64,
        value: f64,
        best: &mut (f64, Vec<usize>, i64),
    ) {
        if value + suffix[idx] <= best.0 {
            return;
        }
        if idx == items.len() {
            if value > best.0 {
                *best = (value, chosen.clone(), cost);
            }
            return;
        }
        // Include branch, if every hard constraint still holds.
        let item = &items[idx];
        let conflict = exclusions
            .iter()
            .any(|&(a, b)| (a == idx && chosen.contains(&b)) || (b == idx && chosen.contains(&a)));
        if !conflict && cost + item.cost <= budget && chosen.len() < max_cardinality {
            chosen.push(idx);
            search(
                idx + 1,
                items,
                budget,
                max_cardinality,
                exclusions,
                suffix,
                chosen,
                cost + item.cost,
                value + item.value,
                best,
            );
            chosen.pop();
        }
        search(
            idx + 1,
            items,
            budget,
            max_cardinality,
            exclusions,
            suffix,
            chosen,
            cost,
            value,
            best,
        );
    }
    let mut best = (f64::NEG_INFINITY, Vec::new(), 0i64);
    search(
        0,
        items,
        budget,
        max_cardinality,
        exclusions,
        &suffix,
        &mut Vec::new(),
        0,
        0.0,
        &mut best,
    );
    Ok(SelectionResult {
        chosen: best.1.iter().map(|&i| items[i].name.clone()).collect(),
        total_value: best.0.max(0.0),
        total_cost: best.2,
        suppression_allowed: false,
    })
}

/// GBDT residual refinement: fit the existing stump ensemble to the
/// softmax model's logit-margin residuals on train, report held-out
/// NLL before/after. The correction is a proposal only — promotion
/// still requires held-out improvement and the hard gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RefinementReport {
    pub heldout_nll_before: f64,
    pub heldout_nll_after: f64,
    pub improved_heldout: bool,
    pub suppression_allowed: bool,
}

pub fn gbdt_refine(
    model: &SoftmaxModel,
    train: &[Row],
    heldout: &[Row],
    params: &BoostParams,
) -> Result<(BoostModel, RefinementReport), MitredError> {
    validate_rows(train, model.classes)?;
    validate_rows(heldout, model.classes)?;
    if model.classes != 2 {
        return Err(err("gbdt refinement is binary-margin only in this slice"));
    }
    // Residual of the class-1 margin against the label, in logit space.
    let features: Vec<Vec<f64>> = train.iter().map(|r| r.features.clone()).collect();
    let residuals: Vec<f64> = train
        .iter()
        .map(|r| {
            let logits = model.logits(&r.features);
            let margin = logits[1] - logits[0];
            let target = if r.label == 1 { 2.0 } else { -2.0 };
            target - margin
        })
        .collect();
    let boost = boosting::train(&features, &residuals, params)?;
    let refined_nll = |rows: &[Row]| -> f64 {
        rows.iter()
            .map(|r| {
                let logits = model.logits(&r.features);
                let margin = logits[1] - logits[0] + boosting::predict(&boost, &r.features);
                let p1 = 1.0 / (1.0 + (-margin).exp());
                let p = if r.label == 1 { p1 } else { 1.0 - p1 };
                -p.max(1e-300).ln()
            })
            .sum::<f64>()
            / rows.len() as f64
    };
    let before = mean_nll(model, heldout)?;
    let after = refined_nll(heldout);
    Ok((
        boost,
        RefinementReport {
            heldout_nll_before: before,
            heldout_nll_after: after,
            improved_heldout: after < before,
            suppression_allowed: false,
        },
    ))
}

/// End-to-end pipeline report. Every stage's evidence is recorded;
/// the verdict is advisory and `suppression_allowed` is always false.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineReport {
    pub train_nll: f64,
    pub heldout_nll: f64,
    pub temperature_usable: Option<f64>,
    pub valley: ValleyDiagnostics,
    pub conformal_qhat: f64,
    pub conformal_coverage_heldout: f64,
    pub mean_set_size_heldout: f64,
    pub selection: SelectionResult,
    pub refinement: Option<RefinementReport>,
    pub suppression_allowed: bool,
    pub calibration_state: String,
}

#[allow(clippy::too_many_arguments)]
pub fn run_valley_pipeline(
    train: &[Row],
    calibration_rows: &[Row],
    heldout: &[Row],
    classes: usize,
    feature_names: &[String],
    params: &GdParams,
    alpha: f64,
    selection_items: &[SelectionItem],
    budget: i64,
    max_cardinality: usize,
    exclusions: &[(usize, usize)],
) -> Result<PipelineReport, MitredError> {
    let model = train_softmax_gd(train, classes, feature_names, params)?;
    // Temperature calibration on calibration split, judged held-out.
    let to_choices = |rows: &[Row]| -> Vec<SettledChoice> {
        rows.iter()
            .map(|r| SettledChoice {
                scores: model.logits(&r.features),
                chosen: r.label,
            })
            .collect()
    };
    let temp_report = calibration::evaluate_temperature_scaling(
        &to_choices(calibration_rows),
        &to_choices(heldout),
        1.0,
        calibration::MIN_SETTLED_DEFAULT.min(calibration_rows.len() as u64),
    )?;
    let calibrator = conformal_calibrate(&model, calibration_rows, alpha)?;
    let (covered, set_sizes) = heldout.iter().fold((0usize, 0usize), |(cov, sz), r| {
        let set = conformal_set(&model, &calibrator, &r.features);
        (cov + usize::from(set.contains(&r.label)), sz + set.len())
    });
    let refinement = if classes == 2 {
        Some(gbdt_refine(&model, train, heldout, &BoostParams::new(42))?.1)
    } else {
        None
    };
    Ok(PipelineReport {
        train_nll: model.train_nll,
        heldout_nll: mean_nll(&model, heldout)?,
        temperature_usable: temp_report.usable_temperature(),
        valley: valley_diagnostics(&model, train, 0.05)?,
        conformal_qhat: calibrator.qhat,
        conformal_coverage_heldout: covered as f64 / heldout.len() as f64,
        mean_set_size_heldout: set_sizes as f64 / heldout.len() as f64,
        selection: exact_selection(selection_items, budget, max_cardinality, exclusions)?,
        refinement,
        suppression_allowed: false,
        calibration_state: if temp_report.usable_temperature().is_some() {
            "HELD_OUT_VERIFIED_TEMPERATURE".to_string()
        } else {
            "UNCALIBRATED".to_string()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn separable(n: usize) -> Vec<Row> {
        (0..n)
            .map(|i| {
                let label = i % 2;
                let base = if label == 1 { 1.5 } else { -1.5 };
                Row {
                    features: vec![base + ((i * 37 % 10) as f64) * 0.05, (i % 3) as f64 * 0.1],
                    label,
                }
            })
            .collect()
    }
    fn names() -> Vec<String> {
        vec!["privilege_level".into(), "execution_context".into()]
    }

    #[test]
    fn gd_softmax_learns_and_is_deterministic() {
        let rows = separable(120);
        let params = GdParams::build(300, 0.5, 0.001, 0.0, 0.25).unwrap();
        let a = train_softmax_gd(&rows, 2, &names(), &params).unwrap();
        let b = train_softmax_gd(&rows, 2, &names(), &params).unwrap();
        assert_eq!(a, b);
        assert!(a.train_nll < 0.2, "nll {}", a.train_nll);
    }

    #[test]
    fn sam_and_swa_run_and_valley_diagnostics_are_finite() {
        let rows = separable(120);
        let params = GdParams::build(300, 0.5, 0.001, 0.05, 0.25).unwrap();
        let model = train_softmax_gd(&rows, 2, &names(), &params).unwrap();
        let diag = valley_diagnostics(&model, &rows, 0.05).unwrap();
        assert!(diag.hessian_trace > 0.0 && diag.hessian_trace.is_finite());
        assert!(diag.sharpness_rho >= 0.0 && diag.sharpness_rho.is_finite());
        // Same model to itself: zero barrier (same valley by construction).
        assert!(mode_connectivity_barrier(&model, &model, &rows, 11).unwrap() < 1e-9);
    }

    #[test]
    fn leakage_features_refused_by_name() {
        let rows = separable(40);
        let params = GdParams::build(10, 0.5, 0.0, 0.0, 0.0).unwrap();
        let bad = vec!["has_cvss".to_string(), "execution_context".to_string()];
        assert!(train_softmax_gd(&rows, 2, &bad, &params).is_err());
    }

    #[test]
    fn conformal_sets_cover_at_nominal_rate_on_fixture() {
        let rows = separable(400);
        let (train, rest) = rows.split_at(200);
        let (cal, held) = rest.split_at(100);
        let params = GdParams::build(300, 0.5, 0.001, 0.0, 0.25).unwrap();
        let model = train_softmax_gd(train, 2, &names(), &params).unwrap();
        let calibrator = conformal_calibrate(&model, cal, 0.1).unwrap();
        let covered = held
            .iter()
            .filter(|r| conformal_set(&model, &calibrator, &r.features).contains(&r.label))
            .count();
        assert!(covered as f64 / held.len() as f64 >= 0.85);
    }

    #[test]
    fn exact_selection_respects_budget_cardinality_exclusions() {
        let items = vec![
            SelectionItem {
                name: "a".into(),
                value: 10.0,
                cost: 5,
            },
            SelectionItem {
                name: "b".into(),
                value: 9.0,
                cost: 5,
            },
            SelectionItem {
                name: "c".into(),
                value: 8.0,
                cost: 4,
            },
            SelectionItem {
                name: "d".into(),
                value: 1.0,
                cost: 1,
            },
        ];
        // Budget 9, at most 2, a excludes b: optimum is a+c=18 cost 9.
        let result = exact_selection(&items, 9, 2, &[(0, 1)]).unwrap();
        assert_eq!(result.chosen, vec!["a".to_string(), "c".to_string()]);
        assert_eq!(result.total_cost, 9);
        assert!(!result.suppression_allowed);
        let too_many: Vec<SelectionItem> = (0..25)
            .map(|i| SelectionItem {
                name: format!("i{i}"),
                value: 1.0,
                cost: 1,
            })
            .collect();
        assert!(exact_selection(&too_many, 10, 5, &[]).is_err());
    }

    #[test]
    fn pipeline_end_to_end_advisory_only() {
        let rows = separable(600);
        let (train, rest) = rows.split_at(300);
        let (cal, held) = rest.split_at(150);
        let params = GdParams::build(300, 0.5, 0.001, 0.05, 0.25).unwrap();
        let items = vec![
            SelectionItem {
                name: "verify".into(),
                value: 5.0,
                cost: 3,
            },
            SelectionItem {
                name: "quantify".into(),
                value: 4.0,
                cost: 3,
            },
        ];
        let report = run_valley_pipeline(
            train,
            cal,
            held,
            2,
            &names(),
            &params,
            0.1,
            &items,
            6,
            2,
            &[],
        )
        .unwrap();
        assert!(!report.suppression_allowed);
        assert!(report.heldout_nll < 0.3);
        assert!(report.conformal_coverage_heldout >= 0.85);
        assert!(report.refinement.is_some());
    }
}
