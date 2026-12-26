//! Bayesian last-layer Laplace approximation + posterior tempering
//! sweep (2026-12-25), on top of the valley pipeline's GD softmax.
//!
//! The last layer (weights + bias, flattened) gets a Gaussian
//! posterior centred at the MAP weights with covariance the inverse
//! of the exact softmax Hessian plus a Gaussian prior precision:
//! `Sigma = (lambda I + beta * sum_i H_i)^-1`, where `beta` is the
//! likelihood tempering exponent (`beta > 1` cold posterior,
//! `beta < 1` warm). Posterior predictive probabilities are
//! antithetic Monte-Carlo over that Gaussian with a recorded seed.
//!
//! Discipline, unchanged: advisory only, learner parked behind the
//! hard gate, `suppression_allowed=false` everywhere, leakage
//! features refused by name, and the tempering exponent is selected
//! on the calibration split — held-out metrics are reported, never
//! used to pick the winner (that would be selection on the test
//! set). Valley diagnostics are reported beside the sweep with the
//! standing warning: flat != generalises, and any correlation
//! across tempering points is partly mechanical (beta scales the
//! Hessian trace by construction), so it is diagnostics, never a
//! promotion criterion. Synthetic fixtures prove mechanics; the
//! current corpus cannot support an honest learner (see valley
//! pack), so every report carries `UNCALIBRATED_LEARNER_PARKED`.

use crate::rng::SplitMix64;
use crate::valley::{self, Row, SoftmaxModel, ValleyDiagnostics};
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Cap on flattened last-layer parameters for the dense Hessian /
/// Cholesky route. Larger layers are refused, not approximated
/// silently (diagonal/KFAC routes are a named future slice).
pub const MAX_LAPLACE_PARAMS: usize = 192;
pub const MAX_PREDICTIVE_SAMPLES: usize = 4_096;

fn err(msg: impl Into<String>) -> MitredError {
    MitredError::InvalidInput(format!("bayes: {}", msg.into()))
}

fn validate_rows(rows: &[Row], classes: usize, dim: usize) -> Result<(), MitredError> {
    if rows.is_empty() || rows.len() > valley::MAX_ROWS {
        return Err(err("rows empty or over cap"));
    }
    for row in rows {
        if row.features.len() != dim || row.label >= classes {
            return Err(err("ragged features or label out of range"));
        }
        if row.features.iter().any(|v| !v.is_finite()) {
            return Err(err("non-finite feature"));
        }
    }
    Ok(())
}

/// Gaussian posterior over the flattened last layer
/// `theta = [W_0, b_0, W_1, b_1, ...]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaplacePosterior {
    pub mean: Vec<f64>,
    pub covariance: Vec<Vec<f64>>,
    pub classes: usize,
    pub dim: usize,
    /// Likelihood tempering exponent: >1 cold, <1 warm, 1 unit.
    pub beta: f64,
    pub prior_precision: f64,
    /// Laplace log marginal-likelihood approximation at this beta.
    /// Comparable across beta only as a diagnostic: tempered
    /// evidences are not model evidences.
    pub log_marginal_approx: f64,
    /// Trace of the (tempered) Hessian + prior precision.
    pub precision_trace: f64,
    /// Trace of the posterior covariance (total parameter variance).
    pub covariance_trace: f64,
    pub suppression_allowed: bool,
    pub calibration_state: String,
}

fn flatten(model: &SoftmaxModel) -> Vec<f64> {
    let mut theta = Vec::with_capacity(model.classes * (model.dim + 1));
    for c in 0..model.classes {
        theta.extend_from_slice(&model.weights[c]);
        theta.push(model.bias[c]);
    }
    theta
}

/// Exact Hessian of summed softmax NLL at the MAP weights.
/// Block (c,k): `sum_i p_c (delta_ck - p_k) x~ x~^T`, `x~ = [x, 1]`.
fn exact_hessian(model: &SoftmaxModel, rows: &[Row]) -> Vec<Vec<f64>> {
    let stride = model.dim + 1;
    let p = model.classes * stride;
    let mut h = vec![vec![0.0; p]; p];
    for row in rows {
        let probs = model.probabilities(&row.features);
        let mut aug = row.features.clone();
        aug.push(1.0);
        for c in 0..model.classes {
            for k in 0..model.classes {
                let coeff = probs[c] * ((if c == k { 1.0 } else { 0.0 }) - probs[k]);
                if coeff == 0.0 {
                    continue;
                }
                for a in 0..stride {
                    for b in 0..stride {
                        h[c * stride + a][k * stride + b] += coeff * aug[a] * aug[b];
                    }
                }
            }
        }
    }
    h
}

/// Cholesky factor `L` with `A = L L^T`; `None` if not PD.
#[allow(clippy::needless_range_loop)]
fn cholesky(a: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let n = a.len();
    let mut l = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in 0..=i {
            let mut sum = a[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if sum <= 0.0 || !sum.is_finite() {
                    return None;
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
            }
        }
    }
    Some(l)
}

/// Solve `A X = I` via Cholesky; returns inverse and logdet(A).
#[allow(clippy::needless_range_loop)]
fn invert_spd(a: &[Vec<f64>]) -> Result<(Vec<Vec<f64>>, f64), MitredError> {
    let n = a.len();
    let l = cholesky(a).ok_or_else(|| err("precision not positive definite; refused"))?;
    let logdet: f64 = (0..n).map(|i| 2.0 * l[i][i].ln()).sum();
    // Forward/back substitution per identity column.
    let mut inv = vec![vec![0.0; n]; n];
    for col in 0..n {
        let mut y = vec![0.0; n];
        for i in 0..n {
            let mut sum = if i == col { 1.0 } else { 0.0 };
            for k in 0..i {
                sum -= l[i][k] * y[k];
            }
            y[i] = sum / l[i][i];
        }
        for i in (0..n).rev() {
            let mut sum = y[i];
            for k in (i + 1)..n {
                sum -= l[k][i] * inv[k][col];
            }
            inv[i][col] = sum / l[i][i];
        }
    }
    Ok((inv, logdet))
}

/// Fit the Laplace posterior at the MAP model for one tempering
/// exponent. Leakage features refused by name, as in training.
#[allow(clippy::needless_range_loop)]
pub fn fit_laplace(
    model: &SoftmaxModel,
    train: &[Row],
    feature_names: &[String],
    prior_precision: f64,
    beta: f64,
) -> Result<LaplacePosterior, MitredError> {
    valley::leakage_guard(feature_names)?;
    if feature_names.len() != model.dim {
        return Err(err("feature_names length must match feature dimension"));
    }
    validate_rows(train, model.classes, model.dim)?;
    if !prior_precision.is_finite() || prior_precision <= 0.0 {
        return Err(err("prior_precision must be finite and > 0"));
    }
    if !beta.is_finite() || beta <= 0.0 || beta > 1_000.0 {
        return Err(err("beta must be finite in (0, 1000]"));
    }
    let params = model.classes * (model.dim + 1);
    if params > MAX_LAPLACE_PARAMS {
        return Err(err(format!(
            "last layer {params} params over dense-Laplace cap {MAX_LAPLACE_PARAMS}; refused, not approximated"
        )));
    }
    let hessian = exact_hessian(model, train);
    let mut precision = hessian;
    for i in 0..params {
        for j in 0..params {
            precision[i][j] *= beta;
        }
        precision[i][i] += prior_precision;
    }
    let precision_trace: f64 = (0..params).map(|i| precision[i][i]).sum();
    let (covariance, logdet_precision) = invert_spd(&precision)?;
    let covariance_trace: f64 = (0..params).map(|i| covariance[i][i]).sum();
    let theta = flatten(model);
    let summed_nll: f64 = train
        .iter()
        .map(|r| -model.probabilities(&r.features)[r.label].max(1e-300).ln())
        .sum();
    let theta_sq: f64 = theta.iter().map(|t| t * t).sum();
    let p = params as f64;
    // log p(D) ~= -beta*NLL - 0.5*lambda*|theta|^2
    //   + 0.5*p*log(lambda/2pi) - 0.5*logdet(Precision/2pi)
    let log_marginal_approx = -beta * summed_nll - 0.5 * prior_precision * theta_sq
        + 0.5 * p * (prior_precision / (2.0 * std::f64::consts::PI)).ln()
        - 0.5 * (logdet_precision - p * (2.0 * std::f64::consts::PI).ln());
    Ok(LaplacePosterior {
        mean: theta,
        covariance,
        classes: model.classes,
        dim: model.dim,
        beta,
        prior_precision,
        log_marginal_approx,
        precision_trace,
        covariance_trace,
        suppression_allowed: false,
        calibration_state: "UNCALIBRATED_LEARNER_PARKED".to_string(),
    })
}

fn box_muller(rng: &mut SplitMix64) -> f64 {
    // Deterministic standard normal from the seeded uniform stream.
    let u1 = rng.next_f64().max(1e-300);
    let u2 = rng.next_f64();
    (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
}

/// Posterior predictive probabilities via antithetic Monte-Carlo
/// over the Laplace Gaussian. `samples` counts antithetic pairs
/// (2*samples draws). Same seed + inputs -> same output.
#[allow(clippy::needless_range_loop)]
pub fn predictive_probabilities(
    posterior: &LaplacePosterior,
    features: &[f64],
    samples: usize,
    seed: u64,
) -> Result<Vec<f64>, MitredError> {
    if features.len() != posterior.dim || features.iter().any(|v| !v.is_finite()) {
        return Err(err("features ragged or non-finite"));
    }
    if samples == 0 || samples > MAX_PREDICTIVE_SAMPLES {
        return Err(err("samples out of bounds"));
    }
    let l = cholesky(&posterior.covariance)
        .ok_or_else(|| err("covariance not positive definite; refused"))?;
    let params = posterior.mean.len();
    let stride = posterior.dim + 1;
    let mut aug = features.to_vec();
    aug.push(1.0);
    let mut rng = SplitMix64::new(seed);
    let mut acc = vec![0.0; posterior.classes];
    for _ in 0..samples {
        let z: Vec<f64> = (0..params).map(|_| box_muller(&mut rng)).collect();
        // Antithetic pair: mean + Lz and mean - Lz.
        for sign in [1.0, -1.0] {
            let mut logits = vec![0.0; posterior.classes];
            for c in 0..posterior.classes {
                let mut logit = 0.0;
                for a in 0..stride {
                    let idx = c * stride + a;
                    let mut delta = 0.0;
                    for k in 0..=idx {
                        delta += l[idx][k] * z[k];
                    }
                    logit += (posterior.mean[idx] + sign * delta) * aug[a];
                }
                logits[c] = logit;
            }
            let max = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let exps: Vec<f64> = logits.iter().map(|v| (v - max).exp()).collect();
            let sum: f64 = exps.iter().sum();
            for (slot, e) in acc.iter_mut().zip(&exps) {
                *slot += e / sum;
            }
        }
    }
    let total = (2 * samples) as f64;
    Ok(acc.iter().map(|v| v / total).collect())
}

/// Proper scoring + calibration metrics over predictive rows.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PredictiveMetrics {
    pub nll: f64,
    pub brier: f64,
    /// Top-label ECE, 10 equal-width confidence bins.
    pub ece: f64,
    pub accuracy: f64,
    pub mean_entropy: f64,
    pub rows: usize,
}

pub fn predictive_metrics(
    posterior: &LaplacePosterior,
    rows: &[Row],
    samples: usize,
    seed: u64,
) -> Result<PredictiveMetrics, MitredError> {
    validate_rows(rows, posterior.classes, posterior.dim)?;
    let (mut nll, mut brier, mut entropy, mut correct) = (0.0, 0.0, 0.0, 0usize);
    let mut bins = [(0usize, 0.0f64, 0usize); 10];
    for (i, row) in rows.iter().enumerate() {
        // Per-row seed derivation keeps rows independent of order
        // beyond their index, and the whole report reproducible.
        let probs = predictive_probabilities(posterior, &row.features, samples, seed ^ i as u64)?;
        nll -= probs[row.label].max(1e-300).ln();
        for (c, p) in probs.iter().enumerate() {
            let y = if c == row.label { 1.0 } else { 0.0 };
            brier += (p - y) * (p - y);
            if *p > 0.0 {
                entropy -= p * p.ln();
            }
        }
        let (pred, conf) = probs
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(c, p)| (c, *p))
            .unwrap_or((0, 0.0));
        correct += usize::from(pred == row.label);
        let bin = ((conf * 10.0) as usize).min(9);
        bins[bin].0 += 1;
        bins[bin].1 += conf;
        bins[bin].2 += usize::from(pred == row.label);
    }
    let n = rows.len() as f64;
    let ece: f64 = bins
        .iter()
        .filter(|(count, _, _)| *count > 0)
        .map(|(count, conf_sum, hits)| {
            (*count as f64 / n)
                * ((conf_sum / *count as f64) - (*hits as f64 / *count as f64)).abs()
        })
        .sum();
    Ok(PredictiveMetrics {
        nll: nll / n,
        brier: brier / n,
        ece,
        accuracy: correct as f64 / n,
        mean_entropy: entropy / n,
        rows: rows.len(),
    })
}

/// Mondrian conformal on posterior-predictive probabilities: one
/// calibrator per class, thin class -> qhat 1.0 -> human review.
fn mondrian_qhats(
    posterior: &LaplacePosterior,
    calibration_rows: &[Row],
    alpha: f64,
    min_rows_per_class: usize,
    samples: usize,
    seed: u64,
) -> Result<Vec<f64>, MitredError> {
    let mut qhats = Vec::with_capacity(posterior.classes);
    for class in 0..posterior.classes {
        let mut scores: Vec<f64> = Vec::new();
        for (i, row) in calibration_rows.iter().enumerate() {
            if row.label == class {
                let probs =
                    predictive_probabilities(posterior, &row.features, samples, seed ^ i as u64)?;
                scores.push(1.0 - probs[row.label]);
            }
        }
        if scores.len() < min_rows_per_class.max(1) {
            qhats.push(1.0);
            continue;
        }
        scores.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = scores.len();
        let rank = (((n + 1) as f64) * (1.0 - alpha)).ceil() as usize;
        qhats.push(if rank >= n { 1.0 } else { scores[rank - 1] });
    }
    Ok(qhats)
}

fn pearson(xs: &[f64], ys: &[f64]) -> Option<f64> {
    if xs.len() != ys.len() || xs.len() < 3 {
        return None;
    }
    let n = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / n;
    let my = ys.iter().sum::<f64>() / n;
    let cov: f64 = xs.iter().zip(ys).map(|(x, y)| (x - mx) * (y - my)).sum();
    let vx: f64 = xs.iter().map(|x| (x - mx) * (x - mx)).sum();
    let vy: f64 = ys.iter().map(|y| (y - my) * (y - my)).sum();
    if vx <= 0.0 || vy <= 0.0 {
        return None;
    }
    Some(cov / (vx.sqrt() * vy.sqrt()))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemperingPoint {
    pub beta: f64,
    /// Temperature T = 1/beta.
    pub temperature: f64,
    /// "cold" (beta>1), "warm" (beta<1), or "unit".
    pub regime: String,
    pub calibration: PredictiveMetrics,
    pub heldout: PredictiveMetrics,
    pub log_marginal_approx: f64,
    pub covariance_trace: f64,
    pub precision_trace: f64,
    pub conformal_coverage_heldout: f64,
    pub conformal_mean_set_size_heldout: f64,
    pub suppression_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemperingSweepReport {
    pub points: Vec<TemperingPoint>,
    /// Beta selected on the calibration split by NLL (ties: closest
    /// to unit). Held-out numbers for it are reported, not selected.
    pub selected_beta: f64,
    pub selected_heldout: PredictiveMetrics,
    /// MAP plug-in (no posterior averaging) held-out baseline.
    pub map_heldout_nll: f64,
    pub valley: ValleyDiagnostics,
    /// Pearson r between precision trace and held-out NLL across
    /// sweep points. Partly mechanical (beta scales the trace);
    /// diagnostics only, flat != generalises.
    pub trace_vs_heldout_nll_correlation: Option<f64>,
    pub covariance_trace_vs_heldout_nll_correlation: Option<f64>,
    pub suppression_allowed: bool,
    pub calibration_state: String,
    pub warning: String,
}

/// Sweep tempering exponents over the Laplace posterior. Selection
/// on calibration NLL; held-out is evidence, not a selector.
#[allow(clippy::too_many_arguments)]
pub fn tempering_sweep(
    model: &SoftmaxModel,
    train: &[Row],
    calibration_rows: &[Row],
    heldout: &[Row],
    feature_names: &[String],
    prior_precision: f64,
    betas: &[f64],
    alpha: f64,
    samples: usize,
    seed: u64,
) -> Result<TemperingSweepReport, MitredError> {
    valley::leakage_guard(feature_names)?;
    if betas.is_empty() || betas.len() > 32 {
        return Err(err("betas must be in 1..=32 points"));
    }
    if !(0.0..1.0).contains(&alpha) {
        return Err(err("alpha must be in (0, 1)"));
    }
    validate_rows(calibration_rows, model.classes, model.dim)?;
    validate_rows(heldout, model.classes, model.dim)?;
    let mut points = Vec::with_capacity(betas.len());
    for &beta in betas {
        let posterior = fit_laplace(model, train, feature_names, prior_precision, beta)?;
        let calibration = predictive_metrics(&posterior, calibration_rows, samples, seed)?;
        let held = predictive_metrics(&posterior, heldout, samples, seed.wrapping_add(1))?;
        let qhats = mondrian_qhats(&posterior, calibration_rows, alpha, 20, samples, seed)?;
        let (mut covered, mut set_sizes) = (0usize, 0usize);
        for (i, row) in heldout.iter().enumerate() {
            let probs = predictive_probabilities(
                &posterior,
                &row.features,
                samples,
                seed.wrapping_add(1) ^ i as u64,
            )?;
            let set: Vec<usize> = probs
                .iter()
                .enumerate()
                .filter(|(c, p)| 1.0 - *p <= qhats[*c])
                .map(|(c, _)| c)
                .collect();
            covered += usize::from(set.contains(&row.label));
            set_sizes += set.len();
        }
        points.push(TemperingPoint {
            beta,
            temperature: 1.0 / beta,
            regime: if beta > 1.0 {
                "cold".into()
            } else if beta < 1.0 {
                "warm".into()
            } else {
                "unit".into()
            },
            calibration,
            heldout: held,
            log_marginal_approx: posterior.log_marginal_approx,
            covariance_trace: posterior.covariance_trace,
            precision_trace: posterior.precision_trace,
            conformal_coverage_heldout: covered as f64 / heldout.len() as f64,
            conformal_mean_set_size_heldout: set_sizes as f64 / heldout.len() as f64,
            suppression_allowed: false,
        });
    }
    // Select on calibration NLL only; tie-break closest to unit beta.
    let selected = points
        .iter()
        .min_by(|a, b| {
            a.calibration
                .nll
                .partial_cmp(&b.calibration.nll)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    (a.beta.ln().abs())
                        .partial_cmp(&b.beta.ln().abs())
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        })
        .ok_or_else(|| err("empty sweep"))?;
    let traces: Vec<f64> = points.iter().map(|p| p.precision_trace).collect();
    let cov_traces: Vec<f64> = points.iter().map(|p| p.covariance_trace).collect();
    let held_nlls: Vec<f64> = points.iter().map(|p| p.heldout.nll).collect();
    Ok(TemperingSweepReport {
        selected_beta: selected.beta,
        selected_heldout: selected.heldout,
        points,
        map_heldout_nll: valley::mean_nll(model, heldout)?,
        valley: valley::valley_diagnostics(model, train, 0.05)?,
        trace_vs_heldout_nll_correlation: pearson(&traces, &held_nlls),
        covariance_trace_vs_heldout_nll_correlation: pearson(&cov_traces, &held_nlls),
        suppression_allowed: false,
        calibration_state: "UNCALIBRATED_LEARNER_PARKED".to_string(),
        warning: "flat valley != generalises; trace correlation across beta is partly \
                  mechanical; tempered evidence is not model evidence; learner parked \
                  behind hard gate until settled corpus supports it"
            .to_string(),
    })
}

// ---------------------------------------------------------------------
// Centred parametrisation + lambda/beta sweep (2026-12-25).
//
// Softmax logits are shift-invariant: adding the same vector to every
// class row changes no probability. In the full parametrisation the
// Hessian therefore has `stride` exact null directions (one per
// feature+bias coordinate), and the Laplace covariance trace is
// dominated by the prior-anchored shift mode (fixture: ~3.0 full vs
// ~0.04 centred) — parameter variance that carries zero predictive
// uncertainty. The centred parametrisation removes it by
// construction: theta = (Q (x) I) phi with Q a Helmert basis
// (columns orthonormal, orthogonal to the all-ones vector), so every
// class column sums to zero and the shift mode does not exist.
//
// Lambda is swept honestly: the MAP is refit per lambda under the
// summed objective NLL + 0.5*lambda*|phi|^2 that the Laplace prior
// actually states (the valley GD l2 is a mean-loss penalty on
// weights only, a different quantity). Beta is swept on an extended
// grid. Empirically beta is monotone towards the MAP plug-in limit
// (posterior averaging only ever hurt this fixture), so a finite
// "interior beta optimum" would be faked if claimed from the raw
// argmin, which sits on the grid boundary. Selection therefore
// reports the raw calibration argmin and its boundary status, then
// selects by epsilon-parsimony: among points within
// SELECTION_EPSILON_NLL of the best calibration NLL, the one with
// least tempering/prior distortion (|log beta| + |log lambda|).
// Held-out metrics are reported for the selected point, never used
// to select it. Learner parked, suppression refused, as everywhere.

/// Calibration-NLL tolerance (nats/row) inside which sweep points
/// are treated as tied for epsilon-parsimony selection. Paired
/// differences on the same calibration rows are far less noisy than
/// the NLL level itself; 2.5e-4 is below any difference worth
/// tempering distortion, and the raw argmin is reported alongside
/// so the tolerance never hides the landscape.
pub const SELECTION_EPSILON_NLL: f64 = 2.5e-4;
pub const MAX_SWEEP_POINTS: usize = 256;

/// Helmert basis Q (classes x classes-1): columns orthonormal and
/// orthogonal to all-ones, so theta = Q phi is exactly centred.
pub fn centred_basis(classes: usize) -> Vec<Vec<f64>> {
    let mut q = vec![vec![0.0; classes.saturating_sub(1)]; classes];
    for j in 0..classes.saturating_sub(1) {
        let denom = (((j + 1) * (j + 2)) as f64).sqrt();
        for (c, row) in q.iter_mut().enumerate() {
            row[j] = if c <= j {
                1.0 / denom
            } else if c == j + 1 {
                -((j + 1) as f64) / denom
            } else {
                0.0
            };
        }
    }
    q
}

fn theta_from_phi(basis: &[Vec<f64>], phi: &[f64], classes: usize, dim: usize) -> Vec<f64> {
    let stride = dim + 1;
    let mut theta = vec![0.0; classes * stride];
    for c in 0..classes {
        for (j, q) in basis[c].iter().enumerate() {
            for a in 0..stride {
                theta[c * stride + a] += q * phi[j * stride + a];
            }
        }
    }
    theta
}

fn model_from_theta(theta: &[f64], classes: usize, dim: usize) -> SoftmaxModel {
    let stride = dim + 1;
    SoftmaxModel {
        weights: (0..classes)
            .map(|c| theta[c * stride..c * stride + dim].to_vec())
            .collect(),
        bias: (0..classes).map(|c| theta[c * stride + dim]).collect(),
        classes,
        dim,
        train_nll: 0.0,
        final_epoch_nll: 0.0,
    }
}

/// Centre a model: subtract the per-coordinate class mean. Probabilities
/// are unchanged (shift invariance); the result is the unique centred
/// representative of the model's equivalence class.
pub fn centre_model(model: &SoftmaxModel) -> SoftmaxModel {
    let stride = model.dim + 1;
    let mut theta = flatten(model);
    for a in 0..stride {
        let mean: f64 = (0..model.classes)
            .map(|c| theta[c * stride + a])
            .sum::<f64>()
            / model.classes as f64;
        for c in 0..model.classes {
            theta[c * stride + a] -= mean;
        }
    }
    model_from_theta(&theta, model.classes, model.dim)
}

fn phi_from_model(basis: &[Vec<f64>], model: &SoftmaxModel) -> Vec<f64> {
    let centred = centre_model(model);
    let theta = flatten(&centred);
    let stride = model.dim + 1;
    let mut phi = vec![0.0; (model.classes - 1) * stride];
    for (j, slot) in phi.chunks_mut(stride).enumerate() {
        for (a, out) in slot.iter_mut().enumerate() {
            *out = (0..model.classes)
                .map(|c| basis[c][j] * theta[c * stride + a])
                .sum();
        }
    }
    phi
}

/// Refit the MAP in centred coordinates under the summed objective
/// `sum NLL + 0.5 * lambda * |phi|^2`, by deterministic full-batch GD
/// (mean-loss form, SAM perturbation and SWA tail as in valley).
#[allow(clippy::needless_range_loop)]
pub fn train_centred_map(
    train: &[Row],
    classes: usize,
    feature_names: &[String],
    params: &valley::GdParams,
    lambda: f64,
) -> Result<(Vec<f64>, SoftmaxModel), MitredError> {
    valley::leakage_guard(feature_names)?;
    if !(2..=valley::MAX_CLASSES).contains(&classes) {
        return Err(err("classes must be in 2..=16"));
    }
    let dim = feature_names.len();
    validate_rows(train, classes, dim)?;
    if !lambda.is_finite() || lambda <= 0.0 || lambda > 10_000.0 {
        return Err(err("lambda must be finite in (0, 10000]"));
    }
    let basis = centred_basis(classes);
    let stride = dim + 1;
    let q = (classes - 1) * stride;
    if q > MAX_LAPLACE_PARAMS {
        return Err(err(format!(
            "centred last layer {q} params over dense-Laplace cap {MAX_LAPLACE_PARAMS}; refused"
        )));
    }
    let n = train.len() as f64;
    let grad = |phi: &[f64]| -> Vec<f64> {
        let model = model_from_theta(&theta_from_phi(&basis, phi, classes, dim), classes, dim);
        let mut g = vec![0.0; q];
        for row in train {
            let probs = model.probabilities(&row.features);
            let mut aug = row.features.clone();
            aug.push(1.0);
            for j in 0..classes - 1 {
                // d mean-NLL / d phi_j = sum_c Q[c][j] (p_c - y_c) x~
                let coeff: f64 = (0..classes)
                    .map(|c| basis[c][j] * (probs[c] - if c == row.label { 1.0 } else { 0.0 }))
                    .sum();
                for a in 0..stride {
                    g[j * stride + a] += coeff * aug[a] / n;
                }
            }
        }
        for (gi, pi) in g.iter_mut().zip(phi) {
            *gi += (lambda / n) * pi;
        }
        g
    };
    let swa_start = ((1.0 - params.swa_tail_fraction) * params.epochs as f64).floor() as usize;
    let mut phi = vec![0.0; q];
    let mut swa = vec![0.0; q];
    let mut swa_count = 0usize;
    for epoch in 0..params.epochs {
        let g = grad(&phi);
        let step = if params.sam_rho > 0.0 {
            let norm = g.iter().map(|v| v * v).sum::<f64>().sqrt().max(1e-12);
            let pert: Vec<f64> = phi
                .iter()
                .zip(&g)
                .map(|(p, gi)| p + params.sam_rho / norm * gi)
                .collect();
            grad(&pert)
        } else {
            g
        };
        for (p, gi) in phi.iter_mut().zip(&step) {
            *p -= params.learning_rate * gi;
        }
        if epoch >= swa_start {
            swa_count += 1;
            for (s, p) in swa.iter_mut().zip(&phi) {
                *s += p;
            }
        }
    }
    if swa_count > 0 {
        for s in swa.iter_mut() {
            *s /= swa_count as f64;
        }
        phi = swa;
    }
    let mut model = model_from_theta(&theta_from_phi(&basis, &phi, classes, dim), classes, dim);
    model.train_nll = valley::mean_nll(&model, train)?;
    Ok((phi, model))
}

/// Laplace posterior in centred coordinates. The shift mode is absent
/// by construction: `shift_mode_variance` is exactly 0 and
/// `null_directions_removed` counts the stride null directions the
/// full parametrisation carried.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CentredPosterior {
    pub mean_phi: Vec<f64>,
    pub covariance_phi: Vec<Vec<f64>>,
    pub basis: Vec<Vec<f64>>,
    pub classes: usize,
    pub dim: usize,
    pub beta: f64,
    pub prior_precision: f64,
    pub log_marginal_approx: f64,
    pub precision_trace: f64,
    pub covariance_trace: f64,
    pub shift_mode_variance: f64,
    pub null_directions_removed: usize,
    pub suppression_allowed: bool,
    pub calibration_state: String,
}

#[allow(clippy::needless_range_loop)]
fn fit_centred_phi(
    phi: &[f64],
    model: &SoftmaxModel,
    train: &[Row],
    lambda: f64,
    beta: f64,
) -> Result<CentredPosterior, MitredError> {
    if !beta.is_finite() || beta <= 0.0 || beta > 1_000.0 {
        return Err(err("beta must be finite in (0, 1000]"));
    }
    let basis = centred_basis(model.classes);
    let stride = model.dim + 1;
    let q = phi.len();
    // Hessian in phi coordinates: B^T H B, B = Q (x) I_stride.
    let h_full = exact_hessian(model, train);
    let p = model.classes * stride;
    let b_entry = |row: usize, col: usize| -> f64 {
        let (c, a) = (row / stride, row % stride);
        let (j, a2) = (col / stride, col % stride);
        if a == a2 { basis[c][j] } else { 0.0 }
    };
    let mut precision = vec![vec![0.0; q]; q];
    for i in 0..q {
        for j in 0..q {
            let mut sum = 0.0;
            for r in 0..p {
                let bir = b_entry(r, i);
                if bir == 0.0 {
                    continue;
                }
                for s in 0..p {
                    sum += bir * h_full[r][s] * b_entry(s, j);
                }
            }
            precision[i][j] = beta * sum;
        }
        precision[i][i] += lambda;
    }
    let precision_trace: f64 = (0..q).map(|i| precision[i][i]).sum();
    let (covariance_phi, logdet_precision) = invert_spd(&precision)?;
    let covariance_trace: f64 = (0..q).map(|i| covariance_phi[i][i]).sum();
    let summed_nll: f64 = train
        .iter()
        .map(|r| -model.probabilities(&r.features)[r.label].max(1e-300).ln())
        .sum();
    let phi_sq: f64 = phi.iter().map(|v| v * v).sum();
    let qf = q as f64;
    let log_marginal_approx = -beta * summed_nll - 0.5 * lambda * phi_sq
        + 0.5 * qf * (lambda / (2.0 * std::f64::consts::PI)).ln()
        - 0.5 * (logdet_precision - qf * (2.0 * std::f64::consts::PI).ln());
    Ok(CentredPosterior {
        mean_phi: phi.to_vec(),
        covariance_phi,
        basis,
        classes: model.classes,
        dim: model.dim,
        beta,
        prior_precision: lambda,
        log_marginal_approx,
        precision_trace,
        covariance_trace,
        shift_mode_variance: 0.0,
        null_directions_removed: stride,
        suppression_allowed: false,
        calibration_state: "UNCALIBRATED_LEARNER_PARKED".to_string(),
    })
}

/// Centred Laplace at an existing model (centred projection, no refit):
/// the direct comparison against `fit_laplace` for null-mode removal.
pub fn fit_centred_at_model(
    model: &SoftmaxModel,
    train: &[Row],
    feature_names: &[String],
    lambda: f64,
    beta: f64,
) -> Result<CentredPosterior, MitredError> {
    valley::leakage_guard(feature_names)?;
    if feature_names.len() != model.dim {
        return Err(err("feature_names length must match feature dimension"));
    }
    validate_rows(train, model.classes, model.dim)?;
    if !lambda.is_finite() || lambda <= 0.0 || lambda > 10_000.0 {
        return Err(err("lambda must be finite in (0, 10000]"));
    }
    let basis = centred_basis(model.classes);
    let phi = phi_from_model(&basis, model);
    fit_centred_phi(&phi, &centre_model(model), train, lambda, beta)
}

/// Posterior predictive from the centred Gaussian (antithetic, seeded).
#[allow(clippy::needless_range_loop)]
pub fn centred_predictive_probabilities(
    posterior: &CentredPosterior,
    features: &[f64],
    samples: usize,
    seed: u64,
) -> Result<Vec<f64>, MitredError> {
    if features.len() != posterior.dim || features.iter().any(|v| !v.is_finite()) {
        return Err(err("features ragged or non-finite"));
    }
    if samples == 0 || samples > MAX_PREDICTIVE_SAMPLES {
        return Err(err("samples out of bounds"));
    }
    let l = cholesky(&posterior.covariance_phi)
        .ok_or_else(|| err("centred covariance not positive definite; refused"))?;
    let q = posterior.mean_phi.len();
    let stride = posterior.dim + 1;
    let mut aug = features.to_vec();
    aug.push(1.0);
    let mut rng = SplitMix64::new(seed);
    let mut acc = vec![0.0; posterior.classes];
    for _ in 0..samples {
        let z: Vec<f64> = (0..q).map(|_| box_muller(&mut rng)).collect();
        for sign in [1.0, -1.0] {
            let phi: Vec<f64> = (0..q)
                .map(|i| {
                    let delta: f64 = (0..=i).map(|k| l[i][k] * z[k]).sum();
                    posterior.mean_phi[i] + sign * delta
                })
                .collect();
            let theta = theta_from_phi(&posterior.basis, &phi, posterior.classes, posterior.dim);
            let mut logits = vec![0.0; posterior.classes];
            for c in 0..posterior.classes {
                logits[c] = (0..stride).map(|a| theta[c * stride + a] * aug[a]).sum();
            }
            let max = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let exps: Vec<f64> = logits.iter().map(|v| (v - max).exp()).collect();
            let sum: f64 = exps.iter().sum();
            for (slot, e) in acc.iter_mut().zip(&exps) {
                *slot += e / sum;
            }
        }
    }
    let total = (2 * samples) as f64;
    Ok(acc.iter().map(|v| v / total).collect())
}

fn metrics_from_probs(rows: &[Row], classes: usize, all_probs: &[Vec<f64>]) -> PredictiveMetrics {
    let (mut nll, mut brier, mut entropy, mut correct) = (0.0, 0.0, 0.0, 0usize);
    let mut bins = [(0usize, 0.0f64, 0usize); 10];
    for (row, probs) in rows.iter().zip(all_probs) {
        nll -= probs[row.label].max(1e-300).ln();
        for (c, p) in probs.iter().enumerate() {
            let y = if c == row.label { 1.0 } else { 0.0 };
            brier += (p - y) * (p - y);
            if *p > 0.0 {
                entropy -= p * p.ln();
            }
        }
        let _ = classes;
        let (pred, conf) = probs
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(c, p)| (c, *p))
            .unwrap_or((0, 0.0));
        correct += usize::from(pred == row.label);
        let bin = ((conf * 10.0) as usize).min(9);
        bins[bin].0 += 1;
        bins[bin].1 += conf;
        bins[bin].2 += usize::from(pred == row.label);
    }
    let n = rows.len() as f64;
    let ece: f64 = bins
        .iter()
        .filter(|(count, _, _)| *count > 0)
        .map(|(count, conf_sum, hits)| {
            (*count as f64 / n)
                * ((conf_sum / *count as f64) - (*hits as f64 / *count as f64)).abs()
        })
        .sum();
    PredictiveMetrics {
        nll: nll / n,
        brier: brier / n,
        ece,
        accuracy: correct as f64 / n,
        mean_entropy: entropy / n,
        rows: rows.len(),
    }
}

fn mondrian_qhats_from_probs(
    classes: usize,
    calibration_rows: &[Row],
    cal_probs: &[Vec<f64>],
    alpha: f64,
    min_rows_per_class: usize,
) -> Vec<f64> {
    let mut qhats = Vec::with_capacity(classes);
    for class in 0..classes {
        let mut scores: Vec<f64> = calibration_rows
            .iter()
            .zip(cal_probs)
            .filter(|(row, _)| row.label == class)
            .map(|(row, probs)| 1.0 - probs[row.label])
            .collect();
        if scores.len() < min_rows_per_class.max(1) {
            qhats.push(1.0);
            continue;
        }
        scores.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = scores.len();
        let rank = (((n + 1) as f64) * (1.0 - alpha)).ceil() as usize;
        qhats.push(if rank >= n { 1.0 } else { scores[rank - 1] });
    }
    qhats
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LambdaBetaPoint {
    pub lambda: f64,
    pub beta: f64,
    pub calibration: PredictiveMetrics,
    pub heldout: PredictiveMetrics,
    /// MAP plug-in calibration NLL at this lambda (beta -> infinity limit).
    pub map_calibration_nll: f64,
    pub log_marginal_approx: f64,
    pub covariance_trace: f64,
    pub precision_trace: f64,
    pub conformal_coverage_heldout: f64,
    pub conformal_mean_set_size_heldout: f64,
    pub suppression_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LambdaBetaSweepReport {
    pub points: Vec<LambdaBetaPoint>,
    /// Raw calibration-NLL argmin, reported honestly even when it sits
    /// on the grid boundary (beta monotone to the MAP limit).
    pub raw_argmin_lambda: f64,
    pub raw_argmin_beta: f64,
    pub raw_argmin_on_boundary: bool,
    /// Epsilon-parsimony selection (see module note).
    pub selected_lambda: f64,
    pub selected_beta: f64,
    pub selected_on_boundary: bool,
    pub selection_epsilon_nll: f64,
    pub selected_heldout: PredictiveMetrics,
    /// Lambda maximising Laplace log marginal at beta = 1, if the beta
    /// grid contains unit tempering. Empirical-Bayes diagnostic only;
    /// tempered evidences are not model evidences.
    pub evidence_best_lambda_at_unit_beta: Option<f64>,
    pub evidence_best_lambda_on_boundary: Option<bool>,
    pub map_heldout_nll_at_selected_lambda: f64,
    /// Centred covariance trace at the selected point vs the full
    /// parametrisation's trace at the same lambda/beta/model: the
    /// null-mode inflation, measured.
    pub centred_covariance_trace_selected: f64,
    pub full_covariance_trace_selected: f64,
    pub shift_mode_variance: f64,
    pub null_directions_removed: usize,
    pub suppression_allowed: bool,
    pub calibration_state: String,
    pub warning: String,
}

fn validate_grid(grid: &[f64], cap: usize, name: &str) -> Result<(), MitredError> {
    if grid.is_empty() || grid.len() > cap {
        return Err(err(format!("{name} grid must be in 1..={cap} points")));
    }
    if grid.iter().any(|v| !v.is_finite() || *v <= 0.0) {
        return Err(err(format!("{name} grid values must be finite and > 0")));
    }
    if grid.windows(2).any(|w| w[1] <= w[0]) {
        return Err(err(format!("{name} grid must be strictly increasing")));
    }
    Ok(())
}

/// Joint lambda (prior precision, MAP refit per lambda) x beta
/// (tempering, extended grid) sweep in centred coordinates.
/// Selection on calibration only; held-out reported, never selected.
#[allow(clippy::too_many_arguments)]
pub fn lambda_beta_sweep(
    train: &[Row],
    calibration_rows: &[Row],
    heldout: &[Row],
    classes: usize,
    feature_names: &[String],
    gd_params: &valley::GdParams,
    lambdas: &[f64],
    betas: &[f64],
    alpha: f64,
    samples: usize,
    seed: u64,
) -> Result<LambdaBetaSweepReport, MitredError> {
    valley::leakage_guard(feature_names)?;
    validate_grid(lambdas, 16, "lambda")?;
    validate_grid(betas, 32, "beta")?;
    if lambdas.len() * betas.len() > MAX_SWEEP_POINTS {
        return Err(err(format!(
            "sweep grid over {MAX_SWEEP_POINTS} points; refused"
        )));
    }
    if !(0.0..1.0).contains(&alpha) {
        return Err(err("alpha must be in (0, 1)"));
    }
    let dim = feature_names.len();
    validate_rows(train, classes, dim)?;
    validate_rows(calibration_rows, classes, dim)?;
    validate_rows(heldout, classes, dim)?;

    let mut points = Vec::with_capacity(lambdas.len() * betas.len());
    let mut models: Vec<(f64, SoftmaxModel)> = Vec::with_capacity(lambdas.len());
    for &lambda in lambdas {
        let (phi, model) = train_centred_map(train, classes, feature_names, gd_params, lambda)?;
        let map_calibration_nll = valley::mean_nll(&model, calibration_rows)?;
        for &beta in betas {
            let posterior = fit_centred_phi(&phi, &model, train, lambda, beta)?;
            let cal_probs: Vec<Vec<f64>> = calibration_rows
                .iter()
                .enumerate()
                .map(|(i, row)| {
                    centred_predictive_probabilities(
                        &posterior,
                        &row.features,
                        samples,
                        seed ^ i as u64,
                    )
                })
                .collect::<Result<_, _>>()?;
            let held_probs: Vec<Vec<f64>> = heldout
                .iter()
                .enumerate()
                .map(|(i, row)| {
                    centred_predictive_probabilities(
                        &posterior,
                        &row.features,
                        samples,
                        seed.wrapping_add(1) ^ i as u64,
                    )
                })
                .collect::<Result<_, _>>()?;
            let qhats = mondrian_qhats_from_probs(classes, calibration_rows, &cal_probs, alpha, 20);
            let (mut covered, mut set_sizes) = (0usize, 0usize);
            for (row, probs) in heldout.iter().zip(&held_probs) {
                let set: Vec<usize> = probs
                    .iter()
                    .enumerate()
                    .filter(|(c, p)| 1.0 - *p <= qhats[*c])
                    .map(|(c, _)| c)
                    .collect();
                covered += usize::from(set.contains(&row.label));
                set_sizes += set.len();
            }
            points.push(LambdaBetaPoint {
                lambda,
                beta,
                calibration: metrics_from_probs(calibration_rows, classes, &cal_probs),
                heldout: metrics_from_probs(heldout, classes, &held_probs),
                map_calibration_nll,
                log_marginal_approx: posterior.log_marginal_approx,
                covariance_trace: posterior.covariance_trace,
                precision_trace: posterior.precision_trace,
                conformal_coverage_heldout: covered as f64 / heldout.len() as f64,
                conformal_mean_set_size_heldout: set_sizes as f64 / heldout.len() as f64,
                suppression_allowed: false,
            });
        }
        models.push((lambda, model));
    }

    let on_boundary = |lambda: f64, beta: f64| {
        lambda == lambdas[0]
            || lambda == lambdas[lambdas.len() - 1]
            || beta == betas[0]
            || beta == betas[betas.len() - 1]
    };
    let raw = points
        .iter()
        .min_by(|a, b| {
            a.calibration
                .nll
                .partial_cmp(&b.calibration.nll)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .ok_or_else(|| err("empty sweep"))?;
    let (raw_lambda, raw_beta, best_cal) = (raw.lambda, raw.beta, raw.calibration.nll);
    // Epsilon-parsimony: within tolerance of best calibration NLL,
    // least |log beta| + |log lambda| distortion.
    let selected = points
        .iter()
        .filter(|p| p.calibration.nll <= best_cal + SELECTION_EPSILON_NLL)
        .min_by(|a, b| {
            let da = a.beta.ln().abs() + a.lambda.ln().abs();
            let db = b.beta.ln().abs() + b.lambda.ln().abs();
            da.partial_cmp(&db)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    a.calibration
                        .nll
                        .partial_cmp(&b.calibration.nll)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        })
        .ok_or_else(|| err("empty epsilon set"))?;
    let (sel_lambda, sel_beta) = (selected.lambda, selected.beta);
    let selected_heldout = selected.heldout;
    let centred_trace = selected.covariance_trace;

    let unit_points: Vec<&LambdaBetaPoint> = points.iter().filter(|p| p.beta == 1.0).collect();
    let (evidence_best, evidence_boundary) = if unit_points.is_empty() {
        (None, None)
    } else {
        let best = unit_points
            .iter()
            .max_by(|a, b| {
                a.log_marginal_approx
                    .partial_cmp(&b.log_marginal_approx)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap();
        (
            Some(best.lambda),
            Some(best.lambda == lambdas[0] || best.lambda == lambdas[lambdas.len() - 1]),
        )
    };

    let sel_model = &models
        .iter()
        .find(|(l, _)| *l == sel_lambda)
        .ok_or_else(|| err("selected lambda model missing"))?
        .1;
    let full = fit_laplace(sel_model, train, feature_names, sel_lambda, sel_beta)?;
    Ok(LambdaBetaSweepReport {
        points,
        raw_argmin_lambda: raw_lambda,
        raw_argmin_beta: raw_beta,
        raw_argmin_on_boundary: on_boundary(raw_lambda, raw_beta),
        selected_lambda: sel_lambda,
        selected_beta: sel_beta,
        selected_on_boundary: on_boundary(sel_lambda, sel_beta),
        selection_epsilon_nll: SELECTION_EPSILON_NLL,
        selected_heldout,
        evidence_best_lambda_at_unit_beta: evidence_best,
        evidence_best_lambda_on_boundary: evidence_boundary,
        map_heldout_nll_at_selected_lambda: valley::mean_nll(sel_model, heldout)?,
        centred_covariance_trace_selected: centred_trace,
        full_covariance_trace_selected: full.covariance_trace,
        shift_mode_variance: 0.0,
        null_directions_removed: dim + 1,
        suppression_allowed: false,
        calibration_state: "UNCALIBRATED_LEARNER_PARKED".to_string(),
        warning: "beta raw argmin may sit on the extended-grid boundary (MAP limit); \
                  selection is epsilon-parsimony on calibration, held-out reported \
                  never selected; centred trace excludes the shift null mode by \
                  construction; tempered evidence is not model evidence; learner \
                  parked behind hard gate until settled corpus supports it"
            .to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::valley::{GdParams, train_softmax_gd};

    fn overlapping(n: usize) -> Vec<Row> {
        // Overlapping classes so posterior uncertainty and ECE are
        // meaningful, unlike the separable valley fixture.
        (0..n)
            .map(|i| {
                let label = i % 2;
                let base = if label == 1 { 0.8 } else { -0.8 };
                let jitter = ((i * 53 % 17) as f64 - 8.0) * 0.18;
                Row {
                    features: vec![base + jitter, ((i * 29 % 11) as f64 - 5.0) * 0.12],
                    label,
                }
            })
            .collect()
    }
    fn names() -> Vec<String> {
        vec!["privilege_level".into(), "execution_context".into()]
    }
    fn fixture() -> (SoftmaxModel, Vec<Row>, Vec<Row>, Vec<Row>) {
        let rows = overlapping(900);
        let (train, rest) = rows.split_at(450);
        let (cal, held) = rest.split_at(225);
        let params = GdParams::build(400, 0.5, 0.01, 0.0, 0.25).unwrap();
        let model = train_softmax_gd(train, 2, &names(), &params).unwrap();
        (model, train.to_vec(), cal.to_vec(), held.to_vec())
    }

    #[test]
    fn laplace_covariance_shrinks_cold_and_grows_warm() {
        let (model, train, _, _) = fixture();
        let warm = fit_laplace(&model, &train, &names(), 1.0, 0.1).unwrap();
        let unit = fit_laplace(&model, &train, &names(), 1.0, 1.0).unwrap();
        let cold = fit_laplace(&model, &train, &names(), 1.0, 10.0).unwrap();
        assert!(warm.covariance_trace > unit.covariance_trace);
        assert!(unit.covariance_trace > cold.covariance_trace);
        assert!(!unit.suppression_allowed);
        assert_eq!(unit.calibration_state, "UNCALIBRATED_LEARNER_PARKED");
    }

    #[test]
    fn predictive_is_deterministic_and_sums_to_one() {
        let (model, train, _, held) = fixture();
        let post = fit_laplace(&model, &train, &names(), 1.0, 1.0).unwrap();
        let a = predictive_probabilities(&post, &held[0].features, 128, 42).unwrap();
        let b = predictive_probabilities(&post, &held[0].features, 128, 42).unwrap();
        assert_eq!(a, b);
        assert!((a.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!(a.iter().all(|p| (0.0..=1.0).contains(p)));
    }

    #[test]
    fn tempering_sweep_reports_metrics_and_selects_on_calibration() {
        let (model, train, cal, held) = fixture();
        let report = tempering_sweep(
            &model,
            &train,
            &cal,
            &held,
            &names(),
            1.0,
            &[0.05, 0.2, 1.0, 5.0, 25.0],
            0.1,
            64,
            7,
        )
        .unwrap();
        assert_eq!(report.points.len(), 5);
        assert!(!report.suppression_allowed);
        for point in &report.points {
            assert!(point.heldout.nll.is_finite() && point.heldout.brier.is_finite());
            assert!((0.0..=1.0).contains(&point.heldout.ece));
            assert!(point.conformal_coverage_heldout >= 0.8);
            assert!(!point.suppression_allowed);
        }
        // Selection must be the calibration-NLL argmin, by construction.
        let cal_best = report
            .points
            .iter()
            .min_by(|a, b| a.calibration.nll.partial_cmp(&b.calibration.nll).unwrap())
            .unwrap();
        assert_eq!(report.selected_beta, cal_best.beta);
        assert!(report.warning.contains("flat valley != generalises"));
        assert!(report.trace_vs_heldout_nll_correlation.is_some());
    }

    #[test]
    fn leakage_and_invalid_inputs_refused() {
        let (model, train, _, _) = fixture();
        let bad = vec!["has_cvss".to_string(), "execution_context".to_string()];
        assert!(fit_laplace(&model, &train, &bad, 1.0, 1.0).is_err());
        assert!(fit_laplace(&model, &train, &names(), 0.0, 1.0).is_err());
        assert!(fit_laplace(&model, &train, &names(), 1.0, -1.0).is_err());
        let post = fit_laplace(&model, &train, &names(), 1.0, 1.0).unwrap();
        assert!(predictive_probabilities(&post, &[0.0], 16, 1).is_err());
        assert!(predictive_probabilities(&post, &[0.0, 0.0], 0, 1).is_err());
    }
    #[test]
    fn centred_basis_orthonormal_and_centring_preserves_probabilities() {
        for classes in [2usize, 3, 5] {
            let q = centred_basis(classes);
            for j in 0..classes - 1 {
                let col_sum: f64 = q.iter().map(|r| r[j]).sum();
                assert!(col_sum.abs() < 1e-12, "column {j} not centred");
                for k in 0..classes - 1 {
                    let dot: f64 = q.iter().map(|r| r[j] * r[k]).sum();
                    let want = if j == k { 1.0 } else { 0.0 };
                    assert!((dot - want).abs() < 1e-12);
                }
            }
        }
        let (model, _, _, held) = fixture();
        let centred = centre_model(&model);
        for a in 0..model.dim {
            let s: f64 = centred.weights.iter().map(|w| w[a]).sum();
            assert!(s.abs() < 1e-12);
        }
        assert!(centred.bias.iter().sum::<f64>().abs() < 1e-12);
        let pa = model.probabilities(&held[0].features);
        let pb = centred.probabilities(&held[0].features);
        for (x, y) in pa.iter().zip(&pb) {
            assert!((x - y).abs() < 1e-12);
        }
    }

    #[test]
    fn centred_posterior_removes_shift_null_mode() {
        let (model, train, _, held) = fixture();
        let full = fit_laplace(&model, &train, &names(), 1.0, 1.0).unwrap();
        let centred = fit_centred_at_model(&model, &train, &names(), 1.0, 1.0).unwrap();
        assert_eq!(centred.shift_mode_variance, 0.0);
        assert_eq!(centred.null_directions_removed, model.dim + 1);
        // The full trace is dominated by the prior-anchored shift mode;
        // centred trace is the predictive-relevant remainder.
        assert!(
            full.covariance_trace > 10.0 * centred.covariance_trace,
            "full {} centred {}",
            full.covariance_trace,
            centred.covariance_trace
        );
        assert!(!centred.suppression_allowed);
        let probs = centred_predictive_probabilities(&centred, &held[0].features, 128, 42).unwrap();
        assert!((probs.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        let again = centred_predictive_probabilities(&centred, &held[0].features, 128, 42).unwrap();
        assert_eq!(probs, again);
    }

    #[test]
    fn lambda_beta_sweep_selects_interior_by_epsilon_parsimony() {
        let (_, train, cal, held) = fixture();
        let params = GdParams::build(400, 0.5, 0.01, 0.0, 0.25).unwrap();
        let report = lambda_beta_sweep(
            &train,
            &cal,
            &held,
            2,
            &names(),
            &params,
            &[0.01, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 25.0, 50.0],
            &[0.05, 0.2, 1.0, 5.0, 25.0, 125.0, 625.0],
            0.1,
            32,
            7,
        )
        .unwrap();
        assert_eq!(report.points.len(), 63);
        assert!(!report.suppression_allowed);
        assert_eq!(report.shift_mode_variance, 0.0);
        // Extended grid: epsilon-parsimony selection is interior even
        // though the raw argmin chases the MAP limit at the beta edge.
        assert!(
            !report.selected_on_boundary,
            "selected lambda={} beta={}",
            report.selected_lambda, report.selected_beta
        );
        assert!(report.selected_heldout.nll.is_finite());
        assert!(
            report.full_covariance_trace_selected > 10.0 * report.centred_covariance_trace_selected
        );
        // Evidence-selected lambda at unit beta is interior on this grid.
        assert_eq!(report.evidence_best_lambda_on_boundary, Some(false));
        for point in &report.points {
            assert!(!point.suppression_allowed);
            assert!(point.conformal_coverage_heldout >= 0.8);
            assert!(point.heldout.nll.is_finite());
        }
        // Selected point is within epsilon of the raw calibration best.
        let best = report
            .points
            .iter()
            .map(|p| p.calibration.nll)
            .fold(f64::INFINITY, f64::min);
        let sel = report
            .points
            .iter()
            .find(|p| p.lambda == report.selected_lambda && p.beta == report.selected_beta)
            .unwrap();
        assert!(sel.calibration.nll <= best + report.selection_epsilon_nll + 1e-12);
    }

    #[test]
    fn lambda_beta_sweep_refuses_bad_grids_and_leakage() {
        let (_, train, cal, held) = fixture();
        let params = GdParams::build(10, 0.5, 0.01, 0.0, 0.25).unwrap();
        let bad_names = vec!["has_cvss".to_string(), "execution_context".to_string()];
        assert!(
            lambda_beta_sweep(
                &train,
                &cal,
                &held,
                2,
                &bad_names,
                &params,
                &[1.0],
                &[1.0],
                0.1,
                16,
                7
            )
            .is_err()
        );
        assert!(
            lambda_beta_sweep(
                &train,
                &cal,
                &held,
                2,
                &names(),
                &params,
                &[1.0, 0.5],
                &[1.0],
                0.1,
                16,
                7
            )
            .is_err()
        );
        assert!(
            lambda_beta_sweep(
                &train,
                &cal,
                &held,
                2,
                &names(),
                &params,
                &[1.0],
                &[-1.0],
                0.1,
                16,
                7
            )
            .is_err()
        );
        assert!(train_centred_map(&train, 2, &names(), &params, 0.0).is_err());
    }
}
