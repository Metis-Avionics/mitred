//! The convergence harness — Monte Carlo loss paths with the PR #9
//! discipline, implemented natively in mitred.
//!
//! REUSE DECISION (recorded per the wave brief): the mitred economics
//! wave consumes the PR #9 convergence machinery by *discipline*, not
//! by dependency. `economic-prv` PR #9 ("Three-session falsifiable
//! PRV research and convergence harness") is OPEN, not merged, and the
//! published `prv-*` crates do not contain it — so mitred implements
//! the harness natively with the SAME discipline, and keeps the prv
//! integration point behind the `prv-engine` feature for the merge.
//! Carried over, item for item (see docs/economics.md PR #9 section):
//!   - streaming Welford accumulation (count / mean / m2 → mean,
//!     variance, standard error, 95% confidence intervals),
//!   - true antithetic pairs (every uniform mirrored: `u` ↦ `1−u`,
//!     `z` ↦ `−z`) and analytic Gaussian control variates with known
//!     mean zero,
//!   - deterministic batch seed derivation (`batch_seed`, splitmix64),
//!   - atomic checkpoints with manifest-identity resume validation,
//!   - finite-metric checks: a run with non-finite outputs is
//!     REJECTED, never reported,
//!   - falsifiability: a converged, reproducible run proves the
//!     computation, not the economics.
//!
//! The loss model per trial is the same FAIR-U compound convention
//! `mitred-quantify` uses (loss event frequency × loss magnitude),
//! decomposed to the quarter reporting horizon by uniform rate
//! (contracted assumption, disclosed on every result).

use crate::provenance::Provenance;
use crate::rng::{SplitMix64, batch_seed};
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// One quarter, in fractions of a year — the contracted reporting
/// horizon (`[contracts.economics] horizon = "quarter"`).
pub const QUARTER_YEARS: f64 = 0.25;

/// Percentiles the loss curve reports, in order.
pub const LOSS_PERCENTILES: [u32; 4] = [50, 90, 95, 99];

/// The engine version recorded in every manifest and checkpoint —
/// the provenance half of the resume-validation identity.
#[must_use]
pub fn engine_version() -> String {
    format!("mitred-econ/{}", env!("CARGO_PKG_VERSION"))
}

/// Loss-model inputs for one surface (from the tenant fixture, the
/// FAIR-U calibration placeholders the tenant owns).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LossInputs {
    /// Surface id of record (asset or service from the tenant).
    pub surface_id: String,
    /// Loss event frequency — lognormal median, events per year.
    pub lef_median_year: f64,
    /// Lognormal sigma of the frequency.
    pub lef_sigma: f64,
    /// Loss magnitude triangular: minimum (currency per event).
    pub lm_min: f64,
    /// Triangular mode.
    pub lm_mode: f64,
    /// Triangular maximum.
    pub lm_max: f64,
    /// Reporting currency (label only; the tenant file owns it).
    pub currency: String,
}

/// Monte Carlo run configuration. Paths run in batches of
/// *pairs* (two trials per pair: the antithetic mirror), so the
/// evaluation count is `2 × batch_size × batches`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McRunConfig {
    /// The run's base seed (recorded with every result).
    pub base_seed: u64,
    /// Antithetic pairs per batch (≥ 2).
    pub batch_size: u64,
    /// Batches to run (≥ 1).
    pub batches: u32,
    /// Antithetic pairs + pair-mean aggregation.
    pub antithetic: bool,
    /// Analytic Gaussian control variate (z, known mean zero; β̂
    /// frozen after batch 1 so later batch estimators stay unbiased).
    pub control_variate: bool,
}

impl McRunConfig {
    /// The small-path correctness run convention
    /// (`[economics] small_paths`), paired: floor(paths/2).
    #[must_use]
    pub fn small_paths(base_seed: u64, paths: u64) -> Self {
        let pairs = (paths / 2).max(2);
        Self {
            base_seed,
            batch_size: 4_096,
            batches: (pairs / 4_096).max(1) as u32,
            antithetic: true,
            control_variate: true,
        }
    }
}

/// Streaming Welford accumulator: count / mean / m2. No paths are
/// stored — the estimator streams (PR #9 discipline).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct WelfordAccumulator {
    /// Observations pushed.
    pub count: u64,
    /// Running mean.
    pub mean: f64,
    /// Running sum of squared deviations (M2).
    pub m2: f64,
}

impl WelfordAccumulator {
    /// Push one observation.
    pub fn push(&mut self, value: f64) {
        assert!(value.is_finite(), "Welford refuses non-finite observations");
        self.count += 1;
        let delta = value - self.mean;
        self.mean += delta / self.count as f64;
        self.m2 += delta * (value - self.mean);
    }

    /// Sample variance (Bessel-corrected); 0 before two observations.
    #[must_use]
    pub fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.m2 / (self.count - 1) as f64
        }
    }

    /// Standard error of the mean.
    #[must_use]
    pub fn stderr(&self) -> f64 {
        (self.variance() / self.count.max(1) as f64).sqrt()
    }

    /// The convergence estimate: mean, variance, standard error and
    /// the 95% confidence interval (normal approximation — the PR #9
    /// `ConvergenceEstimate` shape).
    #[must_use]
    pub fn estimate(&self) -> ConvergenceEstimate {
        let se = self.stderr();
        ConvergenceEstimate {
            count: self.count,
            mean: self.mean,
            variance: self.variance(),
            stderr: se,
            ci95_low: self.mean - 1.96 * se,
            ci95_high: self.mean + 1.96 * se,
        }
    }
}

/// `ConvergenceEstimate` — mean, variance, standard error, 95% CI
/// (the PR #9 estimate shape, fields included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceEstimate {
    /// Observations behind the estimate.
    pub count: u64,
    /// Mean of the estimator.
    pub mean: f64,
    /// Sample variance.
    pub variance: f64,
    /// Standard error of the mean.
    pub stderr: f64,
    /// Lower 95% confidence bound.
    pub ci95_low: f64,
    /// Upper 95% confidence bound.
    pub ci95_high: f64,
}

/// The manifest identifying a run — the checkpoint's resume-identity
/// contract: a resumed run must match every field or be refused.
/// Total `batches` is deliberately NOT part of the identity: a run may
/// be extended with more batches, and the extension replays the same
/// deterministic streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McManifest {
    pub surface_id: String,
    pub base_seed: u64,
    pub batch_size: u64,
    pub antithetic: bool,
    pub control_variate: bool,
    pub engine: String,
}

impl From<(&LossInputs, &McRunConfig)> for McManifest {
    fn from((inputs, cfg): (&LossInputs, &McRunConfig)) -> Self {
        Self {
            surface_id: inputs.surface_id.clone(),
            base_seed: cfg.base_seed,
            batch_size: cfg.batch_size,
            antithetic: cfg.antithetic,
            control_variate: cfg.control_variate,
            engine: engine_version(),
        }
    }
}

/// The atomic checkpoint: manifest + completed batches + accumulator
/// state + the frozen control-variate β + the estimator samples (for
/// the percentile/exceedance aggregation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McCheckpoint {
    pub manifest: McManifest,
    pub completed_batches: u32,
    pub welford: WelfordAccumulator,
    pub beta: Option<f64>,
    pub samples: Vec<f64>,
}

/// Write a checkpoint atomically: temp file + rename, so a crash
/// mid-write can never publish a torn checkpoint (PR #9 discipline).
pub fn save_checkpoint(
    checkpoint: &McCheckpoint,
    path: &std::path::Path,
) -> Result<(), MitredError> {
    assert!(
        !path.as_os_str().is_empty(),
        "checkpoint path is never empty"
    );
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec(checkpoint)
        .map_err(|e| MitredError::Economics(format!("checkpoint serialisation failed: {e}")))?;
    std::fs::write(&tmp, bytes).map_err(|e| {
        MitredError::Economics(format!("cannot write checkpoint {}: {e}", tmp.display()))
    })?;
    std::fs::rename(&tmp, path).map_err(|e| {
        MitredError::Economics(format!("cannot publish checkpoint {}: {e}", path.display()))
    })?;
    Ok(())
}

/// Load a checkpoint, validating its manifest against the expected
/// one. Missing file → `None` (a fresh run); mismatch → a typed
/// refusal (the resume is never allowed to blend two runs).
pub fn load_checkpoint(
    path: &std::path::Path,
    expected: &McManifest,
) -> Result<Option<McCheckpoint>, MitredError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(MitredError::Economics(format!(
                "cannot read checkpoint {}: {e}",
                path.display()
            )));
        }
    };
    let checkpoint: McCheckpoint = serde_json::from_str(&text).map_err(|e| {
        MitredError::Economics(format!("corrupt checkpoint {}: {e}", path.display()))
    })?;
    if &checkpoint.manifest != expected {
        return Err(MitredError::Economics(format!(
            "checkpoint manifest mismatch at {}: stored (surface={}, seed={}, batch_size={}) != expected (surface={}, seed={}, batch_size={})",
            path.display(),
            checkpoint.manifest.surface_id,
            checkpoint.manifest.base_seed,
            checkpoint.manifest.batch_size,
            expected.surface_id,
            expected.base_seed,
            expected.batch_size
        )));
    }
    Ok(Some(checkpoint))
}

/// Box-Muller normal with a bounded redraw on the (probability ~2⁻⁵³)
/// underflow signal — the loop bound is explicit, and a persistently
/// underflowing generator is a typed error, never a silent retry.
fn normal_redraw(rng: &mut SplitMix64) -> Result<f64, MitredError> {
    for _ in 0..3 {
        if let Ok(z) = rng.normal() {
            return Ok(z);
        }
    }
    Err(MitredError::Economics(
        "Box-Muller underflow persisted across redraws".to_string(),
    ))
}

/// Validate the loss inputs + run config once, per run.
fn validate_mc_inputs(inputs: &LossInputs, cfg: &McRunConfig) -> Result<(), MitredError> {
    if !inputs
        .surface_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
        || inputs.surface_id.is_empty()
    {
        return Err(MitredError::InvalidInput(format!(
            "surface id {:?} must be ASCII alphanumerics and dashes",
            inputs.surface_id
        )));
    }
    if inputs.lef_median_year <= 0.0 || inputs.lef_median_year > 365.0 {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: lef_median_per_year {} outside (0, 365]",
            inputs.surface_id, inputs.lef_median_year
        )));
    }
    if !(0.0..2.0).contains(&inputs.lef_sigma) {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: lef_sigma {} outside (0, 2)",
            inputs.surface_id, inputs.lef_sigma
        )));
    }
    if inputs.lm_min < 0.0 || inputs.lm_mode < inputs.lm_min || inputs.lm_max < inputs.lm_mode {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: triangular loss magnitude requires 0 ≤ min ≤ mode ≤ max",
            inputs.surface_id
        )));
    }
    if cfg.batch_size < 2 || cfg.batches < 1 {
        return Err(MitredError::InvalidInput(
            "monte carlo needs batch_size ≥ 2 pairs and ≥ 1 batch".to_string(),
        ));
    }
    Ok(())
}

/// Triangular quantile, mirrored form (used for the antithetic
/// complement `u ↦ 1−u`, which the antithetic pairing needs over the
/// full unit interval including `u = 1`).
fn triangular_quantile(u: f64, min: f64, mode: f64, max: f64) -> f64 {
    assert!(
        (0.0..=1.0).contains(&u),
        "triangular quantile needs u in [0, 1]"
    );
    let range = max - min;
    if range <= 0.0 {
        return mode;
    }
    let c = (mode - min) / range;
    if u < c {
        min + (u * range * (mode - min)).sqrt()
    } else {
        max - ((1.0 - u) * range * (max - mode)).sqrt()
    }
}

/// The two antithetic trials of one pair. `z` drives the lognormal
/// frequency; the uniform mirrors the magnitude. Returns
/// `(plus, minus, z)` — `z` is the control variate (known mean zero).
fn pair_trials(
    rng: &mut SplitMix64,
    inputs: &LossInputs,
    lef_median_q: f64,
) -> Result<(f64, f64, f64), MitredError> {
    let z = normal_redraw(rng)?;
    let u = rng.next_f64();
    let log_lef_q = lef_median_q.ln();
    let lef_plus = (log_lef_q + inputs.lef_sigma * z).exp();
    let lef_minus = (log_lef_q - inputs.lef_sigma * z).exp();
    let lm_basis = |u: f64| triangular_quantile(u, inputs.lm_min, inputs.lm_mode, inputs.lm_max);
    let plus = lef_plus * lm_basis(u);
    let minus = lef_minus * lm_basis(1.0 - u);
    assert!(
        plus.is_finite() && minus.is_finite(),
        "pair trials stayed finite"
    );
    Ok((plus, minus, z))
}

/// One batch: derive its deterministic seed, generate the pairs, and
/// return the pair-estimator samples plus the `z` controls in order.
fn run_batch(
    inputs: &LossInputs,
    cfg: &McRunConfig,
    batch_index: u32,
    beta: f64,
) -> Result<(Vec<f64>, Vec<f64>), MitredError> {
    let mut rng = SplitMix64::new(batch_seed(cfg.base_seed, batch_index));
    let lef_median_q = inputs.lef_median_year * QUARTER_YEARS;
    let mut samples: Vec<f64> = Vec::with_capacity(cfg.batch_size as usize);
    let mut controls: Vec<f64> = Vec::with_capacity(cfg.batch_size as usize);
    for _ in 0..cfg.batch_size {
        let (plus, minus, z) = pair_trials(&mut rng, inputs, lef_median_q)?;
        let value = if cfg.antithetic {
            0.5 * (plus + minus)
        } else {
            plus
        };
        // Control-variate correction: E[z] = 0 exactly, so E[v − β z]
        // = E[v]; with β frozen before the batch draws, the estimator
        // stays unbiased (the β̂ ≈ β estimation gap is O(1/N), below
        // the convergence tolerance — documented in docs/economics.md).
        samples.push(value - beta * z);
        controls.push(z);
    }
    assert_eq!(
        samples.len(),
        controls.len(),
        "per-pair bookkeeping stays aligned"
    );
    Ok((samples, controls))
}

/// Freeze the control-variate β from a batch's pairs:
/// β = cov(value, z) / var(z); zero-degenerate guards included.
fn freeze_beta(samples: &[f64], controls: &[f64]) -> f64 {
    let n = samples.len();
    assert_eq!(n, controls.len(), "freeze_beta sees aligned pairs");
    if n < 2 {
        return 0.0;
    }
    let mean_v = samples.iter().sum::<f64>() / n as f64;
    let mean_z = controls.iter().sum::<f64>() / n as f64;
    let mut cov = 0.0;
    let mut var_z = 0.0;
    for (v, z) in samples.iter().zip(controls.iter()) {
        cov += (v - mean_v) * (z - mean_z);
        var_z += (z - mean_z) * (z - mean_z);
    }
    if var_z < 1e-12 || !var_z.is_finite() {
        return 0.0;
    }
    let beta = cov / var_z;
    if beta.is_finite() { beta } else { 0.0 }
}

/// The Monte Carlo result for one surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McResult {
    /// The surface the run quantifies.
    pub surface_id: String,
    /// Convergence estimate over the estimator samples.
    pub estimate: ConvergenceEstimate,
    /// Loss percentiles (quarterly, currency), same order as `LOSS_PERCENTILES`.
    pub percentiles: Vec<(u32, f64)>,
    /// Exceedance probability at policy thresholds (threshold, P(loss ≥)).
    pub exceedance: Vec<ExceedancePoint>,
    /// The frozen control-variate β (None when the control was off).
    pub beta: Option<f64>,
    /// The manifest (provenance for every number above).
    pub manifest: McManifest,
    /// Recorded batches this result aggregates.
    pub batches_run: u32,
    /// Loss trials actually evaluated (2 draws per recorded sample —
    /// every recorded number states the run it came from).
    pub trials_evaluated: u64,
    /// Loss-model provenance (FAIR-U calibration placeholder basis).
    pub provenance: Provenance,
}

/// One exceedance-curve point: the probability the quarterly loss
/// reaches at least `threshold`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExceedancePoint {
    pub threshold: f64,
    pub exceedance_probability: f64,
}

impl McResult {
    /// The expected quarterly loss — the ALE on the quarter horizon.
    #[must_use]
    pub fn expected_quarterly_loss(&self) -> f64 {
        self.estimate.mean
    }

    /// The annualized loss expectancy: quarterly mean × 4 (uniform
    /// rate across quarters — the contracted assumption mirrored).
    #[must_use]
    pub fn ale(&self) -> f64 {
        self.estimate.mean / QUARTER_YEARS
    }
}

/// Run the loss Monte Carlo for one surface.
///
/// With `checkpoint_path` given, resumes a matching checkpoint atomically
/// (batch-level) and re-publishes one after every batch. Byte-identical
/// on resume: every batch derives its stream from `batch_seed`, so a
/// resumed run replays the same numbers.
pub fn run_loss_monte_carlo(
    inputs: &LossInputs,
    cfg: &McRunConfig,
    checkpoint_path: Option<&std::path::Path>,
) -> Result<McResult, MitredError> {
    validate_mc_inputs(inputs, cfg)?;
    let manifest: McManifest = (inputs, cfg).into();
    let mut state = load_or_fresh(checkpoint_path, &manifest)?;

    if state.beta.is_none() && cfg.control_variate {
        // The calibration preflight: one batch of pairs (the same
        // deterministic stream batch 1 will replay) freezes the
        // control-variate β. Its draws are discarded — every RECORDED
        // sample below is β-corrected with a β fixed before its draws
        // entered the estimator, so the recorded estimator is
        // unbiased by construction.
        let (calib_samples, calib_controls) = run_batch(inputs, cfg, state.completed_batches, 0.0)?;
        let beta = freeze_beta(&calib_samples, &calib_controls);
        state.beta = Some(beta);
    }
    if state.beta.is_none() {
        state.beta = Some(0.0);
    }
    while state.completed_batches < cfg.batches {
        let index = state.completed_batches;
        let beta = state.beta.unwrap_or(0.0);
        let (samples, _controls) = run_batch(inputs, cfg, index, beta)?;
        for &v in &samples {
            state.welford.push(v);
        }
        state.samples.extend_from_slice(&samples);
        assert!(
            state.samples.iter().all(|v| v.is_finite()),
            "samples stayed finite"
        );
        state.completed_batches += 1;
        if let Some(path) = checkpoint_path {
            save_checkpoint(&state, path)?;
        }
    }
    let result = finish_result(
        inputs,
        &manifest,
        state.completed_batches,
        state.welford.estimate(),
        &state.samples,
        state.beta,
    )?;
    Ok(result)
}

/// Fresh or resumed state.
fn load_or_fresh(
    checkpoint_path: Option<&std::path::Path>,
    manifest: &McManifest,
) -> Result<McCheckpoint, MitredError> {
    if let Some(path) = checkpoint_path
        && let Some(checkpoint) = load_checkpoint(path, manifest)?
    {
        assert!(
            checkpoint.completed_batches < u32::MAX,
            "batch count stays inside the u32 gate bookkeeping"
        );
        return Ok(checkpoint);
    }
    Ok(McCheckpoint {
        manifest: manifest.clone(),
        completed_batches: 0,
        welford: WelfordAccumulator::default(),
        beta: None,
        samples: Vec::new(),
    })
}

/// Aggregate the finished accumulator + samples into the result.
fn finish_result(
    inputs: &LossInputs,
    manifest: &McManifest,
    batches_run: u32,
    estimate: ConvergenceEstimate,
    samples: &[f64],
    beta: Option<f64>,
) -> Result<McResult, MitredError> {
    if estimate.count == 0 {
        return Err(MitredError::Economics(format!(
            "surface {}: monte carlo produced no observations",
            inputs.surface_id
        )));
    }
    let mut sorted: Vec<f64> = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    assert!(
        sorted.iter().all(|v| v.is_finite()),
        "finite-metric check: samples"
    );
    let percentiles: Vec<(u32, f64)> = LOSS_PERCENTILES
        .iter()
        .map(|&p| (p, percentile_sorted(&sorted, f64::from(p) / 100.0)))
        .collect();
    // Exceedance at asset-fraction thresholds: 5/10/25/50% of the
    // magnitude ceiling — policy-relevant breakpoints (the tenant's
    // asset register sets the scale).
    let fractions = [0.05, 0.10, 0.25, 0.50];
    let n = sorted.len() as f64;
    let exceedance = fractions
        .iter()
        .map(|&f| {
            let threshold = f * inputs.lm_max;
            let count = sorted.iter().filter(|&&v| v >= threshold).count();
            ExceedancePoint {
                threshold,
                exceedance_probability: count as f64 / n,
            }
        })
        .collect();
    Ok(McResult {
        surface_id: inputs.surface_id.clone(),
        estimate,
        percentiles,
        exceedance,
        beta,
        manifest: manifest.clone(),
        batches_run,
        trials_evaluated: samples.len() as u64 * 2,
        provenance: Provenance::new(
            "FAIR-U loss model (mitred-quantify convention), quarter horizon",
            "mitred.econ/v1",
            "calibration placeholder — tenant-owned distributions; provenance on every number",
        ),
    })
}

/// Percentile of a sorted slice by linear interpolation
/// (same convention as `mitred-quantify`).
#[must_use]
pub fn percentile_sorted(sorted: &[f64], fraction: f64) -> f64 {
    assert!(!sorted.is_empty(), "percentile of a non-empty sample");
    assert!(
        (0.0..=1.0).contains(&fraction),
        "percentile fraction in [0, 1]"
    );
    let rank = fraction * (sorted.len() as f64 - 1.0);
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo as f64)
    }
}

/// The convergence gate for one surface: the estimator at N and 2N
/// batches must (a) keep both runs finite, (b) stay relatively stable
/// (`|Δmean|/|mean| ≤ tol`), and (c) tighten (SE at 2N < SE at N).
/// Returns `(pass, detail)`.
#[must_use]
pub fn convergence_gate(inputs: &LossInputs, cfg: &McRunConfig, tol: f64) -> (bool, String) {
    assert!(tol > 0.0, "tolerance positive");
    let half_cfg = McRunConfig {
        batches: (cfg.batches / 2).max(1),
        ..cfg.clone()
    };
    let first = match run_loss_monte_carlo(inputs, &half_cfg, None) {
        Ok(first) => first,
        Err(e) => return (false, format!("run A failed: {e}")),
    };
    let second = match run_loss_monte_carlo(inputs, cfg, None) {
        Ok(second) => second,
        Err(e) => return (false, format!("run B failed: {e}")),
    };
    let mean_a = first.estimate.mean;
    let mean_b = second.estimate.mean;
    if !(mean_a.is_finite() && mean_b.is_finite()) {
        return (false, "non-finite means — run rejected".to_string());
    }
    let scale = mean_a.abs().max(mean_b.abs()).max(1e-9);
    let relative_shift = (mean_b - mean_a).abs() / scale;
    if relative_shift > tol {
        return (
            false,
            format!(
                "mean shifted {relative_shift:.4} > tol {tol} between {} and {} batches",
                half_cfg.batches, cfg.batches
            ),
        );
    }
    if second.estimate.stderr >= first.estimate.stderr {
        return (
            false,
            format!(
                "stderr did not tighten: {} → {} at {} batches",
                first.estimate.stderr, second.estimate.stderr, cfg.batches
            ),
        );
    }
    (
        true,
        format!(
            "mean stable (|Δ|/|mean| = {:.5} ≤ {tol}), stderr tightened {:.4} → {:.4} ({} batches)",
            relative_shift, first.estimate.stderr, second.estimate.stderr, cfg.batches
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_inputs() -> LossInputs {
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

    fn small_cfg(seed: u64) -> McRunConfig {
        McRunConfig {
            base_seed: seed,
            batch_size: 2_048,
            batches: 4,
            antithetic: true,
            control_variate: true,
        }
    }

    #[test]
    fn same_seed_same_estimate_byte_for_byte() {
        let inputs = test_inputs();
        let cfg = small_cfg(42);
        let a = run_loss_monte_carlo(&inputs, &cfg, None).expect("run A");
        let b = run_loss_monte_carlo(&inputs, &cfg, None).expect("run B");
        assert_eq!(a.estimate.mean.to_bits(), b.estimate.mean.to_bits());
        assert_eq!(a.percentiles, b.percentiles);
        assert_eq!(a.exceedance.len(), 4);
    }

    #[test]
    fn variance_reduction_demonstrably_tightens_the_estimate() {
        // The convergence-gate demonstration: the SAME trial budget —
        // both estimators consume exactly 2 draws per recorded sample;
        // raw keeps only the plus-trial, VR averages the antithetic
        // pair and applies the control variate. The variance-reduced
        // estimator must post the smaller standard error.
        let inputs = test_inputs();
        let recorded = 16_384_u64;
        let raw = McRunConfig {
            base_seed: 42,
            batch_size: recorded,
            batches: 1,
            antithetic: false,
            control_variate: false,
        };
        let vr = McRunConfig {
            base_seed: 42,
            batch_size: recorded / 2,
            batches: 2,
            antithetic: true,
            control_variate: true,
        };
        let raw_result = run_loss_monte_carlo(&inputs, &raw, None).expect("raw run");
        let vr_result = run_loss_monte_carlo(&inputs, &vr, None).expect("vr run");
        assert_eq!(raw_result.trials_evaluated, vr_result.trials_evaluated);
        let se_raw = raw_result.estimate.stderr;
        let se_vr = vr_result.estimate.stderr;
        assert!(se_raw.is_finite() && se_vr.is_finite());
        assert!(
            se_vr < se_raw,
            "expected VR to tighten (raw {se_raw} vs vr {se_vr})"
        );
        // Both estimator means estimate the same expectation.
        let relative_gap = (vr_result.estimate.mean - raw_result.estimate.mean).abs()
            / vr_result.estimate.mean.abs();
        assert!(relative_gap < 0.05, "means agree well beyond the tolerance");
    }

    #[test]
    fn convergence_gate_green_on_the_test_surface() {
        let inputs = test_inputs();
        let cfg = small_cfg(42);
        let (pass, detail) = convergence_gate(&inputs, &cfg, 0.05);
        assert!(pass, "gate detail: {detail}");
        assert!(detail.contains("tightened"));
    }

    #[test]
    fn checkpoint_resume_is_byte_identical() {
        let inputs = test_inputs();
        let cfg = small_cfg(7);
        let full = run_loss_monte_carlo(&inputs, &cfg, None).expect("full run");
        let dir =
            std::env::temp_dir().join(format!("mitred-econ-cp-test-{}-resume", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("checkpoint.json");
        let _ = std::fs::remove_file(&path);
        let resumed_cfg = McRunConfig {
            batches: 2,
            ..cfg.clone()
        };
        let _partial =
            run_loss_monte_carlo(&inputs, &resumed_cfg, Some(&path)).expect("partial run");
        let resumed = run_loss_monte_carlo(&inputs, &cfg, Some(&path)).expect("resumed run");
        assert_eq!(
            resumed.estimate.mean.to_bits(),
            full.estimate.mean.to_bits(),
            "resume replays the same stream byte for byte"
        );
        assert_eq!(resumed.percentiles, full.percentiles);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn checkpoint_manifest_mismatch_is_a_typed_refusal() {
        let inputs = test_inputs();
        let cfg = small_cfg(7);
        let dir = std::env::temp_dir().join(format!(
            "mitred-econ-cp-test-{}-mismatch",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("checkpoint.json");
        let _ = std::fs::remove_file(&path);
        let _ = run_loss_monte_carlo(&inputs, &cfg, Some(&path)).expect("seed run");
        let other_seed_cfg = small_cfg(8);
        let err = run_loss_monte_carlo(&inputs, &other_seed_cfg, Some(&path))
            .expect_err("mismatch must be refused");
        assert!(matches!(err, MitredError::Economics(ref m) if m.contains("manifest mismatch")));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn invalid_inputs_are_typed_refusals() {
        let cfg = small_cfg(42);
        let mut bad = test_inputs();
        bad.lef_sigma = 2.5;
        assert!(matches!(
            run_loss_monte_carlo(&bad, &cfg, None),
            Err(MitredError::InvalidInput(_))
        ));
        let mut bad = test_inputs();
        bad.surface_id = "phr_vault!".to_string();
        assert!(matches!(
            run_loss_monte_carlo(&bad, &cfg, None),
            Err(MitredError::InvalidInput(_))
        ));
        let too_small = McRunConfig {
            batch_size: 1,
            ..small_cfg(42)
        };
        assert!(matches!(
            run_loss_monte_carlo(&test_inputs(), &too_small, None),
            Err(MitredError::InvalidInput(_))
        ));
    }

    #[test]
    fn percentile_convention_matches_quantify() {
        let sorted = [1.0_f64, 2.0, 3.0, 4.0];
        assert_eq!(percentile_sorted(&sorted, 0.0), 1.0);
        assert_eq!(percentile_sorted(&sorted, 1.0), 4.0);
        assert_eq!(percentile_sorted(&sorted, 0.5), 2.5);
        let sorted3 = [10.0_f64, 20.0, 30.0];
        assert_eq!(percentile_sorted(&sorted3, 0.5), 20.0);
    }
}
