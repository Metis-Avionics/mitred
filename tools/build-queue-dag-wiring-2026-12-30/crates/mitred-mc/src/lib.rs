//! PROVENANCE (2026-12-30): lifted by copy (source not moved) from
//! `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/mitred-mc`
//! into canonical mitred `~/workspace/metis/mitred/crates/mitred-mc`.
//! Deviations from the source copy, if any, are recorded in
//! `~/workspace/metis/finish/build-queue-dag-wiring-2026-12-30/LIFT-LOG.md`.
//!
//! Monte Carlo coupling slice: BSM + Almgren–Chriss under path
//! uncertainty, with the `economic-prv` PR #9 / PR #5 discipline.
//!
//! Leo's direction (2026-12-18): the PR #9 convergence / shock-
//! falsification harness (merged) and PR #5 CVaR + constrained
//! trajectory optimizer (merged) should change how BSM and
//! Almgren–Chriss work together — a point price and a point schedule
//! become *distributions over paths*, compared against preregistered
//! baselines, with convergence evidence attached to every number.
//! The lessons, with file/commit evidence and a transfer table, are
//! in `docs/prv-monte-carlo-lessons.md`. This crate is the slice.
//!
//! ## What is here
//!
//! - **Path engine** ([`run_antithetic`]): seeded splitmix64,
//!   antithetic pairs (`z`, `−z`), Welford streaming accumulation,
//!   deterministic per-batch seed derivation, and batch convergence
//!   diagnostics — standard error, relative SE, effective paths,
//!   batch-mean SE, and a [`ConvergenceVerdict`] that is
//!   `Inconclusive` unless the stated tolerance is actually met.
//!   Converged is never claimed unproven.
//! - **Correlated shocks** ([`cholesky`], [`correlate`]): Cholesky
//!   factorisation that *refuses* a non-PSD matrix. PR #9's
//!   simulator repairs a failing covariance by shifting its diagonal
//!   (eigenvalue clipping); a silently repaired correlation is a
//!   calibration lie, so here it is a typed refusal instead.
//! - **BSM as a distribution** ([`value_delay_option_distribution`]):
//!   the delay-option value over correlated vol/hazard parameter
//!   uncertainty — mean, quantiles, VaR/CVaR — plus
//!   [`estimate_bsm_price_mc`], the payoff estimator that must agree
//!   with the analytic price within its own standard error.
//! - **AC under uncertainty** ([`evaluate_ac_schedules`]): candidate
//!   schedules (immediate / linear / AC-optimal / deadline — the
//!   preregistered baselines) priced on the *same* paths (common
//!   random numbers): expected cost + CVaR each, and the comparison
//!   is `Inconclusive` when the best two confidence intervals
//!   overlap. A schedule that cannot be distinguished from a
//!   baseline has not beaten it.
//! - **Greeks by bump-and-revalue** ([`pathwise_greeks`]): central
//!   differences on common random numbers, standard error reported
//!   per Greek — a Greek without an SE is an assertion.
//! - **Shock falsification** ([`run_shock_falsification`]): parameter
//!   shocks must move outputs in their signed directions, on common
//!   random numbers, or the falsification is recorded in the report
//!   (a state, not an error and not silence).
//! - **Proper scoring** ([`brier_score`], [`log_loss`], [`rmse`]):
//!   PR #5's fallible-`Result` discipline applied to the evaluation
//!   scores PR #9 left returning `NaN` — a `NaN` score fails every
//!   gate open, which is exactly the failure PR #5 documented.
//!
//! ## Discipline carried on every output
//!
//! Every Monte Carlo output carries paths run, seed, convergence
//! diagnostics and calibration state. Calibration mirrors
//! `mitred-calibrate`'s state names; the output state is the worst
//! of its inputs (worst-first combination, as in `mitred-board`).
//! Nothing here is calibrated by construction: asserted inputs stay
//! `UNCALIBRATED` however many paths run — convergence validates
//! computation, not the economics (PR #9's own boundary, kept).
//!
//! ## Path-count discipline
//!
//! The default run is small (8,192 paths — correctness, not
//! assurance). Runs are capped at [`MAX_PATHS`]; a 100M-path
//! assurance claim is **closed: not run** in this crate, and asking
//! for it is a typed refusal that says so, not a silent truncation.
//! PR #9's 100M artifact is provenance for *that* engine on *that*
//! fixture (where antithetic pair means were exactly degenerate);
//! it transfers no assurance to BSM/AC numbers here.
//!
//! Standalone crate (own `[workspace]`), plain data in/out, no
//! sibling dependencies, deps serde/serde_json + rayon (deterministic
//! parallel batches; serial mode bit-identical, tested). GPU execution
//! is designed in the lessons doc and closed here: no GPU device is
//! present in this sandbox, so no GPU number is claimed.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

/// Self-healing estimation: bounded escalation of inconclusive runs,
/// MC/BSM/AC triangulation with named divergences, and estimate
/// provenance for the report schema.
pub mod escalate;

/// Hard cap on paths per run in this crate. The 100M-path assurance
/// boundary from economic-prv is closed here — not run, not claimed.
pub const MAX_PATHS: u64 = 1_000_000;

/// Quantile levels reported for every distribution, in order.
pub const QUANTILE_LEVELS: [f64; 5] = [0.05, 0.25, 0.50, 0.75, 0.95];

/// Tail level for VaR/CVaR reporting.
pub const TAIL_ALPHA: f64 = 0.95;

// ---------------------------------------------------------------------
// Errors: fail-closed, typed, naming the offending thing.
// ---------------------------------------------------------------------

/// Every refusal this crate can make. Non-finite values are errors,
/// never `NaN` results: every comparison against `NaN` is false, so
/// a `NaN` risk number passes every gate written in the natural
/// direction (the PR #5 tail-risk rationale, applied throughout).
#[derive(Debug, Clone, PartialEq)]
pub enum McError {
    /// A named input was non-finite or outside its stated domain.
    InvalidInput(String),
    /// A sample contained a non-finite value at this index.
    NonFiniteSample { index: usize },
    /// The matrix is not positive (semi)definite; refused, not repaired.
    NonPsdMatrix(String),
    /// Requested paths exceed the crate cap (100M claim closed).
    PathBudgetExceeded { requested: u64, cap: u64 },
    /// Empty sample: no quantile/mean is defined.
    EmptySample,
    /// Escalation budget exhausted without convergence under a
    /// require-converged policy: refused, never reported as settled.
    EscalationRefused(String),
}

impl fmt::Display for McError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::NonFiniteSample { index } => {
                write!(f, "non-finite sample at index {index} — run rejected")
            }
            Self::NonPsdMatrix(msg) => write!(f, "non-PSD matrix refused: {msg}"),
            Self::PathBudgetExceeded { requested, cap } => write!(
                f,
                "requested {requested} paths exceeds this crate's cap of {cap}; \
                 the 100M-path assurance claim is closed (not run) — \
                 a large-path run is a separate, evidenced decision"
            ),
            Self::EmptySample => write!(f, "empty sample: no statistic is defined"),
            Self::EscalationRefused(msg) => write!(f, "escalation refused: {msg}"),
        }
    }
}

impl std::error::Error for McError {}

fn invalid(msg: impl Into<String>) -> McError {
    McError::InvalidInput(msg.into())
}

fn require_finite(name: &str, value: f64) -> Result<f64, McError> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err(invalid(format!("{name} must be finite, got {value}")))
    }
}

// ---------------------------------------------------------------------
// Calibration state (mitred-calibrate names; worst-first combination).
// ---------------------------------------------------------------------

/// Calibration state carried by inputs and every output. Serialised
/// in the shouting form reports use, matching `mitred-calibrate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CalibrationState {
    /// Asserted input; no outcome evidence stands behind the value.
    Uncalibrated,
    /// Fitted on settled outcomes; held-out improvement not shown.
    FittedUnverified,
    /// Held-out harness measured improvement over the baseline.
    HeldOutVerified,
}

impl CalibrationState {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Uncalibrated => "UNCALIBRATED",
            Self::FittedUnverified => "FITTED_UNVERIFIED",
            Self::HeldOutVerified => "HELD_OUT_VERIFIED",
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Uncalibrated => 0,
            Self::FittedUnverified => 1,
            Self::HeldOutVerified => 2,
        }
    }

    /// Worst-first combination: an output is only as calibrated as
    /// its least-calibrated input. More paths never raise this.
    #[must_use]
    pub fn worst_of(states: &[CalibrationState]) -> CalibrationState {
        states
            .iter()
            .copied()
            .min_by_key(CalibrationState::rank)
            .unwrap_or(CalibrationState::Uncalibrated)
    }
}

// ---------------------------------------------------------------------
// Seeded RNG: splitmix64 (program-wide convention), Box–Muller normals.
// ---------------------------------------------------------------------

/// A seeded splitmix64 generator. Cloning resumes; it does not
/// restart. A sampler, never a cryptographic RNG.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

const GOLDEN_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

impl SplitMix64 {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(GOLDEN_GAMMA);
        splitmix64_finalizer(self.state)
    }

    /// Uniform in `[0, 1)` — 53 bits of mantissa.
    pub fn next_f64(&mut self) -> f64 {
        let top = self.next_u64() >> 11;
        #[allow(clippy::cast_precision_loss)]
        let unit = top as f64 / (1u64 << 53) as f64;
        debug_assert!((0.0..1.0).contains(&unit));
        unit
    }

    /// Standard normal via Box–Muller, with a bounded redraw on the
    /// (probability ~2⁻⁵³) underflow signal.
    pub fn normal(&mut self) -> Result<f64, McError> {
        for _ in 0..8 {
            let u1 = self.next_f64();
            let u2 = self.next_f64();
            if u1 >= f64::MIN_POSITIVE {
                let z = (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos();
                return require_finite("box-muller normal", z);
            }
        }
        Err(invalid("Box-Muller underflow persisted across redraws"))
    }
}

/// The splitmix64 finalizer (Steele, Lea, Flood 2014) — also the
/// batch-seed mixer, as in PR #9's `derive_batch_seed`.
#[must_use]
pub fn splitmix64_finalizer(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Deterministic seed for one batch: batch `b` of a run keyed on
/// (base seed, batch index) always sees the same stream, so batches
/// are immutable, independently computable, and commit in order —
/// the PR #9 resumability discipline, minus the checkpoint file
/// (this crate's runs are small; see the lessons doc).
#[must_use]
pub fn derive_batch_seed(base_seed: u64, batch_index: u64) -> u64 {
    splitmix64_finalizer(
        base_seed
            .wrapping_add(GOLDEN_GAMMA)
            .wrapping_add(batch_index.wrapping_mul(0xD1B5_4A32_D192_ED03)),
    )
}

// ---------------------------------------------------------------------
// Welford streaming accumulation.
// ---------------------------------------------------------------------

/// Streaming mean/variance (Welford): count / mean / m2. No paths
/// need be stored for the estimate; merging two accumulators uses
/// the Chan parallel update, in deterministic coordinator order.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct Welford {
    pub count: u64,
    pub mean: f64,
    pub m2: f64,
}

impl Welford {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
        }
    }

    pub fn push(&mut self, value: f64) -> Result<(), McError> {
        require_finite("welford observation", value)?;
        self.count += 1;
        #[allow(clippy::cast_precision_loss)]
        let n = self.count as f64;
        let delta = value - self.mean;
        self.mean += delta / n;
        self.m2 += delta * (value - self.mean);
        Ok(())
    }

    /// Merge an independently computed batch (Chan et al.).
    pub fn merge(&mut self, other: &Welford) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = *other;
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let (left, right) = (self.count as f64, other.count as f64);
        let total = left + right;
        let delta = other.mean - self.mean;
        self.m2 += other.m2 + delta * delta * left * right / total;
        self.mean += delta * right / total;
        self.count += other.count;
    }

    /// Sample variance (Bessel-corrected); 0 before two observations.
    #[must_use]
    pub fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            #[allow(clippy::cast_precision_loss)]
            let denom = (self.count - 1) as f64;
            (self.m2 / denom).max(0.0)
        }
    }

    /// Standard error of the mean.
    #[must_use]
    pub fn standard_error(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            #[allow(clippy::cast_precision_loss)]
            let n = self.count as f64;
            (self.variance() / n).sqrt()
        }
    }
}

// ---------------------------------------------------------------------
// Run configuration + convergence diagnostics.
// ---------------------------------------------------------------------

/// One Monte Carlo run's configuration. Paths are antithetic pairs:
/// `paths_run = 2 × pairs_per_batch × batches`, stated everywhere
/// because PR #9's artifact counts raw paths (100M) and antithetic
/// pair means (50M) side by side — the two must never be conflated.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct McConfig {
    pub seed: u64,
    /// Antithetic pairs per batch (≥ 2).
    pub pairs_per_batch: u64,
    /// Batches (≥ 2; a verdict needs ≥ 4 — see diagnostics).
    pub batches: u64,
    /// Stated relative-SE tolerance for the convergence verdict.
    pub relative_tolerance: f64,
    /// Execute batches in parallel (rayon) with ordered reduction.
    /// Results are bit-identical either way — batch seeds are fixed
    /// and accumulators merge in ascending batch order regardless of
    /// completion order (PR #9's deterministic-parallel contract).
    /// Throughput is diagnostic only, never assurance evidence.
    #[serde(default = "default_parallel")]
    pub parallel: bool,
}

fn default_parallel() -> bool {
    true
}

impl Default for McConfig {
    /// Small-path correctness default: 8,192 paths. This proves the
    /// estimator, not the economics, and claims no assurance.
    fn default() -> Self {
        Self {
            seed: 42,
            pairs_per_batch: 512,
            batches: 8,
            relative_tolerance: 0.01,
            parallel: true,
        }
    }
}

impl McConfig {
    #[must_use]
    pub fn paths(&self) -> u64 {
        self.pairs_per_batch
            .saturating_mul(self.batches)
            .saturating_mul(2)
    }

    #[must_use]
    pub fn pairs(&self) -> u64 {
        self.pairs_per_batch.saturating_mul(self.batches)
    }

    pub fn validate(&self) -> Result<(), McError> {
        if self.pairs_per_batch < 2 {
            return Err(invalid("pairs_per_batch must be at least 2"));
        }
        if self.batches < 2 {
            return Err(invalid(
                "batches must be at least 2 (batch diagnostics need batches)",
            ));
        }
        require_finite("relative_tolerance", self.relative_tolerance)?;
        if !(0.0 < self.relative_tolerance && self.relative_tolerance < 1.0) {
            return Err(invalid(format!(
                "relative_tolerance {} outside (0, 1)",
                self.relative_tolerance
            )));
        }
        let paths = self.paths();
        if paths > MAX_PATHS {
            return Err(McError::PathBudgetExceeded {
                requested: paths,
                cap: MAX_PATHS,
            });
        }
        Ok(())
    }
}

/// The convergence verdict. `Converged` is earned against the stated
/// tolerance or not claimed at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConvergenceVerdict {
    Converged,
    Inconclusive,
}

/// Convergence evidence for one estimator. The estimator is the
/// antithetic **pair-mean** mean: pairs are the independent units,
/// so the SE comes from pair means, never from raw paths treated as
/// independent (that would understate the SE exactly when antithetic
/// pairing is doing nothing, and overstate the sample size always).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConvergenceDiagnostics {
    pub seed: u64,
    /// Individual paths evaluated (2 per pair).
    pub paths_run: u64,
    /// Independent antithetic pairs behind the estimate.
    pub pairs: u64,
    pub batches: u64,
    pub mean: f64,
    /// Variance of pair means.
    pub pair_variance: f64,
    /// Variance of individual path values (for effective paths).
    pub path_variance: f64,
    pub standard_error: f64,
    /// `SE / |mean|`; `None` when the mean is (near) zero and a
    /// relative criterion is meaningless — verdict is then
    /// `Inconclusive`, never a divide-by-epsilon pass.
    pub relative_standard_error: Option<f64>,
    /// Independent-path equivalent: `path_variance / Var(mean)`.
    /// Above `paths_run` only when antithetic pairing genuinely
    /// reduced variance; capped at `paths_run` for a degenerate
    /// zero-variance estimator (exactness on a fixture is not
    /// infinite evidence).
    pub effective_paths: f64,
    /// Per-batch pair-mean means, in batch order.
    pub batch_means: Vec<f64>,
    /// SE estimated from batch means alone — an independent
    /// cross-check on `standard_error`.
    pub batch_standard_error: f64,
    pub ci95_low: f64,
    pub ci95_high: f64,
    /// The tolerance the verdict was judged against.
    pub relative_tolerance: f64,
    pub verdict: ConvergenceVerdict,
    /// Why the verdict is what it is, in words.
    pub verdict_reason: String,
}

fn build_diagnostics(
    config: &McConfig,
    pairs_acc: &Welford,
    paths_acc: &Welford,
    batch_means: Vec<f64>,
) -> ConvergenceDiagnostics {
    let mean = pairs_acc.mean;
    let se = pairs_acc.standard_error();
    let relative_standard_error = if mean.abs() > 1e-300 {
        Some(se / mean.abs())
    } else {
        None
    };
    let var_of_mean = se * se;
    #[allow(clippy::cast_precision_loss)]
    let effective_paths = if var_of_mean > 0.0 {
        paths_acc.variance() / var_of_mean
    } else {
        config.paths() as f64
    };
    let mut batch_acc = Welford::new();
    for &m in &batch_means {
        // Batch means are finite by construction (finite samples).
        let _ = batch_acc.push(m);
    }
    let batch_standard_error = batch_acc.standard_error();
    let (verdict, verdict_reason) = match relative_standard_error {
        _ if config.batches < 4 => (
            ConvergenceVerdict::Inconclusive,
            format!(
                "{} batches < 4: batch diagnostics too thin to claim convergence",
                config.batches
            ),
        ),
        None => (
            ConvergenceVerdict::Inconclusive,
            "mean is zero: relative-SE criterion undefined, convergence not claimed".to_string(),
        ),
        Some(rel) if rel <= config.relative_tolerance => (
            ConvergenceVerdict::Converged,
            format!(
                "relative SE {rel:.3e} <= stated tolerance {:.3e} over {} pairs",
                config.relative_tolerance,
                config.pairs()
            ),
        ),
        Some(rel) => (
            ConvergenceVerdict::Inconclusive,
            format!(
                "relative SE {rel:.3e} > stated tolerance {:.3e} over {} pairs; \
                 more paths or a looser stated tolerance required — not converged",
                config.relative_tolerance,
                config.pairs()
            ),
        ),
    };
    ConvergenceDiagnostics {
        seed: config.seed,
        paths_run: config.paths(),
        pairs: config.pairs(),
        batches: config.batches,
        mean,
        pair_variance: pairs_acc.variance(),
        path_variance: paths_acc.variance(),
        standard_error: se,
        relative_standard_error,
        effective_paths,
        batch_means,
        batch_standard_error,
        ci95_low: mean - 1.96 * se,
        ci95_high: mean + 1.96 * se,
        relative_tolerance: config.relative_tolerance,
        verdict,
        verdict_reason,
    }
}

// ---------------------------------------------------------------------
// Quantiles / VaR / CVaR (PR #5 semantics, fallible).
// ---------------------------------------------------------------------

/// Type-7 quantile (linear interpolation between order statistics;
/// the numpy/R default PR #5 adopted) of a sample. Sorts a copy.
pub fn quantile(sample: &[f64], alpha: f64) -> Result<f64, McError> {
    let sorted = sorted_validated(sample, alpha)?;
    Ok(quantile_sorted(&sorted, alpha))
}

fn sorted_validated(sample: &[f64], alpha: f64) -> Result<Vec<f64>, McError> {
    if sample.is_empty() {
        return Err(McError::EmptySample);
    }
    if !(alpha > 0.0 && alpha <= 1.0) {
        return Err(invalid(format!(
            "quantile level must be in (0, 1], got {alpha}"
        )));
    }
    for (index, &v) in sample.iter().enumerate() {
        if !v.is_finite() {
            return Err(McError::NonFiniteSample { index });
        }
    }
    let mut sorted = sample.to_vec();
    sorted.sort_by(f64::total_cmp);
    Ok(sorted)
}

fn quantile_sorted(sorted: &[f64], alpha: f64) -> f64 {
    if sorted.len() == 1 {
        return sorted[0];
    }
    #[allow(clippy::cast_precision_loss)]
    let h = alpha * (sorted.len() as f64 - 1.0);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let lo = h.floor() as usize;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let hi = (h.ceil() as usize).min(sorted.len() - 1);
    let weight = h - lo as f64;
    sorted[hi].mul_add(weight, sorted[lo] * (1.0 - weight))
}

/// Value at risk: the `alpha` quantile of a loss sample.
pub fn value_at_risk(losses: &[f64], alpha: f64) -> Result<f64, McError> {
    quantile(losses, alpha)
}

/// Expected shortfall (CVaR): mean loss at or above the `alpha`
/// quantile. Always `>= value_at_risk` for the same sample/level —
/// asserted in tests, per PR #5, because a tail measure below its
/// own quantile is not a risk number.
pub fn expected_shortfall(losses: &[f64], alpha: f64) -> Result<f64, McError> {
    let sorted = sorted_validated(losses, alpha)?;
    let threshold = quantile_sorted(&sorted, alpha);
    let tail: Vec<f64> = sorted.iter().copied().filter(|&v| v >= threshold).collect();
    #[allow(clippy::cast_precision_loss)]
    let count = tail.len() as f64;
    Ok(tail.iter().sum::<f64>() / count)
}

/// One reported quantile point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct QuantilePoint {
    pub level: f64,
    pub value: f64,
}

/// A distribution over paths: mean, quantiles, tail, and the full
/// convergence + calibration provenance. There is no constructor
/// path that omits the diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistributionSummary {
    pub mean: f64,
    pub quantiles: Vec<QuantilePoint>,
    pub var95: f64,
    pub cvar95: f64,
    pub diagnostics: ConvergenceDiagnostics,
    pub calibration_state: CalibrationState,
}

fn summarize(
    values: &[f64],
    diagnostics: ConvergenceDiagnostics,
    calibration_state: CalibrationState,
) -> Result<DistributionSummary, McError> {
    let sorted = sorted_validated(values, TAIL_ALPHA)?;
    let quantiles = QUANTILE_LEVELS
        .iter()
        .map(|&level| QuantilePoint {
            level,
            value: quantile_sorted(&sorted, level),
        })
        .collect();
    Ok(DistributionSummary {
        mean: diagnostics.mean,
        quantiles,
        var95: quantile_sorted(&sorted, TAIL_ALPHA),
        cvar95: expected_shortfall(values, TAIL_ALPHA)?,
        diagnostics,
        calibration_state,
    })
}

// ---------------------------------------------------------------------
// The antithetic path engine.
// ---------------------------------------------------------------------

/// Run an antithetic-pair estimator over `dim`-dimensional standard
/// normal shocks. `f(z)` is evaluated at `z` and `−z`; the pair mean
/// is the independent unit. Batches derive deterministic seeds and
/// commit in batch order, so the same (config, `f`) reproduces the
/// run bit-for-bit — in serial and in rayon-parallel execution
/// alike (immutable batch results, ordered reduction; completion
/// order never reaches the arithmetic).
///
/// # Errors
/// Invalid config (including the closed 100M-path budget), zero
/// dimension, or any non-finite value `f` returns — a run with
/// non-finite outputs is rejected, never reported.
pub fn run_antithetic<F>(
    dim: usize,
    config: &McConfig,
    calibration_state: CalibrationState,
    f: F,
) -> Result<DistributionSummary, McError>
where
    F: Fn(&[f64]) -> Result<f64, McError> + Sync,
{
    let mut summaries =
        run_antithetic_multi(dim, 1, config, calibration_state, |z| Ok(vec![f(z)?]))?;
    Ok(summaries.remove(0))
}

/// One immutable batch result, computed independently of every other
/// batch (its seed is derived, not shared) and merged by the
/// coordinator in ascending batch order.
struct BatchResult {
    pair_accs: Vec<Welford>,
    path_accs: Vec<Welford>,
    values: Vec<Vec<f64>>,
    batch_means: Vec<f64>,
}

/// Multi-output form: every output is evaluated on the *same* paths
/// (common random numbers), which is what makes schedule/sensitivity
/// comparisons paired rather than independent-noise comparisons.
pub fn run_antithetic_multi<F>(
    dim: usize,
    outputs: usize,
    config: &McConfig,
    calibration_state: CalibrationState,
    f: F,
) -> Result<Vec<DistributionSummary>, McError>
where
    F: Fn(&[f64]) -> Result<Vec<f64>, McError> + Sync,
{
    config.validate()?;
    if dim == 0 {
        return Err(invalid("shock dimension must be at least 1"));
    }
    if outputs == 0 {
        return Err(invalid("at least one output is required"));
    }

    let compute_batch = |batch: u64| -> Result<BatchResult, McError> {
        let mut rng = SplitMix64::new(derive_batch_seed(config.seed, batch));
        let mut pair_accs = vec![Welford::new(); outputs];
        let mut path_accs = vec![Welford::new(); outputs];
        let mut values: Vec<Vec<f64>> = vec![Vec::new(); outputs];
        for _ in 0..config.pairs_per_batch {
            let z: Vec<f64> = (0..dim).map(|_| rng.normal()).collect::<Result<_, _>>()?;
            let neg: Vec<f64> = z.iter().map(|v| -v).collect();
            let plus = f(&z)?;
            let minus = f(&neg)?;
            if plus.len() != outputs || minus.len() != outputs {
                return Err(invalid(format!(
                    "estimator returned {} / {} values, expected {outputs}",
                    plus.len(),
                    minus.len()
                )));
            }
            for i in 0..outputs {
                require_finite("path value", plus[i])?;
                require_finite("path value", minus[i])?;
                path_accs[i].push(plus[i])?;
                path_accs[i].push(minus[i])?;
                values[i].push(plus[i]);
                values[i].push(minus[i]);
                pair_accs[i].push(0.5 * (plus[i] + minus[i]))?;
            }
        }
        let batch_means = pair_accs.iter().map(|a| a.mean).collect();
        Ok(BatchResult {
            pair_accs,
            path_accs,
            values,
            batch_means,
        })
    };

    // Immutable batch results first (parallel or serial), then one
    // ordered reduction. The reduction is the only place batch
    // results meet, and its order is fixed — so thread count and
    // completion order cannot change a single bit of the output.
    let batch_results: Vec<Result<BatchResult, McError>> = if config.parallel {
        use rayon::prelude::*;
        (0..config.batches)
            .into_par_iter()
            .map(compute_batch)
            .collect()
    } else {
        (0..config.batches).map(compute_batch).collect()
    };

    let mut pair_accs = vec![Welford::new(); outputs];
    let mut path_accs = vec![Welford::new(); outputs];
    let mut values: Vec<Vec<f64>> = vec![Vec::new(); outputs];
    let mut batch_means: Vec<Vec<f64>> = vec![Vec::new(); outputs];
    for result in batch_results {
        let result = result?;
        for i in 0..outputs {
            pair_accs[i].merge(&result.pair_accs[i]);
            path_accs[i].merge(&result.path_accs[i]);
            values[i].extend_from_slice(&result.values[i]);
            batch_means[i].push(result.batch_means[i]);
        }
    }

    let mut summaries = Vec::with_capacity(outputs);
    for i in 0..outputs {
        let diagnostics =
            build_diagnostics(config, &pair_accs[i], &path_accs[i], batch_means[i].clone());
        summaries.push(summarize(&values[i], diagnostics, calibration_state)?);
    }
    Ok(summaries)
}

// ---------------------------------------------------------------------
// Cholesky correlated shocks: fail-closed, never repaired.
// ---------------------------------------------------------------------

/// Lower-triangular Cholesky factor `L` with `L·Lᵀ = A`.
///
/// Fail-closed where PR #9 repaired: a non-PSD matrix (including a
/// correlation of exactly ±1, whose factor is singular) is a typed
/// refusal, because shifting the diagonal until factorisation
/// succeeds silently changes the correlation the caller asserted —
/// and correlation is a calibration claim. Asymmetry beyond a
/// relative tolerance is likewise refused, not averaged away.
///
/// # Errors
/// Empty/non-square/non-finite input, asymmetry, or a non-positive
/// pivot (non-PSD).
// Index loops are the algorithm here (triangular factorisation
// indexes rows/columns asymmetrically); iterator form obscures it.
#[allow(clippy::needless_range_loop)]
pub fn cholesky(matrix: &[Vec<f64>]) -> Result<Vec<Vec<f64>>, McError> {
    let n = matrix.len();
    if n == 0 {
        return Err(invalid("cholesky needs a non-empty matrix"));
    }
    for (i, row) in matrix.iter().enumerate() {
        if row.len() != n {
            return Err(invalid(format!(
                "cholesky matrix must be square: row {i} has {} entries, expected {n}",
                row.len()
            )));
        }
        for (j, &v) in row.iter().enumerate() {
            require_finite(&format!("matrix[{i}][{j}]"), v)?;
        }
    }
    for i in 0..n {
        for j in (i + 1)..n {
            let scale = matrix[i][j].abs().max(matrix[j][i].abs()).max(1.0);
            if (matrix[i][j] - matrix[j][i]).abs() > 1e-9 * scale {
                return Err(invalid(format!(
                    "matrix is asymmetric at ({i},{j}): {} vs {} — refused, not averaged",
                    matrix[i][j], matrix[j][i]
                )));
            }
        }
    }
    let mut l = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in 0..=i {
            let mut sum = matrix[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if sum <= 1e-12 {
                    return Err(McError::NonPsdMatrix(format!(
                        "pivot {i} is {sum:.3e} (<= 0): matrix is not positive definite; \
                         refused rather than repaired by diagonal shifting"
                    )));
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
            }
        }
    }
    Ok(l)
}

/// Correlate independent standard normals: `L·z`.
pub fn correlate(l: &[Vec<f64>], z: &[f64]) -> Result<Vec<f64>, McError> {
    if l.len() != z.len() {
        return Err(invalid(format!(
            "correlate dimension mismatch: factor is {}x{}, z has {} entries",
            l.len(),
            l.len(),
            z.len()
        )));
    }
    let mut out = vec![0.0; z.len()];
    for (i, row) in l.iter().enumerate() {
        let mut sum = 0.0;
        for (j, &lij) in row.iter().enumerate().take(i + 1) {
            sum = lij.mul_add(z[j], sum);
        }
        out[i] = require_finite("correlated shock", sum)?;
    }
    Ok(out)
}

/// 2×2 correlation factor for a stated correlation `rho`.
/// `|rho| >= 1` is refused by [`cholesky`] as singular/non-PSD.
pub fn correlation_factor_2(rho: f64) -> Result<Vec<Vec<f64>>, McError> {
    require_finite("correlation", rho)?;
    cholesky(&[vec![1.0, rho], vec![rho, 1.0]])
}

// ---------------------------------------------------------------------
// BSM: analytic price, distribution under uncertainty, payoff MC, Greeks.
// ---------------------------------------------------------------------

/// Standard normal CDF, machine-precision: Maclaurin-series erf in
/// the central range, Laplace continued fraction (A&S 7.1.14,
/// modified Lentz) for erfc in the tail — the same construction
/// `mitred-economics::bsm::normal_cdf` uses, reimplemented here so
/// this standalone slice carries no sibling dependency. (An
/// Abramowitz–Stegun 7.1.26 shortcut was tried first and rejected:
/// its 1.5e-7 CDF error amplified to ~8e-6 on the canonical price,
/// above the hand-value pin — measured, then fixed at source.)
#[must_use]
pub fn normal_cdf(x: f64) -> f64 {
    if x < -8.0 {
        return 0.0;
    }
    if x > 8.0 {
        return 1.0;
    }
    let t = x / std::f64::consts::SQRT_2;
    if x < 0.0 {
        0.5 * erfc(-t)
    } else if t < 2.0 {
        0.5 * (1.0 + erf_series(t))
    } else {
        1.0 - 0.5 * erfc(t)
    }
}

/// erf(t) for t in [0, 2) by its Maclaurin series.
fn erf_series(t: f64) -> f64 {
    let mut term = t;
    let mut sum = 0.0_f64;
    for n in 0..40_u32 {
        sum += term;
        let k = f64::from(n);
        term *= -(t * t) * (2.0 * k + 1.0) / ((k + 1.0) * (2.0 * k + 3.0));
        if term.abs() < 1e-19 {
            break;
        }
    }
    2.0 / std::f64::consts::PI.sqrt() * sum
}

/// erfc(t) for t >= 0: complement of the series centrally, Laplace
/// continued fraction in the tail.
fn erfc(t: f64) -> f64 {
    if t < 2.0 {
        return 1.0 - erf_series(t);
    }
    const TINY: f64 = 1e-300;
    let mut a = 1.0_f64;
    let mut f = TINY;
    let mut c = f;
    let mut d = 0.0_f64;
    for k in 1..=400_usize {
        if k > 1 {
            #[allow(clippy::cast_precision_loss)]
            {
                a = (k - 1) as f64 / 2.0;
            }
        }
        d = t + a * d;
        d = if d.abs() < TINY { TINY } else { 1.0 / d };
        c = t + a / c;
        c = if c.abs() < TINY { TINY } else { c };
        let delta = c * d;
        f *= delta;
        if (delta - 1.0).abs() < 1e-16 {
            break;
        }
    }
    (-t * t).exp() / std::f64::consts::PI.sqrt() * f
}

fn normal_pdf(x: f64) -> f64 {
    (-0.5 * x * x).exp() / (2.0 * std::f64::consts::PI).sqrt()
}

/// BSM delay-option inputs: spot = residual loss exposure, strike =
/// mitigation cost (the `mitred-economics` analogy, contracted
/// assumptions and all — a decision lens, never a hedge instrument).
/// `vol_log_sd` / `hazard_log_sd` are the *parameter uncertainty*
/// the distribution is taken over: per path, volatility and the
/// hazard-scaled exposure are lognormal multipliers with those
/// log-sds, mean-preserving, correlated at `correlation`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BsmInputs {
    pub spot: f64,
    pub strike: f64,
    pub time_years: f64,
    pub risk_free: f64,
    pub volatility: f64,
    pub vol_log_sd: f64,
    pub hazard_log_sd: f64,
    pub correlation: f64,
    pub calibration_state: CalibrationState,
}

impl BsmInputs {
    pub fn validate(&self) -> Result<(), McError> {
        for (name, v) in [
            ("spot", self.spot),
            ("strike", self.strike),
            ("time_years", self.time_years),
            ("risk_free", self.risk_free),
            ("volatility", self.volatility),
            ("vol_log_sd", self.vol_log_sd),
            ("hazard_log_sd", self.hazard_log_sd),
            ("correlation", self.correlation),
        ] {
            require_finite(name, v)?;
        }
        if self.spot <= 0.0 || self.strike <= 0.0 || self.time_years <= 0.0 {
            return Err(invalid("spot, strike and time_years must be positive"));
        }
        if self.volatility < 0.0 || self.vol_log_sd < 0.0 || self.hazard_log_sd < 0.0 {
            return Err(invalid(
                "volatility and uncertainty log-sds must be non-negative",
            ));
        }
        if (self.risk_free * self.time_years).abs() >= 700.0 {
            return Err(invalid(
                "risk_free * time_years overflow guard (|r*t| >= 700)",
            ));
        }
        Ok(())
    }
}

/// Analytic BSM call price, delta, vega. Zero volatility collapses
/// to the discounted forward intrinsic (no NaN, no d1/d2).
pub fn analytic_bsm(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: f64,
) -> Result<(f64, f64, f64), McError> {
    for (name, v) in [
        ("spot", spot),
        ("strike", strike),
        ("time_years", time_years),
        ("risk_free", risk_free),
        ("volatility", volatility),
    ] {
        require_finite(name, v)?;
    }
    if spot <= 0.0 || strike <= 0.0 || time_years <= 0.0 || volatility < 0.0 {
        return Err(invalid(
            "spot/strike/time must be positive, volatility non-negative",
        ));
    }
    let discount = (-risk_free * time_years).exp();
    if volatility == 0.0 {
        let intrinsic = (spot - strike * discount).max(0.0);
        let delta = if intrinsic > 0.0 { 1.0 } else { 0.0 };
        return Ok((intrinsic, delta, 0.0));
    }
    let sqrt_t = time_years.sqrt();
    let d1 = ((spot / strike).ln() + (risk_free + 0.5 * volatility * volatility) * time_years)
        / (volatility * sqrt_t);
    let d2 = d1 - volatility * sqrt_t;
    let price = spot * normal_cdf(d1) - strike * discount * normal_cdf(d2);
    let delta = normal_cdf(d1);
    let vega = spot * sqrt_t * normal_pdf(d1);
    for (name, v) in [("price", price), ("delta", delta), ("vega", vega)] {
        require_finite(name, v)?;
    }
    Ok((price, delta, vega))
}

/// The delay-option value as a **distribution over paths** of
/// correlated vol/hazard parameter uncertainty: each path reprices
/// the option analytically at its drawn (σ, hazard-scaled spot).
/// With zero uncertainty log-sds the distribution collapses onto
/// the analytic price exactly — the fixture that proves the wiring.
/// Note the mean under uncertainty is *not* the analytic price at
/// mean parameters (Jensen: the price is convex in σ); reporting
/// both, and the gap, is the point of running paths at all.
pub fn value_delay_option_distribution(
    inputs: &BsmInputs,
    config: &McConfig,
) -> Result<DistributionSummary, McError> {
    inputs.validate()?;
    let factor = correlation_factor_2(inputs.correlation)?;
    let inputs = *inputs;
    run_antithetic(2, config, inputs.calibration_state, |z| {
        let w = correlate(&factor, z)?;
        let sigma = inputs.volatility
            * (inputs.vol_log_sd * w[0] - 0.5 * inputs.vol_log_sd * inputs.vol_log_sd).exp();
        let spot = inputs.spot
            * (inputs.hazard_log_sd * w[1] - 0.5 * inputs.hazard_log_sd * inputs.hazard_log_sd)
                .exp();
        Ok(analytic_bsm(
            spot,
            inputs.strike,
            inputs.time_years,
            inputs.risk_free,
            sigma,
        )?
        .0)
    })
}

/// Discounted call payoff at a drawn terminal shock — the payoff
/// estimator whose mean must reproduce the analytic price.
fn bsm_payoff(inputs: &BsmInputs, spot: f64, volatility: f64, z: f64) -> f64 {
    let drift = (inputs.risk_free - 0.5 * volatility * volatility) * inputs.time_years;
    let diffusion = volatility * inputs.time_years.sqrt();
    let terminal = spot * (drift + diffusion * z).exp();
    (-inputs.risk_free * inputs.time_years).exp() * (terminal - inputs.strike).max(0.0)
}

/// Monte Carlo BSM price from discounted payoffs (antithetic pairs).
/// Its agreement with [`analytic_bsm`] *within its own SE* is the
/// engine-correctness fixture; disagreement beyond that falsifies
/// the engine, not the formula.
pub fn estimate_bsm_price_mc(
    inputs: &BsmInputs,
    config: &McConfig,
) -> Result<DistributionSummary, McError> {
    inputs.validate()?;
    if inputs.volatility <= 0.0 {
        return Err(invalid(
            "payoff Monte Carlo needs positive volatility (zero-vol is the analytic limit)",
        ));
    }
    let inputs = *inputs;
    run_antithetic(1, config, inputs.calibration_state, |z| {
        require_finite(
            "discounted payoff",
            bsm_payoff(&inputs, inputs.spot, inputs.volatility, z[0]),
        )
    })
}

/// One bump-and-revalue Greek with its standard error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sensitivity {
    pub name: String,
    /// Central-difference estimate on common random numbers.
    pub estimate: f64,
    pub standard_error: f64,
    /// The analytic Greek at the same inputs, for the falsification
    /// comparison (agreement within tolerance, or the bump/engine
    /// is wrong — recorded by the caller, visible here).
    pub analytic: f64,
    pub bump: f64,
    pub diagnostics: ConvergenceDiagnostics,
    pub calibration_state: CalibrationState,
}

/// Pathwise delta and vega by central bump-and-revalue on common
/// random numbers: the same shock prices both bumped legs, so the
/// difference's variance is the Greek's variance, not the payoff's.
/// Antithetic pairing applies on top. Bump bias is O(bump²) plus
/// the payoff kink; the SE does not include bias — stated, because
/// an SE that silently excludes bias is how Greeks overclaim.
pub fn pathwise_greeks(
    inputs: &BsmInputs,
    config: &McConfig,
    spot_bump_fraction: f64,
    vol_bump: f64,
) -> Result<Vec<Sensitivity>, McError> {
    inputs.validate()?;
    require_finite("spot_bump_fraction", spot_bump_fraction)?;
    require_finite("vol_bump", vol_bump)?;
    if spot_bump_fraction <= 0.0 || spot_bump_fraction >= 1.0 {
        return Err(invalid("spot_bump_fraction must be in (0, 1)"));
    }
    if vol_bump <= 0.0 || vol_bump >= inputs.volatility {
        return Err(invalid(
            "vol_bump must be positive and below volatility (central difference)",
        ));
    }
    let (_, analytic_delta, analytic_vega) = analytic_bsm(
        inputs.spot,
        inputs.strike,
        inputs.time_years,
        inputs.risk_free,
        inputs.volatility,
    )?;
    let spot_bump = spot_bump_fraction * inputs.spot;
    let inputs = *inputs;
    let summaries = run_antithetic_multi(1, 2, config, inputs.calibration_state, |z| {
        let delta = (bsm_payoff(&inputs, inputs.spot + spot_bump, inputs.volatility, z[0])
            - bsm_payoff(&inputs, inputs.spot - spot_bump, inputs.volatility, z[0]))
            / (2.0 * spot_bump);
        let vega = (bsm_payoff(&inputs, inputs.spot, inputs.volatility + vol_bump, z[0])
            - bsm_payoff(&inputs, inputs.spot, inputs.volatility - vol_bump, z[0]))
            / (2.0 * vol_bump);
        Ok(vec![
            require_finite("delta path value", delta)?,
            require_finite("vega path value", vega)?,
        ])
    })?;
    let meta = [
        ("delta", analytic_delta, spot_bump),
        ("vega", analytic_vega, vol_bump),
    ];
    Ok(summaries
        .into_iter()
        .zip(meta)
        .map(|(summary, (name, analytic, bump))| Sensitivity {
            name: name.to_string(),
            estimate: summary.mean,
            standard_error: summary.diagnostics.standard_error,
            analytic,
            bump,
            diagnostics: summary.diagnostics,
            calibration_state: summary.calibration_state,
        })
        .collect())
}

// ---------------------------------------------------------------------
// Almgren–Chriss schedules evaluated under path uncertainty.
// ---------------------------------------------------------------------

/// AC inputs with explicit units (the board-timeline convention):
/// exposure `X` currency; `eta` per-currency disruption coefficient
/// (front-loading everything into one step costs `eta·X²`, the
/// cutover identity); `hazard_per_day` dimensionless expected-loss
/// accrual rate on open exposure; `lambda` dimensionless risk
/// aversion pricing variance as `lambda·Var/X`. Uncertainty:
/// hazard and eta are lognormal multipliers (mean-preserving,
/// correlated) drawn per path.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AcInputs {
    pub exposure: f64,
    pub steps: u32,
    pub eta: f64,
    pub lambda: f64,
    pub hazard_per_day: f64,
    pub hazard_log_sd: f64,
    pub eta_log_sd: f64,
    pub correlation: f64,
    pub calibration_state: CalibrationState,
}

impl AcInputs {
    pub fn validate(&self) -> Result<(), McError> {
        for (name, v) in [
            ("exposure", self.exposure),
            ("eta", self.eta),
            ("lambda", self.lambda),
            ("hazard_per_day", self.hazard_per_day),
            ("hazard_log_sd", self.hazard_log_sd),
            ("eta_log_sd", self.eta_log_sd),
            ("correlation", self.correlation),
        ] {
            require_finite(name, v)?;
        }
        if self.exposure <= 0.0 || self.eta <= 0.0 {
            return Err(invalid("exposure and eta must be positive"));
        }
        if self.steps == 0 {
            return Err(invalid(
                "steps must be at least 1 (a zero-day horizon is an impossible deadline)",
            ));
        }
        if self.lambda < 0.0 || self.hazard_per_day < 0.0 {
            return Err(invalid("lambda and hazard_per_day must be non-negative"));
        }
        if self.hazard_log_sd < 0.0 || self.eta_log_sd < 0.0 {
            return Err(invalid("uncertainty log-sds must be non-negative"));
        }
        Ok(())
    }

    /// AC decay rate `kappa = sqrt(lambda·h²/(eta·X))` per step.
    /// Dimensionally consistent form (board-timeline); note
    /// `mitred-economics::ac` uses `sqrt(lambda·sigma²/eta)` with
    /// sigma carrying implicit units — a documented divergence, not
    /// a silent one (see lessons doc).
    #[must_use]
    pub fn kappa(&self) -> f64 {
        (self.lambda * self.hazard_per_day * self.hazard_per_day / (self.eta * self.exposure))
            .sqrt()
    }
}

/// A candidate schedule: remaining exposure after each step.
/// Always clears (`remaining[last] == 0`), non-increasing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Schedule {
    pub name: String,
    pub remaining: Vec<f64>,
}

impl Schedule {
    fn trades(&self, exposure: f64) -> Vec<f64> {
        let mut prev = exposure;
        self.remaining
            .iter()
            .map(|&x| {
                let n = prev - x;
                prev = x;
                n
            })
            .collect()
    }

    /// Cost on one path: disruption `eta_path·Σ n_k²` + accrual
    /// `hazard_path·Σ x_k` (accrual on exposure remaining after
    /// each step; immediate mitigation accrues nothing).
    fn cost(&self, exposure: f64, eta_path: f64, hazard_path: f64) -> f64 {
        let disruption: f64 = self.trades(exposure).iter().map(|n| eta_path * n * n).sum();
        let accrual: f64 = self.remaining.iter().map(|x| hazard_path * x).sum();
        disruption + accrual
    }
}

/// The preregistered candidate set. Baselines are fixed *before*
/// paths run (PR #9 discipline): immediate, linear, AC-optimal,
/// deadline. Adding a candidate after seeing path results would be
/// tuning on the test set.
#[must_use]
pub fn candidate_schedules(inputs: &AcInputs) -> Vec<Schedule> {
    let n = inputs.steps as usize;
    let x = inputs.exposure;
    let immediate: Vec<f64> = vec![0.0; n];
    let linear: Vec<f64> = (1..=n)
        .map(|k| {
            #[allow(clippy::cast_precision_loss)]
            let frac = (n - k) as f64 / n as f64;
            x * frac
        })
        .collect();
    let deadline: Vec<f64> = (1..=n).map(|k| if k == n { 0.0 } else { x }).collect();
    let kappa = inputs.kappa();
    let ac_optimal: Vec<f64> = (1..=n).map(|k| remaining_ac(x, k, n, kappa)).collect();
    vec![
        Schedule {
            name: "immediate".to_string(),
            remaining: immediate,
        },
        Schedule {
            name: "linear".to_string(),
            remaining: linear,
        },
        Schedule {
            name: "ac_optimal".to_string(),
            remaining: ac_optimal,
        },
        Schedule {
            name: "deadline".to_string(),
            remaining: deadline,
        },
    ]
}

/// AC closed-form remaining exposure, exponent-stable arrangement:
/// `x_k/X = e^(−κk)·(1 − e^(−2κ(N−k)))/(1 − e^(−2κN))`; κ → 0 is
/// the linear schedule (the documented λ = 0 limit).
fn remaining_ac(exposure: f64, k: usize, n: usize, kappa: f64) -> f64 {
    if k >= n {
        return 0.0;
    }
    if !kappa.is_finite() || kappa <= 0.0 {
        #[allow(clippy::cast_precision_loss)]
        let frac = (n - k) as f64 / n as f64;
        return exposure * frac;
    }
    #[allow(clippy::cast_precision_loss)]
    let (kf, nf) = (k as f64, n as f64);
    let ratio = (-kappa * kf).exp() * (1.0 - (-2.0 * kappa * (nf - kf)).exp())
        / (1.0 - (-2.0 * kappa * nf).exp());
    exposure * ratio.clamp(0.0, 1.0)
}

/// One schedule's path-uncertainty evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduleEvaluation {
    pub name: String,
    pub remaining: Vec<f64>,
    pub expected_cost: f64,
    pub var95_cost: f64,
    pub cvar95_cost: f64,
    pub diagnostics: ConvergenceDiagnostics,
    pub calibration_state: CalibrationState,
}

/// Comparison verdict across candidates. `Inconclusive` when the
/// best two expected-cost CIs overlap: on these paths, at this
/// tolerance, the schedules cannot be distinguished — the honest
/// state PR #9's harness exists to produce.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "verdict")]
pub enum ScheduleVerdict {
    Supported { schedule: String },
    Inconclusive { reason: String },
}

/// Full AC-under-uncertainty report: every candidate, the verdict,
/// and the run provenance. No candidate is dropped from the report
/// for losing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcEvaluationReport {
    pub schedules: Vec<ScheduleEvaluation>,
    pub verdict: ScheduleVerdict,
    pub kappa: f64,
    pub paths_run: u64,
    pub seed: u64,
    pub calibration_state: CalibrationState,
    /// Names of the preregistered baselines, recorded with the run.
    pub preregistered_baselines: Vec<String>,
}

/// Evaluate the preregistered schedules on common paths of
/// correlated hazard/eta uncertainty.
///
/// The AC-optimal schedule optimises the *deterministic* AC
/// objective (disruption + variance penalty); it is then *evaluated*
/// — not re-optimised — under path uncertainty. Optimising directly
/// on sampled paths would overfit the seed (the optimizer's curse:
/// PR #5's optimizer is deterministic for a reason), so candidates
/// stay preregistered and the paths only judge them.
pub fn evaluate_ac_schedules(
    inputs: &AcInputs,
    config: &McConfig,
) -> Result<AcEvaluationReport, McError> {
    inputs.validate()?;
    let factor = correlation_factor_2(inputs.correlation)?;
    let schedules = candidate_schedules(inputs);
    let inputs = *inputs;
    let summaries =
        run_antithetic_multi(2, schedules.len(), config, inputs.calibration_state, |z| {
            let w = correlate(&factor, z)?;
            let hazard = inputs.hazard_per_day
                * (inputs.hazard_log_sd * w[0] - 0.5 * inputs.hazard_log_sd * inputs.hazard_log_sd)
                    .exp();
            let eta = inputs.eta
                * (inputs.eta_log_sd * w[1] - 0.5 * inputs.eta_log_sd * inputs.eta_log_sd).exp();
            schedules
                .iter()
                .map(|s| require_finite("schedule path cost", s.cost(inputs.exposure, eta, hazard)))
                .collect()
        })?;
    let evaluations: Vec<ScheduleEvaluation> = schedules
        .iter()
        .zip(summaries)
        .map(|(schedule, summary)| ScheduleEvaluation {
            name: schedule.name.clone(),
            remaining: schedule.remaining.clone(),
            expected_cost: summary.mean,
            var95_cost: summary.var95,
            cvar95_cost: summary.cvar95,
            diagnostics: summary.diagnostics,
            calibration_state: summary.calibration_state,
        })
        .collect();

    let mut ranked: Vec<&ScheduleEvaluation> = evaluations.iter().collect();
    ranked.sort_by(|a, b| a.expected_cost.total_cmp(&b.expected_cost));
    let verdict = if ranked.len() >= 2 {
        let (best, runner) = (ranked[0], ranked[1]);
        let overlap = best.diagnostics.ci95_high >= runner.diagnostics.ci95_low;
        if overlap {
            ScheduleVerdict::Inconclusive {
                reason: format!(
                    "expected-cost CIs overlap: {} [{:.4}, {:.4}] vs {} [{:.4}, {:.4}] \
                     over {} paths (seed {}) — schedules indistinguishable on this evidence",
                    best.name,
                    best.diagnostics.ci95_low,
                    best.diagnostics.ci95_high,
                    runner.name,
                    runner.diagnostics.ci95_low,
                    runner.diagnostics.ci95_high,
                    config.paths(),
                    config.seed
                ),
            }
        } else {
            ScheduleVerdict::Supported {
                schedule: best.name.clone(),
            }
        }
    } else {
        ScheduleVerdict::Inconclusive {
            reason: "fewer than two candidates".to_string(),
        }
    };

    Ok(AcEvaluationReport {
        preregistered_baselines: evaluations.iter().map(|e| e.name.clone()).collect(),
        schedules: evaluations,
        verdict,
        kappa: inputs.kappa(),
        paths_run: config.paths(),
        seed: config.seed,
        calibration_state: inputs.calibration_state,
    })
}

// ---------------------------------------------------------------------
// Shock falsification: signed directions, or the falsification is recorded.
// ---------------------------------------------------------------------

/// Whether a shock moved its output in the signed direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ShockStatus {
    /// Moved in the expected signed direction.
    Pass,
    /// Did not. Recorded, not hidden and not an error: a falsified
    /// sign expectation is evidence about the model/wiring.
    Falsified,
}

/// One signed shock check, base vs shocked on common random numbers
/// (same seed/config, so the difference is the shock, not resampling
/// noise — PR #9's antithetic/CRN discipline applied to falsification).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShockCheck {
    pub name: String,
    /// +1: output must rise; −1: output must fall.
    pub expected_sign: i8,
    pub base_value: f64,
    pub shocked_value: f64,
    pub delta: f64,
    pub status: ShockStatus,
}

/// Shock falsification report with run provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShockFalsificationReport {
    pub checks: Vec<ShockCheck>,
    pub all_passed: bool,
    pub paths_run: u64,
    pub seed: u64,
    pub calibration_state: CalibrationState,
    /// Diagnostics of the base BSM distribution the shocks judged.
    pub base_diagnostics: ConvergenceDiagnostics,
}

fn shock_check(name: &str, expected_sign: i8, base_value: f64, shocked_value: f64) -> ShockCheck {
    let delta = shocked_value - base_value;
    let scale = base_value.abs().max(1.0);
    let moved = delta.abs() > 1e-12 * scale;
    let status = if moved && delta.signum() == f64::from(expected_sign) {
        ShockStatus::Pass
    } else {
        ShockStatus::Falsified
    };
    ShockCheck {
        name: name.to_string(),
        expected_sign,
        base_value,
        shocked_value,
        delta,
        status,
    }
}

/// Run the signed shock suite for the coupled BSM+AC slice:
///
/// - volatility ↑ ⇒ delay-option value ↑ (vega > 0, per path),
/// - hazard-scaled exposure (spot) ↑ ⇒ value ↑ (delta > 0),
/// - mitigation cost (strike) ↑ ⇒ value ↓,
/// - time to horizon ↑ ⇒ value ↑ (at non-negative rates; a negative
///   rate regime falsifying this is recorded, which is the point),
/// - AC risk aversion λ ↑ ⇒ mid-horizon remaining exposure ↓,
/// - AC disruption η ↑ ⇒ mid-horizon remaining exposure ↑.
///
/// `shock_fraction` scales each shock multiplicatively; 0 is
/// allowed and falsifies every check (no movement is not a pass).
pub fn run_shock_falsification(
    bsm: &BsmInputs,
    ac: &AcInputs,
    config: &McConfig,
    shock_fraction: f64,
) -> Result<ShockFalsificationReport, McError> {
    require_finite("shock_fraction", shock_fraction)?;
    if shock_fraction < 0.0 {
        return Err(invalid("shock_fraction must be non-negative"));
    }
    let factor = 1.0 + shock_fraction;
    let base = value_delay_option_distribution(bsm, config)?;

    let mut shocked = *bsm;
    shocked.volatility *= factor;
    let vol_up = value_delay_option_distribution(&shocked, config)?.mean;

    shocked = *bsm;
    shocked.spot *= factor;
    let spot_up = value_delay_option_distribution(&shocked, config)?.mean;

    shocked = *bsm;
    shocked.strike *= factor;
    let strike_up = value_delay_option_distribution(&shocked, config)?.mean;

    shocked = *bsm;
    shocked.time_years *= factor;
    let time_up = value_delay_option_distribution(&shocked, config)?.mean;

    // AC schedule-shape shocks are deterministic (kappa), judged on
    // mid-horizon remaining exposure of the AC-optimal schedule.
    let mid_remaining = |inputs: &AcInputs| -> f64 {
        let schedules = candidate_schedules(inputs);
        let ac_schedule = &schedules[2];
        ac_schedule.remaining[ac_schedule.remaining.len() / 2]
    };
    ac.validate()?;
    let base_mid = mid_remaining(ac);
    let mut ac_shocked = *ac;
    ac_shocked.lambda *= factor;
    let lambda_up_mid = mid_remaining(&ac_shocked);
    ac_shocked = *ac;
    ac_shocked.eta *= factor;
    let eta_up_mid = mid_remaining(&ac_shocked);

    let checks = vec![
        shock_check("volatility_up_value_up", 1, base.mean, vol_up),
        shock_check("hazard_exposure_up_value_up", 1, base.mean, spot_up),
        shock_check("mitigation_cost_up_value_down", -1, base.mean, strike_up),
        shock_check("time_up_value_up", 1, base.mean, time_up),
        shock_check("ac_lambda_up_remaining_down", -1, base_mid, lambda_up_mid),
        shock_check("ac_eta_up_remaining_up", 1, base_mid, eta_up_mid),
    ];
    let all_passed = checks.iter().all(|c| c.status == ShockStatus::Pass);
    Ok(ShockFalsificationReport {
        checks,
        all_passed,
        paths_run: config.paths(),
        seed: config.seed,
        calibration_state: CalibrationState::worst_of(&[
            bsm.calibration_state,
            ac.calibration_state,
        ]),
        base_diagnostics: base.diagnostics,
    })
}

// ---------------------------------------------------------------------
// Proper scoring (fallible — PR #5's Result discipline over PR #9's NaN).
// ---------------------------------------------------------------------

fn validate_probabilities(probabilities: &[f64], outcomes: &[bool]) -> Result<(), McError> {
    if probabilities.len() != outcomes.len() {
        return Err(invalid(format!(
            "probabilities/outcomes length mismatch: {} vs {}",
            probabilities.len(),
            outcomes.len()
        )));
    }
    if probabilities.is_empty() {
        return Err(McError::EmptySample);
    }
    for (index, &p) in probabilities.iter().enumerate() {
        if !p.is_finite() || !(0.0..=1.0).contains(&p) {
            return Err(invalid(format!(
                "probability at index {index} outside [0, 1]: {p}"
            )));
        }
    }
    Ok(())
}

/// Brier score of probability forecasts against settled outcomes.
/// Scores *probabilities* (e.g. P(loss exceeds threshold) from the
/// path distribution) — a price is an expectation and is not
/// Brier-scored; that category distinction is a PR #9 lesson.
pub fn brier_score(probabilities: &[f64], outcomes: &[bool]) -> Result<f64, McError> {
    validate_probabilities(probabilities, outcomes)?;
    #[allow(clippy::cast_precision_loss)]
    let n = probabilities.len() as f64;
    let sum: f64 = probabilities
        .iter()
        .zip(outcomes)
        .map(|(p, &o)| {
            let y = if o { 1.0 } else { 0.0 };
            (p - y) * (p - y)
        })
        .sum();
    Ok(sum / n)
}

/// Log loss with ε = 1e-15 clipping, documented (a confident wrong
/// probability is heavily but finitely penalised).
pub fn log_loss(probabilities: &[f64], outcomes: &[bool]) -> Result<f64, McError> {
    validate_probabilities(probabilities, outcomes)?;
    #[allow(clippy::cast_precision_loss)]
    let n = probabilities.len() as f64;
    let sum: f64 = probabilities
        .iter()
        .zip(outcomes)
        .map(|(p, &o)| {
            let q = p.clamp(1e-15, 1.0 - 1e-15);
            if o { -q.ln() } else { -(1.0 - q).ln() }
        })
        .sum();
    Ok(sum / n)
}

/// RMSE of point forecasts (loss magnitudes, costs) against settled
/// values. Fallible: mismatched/empty/non-finite input is refused,
/// never `NaN` (which would pass a `rmse < threshold` gate open).
pub fn rmse(actual: &[f64], predicted: &[f64]) -> Result<f64, McError> {
    if actual.len() != predicted.len() {
        return Err(invalid(format!(
            "actual/predicted length mismatch: {} vs {}",
            actual.len(),
            predicted.len()
        )));
    }
    if actual.is_empty() {
        return Err(McError::EmptySample);
    }
    let mut sum = 0.0;
    for (index, (&a, &p)) in actual.iter().zip(predicted).enumerate() {
        if !a.is_finite() || !p.is_finite() {
            return Err(McError::NonFiniteSample { index });
        }
        sum += (a - p) * (a - p);
    }
    #[allow(clippy::cast_precision_loss)]
    let n = actual.len() as f64;
    Ok((sum / n).sqrt())
}

// ---------------------------------------------------------------------
// Named tests. Scope: this crate only.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn bsm_fixture() -> BsmInputs {
        BsmInputs {
            spot: 100.0,
            strike: 100.0,
            time_years: 1.0,
            risk_free: 0.05,
            volatility: 0.2,
            vol_log_sd: 0.3,
            hazard_log_sd: 0.4,
            correlation: 0.35,
            calibration_state: CalibrationState::Uncalibrated,
        }
    }

    fn ac_fixture() -> AcInputs {
        AcInputs {
            exposure: 1_000_000.0,
            steps: 20,
            eta: 4e-7,
            lambda: 2.0,
            hazard_per_day: 0.01,
            hazard_log_sd: 0.5,
            eta_log_sd: 0.3,
            correlation: 0.25,
            calibration_state: CalibrationState::Uncalibrated,
        }
    }

    #[test]
    fn cholesky_known_matrix_and_non_psd_refusal() {
        // [[4,2],[2,3]] = L L^T with L = [[2,0],[1,sqrt(2)]].
        let l = cholesky(&[vec![4.0, 2.0], vec![2.0, 3.0]]).expect("PSD matrix");
        assert!((l[0][0] - 2.0).abs() < 1e-12);
        assert!((l[1][0] - 1.0).abs() < 1e-12);
        assert!((l[1][1] - 2.0_f64.sqrt()).abs() < 1e-12);
        assert_eq!(l[0][1], 0.0);
        // Non-PSD: refused, not repaired by diagonal shifting.
        assert!(matches!(
            cholesky(&[vec![1.0, 2.0], vec![2.0, 1.0]]),
            Err(McError::NonPsdMatrix(_))
        ));
        // Correlation exactly 1 is singular: refused.
        assert!(matches!(
            correlation_factor_2(1.0),
            Err(McError::NonPsdMatrix(_))
        ));
        // Asymmetry refused, not averaged.
        assert!(cholesky(&[vec![1.0, 0.5], vec![0.1, 1.0]]).is_err());
    }

    #[test]
    fn correlated_shocks_reproduce_stated_correlation() {
        let factor = correlation_factor_2(0.6).expect("valid rho");
        let config = McConfig {
            pairs_per_batch: 4096,
            batches: 8,
            ..McConfig::default()
        };
        // E[w0*w1] = rho for correlated standard normals.
        let summary = run_antithetic(2, &config, CalibrationState::Uncalibrated, |z| {
            let w = correlate(&factor, z)?;
            Ok(w[0] * w[1])
        })
        .expect("run");
        let se = summary.diagnostics.standard_error;
        assert!(
            (summary.mean - 0.6).abs() <= 4.0 * se,
            "mean {} vs rho 0.6 (se {se})",
            summary.mean
        );
    }

    #[test]
    fn antithetic_variance_reduction_measured_on_fixture() {
        // f(z) = exp(z): pair mean is cosh(z), far less variable
        // than exp(z) itself. Measured, not asserted in prose:
        // effective paths must exceed paths run, and the pair-mean
        // SE must beat the crude independent-path SE at same paths.
        let config = McConfig::default();
        let summary = run_antithetic(1, &config, CalibrationState::Uncalibrated, |z| {
            Ok(z[0].exp())
        })
        .expect("run");
        let d = &summary.diagnostics;
        #[allow(clippy::cast_precision_loss)]
        let crude_se = (d.path_variance / d.paths_run as f64).sqrt();
        assert!(
            d.standard_error < crude_se,
            "antithetic SE {} !< crude SE {crude_se}",
            d.standard_error
        );
        #[allow(clippy::cast_precision_loss)]
        let paths = d.paths_run as f64;
        assert!(
            d.effective_paths > paths,
            "effective paths {} !> paths run {paths}",
            d.effective_paths
        );
        // And the estimate itself: E[exp(z)] = exp(1/2).
        assert!((summary.mean - 0.5_f64.exp()).abs() <= 4.0 * d.standard_error);
    }

    #[test]
    fn convergence_verdict_both_ways() {
        let loose = McConfig {
            relative_tolerance: 0.05,
            ..McConfig::default()
        };
        let summary = run_antithetic(1, &loose, CalibrationState::Uncalibrated, |z| {
            Ok((1.0 + 0.1 * z[0]).max(0.0))
        })
        .expect("run");
        assert_eq!(
            summary.diagnostics.verdict,
            ConvergenceVerdict::Converged,
            "{}",
            summary.diagnostics.verdict_reason
        );

        let tight = McConfig {
            relative_tolerance: 1e-9,
            ..McConfig::default()
        };
        let summary = run_antithetic(
            1,
            &tight,
            CalibrationState::Uncalibrated,
            |z| Ok(z[0].exp()),
        )
        .expect("run");
        assert_eq!(
            summary.diagnostics.verdict,
            ConvergenceVerdict::Inconclusive,
            "{}",
            summary.diagnostics.verdict_reason
        );

        // Zero-mean estimator: relative criterion undefined, never
        // claimed converged however small the SE.
        let summary =
            run_antithetic(1, &loose, CalibrationState::Uncalibrated, |z| Ok(z[0])).expect("run");
        assert_eq!(
            summary.diagnostics.verdict,
            ConvergenceVerdict::Inconclusive
        );
        // Antithetic pair mean of z is exactly 0: degenerate
        // exactness caps effective paths at paths run.
        #[allow(clippy::cast_precision_loss)]
        let paths = summary.diagnostics.paths_run as f64;
        assert_eq!(summary.diagnostics.effective_paths, paths);
    }

    #[test]
    fn deterministic_same_seed_and_path_budget_closed() {
        let config = McConfig::default();
        let a = run_antithetic(1, &config, CalibrationState::Uncalibrated, |z| {
            Ok(z[0].exp())
        })
        .expect("run a");
        let b = run_antithetic(1, &config, CalibrationState::Uncalibrated, |z| {
            Ok(z[0].exp())
        })
        .expect("run b");
        assert_eq!(a, b, "same seed + same estimator = identical summary");
        assert_eq!(a.diagnostics.seed, config.seed);
        assert_eq!(a.diagnostics.paths_run, 8192);
        assert_eq!(a.calibration_state, CalibrationState::Uncalibrated);
        // The summary serialises with its provenance attached —
        // there is no rendering path that drops seed/paths/state.
        let json = serde_json::to_string(&a).expect("serialise summary");
        assert!(json.contains("\"paths_run\":8192"), "{json}");
        assert!(json.contains("\"UNCALIBRATED\""), "{json}");
        assert!(json.contains("\"seed\":42"), "{json}");

        // The 100M-path claim is closed: refused, not truncated.
        let huge = McConfig {
            pairs_per_batch: 6_250_000,
            batches: 8,
            ..McConfig::default()
        };
        assert_eq!(huge.paths(), 100_000_000);
        assert!(matches!(
            run_antithetic(1, &huge, CalibrationState::Uncalibrated, |z| Ok(z[0])),
            Err(McError::PathBudgetExceeded { .. })
        ));
    }

    #[test]
    fn bsm_distribution_vs_analytic_within_standard_error() {
        // Canonical case S=K=100, T=1, r=0.05, sigma=0.2:
        // price 10.4505835722 (hand value, mitred-calibrate pin).
        let (price, delta, _vega) = analytic_bsm(100.0, 100.0, 1.0, 0.05, 0.2).expect("analytic");
        assert!((price - 10.450_583_572_2).abs() < 1e-6, "price {price}");
        assert!((delta - 0.636_830_651_2).abs() < 1e-6, "delta {delta}");

        // Zero parameter uncertainty: distribution collapses onto
        // the analytic price exactly.
        let mut inputs = bsm_fixture();
        inputs.vol_log_sd = 0.0;
        inputs.hazard_log_sd = 0.0;
        let summary =
            value_delay_option_distribution(&inputs, &McConfig::default()).expect("distribution");
        assert!((summary.mean - price).abs() < 1e-9);
        assert_eq!(summary.diagnostics.standard_error, 0.0);

        // Payoff estimator agrees with analytic within 4 SE.
        let config = McConfig {
            pairs_per_batch: 4096,
            batches: 8,
            ..McConfig::default()
        };
        let mc = estimate_bsm_price_mc(&bsm_fixture(), &config).expect("payoff mc");
        let se = mc.diagnostics.standard_error;
        assert!(
            (mc.mean - price).abs() <= 4.0 * se,
            "mc {} vs analytic {price} (se {se})",
            mc.mean
        );

        // Under parameter uncertainty the distribution has a real
        // spread and a tail: CVaR95 >= VaR95 >= median, mean above
        // the at-mean-parameters price is NOT asserted (Jensen gap
        // sign depends on the fixture) — spread and tail order are.
        let dist = value_delay_option_distribution(&bsm_fixture(), &config).expect("dist");
        assert!(dist.cvar95 >= dist.var95);
        let median = dist
            .quantiles
            .iter()
            .find(|q| (q.level - 0.5).abs() < 1e-12)
            .expect("median reported")
            .value;
        assert!(dist.var95 >= median);
        assert!(dist.diagnostics.path_variance > 0.0);
        assert_eq!(dist.calibration_state, CalibrationState::Uncalibrated);
    }

    #[test]
    fn ac_schedule_comparison_inconclusive_on_ci_overlap() {
        // lambda ~ 0 makes AC-optimal ~ linear: the two cannot be
        // distinguished, and the report must say Inconclusive rather
        // than crown a winner on noise.
        let mut inputs = ac_fixture();
        inputs.lambda = 1e-9;
        let report = evaluate_ac_schedules(&inputs, &McConfig::default()).expect("report");
        assert_eq!(report.schedules.len(), 4);
        assert_eq!(
            report.preregistered_baselines,
            vec!["immediate", "linear", "ac_optimal", "deadline"]
        );
        assert!(
            matches!(report.verdict, ScheduleVerdict::Inconclusive { .. }),
            "verdict {:?}",
            report.verdict
        );
        for s in &report.schedules {
            assert!(s.cvar95_cost >= s.var95_cost, "{} tail order", s.name);
            assert_eq!(s.diagnostics.paths_run, report.paths_run);
            assert_eq!(s.diagnostics.seed, report.seed);
            assert_eq!(s.remaining.last(), Some(&0.0), "{} clears", s.name);
        }
    }

    #[test]
    fn ac_schedule_comparison_supported_when_cis_separate() {
        // Strong hazard + risk aversion: front-loading wins by a
        // margin the CIs can actually separate on common paths.
        let report = evaluate_ac_schedules(&ac_fixture(), &McConfig::default()).expect("report");
        match &report.verdict {
            ScheduleVerdict::Supported { schedule } => {
                assert!(
                    schedule == "ac_optimal" || schedule == "immediate",
                    "supported schedule {schedule}"
                );
            }
            ScheduleVerdict::Inconclusive { reason } => {
                panic!("expected Supported on this fixture, got Inconclusive: {reason}")
            }
        }
    }

    #[test]
    fn pathwise_delta_vs_analytic_within_tolerance() {
        let config = McConfig {
            pairs_per_batch: 4096,
            batches: 8,
            ..McConfig::default()
        };
        let greeks = pathwise_greeks(&bsm_fixture(), &config, 0.01, 0.01).expect("greeks");
        assert_eq!(greeks.len(), 2);
        for g in &greeks {
            // 4 SE plus a stated bump-bias allowance (1% of analytic).
            let tolerance = 4.0 * g.standard_error + 0.01 * g.analytic.abs();
            assert!(
                (g.estimate - g.analytic).abs() <= tolerance,
                "{} estimate {} vs analytic {} (se {}, tol {tolerance})",
                g.name,
                g.estimate,
                g.analytic,
                g.standard_error
            );
            assert_eq!(g.diagnostics.seed, config.seed);
            assert_eq!(g.calibration_state, CalibrationState::Uncalibrated);
        }
    }

    #[test]
    fn shock_sign_falsification_passes_and_records_failure() {
        let report =
            run_shock_falsification(&bsm_fixture(), &ac_fixture(), &McConfig::default(), 0.25)
                .expect("shock report");
        assert_eq!(report.checks.len(), 6);
        assert!(
            report.all_passed,
            "checks: {:?}",
            report
                .checks
                .iter()
                .map(|c| (c.name.as_str(), c.delta, c.status))
                .collect::<Vec<_>>()
        );
        assert_eq!(report.paths_run, 8192);
        assert_eq!(report.calibration_state, CalibrationState::Uncalibrated);

        // Zero shock: no movement is a recorded falsification,
        // never a pass.
        let report =
            run_shock_falsification(&bsm_fixture(), &ac_fixture(), &McConfig::default(), 0.0)
                .expect("zero shock report");
        assert!(!report.all_passed);
        assert!(
            report
                .checks
                .iter()
                .all(|c| c.status == ShockStatus::Falsified)
        );
    }

    #[test]
    fn cvar_ge_var_and_scoring_refuses_nan() {
        let losses: Vec<f64> = (0..=9).map(f64::from).collect();
        // PR #5 hand case: alpha 0.5 -> VaR 4.5, CVaR 7.0.
        assert!((value_at_risk(&losses, 0.5).expect("var") - 4.5).abs() < 1e-12);
        assert!((expected_shortfall(&losses, 0.5).expect("cvar") - 7.0).abs() < 1e-12);
        assert!(expected_shortfall(&[1.0, f64::NAN], 0.95).is_err());
        assert!(value_at_risk(&[], 0.95).is_err());

        assert!((brier_score(&[1.0, 0.0], &[true, false]).expect("brier")).abs() < 1e-12);
        assert!(log_loss(&[0.9], &[true]).expect("log loss") > 0.0);
        assert!(brier_score(&[f64::NAN], &[true]).is_err());
        assert!(brier_score(&[1.5], &[true]).is_err());
        assert!(rmse(&[1.0], &[1.0, 2.0]).is_err());
        assert!(rmse(&[f64::NAN], &[1.0]).is_err());
    }

    #[test]
    fn calibration_worst_wins_and_never_raised_by_paths() {
        assert_eq!(
            CalibrationState::worst_of(&[
                CalibrationState::HeldOutVerified,
                CalibrationState::Uncalibrated,
            ]),
            CalibrationState::Uncalibrated
        );
        assert_eq!(
            CalibrationState::worst_of(&[]),
            CalibrationState::Uncalibrated
        );
        // A converged run on asserted inputs is still UNCALIBRATED:
        // convergence validates computation, not calibration.
        let summary = run_antithetic(
            1,
            &McConfig::default(),
            CalibrationState::Uncalibrated,
            |z| Ok(1.0 + 0.01 * z[0]),
        )
        .expect("run");
        assert_eq!(summary.diagnostics.verdict, ConvergenceVerdict::Converged);
        assert_eq!(summary.calibration_state.label(), "UNCALIBRATED");
    }

    #[test]
    fn serial_parallel_equivalence_bit_identical() {
        // PR #9's deterministic-parallel contract, as a test:
        // rayon batch execution with ordered reduction must equal
        // serial execution bit-for-bit (full summary equality,
        // including batch means and quantiles), on a multi-output
        // common-random-numbers run.
        let parallel = McConfig {
            pairs_per_batch: 2048,
            batches: 16,
            parallel: true,
            ..McConfig::default()
        };
        let serial = McConfig {
            parallel: false,
            ..parallel
        };
        let run = |config: &McConfig| {
            run_antithetic_multi(2, 3, config, CalibrationState::Uncalibrated, |z| {
                Ok(vec![z[0].exp(), (z[0] + z[1]).sin(), z[1] * z[1]])
            })
            .expect("run")
        };
        assert_eq!(run(&parallel), run(&serial));
        // And the BSM distribution through the public surface.
        let a = value_delay_option_distribution(&bsm_fixture(), &parallel).expect("parallel");
        let b = value_delay_option_distribution(&bsm_fixture(), &serial).expect("serial");
        assert_eq!(a, b);
    }

    #[test]
    fn welford_merge_matches_direct_and_batch_se_cross_checks() {
        let mut direct = Welford::new();
        let mut left = Welford::new();
        let mut right = Welford::new();
        for (i, v) in [1.0, 2.0, 3.0, 4.0, 5.0].iter().enumerate() {
            direct.push(*v).expect("push");
            if i < 2 {
                left.push(*v).expect("push");
            } else {
                right.push(*v).expect("push");
            }
        }
        left.merge(&right);
        assert!((left.mean - direct.mean).abs() < 1e-12);
        assert!((left.variance() - direct.variance()).abs() < 1e-12);
        assert!(direct.push(f64::INFINITY).is_err());

        // Batch-mean SE and pair SE estimate the same quantity:
        // same order of magnitude on a well-behaved fixture.
        let summary = run_antithetic(
            1,
            &McConfig::default(),
            CalibrationState::Uncalibrated,
            |z| Ok(z[0].exp()),
        )
        .expect("run");
        let d = &summary.diagnostics;
        assert_eq!(d.batch_means.len(), 8);
        assert!(d.batch_standard_error > 0.0);
        assert!(
            d.batch_standard_error < 3.0 * d.standard_error
                && d.standard_error < 3.0 * d.batch_standard_error,
            "batch SE {} vs pair SE {}",
            d.batch_standard_error,
            d.standard_error
        );
    }
}
