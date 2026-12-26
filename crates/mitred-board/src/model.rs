//! The board execution-timeline model: Almgren-Chriss repurposed so
//! a board gets, per material exposure, an optimal mitigation
//! trajectory, an execute-by date, a cost-of-delay curve and the
//! stated consequences of inaction. Design record:
//! `docs/board-timeline.md`.
//!
//! # Mapping (Leo, 2026-12-18)
//!
//! | Almgren-Chriss | Board timeline |
//! |---|---|
//! | position | exposure still open, `x` (currency) |
//! | trade `n_k` in step `k` | exposure mitigated in day `k` |
//! | temporary impact `η·n_k²` | disruption / rushed-change cost of mitigating fast |
//! | permanent impact `γ` | lasting disruption of the change itself, `(γ/2)·X²` |
//! | volatility `σ` | threat dynamics: how violently loss can arrive while exposure is open |
//! | risk aversion `λ` | the board's stated aversion to that variance |
//! | execution horizon `T` | the mitigation window, `N` days |
//!
//! # Objective (discrete, deterministic, documented)
//!
//! Over `N` one-day steps, with `x_0 = X` (exposure at start),
//! `x_N = 0` (cleared by the horizon), `n_k = x_{k-1} − x_k ≥ 0`:
//!
//! ```text
//! minimise  J = Σ_{k=1..N} [ η·n_k²            (disruption of pace)
//!                          + h·x_k             (expected loss accrual)
//!                          + (λσ²/X)·x_k² ]    (variance penalty)
//!           + (γ/2)·X²                          (permanent impact)
//! ```
//!
//! Units: `X, x, n` currency; `η, γ` per-currency (so `η·n²` is
//! currency; `η = cutover/X²` is the `mitred-economics` construction,
//! see [`temporary_impact_from_cutover`]); `h` per-day hazard rate
//! (expected loss accrual `h·x` per day; incident probability over
//! `t` days at full exposure `1 − e^{−ht}`); `σ` per-√day fractional
//! volatility of loss on open exposure, so one day's loss variance
//! is `(σx)²` and `λ` (dimensionless) prices it as a
//! certainty-equivalent `λ·Var/X`. `J` is therefore a
//! certainty-equivalent cost in currency, with its three components
//! always reported separately — the board sees expected loss,
//! disruption and risk penalty as distinct lines, never one blended
//! number pretending to be cash.
//!
//! Permanent impact `(γ/2)·X²` is schedule-independent (the classic
//! AC result for linear permanent impact: the terms telescope), so
//! `γ` raises the total cost of mitigating at all but does not change
//! the optimal pace. That is stated, and pinned by test, rather than
//! hidden in the optimiser.
//!
//! # Optimisation
//!
//! `J` is a strictly convex quadratic in `x_1..x_{N-1}` (for `η > 0`).
//! The first-order conditions are the tridiagonal system
//!
//! ```text
//! −η·x_{k−1} + (2η + λσ²/X)·x_k − η·x_{k+1} = −h/2
//! ```
//!
//! solved exactly by the Thomas algorithm (deterministic, `O(N)`).
//! If the unconstrained solution would cross below zero before the
//! horizon (hazard/volatility so high that waiting for the deadline
//! is never optimal), the active-set rule fixes the tail at zero —
//! exposure cleared early and held at zero — and re-solves on the
//! shortened horizon, repeating until the trajectory is
//! non-negative. The result is then validated (non-increasing,
//! non-negative, clears by the horizon); a trajectory that fails
//! validation is a typed refusal, never emitted. Limits: `λ = 0`
//! and `h = 0` give the linear schedule (the `mitred-economics`
//! `ac.rs` limit); `λ = 0, h > 0` still front-loads, because
//! expected loss accrual is a real cost even to a risk-neutral board
//! — a deliberate, documented divergence from `ac.rs`, whose closed
//! form folds accrual into the variance term only.
//!
//! # Cost of delay and execute-by
//!
//! Deferring the start by `t` days against a fixed completion
//! window costs, in certainty-equivalent terms,
//!
//! ```text
//! Δ(t) = X·(1 − e^{−ht})        expected loss while fully exposed
//!      + λσ²·X·t                variance penalty while fully exposed
//!      + J*(N−t) − J*(N)        compression: same work, fewer days
//! ```
//!
//! where `J*(m)` is the optimal schedule cost over `m` days
//! (permanent impact excluded — it does not vary with `t`).
//! `Δ(0) = 0` and `Δ` is non-decreasing: each deferral term grows
//! with `t`, and `J*(N−t) ≥ J*(N)` because any `N−t`-day schedule
//! extended with a zero tail is feasible over `N` days at the same
//! cost. The **execute-by offset** is the largest `t` with
//! `Δ(t) ≤ threshold` (a caller-supplied, calibration-labelled
//! board threshold), capped so at least one execution day remains
//! before the horizon/deadline. Which constraint binds — threshold,
//! deadline, or horizon — is reported with the date. No date is
//! fabricated: every date is the caller-supplied start date plus a
//! derived whole-day offset, and the derivation inputs are printed
//! with it.

use serde::{Deserialize, Serialize};

use crate::BoardError;
use crate::calibration::{CalibratedF64, CalibrationState};
use crate::date::Date;

/// Explicit currency. The set matches `mitred-economics` tenant
/// currencies (`EUR`, `USD`, `GBP`, `SGD`), as in `mitred-hybrid`.
/// There is deliberately no conversion between them anywhere in this
/// crate: no FX rate is ever invented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Currency {
    #[serde(rename = "EUR")]
    Eur,
    #[serde(rename = "USD")]
    Usd,
    #[serde(rename = "GBP")]
    Gbp,
    #[serde(rename = "SGD")]
    Sgd,
}

impl Currency {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Currency::Eur => "EUR",
            Currency::Usd => "USD",
            Currency::Gbp => "GBP",
            Currency::Sgd => "SGD",
        }
    }
}

/// Finding status, mirroring the `mitred-pdf` dictionary terms
/// `[[candidate]]` / `[[verified]]` / `[[inconclusive]]`. A board
/// timeline for a candidate must say it is a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Candidate,
    Verified,
    Inconclusive,
}

impl FindingStatus {
    /// The dictionary term id for this status (exists in
    /// `mitred-pdf` dictionary v1.0.0).
    #[must_use]
    pub fn dictionary_term(&self) -> &'static str {
        match self {
            FindingStatus::Candidate => "candidate",
            FindingStatus::Verified => "verified",
            FindingStatus::Inconclusive => "inconclusive",
        }
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            FindingStatus::Candidate => "CANDIDATE — UNVERIFIED",
            FindingStatus::Verified => "VERIFIED",
            FindingStatus::Inconclusive => "INCONCLUSIVE",
        }
    }
}

/// A hard completion deadline, as a whole-day offset from the start
/// date, with its basis stated by the caller (for example a
/// regulatory clock). The basis is mandatory: a deadline without a
/// stated source is a fabricated date, and this crate does not emit
/// those.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Deadline {
    /// Days from the start date by which mitigation must complete.
    pub offset_days: u32,
    /// Why this deadline binds, in the caller's words.
    pub basis: String,
}

/// All inputs for one exposure's board timeline. Every numeric input
/// is a [`CalibratedF64`] — there is no way to supply a bare number
/// — and the output calibration is the worst-first combination of
/// all of them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardInputs {
    /// Stable identifier of the exposure / finding.
    pub exposure_id: String,
    /// Plain-language headline for the board page.
    pub title: String,
    pub status: FindingStatus,
    pub currency: Currency,
    /// Caller-supplied start date. The crate reads no clock.
    pub start_date: Date,
    /// Mitigation window in days (the AC horizon `N`), 1..=730.
    pub horizon_days: u32,
    /// Optional hard completion deadline. If present, the horizon
    /// must fit inside it or the computation is refused.
    pub deadline: Option<Deadline>,
    /// Exposure `X` (currency): what is at stake if exploited.
    pub exposure: CalibratedF64,
    /// Hazard rate `h` (per day, 0..=1): expected-loss accrual rate
    /// on open exposure; incident probability over `t` days at full
    /// exposure is `1 − e^{−ht}`.
    pub hazard_per_day: CalibratedF64,
    /// Volatility `σ` (per √day, fractional): threat dynamics — the
    /// standard deviation of one day's loss as a fraction of open
    /// exposure.
    pub volatility_per_sqrt_day: CalibratedF64,
    /// Risk aversion `λ` (dimensionless, ≥ 0): the board's stated
    /// price on loss variance. `λ = 0` is risk-neutral.
    pub risk_aversion: CalibratedF64,
    /// Temporary-impact coefficient `η` (per currency, > 0):
    /// disruption cost of mitigating `n` in one day is `η·n²`.
    pub temporary_impact_eta: CalibratedF64,
    /// Permanent-impact coefficient `γ` (per currency, ≥ 0):
    /// lasting disruption `(γ/2)·X²`, schedule-independent.
    pub permanent_impact_gamma: CalibratedF64,
    /// Board delay threshold (currency, ≥ 0): the certainty-
    /// equivalent cost of delay the board is willing to accept
    /// before the execute-by date is crossed.
    pub delay_threshold: CalibratedF64,
    /// Caller-supplied plain-language consequence notes specific to
    /// this exposure (for example reconciliation or regulatory
    /// consequences the money model does not price). Appended to the
    /// derived consequences; any `[[term-id]]` reference must exist
    /// in the dictionary or rendering refuses.
    #[serde(default)]
    pub consequence_notes: Vec<String>,
}

/// The `mitred-economics` η construction, reused: front-loading the
/// whole exposure into one step costs exactly the declared cutover
/// cost, so `η = cutover / X²`. Calibration combines worst-first.
pub fn temporary_impact_from_cutover(
    cutover_cost: &CalibratedF64,
    exposure: &CalibratedF64,
) -> Result<CalibratedF64, BoardError> {
    if !cutover_cost.value.is_finite() || cutover_cost.value <= 0.0 {
        return Err(BoardError::InvalidNumber {
            field: "cutover_cost",
            value: cutover_cost.value,
        });
    }
    if !exposure.value.is_finite() || exposure.value <= 0.0 {
        return Err(BoardError::InvalidNumber {
            field: "exposure",
            value: exposure.value,
        });
    }
    Ok(CalibratedF64 {
        value: cutover_cost.value / (exposure.value * exposure.value),
        calibration: cutover_cost.calibration.combine(&exposure.calibration),
    })
}

/// Raw model parameters after validation (internal).
#[derive(Debug, Clone, Copy)]
struct Params {
    exposure: f64,
    hazard: f64,
    volatility: f64,
    lambda: f64,
    eta: f64,
    gamma: f64,
}

impl Params {
    /// Variance-penalty coefficient `b = λσ²/X` on `x_k²`.
    fn b(&self) -> f64 {
        self.lambda * self.volatility * self.volatility / self.exposure
    }

    /// Permanent impact `(γ/2)·X²` — schedule-independent.
    fn permanent_impact(&self) -> f64 {
        0.5 * self.gamma * self.exposure * self.exposure
    }
}

/// One point on the mitigation trajectory.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrajectoryPoint {
    /// Whole days after the start date (0 = start, exposure open).
    pub offset_days: u32,
    /// Calendar date: start date + offset. Derived, never clocked.
    pub date: Date,
    /// Exposure remaining after this step (currency).
    pub remaining_exposure: f64,
    /// Remaining exposure as a percentage of the original.
    pub remaining_pct: f64,
    /// Exposure mitigated in this step (currency; 0 at offset 0).
    pub mitigated_in_step: f64,
    /// Plain-language action for this step.
    pub action: String,
    /// Disruption cost of this step, `η·n²` (currency).
    pub disruption_cost: f64,
    /// Expected loss accrued holding the remaining exposure through
    /// this step, `h·x` (currency).
    pub expected_loss_accrual: f64,
    /// Variance penalty for this step, `(λσ²/X)·x²` (currency,
    /// certainty-equivalent).
    pub risk_penalty: f64,
    /// Calibration of every figure in this point.
    pub calibration: CalibrationState,
}

/// The optimal trajectory and its cost decomposition.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Trajectory {
    pub points: Vec<TrajectoryPoint>,
    /// First offset at which exposure reaches zero (≤ horizon;
    /// earlier when the active-set rule clears early).
    pub cleared_offset_days: u32,
    pub cleared_date: Date,
    /// Σ `η·n_k²` over the schedule.
    pub total_disruption: f64,
    /// Σ `h·x_k` over the schedule.
    pub total_expected_loss_accrual: f64,
    /// Σ `(λσ²/X)·x_k²` over the schedule.
    pub total_risk_penalty: f64,
    /// Permanent impact `(γ/2)·X²`.
    pub permanent_impact: f64,
    /// Certainty-equivalent total: the four components summed.
    pub total_cost: f64,
    /// Preregistered baseline A (the `ac.rs` discipline): mitigate
    /// everything on day 1. Priced under the same objective.
    pub baseline_immediate_cost: f64,
    /// Preregistered baseline B: hold full exposure until the last
    /// day, then mitigate everything. Same objective.
    pub baseline_at_deadline_cost: f64,
    /// Whether the optimal trajectory strictly beats both baselines.
    /// If not, the schedule shape is not supported by the inputs and
    /// the renderer says so (the honest `Inconclusive`).
    pub beats_baselines: bool,
    pub calibration: CalibrationState,
}

/// One point on the cost-of-delay curve: the certainty-equivalent
/// cost of deferring the start by `defer_days` against the fixed
/// completion window, decomposed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CostOfDelayPoint {
    pub defer_days: u32,
    /// The date mitigation would start if deferred this long.
    pub start_date: Date,
    /// `X·(1 − e^{−h·t})`: expected loss while fully exposed.
    pub deferral_expected_loss: f64,
    /// `λσ²·X·t`: variance penalty while fully exposed.
    pub deferral_risk_penalty: f64,
    /// `J*(N−t) − J*(N)`: compression cost of the shorter window.
    pub compression_cost: f64,
    /// Total incremental cost of deferral `Δ(t)`; `Δ(0) = 0`.
    pub incremental_cost: f64,
    pub calibration: CalibrationState,
}

/// Which constraint sets the execute-by date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingConstraint {
    /// The next day's delay would cross the board threshold.
    CostThreshold,
    /// The stated deadline leaves no later start.
    Deadline,
    /// The planned horizon leaves no later start (no deadline, or a
    /// deadline beyond the horizon).
    Horizon,
}

impl BindingConstraint {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            BindingConstraint::CostThreshold => "cost-of-delay threshold",
            BindingConstraint::Deadline => "stated deadline",
            BindingConstraint::Horizon => "planned horizon",
        }
    }
}

/// The execute-by derivation: the last start date the board can
/// choose without crossing its stated threshold or deadline, with
/// the numbers that produced it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExecuteBy {
    /// Whole days after the start date: the last permissible start.
    pub offset_days: u32,
    /// Start date + offset.
    pub date: Date,
    pub binding: BindingConstraint,
    /// `Δ(offset)`: cost of delay at the execute-by date.
    pub delay_cost_at_execute_by: f64,
    /// `Δ(offset + 1)` when a further day exists in the window —
    /// the figure that crosses the threshold. `None` when the
    /// window itself binds.
    pub delay_cost_next_day: Option<f64>,
    /// The board threshold the derivation ran against.
    pub threshold: f64,
    pub calibration: CalibrationState,
}

/// One sensitivity row: execute-by under a stated what-if change to
/// volatility or hazard. Multipliers are scenario definitions, not
/// estimates; the derived dates carry the input calibration.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SensitivityRow {
    pub scenario: String,
    pub execute_by_offset_days: u32,
    pub execute_by_date: Date,
    pub binding: BindingConstraint,
    pub calibration: CalibrationState,
}

/// The full computed timeline for one exposure (before rendering).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BoardTimeline {
    pub exposure_id: String,
    pub title: String,
    pub status: FindingStatus,
    pub currency: Currency,
    pub start_date: Date,
    pub horizon_days: u32,
    pub deadline: Option<Deadline>,
    pub deadline_date: Option<Date>,
    /// Echo of the stated inputs, so the artefact is self-describing
    /// and every derivation can be re-run from the page.
    pub inputs: BoardInputs,
    pub trajectory: Trajectory,
    pub cost_of_delay: Vec<CostOfDelayPoint>,
    pub execute_by: ExecuteBy,
    pub sensitivity: Vec<SensitivityRow>,
    /// Worst-first combination of every input calibration. If this
    /// is `Uncalibrated`, the rendered banner cannot be omitted —
    /// see `render::BoardSection`.
    pub calibration: CalibrationState,
}

fn invalid(field: &'static str, value: f64) -> BoardError {
    BoardError::InvalidNumber { field, value }
}

fn validate(inputs: &BoardInputs) -> Result<(Params, CalibrationState), BoardError> {
    if inputs.exposure_id.trim().is_empty() {
        return Err(BoardError::InvalidText {
            field: "exposure_id",
            reason: "must be non-empty".to_string(),
        });
    }
    if inputs.title.trim().is_empty() {
        return Err(BoardError::InvalidText {
            field: "title",
            reason: "must be non-empty".to_string(),
        });
    }
    if inputs.horizon_days == 0 || inputs.horizon_days > 730 {
        return Err(BoardError::ImpossibleDeadline {
            reason: format!(
                "horizon {} days is outside the supported window 1..=730",
                inputs.horizon_days
            ),
        });
    }
    if let Some(deadline) = &inputs.deadline {
        if deadline.basis.trim().is_empty() {
            return Err(BoardError::InvalidText {
                field: "deadline basis",
                reason:
                    "a deadline must state its source; an unsourced deadline is a fabricated date"
                        .to_string(),
            });
        }
        if deadline.offset_days == 0 {
            return Err(BoardError::ImpossibleDeadline {
                reason: "deadline offset is zero days: mitigation cannot complete before it starts"
                    .to_string(),
            });
        }
        if inputs.horizon_days > deadline.offset_days {
            return Err(BoardError::ImpossibleDeadline {
                reason: format!(
                    "horizon {} days does not fit inside the stated deadline of {} days ({}) — shorten nothing silently",
                    inputs.horizon_days, deadline.offset_days, deadline.basis
                ),
            });
        }
    }

    // Calibration first: any refused input refuses the whole
    // computation, naming the field. A partial timeline that silently
    // drops a refused input would understate the position.
    let named: [(&'static str, &CalibratedF64); 7] = [
        ("exposure", &inputs.exposure),
        ("hazard_per_day", &inputs.hazard_per_day),
        ("volatility_per_sqrt_day", &inputs.volatility_per_sqrt_day),
        ("risk_aversion", &inputs.risk_aversion),
        ("temporary_impact_eta", &inputs.temporary_impact_eta),
        ("permanent_impact_gamma", &inputs.permanent_impact_gamma),
        ("delay_threshold", &inputs.delay_threshold),
    ];
    let mut calibration: Option<CalibrationState> = None;
    for (field, input) in named {
        if let CalibrationState::Refused { reason } = &input.calibration {
            return Err(BoardError::Refused {
                field,
                reason: reason.clone(),
            });
        }
        calibration = Some(match calibration {
            None => input.calibration.clone(),
            Some(acc) => acc.combine(&input.calibration),
        });
    }
    let calibration = calibration.expect("seven inputs combined");

    let x = inputs.exposure.value;
    if !x.is_finite() || x <= 0.0 {
        return Err(invalid("exposure", x));
    }
    let h = inputs.hazard_per_day.value;
    if !h.is_finite() || !(0.0..=1.0).contains(&h) {
        return Err(invalid("hazard_per_day", h));
    }
    let sigma = inputs.volatility_per_sqrt_day.value;
    if !sigma.is_finite() || sigma < 0.0 {
        return Err(invalid("volatility_per_sqrt_day", sigma));
    }
    let lambda = inputs.risk_aversion.value;
    if !lambda.is_finite() || lambda < 0.0 {
        return Err(invalid("risk_aversion", lambda));
    }
    let eta = inputs.temporary_impact_eta.value;
    if !eta.is_finite() || eta <= 0.0 {
        return Err(invalid("temporary_impact_eta", eta));
    }
    let gamma = inputs.permanent_impact_gamma.value;
    if !gamma.is_finite() || gamma < 0.0 {
        return Err(invalid("permanent_impact_gamma", gamma));
    }
    let threshold = inputs.delay_threshold.value;
    if !threshold.is_finite() || threshold < 0.0 {
        return Err(invalid("delay_threshold", threshold));
    }

    Ok((
        Params {
            exposure: x,
            hazard: h,
            volatility: sigma,
            lambda,
            eta,
            gamma,
        },
        calibration,
    ))
}

/// Solve the tridiagonal first-order system for interior points
/// `x_1..x_{m-1}` with `x_0 = X`, `x_m = 0` (Thomas algorithm).
/// Returns the full vector `x_0..x_m`.
fn solve_interior(params: &Params, m: u32) -> Vec<f64> {
    let m = m as usize;
    let mut x = vec![0.0; m + 1];
    x[0] = params.exposure;
    if m <= 1 {
        return x;
    }
    let eta = params.eta;
    let diag = 2.0 * eta + params.b();
    // Interior unknowns k = 1..m-1 (count m-1):
    //   -eta*x_{k-1} + diag*x_k - eta*x_{k+1} = -h/2
    // with x_0 = X moved to the RHS of the first row, x_m = 0.
    let n = m - 1;
    let mut rhs = vec![-params.hazard / 2.0; n];
    rhs[0] += eta * params.exposure;
    // Thomas forward sweep.
    let mut c_star = vec![0.0; n];
    let mut d_star = vec![0.0; n];
    c_star[0] = -eta / diag;
    d_star[0] = rhs[0] / diag;
    for i in 1..n {
        let denom = diag + eta * c_star[i - 1]; // diag - (-eta)*c_star
        c_star[i] = if i + 1 < n { -eta / denom } else { 0.0 };
        d_star[i] = (rhs[i] + eta * d_star[i - 1]) / denom;
    }
    // Back substitution.
    let mut interior = vec![0.0; n];
    interior[n - 1] = d_star[n - 1];
    for i in (0..n - 1).rev() {
        interior[i] = d_star[i] - c_star[i] * interior[i + 1];
    }
    x[1..m].copy_from_slice(&interior);
    x
}

/// The optimal remaining-exposure path `x_0..x_n` over `n` days,
/// with the active-set rule for early clearing. Validated before
/// return: non-increasing, non-negative, cleared by day `n`.
fn optimal_path(params: &Params, n: u32) -> Result<Vec<f64>, BoardError> {
    let tol = 1e-9 * params.exposure.max(1.0);
    let mut m = n;
    let path = loop {
        let solved = solve_interior(params, m);
        // First index that crosses below zero: clear there, hold at
        // zero for the rest of the window, re-solve shortened.
        match solved.iter().position(|&v| v < -tol) {
            None => {
                let mut full = vec![0.0; n as usize + 1];
                full[..=m as usize].copy_from_slice(&solved);
                break full;
            }
            Some(k) => {
                // k >= 1 because x_0 = X > 0.
                m = k as u32;
            }
        }
    };
    // Clamp float dust at the boundary, then validate the shape the
    // board will be shown. Fail closed on anything else.
    let mut path: Vec<f64> = path
        .into_iter()
        .map(|v| if v.abs() <= tol { 0.0 } else { v })
        .collect();
    path[0] = params.exposure;
    let last = path.len() - 1;
    path[last] = 0.0;
    for k in 1..path.len() {
        if !path[k].is_finite() || path[k] < 0.0 || path[k] > path[k - 1] + tol {
            return Err(BoardError::InfeasibleTrajectory {
                reason: format!(
                    "trajectory step {k} is not a non-increasing non-negative path ({} after {})",
                    path[k],
                    path[k - 1]
                ),
            });
        }
        if path[k] > path[k - 1] {
            path[k] = path[k - 1];
        }
    }
    Ok(path)
}

/// Schedule cost `J` excluding permanent impact (which does not vary
/// with pace or deferral), decomposed.
fn schedule_cost(params: &Params, path: &[f64]) -> (f64, f64, f64) {
    let b = params.b();
    let (mut disruption, mut accrual, mut risk) = (0.0, 0.0, 0.0);
    for k in 1..path.len() {
        let n_k = path[k - 1] - path[k];
        disruption += params.eta * n_k * n_k;
        accrual += params.hazard * path[k];
        risk += b * path[k] * path[k];
    }
    (disruption, accrual, risk)
}

fn optimal_cost(params: &Params, n: u32) -> Result<f64, BoardError> {
    let path = optimal_path(params, n)?;
    let (d, a, r) = schedule_cost(params, &path);
    Ok(d + a + r)
}

/// The last permissible deferral: largest `t ≤ cap` with
/// `Δ(t) ≤ threshold`, plus the curve that produced it.
fn delay_curve(
    params: &Params,
    horizon: u32,
    cap: u32,
    start_date: Date,
    calibration: &CalibrationState,
) -> Result<Vec<CostOfDelayPoint>, BoardError> {
    let base = optimal_cost(params, horizon)?;
    let mut points = Vec::with_capacity(cap as usize + 1);
    for t in 0..=cap {
        let deferral_expected_loss =
            params.exposure * (1.0 - (-params.hazard * f64::from(t)).exp());
        let deferral_risk_penalty =
            params.lambda * params.volatility * params.volatility * params.exposure * f64::from(t);
        let compression_cost = optimal_cost(params, horizon - t)? - base;
        let mut incremental = deferral_expected_loss + deferral_risk_penalty + compression_cost;
        // Δ(0) = 0 exactly; clamp only float dust below zero.
        if incremental < 0.0 && incremental > -1e-9 * params.exposure.max(1.0) {
            incremental = 0.0;
        }
        points.push(CostOfDelayPoint {
            defer_days: t,
            start_date: start_date.add_days(t),
            deferral_expected_loss,
            deferral_risk_penalty,
            compression_cost,
            incremental_cost: incremental,
            calibration: calibration.clone(),
        });
    }
    Ok(points)
}

fn execute_by_from_curve(
    curve: &[CostOfDelayPoint],
    threshold: f64,
    cap: u32,
    deadline_binds_cap: bool,
    start_date: Date,
    calibration: &CalibrationState,
) -> ExecuteBy {
    // Δ is non-decreasing (module docs); scan for the last t inside
    // the threshold rather than assuming strict monotonicity.
    let mut offset = 0u32;
    for point in curve {
        if point.incremental_cost <= threshold {
            offset = point.defer_days;
        }
    }
    let (binding, next_day) = if offset < cap {
        (
            BindingConstraint::CostThreshold,
            Some(curve[offset as usize + 1].incremental_cost),
        )
    } else if deadline_binds_cap {
        (BindingConstraint::Deadline, None)
    } else {
        (BindingConstraint::Horizon, None)
    };
    ExecuteBy {
        offset_days: offset,
        date: start_date.add_days(offset),
        binding,
        delay_cost_at_execute_by: curve[offset as usize].incremental_cost,
        delay_cost_next_day: next_day,
        threshold,
        calibration: calibration.clone(),
    }
}

/// Compute the full board timeline for one exposure. Typed refusals
/// for invalid inputs, refused calibration, and deadlines the
/// horizon cannot honour — never a quietly rounded plan.
pub fn compute_timeline(inputs: &BoardInputs) -> Result<BoardTimeline, BoardError> {
    let (params, calibration) = validate(inputs)?;
    let n = inputs.horizon_days;

    // Trajectory.
    let path = optimal_path(&params, n)?;
    let b = params.b();
    let mut points = Vec::with_capacity(n as usize + 1);
    for k in 0..=n as usize {
        let remaining = path[k];
        let (mitigated, disruption, accrual, risk) = if k == 0 {
            (0.0, 0.0, 0.0, 0.0)
        } else {
            let n_k = path[k - 1] - path[k];
            (
                n_k,
                params.eta * n_k * n_k,
                params.hazard * remaining,
                b * remaining * remaining,
            )
        };
        let action = if k == 0 {
            "Start: exposure fully open".to_string()
        } else if remaining == 0.0 && path[k - 1] == 0.0 {
            "Exposure cleared; hold at zero".to_string()
        } else if mitigated <= 1e-9 * params.exposure.max(1.0) {
            "Hold (no mitigation this step)".to_string()
        } else {
            format!(
                "Mitigate {:.1}% of the original exposure",
                100.0 * mitigated / params.exposure
            )
        };
        points.push(TrajectoryPoint {
            offset_days: k as u32,
            date: inputs.start_date.add_days(k as u32),
            remaining_exposure: remaining,
            remaining_pct: 100.0 * remaining / params.exposure,
            mitigated_in_step: mitigated,
            action,
            disruption_cost: disruption,
            expected_loss_accrual: accrual,
            risk_penalty: risk,
            calibration: calibration.clone(),
        });
    }
    let cleared_offset_days = path
        .iter()
        .position(|&v| v == 0.0)
        .expect("path clears by the horizon") as u32;
    let (total_disruption, total_accrual, total_risk) = schedule_cost(&params, &path);
    let permanent = params.permanent_impact();
    let total_cost = total_disruption + total_accrual + total_risk + permanent;

    // Preregistered baselines under the same objective (ac.rs
    // discipline: priced alongside, recorded, not after the fact).
    let immediate_path: Vec<f64> = (0..=n)
        .map(|k| if k == 0 { params.exposure } else { 0.0 })
        .collect();
    let deadline_path: Vec<f64> = (0..=n)
        .map(|k| if k < n { params.exposure } else { 0.0 })
        .collect();
    let baseline_cost = |p: &[f64]| {
        let (d, a, r) = schedule_cost(&params, p);
        d + a + r + permanent
    };
    let baseline_immediate_cost = baseline_cost(&immediate_path);
    let baseline_at_deadline_cost = baseline_cost(&deadline_path);
    let beats_baselines =
        total_cost < baseline_immediate_cost && total_cost < baseline_at_deadline_cost;

    // Cost of delay + execute-by. The cap leaves at least one
    // execution day inside the window; a deadline at or inside the
    // horizon is what binds the cap, otherwise the horizon does.
    let cap = n - 1;
    let deadline_binds_cap = inputs.deadline.as_ref().is_some_and(|d| d.offset_days <= n);
    let curve = delay_curve(&params, n, cap, inputs.start_date, &calibration)?;
    let execute_by = execute_by_from_curve(
        &curve,
        inputs.delay_threshold.value,
        cap,
        deadline_binds_cap,
        inputs.start_date,
        &calibration,
    );

    // Sensitivity: stated what-ifs on volatility (threat dynamics)
    // and hazard. Scenario multipliers are definitions, not
    // estimates; dates carry the input calibration.
    let scenarios: [(&str, Params); 4] = [
        (
            "volatility halved (σ × 0.5)",
            Params {
                volatility: params.volatility * 0.5,
                ..params
            },
        ),
        ("volatility as stated (σ × 1)", params),
        (
            "volatility doubled (σ × 2)",
            Params {
                volatility: params.volatility * 2.0,
                ..params
            },
        ),
        (
            "hazard doubled (h × 2)",
            Params {
                hazard: params.hazard * 2.0,
                ..params
            },
        ),
    ];
    let mut sensitivity = Vec::with_capacity(scenarios.len());
    for (scenario, scenario_params) in scenarios {
        let scenario_curve =
            delay_curve(&scenario_params, n, cap, inputs.start_date, &calibration)?;
        let scenario_execute_by = execute_by_from_curve(
            &scenario_curve,
            inputs.delay_threshold.value,
            cap,
            deadline_binds_cap,
            inputs.start_date,
            &calibration,
        );
        sensitivity.push(SensitivityRow {
            scenario: scenario.to_string(),
            execute_by_offset_days: scenario_execute_by.offset_days,
            execute_by_date: scenario_execute_by.date,
            binding: scenario_execute_by.binding,
            calibration: calibration.clone(),
        });
    }

    Ok(BoardTimeline {
        exposure_id: inputs.exposure_id.clone(),
        title: inputs.title.clone(),
        status: inputs.status,
        currency: inputs.currency,
        start_date: inputs.start_date,
        horizon_days: n,
        deadline_date: inputs
            .deadline
            .as_ref()
            .map(|d| inputs.start_date.add_days(d.offset_days)),
        deadline: inputs.deadline.clone(),
        inputs: inputs.clone(),
        trajectory: Trajectory {
            points,
            cleared_offset_days,
            cleared_date: inputs.start_date.add_days(cleared_offset_days),
            total_disruption,
            total_expected_loss_accrual: total_accrual,
            total_risk_penalty: total_risk,
            permanent_impact: permanent,
            total_cost,
            baseline_immediate_cost,
            baseline_at_deadline_cost,
            beats_baselines,
            calibration: calibration.clone(),
        },
        cost_of_delay: curve,
        execute_by,
        sensitivity,
        calibration,
    })
}
