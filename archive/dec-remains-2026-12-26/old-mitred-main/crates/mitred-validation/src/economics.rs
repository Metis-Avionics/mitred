//! Validating mitred's own economics governor (`mitred-economics`).
//!
//! # Status: live validation against the real governor
//!
//! This module was written when `run_governor` and `price_delay_option`
//! were scaffold stubs (commit 48fe06d) and it reported
//! `Err(ValidationError::Blocked(..))`. The native economics
//! implementation has since landed — with `start_date` on
//! `GovernorInputs` and `vega`/`d1`/`d2` on `BsmValuation` — so
//! `validate_governor` and `validate_bsm` now run the real
//! implementation and compare it against the independent reference
//! below. A `Scaffold` error from either would still surface as
//! `Blocked`, never as agreement.
//!
//! What this module provides:
//!
//! 1. **An independent re-derivation** of the Almgren–Chriss closed form
//!    (`reference_trades`, `reference_dates`) and of Black–Scholes
//!    (`norm_cdf` + the call formula in `compare_bsm`), written as
//!    separate code from the economics crate so the check is not the crate
//!    checking itself. The reference is tested on its own properties
//!    (trades sum to exposure, beats naive baselines on the AC objective,
//!    deadline compression, free-mitigation shape) so it is ready the
//!    moment the governor lands.
//! 2. **The comparison logic** (`compare_schedule`, `compare_bsm`) as pure
//!    functions over a `GovernorSchedule` / `BsmValuation`. They are
//!    tested with schedules built from the reference (agreement) and with
//!    a degenerate empty schedule (divergence detected), so the comparison
//!    itself is verified independently of the live path.
//!
//! # Harness conventions (not the governor's — no thresholds are recorded
//! # in the committed docs)
//!
//! - A day counts as a mitigation day when its trade exceeds **0.1% of
//!   the exposure**. The committed docs record no date-filter threshold;
//!   when the governor's LIMITS doc specifies one, this must be updated
//!   to match it, and any disagreement becomes a finding.
//! - The BSM-vs-FAIR-U disagreement flag uses a **0.25 relative
//!   difference** threshold. Same caveat: no threshold is recorded in the
//!   committed tree; reconcile it with the governor's LIMITS doc when it
//!   lands.
//! - `GovernorInputs.start_date` pins the schedule start (never
//!   wall-clock in tests); the harness takes the same `start_date` as an
//!   explicit parameter and compares absolute dates against the
//!   reference computed from that day. Callers must pass the same date
//!   in both places.

use mitred_core::MitredError;
pub use mitred_economics::{BsmInputs, GovernorInputs};
use mitred_economics::{
    BsmValuation, GovernorSchedule, price_delay_option, reconcile_bsm_fairu, run_governor,
};
use mitred_quantify::FindingQuantification;

use crate::ValidationError;
use crate::matrix::ConfusionMatrix;

/// Standard normal CDF, Abramowitz & Stegun 7.1.26 — an independent
/// implementation (the economics crate has its own; this one is separate
/// code so the BSM check is not the crate checking itself).
pub fn norm_cdf(x: f64) -> f64 {
    // A&S 7.1.26: Φ(x) ≈ 1 − φ(x)·(b1·t + b2·t² + b3·t³ + b4·t⁴ + b5·t⁵),
    // t = 1/(1 + p·x), p = 0.2316419. Absolute error < 7.5e-8.
    let (sign, ax) = if x < 0.0 { (-1.0, -x) } else { (1.0, x) };
    let t = 1.0 / (1.0 + 0.2316419 * ax);
    let poly = t
        * (0.319381530
            + t * (-0.356563782 + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429))));
    let phi = (-0.5 * ax * ax).exp() / (2.0 * std::f64::consts::PI).sqrt();
    let cdf = 1.0 - phi * poly;
    if sign > 0.0 { cdf } else { 1.0 - cdf }
}

/// Parse an ISO date (`YYYY-MM-DD`) to days since the Unix epoch, using
/// Howard Hinnant's civil-date arithmetic.
fn parse_iso_date(date: &str) -> Result<i64, ValidationError> {
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3 {
        return Err(ValidationError::InvalidProblem(
            "reference".to_string(),
            format!("bad ISO date {date}"),
        ));
    }
    let (y, m, d): (i64, i64, i64) = (
        parts[0].parse().map_err(|_| {
            ValidationError::InvalidProblem("reference".to_string(), format!("bad year {date}"))
        })?,
        parts[1].parse().map_err(|_| {
            ValidationError::InvalidProblem("reference".to_string(), format!("bad month {date}"))
        })?,
        parts[2].parse().map_err(|_| {
            ValidationError::InvalidProblem("reference".to_string(), format!("bad day {date}"))
        })?,
    );
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146097 + doe - 719468)
}

fn format_iso_date(days: i64) -> String {
    // Inverse of parse_iso_date (civil-from-days).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Independent Almgren–Chriss reference trajectory.
///
/// Re-derived from the published closed form: with temporary impact η,
/// daily volatility σ, risk aversion λ and horizon T, κ = √(λσ²/η) and
/// holdings x_k = X·sinh(κ(T−k))/sinh(κT). Trades are holdings
/// differences, clamped at zero. This is the same mathematics the
/// governor is designed to implement, written independently — the check
/// is that the two agree.
///
/// Returns `(trades, horizon_days, start_day)`: one trade per day 1..=T,
/// plus the day-0 trade in position 0 when mitigation is free (eta ≤ 0)
/// or the sinh overflows (the trajectory is then effectively immediate,
/// so the whole exposure is recorded on day 1 — the intended semantics;
/// a governor that reports an empty schedule there is wrong, and
/// `compare_schedule` will say so).
pub fn reference_trades(
    inputs: &GovernorInputs,
    start_date: &str,
) -> Result<(Vec<f64>, i64, i64), ValidationError> {
    if inputs.ale_exposure <= 0.0 {
        return Err(ValidationError::InvalidProblem(
            "reference".to_string(),
            "ALE exposure must be positive".to_string(),
        ));
    }
    if inputs.horizon_days < 1 {
        return Err(ValidationError::InvalidProblem(
            "reference".to_string(),
            "horizon must be at least 1 day".to_string(),
        ));
    }
    let start = parse_iso_date(start_date)?;
    let mut horizon = inputs.horizon_days as i64;
    for deadline in &inputs.deadlines {
        let due = parse_iso_date(deadline)?;
        let days_until = due - start;
        if days_until <= 0 {
            return Err(ValidationError::InvalidProblem(
                "reference".to_string(),
                format!("deadline {deadline} is past or today"),
            ));
        }
        horizon = horizon.min(days_until);
    }
    let t = horizon as usize;
    let x_total = inputs.ale_exposure;
    let eta = inputs.mitigation_cost / x_total;
    let sigma_daily = inputs.volatility / (252.0f64).sqrt();
    let lambda = inputs.risk_aversion_lambda;
    let trades: Vec<f64> = if eta <= 0.0 {
        // Free mitigation: everything at time zero (day 0). The trade is
        // recorded on day 0 so the date comparison lines up.
        let mut v = vec![0.0; t];
        if t > 0 {
            v[0] = x_total;
        }
        v
    } else {
        let kappa = (lambda * sigma_daily * sigma_daily / eta).sqrt();
        let denom = (kappa * t as f64).sinh();
        if !denom.is_finite() || denom == 0.0 {
            let mut v = vec![0.0; t];
            if t > 0 {
                v[0] = x_total;
            }
            v
        } else {
            let holdings: Vec<f64> = (0..=t)
                .map(|k| x_total * (kappa * (t - k) as f64).sinh() / denom)
                .collect();
            (1..=t)
                .map(|k| (holdings[k - 1] - holdings[k]).max(0.0))
                .collect()
        }
    };
    Ok((trades, horizon, start))
}

/// Reference mitigation dates from reference trades, using the harness's
/// 0.1% convention: a day counts when its trade exceeds 0.1% of the
/// exposure; day 0 (start) is included when the day-0 trade is the
/// free-mitigation case. Returned sorted.
pub fn reference_dates(
    inputs: &GovernorInputs,
    start_date: &str,
) -> Result<Vec<String>, ValidationError> {
    let (trades, _horizon, start) = reference_trades(inputs, start_date)?;
    let threshold = 0.001 * inputs.ale_exposure;
    let mut dates = Vec::new();
    // trades[0] is the day-0 (free-mitigation) trade when eta <= 0; the
    // governor reports that as the start date itself.
    if !trades.is_empty() && trades[0] > threshold && inputs.mitigation_cost <= 0.0 {
        dates.push(format_iso_date(start));
    }
    for (i, v) in trades.iter().enumerate() {
        if i == 0 && inputs.mitigation_cost <= 0.0 {
            continue; // handled above as day 0
        }
        if *v > threshold {
            dates.push(format_iso_date(start + (i + 1) as i64));
        }
    }
    dates.sort();
    dates.dedup();
    Ok(dates)
}

/// Total Almgren–Chriss objective for a trade schedule: temporary impact
/// η·Σv² plus the variance term λ·σ_daily²·Σx_k², where x_k are the
/// holdings after each day. This is the objective the trajectory exists
/// to minimise; the governor's reported `expected_cost` is the impact
/// term only, so the full objective is computed here for baselines.
pub fn ac_objective(inputs: &GovernorInputs, trades: &[f64]) -> f64 {
    let x_total = inputs.ale_exposure;
    let eta = if x_total > 0.0 {
        inputs.mitigation_cost / x_total
    } else {
        0.0
    };
    let sigma_daily = inputs.volatility / (252.0f64).sqrt();
    let lambda = inputs.risk_aversion_lambda;
    let impact = eta * trades.iter().map(|v| v * v).sum::<f64>();
    // Holdings after each day: x_k = X − Σ_{i≤k} v_i.
    let mut holding = x_total;
    let mut variance_term = 0.0;
    for v in trades {
        holding -= v;
        variance_term += holding * holding;
    }
    impact + lambda * sigma_daily * sigma_daily * variance_term
}

/// The outcome of validating one governor run.
#[derive(Debug)]
pub struct GovernorValidation {
    /// Per-day agreement matrix over the horizon window (days start..=start+T).
    pub matrix: ConfusionMatrix,
    /// Governor's expected cost vs the reference impact cost (ratio ≈ 1
    /// means the trajectories agree).
    pub cost_ratio_vs_reference: f64,
    /// Reference total AC cost vs the immediate baseline (all exposure day
    /// 1): < 1 means the AC trajectory beats naive.
    pub reference_cost_vs_immediate: f64,
    /// Reference total AC cost vs the linear baseline (equal daily trades).
    pub reference_cost_vs_linear: f64,
    /// Named structural checks: (name, passed, detail).
    pub checks: Vec<(String, bool, String)>,
}

impl GovernorValidation {
    pub fn all_checks_passed(&self) -> bool {
        self.checks.iter().all(|(_, passed, _)| *passed)
    }

    pub fn to_markdown(&self) -> String {
        let m = &self.matrix;
        let mut out = String::new();
        out.push_str("## Governor validation\n\n");
        out.push_str(&format!(
            "Per-day agreement: TP={} FP={} FN={} TN={} — precision {} recall {}.\n\n",
            m.tp,
            m.fp,
            m.fn_,
            m.tn,
            m.precision()
                .map(|v| format!("{v:.3}"))
                .unwrap_or_else(|| "—".to_string()),
            m.recall()
                .map(|v| format!("{v:.3}"))
                .unwrap_or_else(|| "—".to_string()),
        ));
        out.push_str(&format!(
            "Cost: governor expected cost / reference impact cost = {:.6} (≈1 means the trajectories agree). Reference total AC cost vs immediate baseline = {:.3} (must be < 1), vs linear baseline = {:.3} (must be < 1).\n\n",
            self.cost_ratio_vs_reference,
            self.reference_cost_vs_immediate,
            self.reference_cost_vs_linear,
        ));
        out.push_str("### Structural checks\n\n");
        for (name, passed, detail) in &self.checks {
            out.push_str(&format!(
                "- [{}] {name}: {detail}\n",
                if *passed { "x" } else { " " }
            ));
        }
        out
    }
}

/// Compare one governor schedule against the independent reference.
///
/// Pure function over the schedule: this is where the validation logic
/// lives, and it is testable without a running governor (see the unit
/// tests, which build schedules from the reference and from degenerate
/// shapes). `validate_governor` is the thin wrapper that obtains the
/// schedule from the real governor.
pub fn compare_schedule(
    inputs: &GovernorInputs,
    schedule: &GovernorSchedule,
    start_date: &str,
) -> Result<GovernorValidation, ValidationError> {
    let (ref_trades, horizon, start) = reference_trades(inputs, start_date)?;
    let ref_dates = reference_dates(inputs, start_date)?;

    let mut checks: Vec<(String, bool, String)> = Vec::new();

    // --- Per-day agreement matrix over days start..=start+T. ---
    let gov_dates: std::collections::HashSet<&str> =
        schedule.dates.iter().map(|d| d.as_str()).collect();
    let ref_set: std::collections::HashSet<&str> = ref_dates.iter().map(|d| d.as_str()).collect();
    let mut matrix = ConfusionMatrix::default();
    for d in 0..=horizon {
        let day = format_iso_date(start + d);
        let in_gov = gov_dates.contains(day.as_str());
        let in_ref = ref_set.contains(day.as_str());
        match (in_gov, in_ref) {
            (true, true) => matrix.tp += 1,
            (true, false) => matrix.fp += 1,
            (false, true) => matrix.fn_ += 1,
            (false, false) => matrix.tn += 1,
        }
    }
    checks.push((
        "governor dates agree with reference dates".to_string(),
        matrix.fp == 0 && matrix.fn_ == 0,
        format!(
            "TP={} FP={} FN={} TN={}",
            matrix.tp, matrix.fp, matrix.fn_, matrix.tn
        ),
    ));

    // --- Constraint checks on the governor's own output. ---
    let mut sorted = schedule.dates.clone();
    sorted.sort();
    checks.push((
        "dates sorted".to_string(),
        sorted == schedule.dates,
        format!("{} dates", schedule.dates.len()),
    ));
    let within_horizon = schedule.dates.iter().all(|d| {
        parse_iso_date(d)
            .map(|day| day >= start && day <= start + horizon)
            .unwrap_or(false)
    });
    checks.push((
        "dates within horizon".to_string(),
        within_horizon,
        format!("horizon {horizon} days from {}", format_iso_date(start)),
    ));
    let before_deadlines = schedule.dates.iter().all(|d| {
        inputs.deadlines.iter().all(|dl| {
            parse_iso_date(d)
                .and_then(|day| parse_iso_date(dl).map(|due| day < due))
                .unwrap_or(false)
        })
    });
    checks.push((
        "dates before every deadline".to_string(),
        before_deadlines,
        format!("{} deadlines", inputs.deadlines.len()),
    ));
    checks.push((
        "expected cost non-negative".to_string(),
        schedule.expected_cost >= 0.0 && schedule.expected_cost.is_finite(),
        format!("expected_cost = {:.2}", schedule.expected_cost),
    ));
    checks.push((
        "residual risk non-negative".to_string(),
        schedule.residual_risk >= 0.0 && schedule.residual_risk.is_finite(),
        format!("residual_risk = {:.2}", schedule.residual_risk),
    ));
    // Frontier: as λ grows (multiples 0.125..8), impact cost should not
    // decrease and residual risk should not increase.
    let mut frontier_cost_ok = true;
    let mut frontier_risk_ok = true;
    for w in schedule.frontier.windows(2) {
        if w[1].0 < w[0].0 - 1e-9 {
            frontier_cost_ok = false;
        }
        if w[1].1 > w[0].1 + 1e-9 {
            frontier_risk_ok = false;
        }
    }
    checks.push((
        "frontier costs non-decreasing with λ".to_string(),
        frontier_cost_ok,
        format!("{} frontier points", schedule.frontier.len()),
    ));
    checks.push((
        "frontier risks non-increasing with λ".to_string(),
        frontier_risk_ok,
        format!("{} frontier points", schedule.frontier.len()),
    ));

    // --- Cost comparisons. ---
    let eta = if inputs.ale_exposure > 0.0 {
        inputs.mitigation_cost / inputs.ale_exposure
    } else {
        0.0
    };
    let ref_impact = eta * ref_trades.iter().map(|v| v * v).sum::<f64>();
    let cost_ratio_vs_reference = if ref_impact > 0.0 {
        schedule.expected_cost / ref_impact
    } else if schedule.expected_cost == 0.0 {
        1.0
    } else {
        f64::INFINITY
    };
    checks.push((
        "governor cost agrees with reference cost".to_string(),
        (cost_ratio_vs_reference - 1.0).abs() < 1e-6
            || (ref_impact == 0.0 && schedule.expected_cost == 0.0),
        format!("ratio = {cost_ratio_vs_reference:.6}"),
    ));
    let t = horizon as usize;
    let ref_total = ac_objective(inputs, &ref_trades);
    let immediate: Vec<f64> = {
        let mut v = vec![0.0; t];
        if t > 0 {
            v[0] = inputs.ale_exposure;
        }
        v
    };
    let linear: Vec<f64> = vec![inputs.ale_exposure / (t.max(1) as f64); t];
    let immediate_total = ac_objective(inputs, &immediate);
    let linear_total = ac_objective(inputs, &linear);
    let reference_cost_vs_immediate = if immediate_total > 0.0 {
        ref_total / immediate_total
    } else {
        1.0
    };
    let reference_cost_vs_linear = if linear_total > 0.0 {
        ref_total / linear_total
    } else {
        1.0
    };
    checks.push((
        "reference beats immediate execution on the AC objective".to_string(),
        reference_cost_vs_immediate <= 1.0 + 1e-9,
        format!("ratio = {reference_cost_vs_immediate:.3}"),
    ));
    checks.push((
        "reference beats linear schedule on the AC objective".to_string(),
        reference_cost_vs_linear <= 1.0 + 1e-9,
        format!("ratio = {reference_cost_vs_linear:.3}"),
    ));

    Ok(GovernorValidation {
        matrix,
        cost_ratio_vs_reference,
        reference_cost_vs_immediate,
        reference_cost_vs_linear,
        checks,
    })
}

/// Validate one governor run against the independent reference: run the
/// real governor, compare its schedule with `compare_schedule`. A
/// `Scaffold` error would surface as `Err(ValidationError::Blocked(..))`.
pub fn validate_governor(
    inputs: &GovernorInputs,
    finding: &FindingQuantification,
    start_date: &str,
) -> Result<GovernorValidation, ValidationError> {
    let schedule: GovernorSchedule = match run_governor(inputs, finding) {
        Ok(s) => s,
        Err(MitredError::Scaffold(msg)) => {
            return Err(ValidationError::Blocked(format!(
                "mitred-economics::run_governor is scaffold-only at this commit: {msg}"
            )));
        }
        Err(e) => {
            return Err(ValidationError::OptimizerFailed(
                "mitred-economics::run_governor".to_string(),
                e.to_string(),
            ));
        }
    };
    compare_schedule(inputs, &schedule, start_date)
}

/// Independent Black–Scholes check: recompute the call value, delta and
/// the disagreement flag from the inputs, and compare against what
/// `price_delay_option` reports.
///
/// `option_value`, `delta` and `disagrees_with_fair` are the fields
/// compared; `vega`/`d1`/`d2` are recorded on the valuation for audit
/// and d1/d2 are recomputed independently and shown in `detail`.
#[derive(Debug)]
pub struct BsmValidation {
    pub option_value_agrees: bool,
    pub delta_agrees: bool,
    pub flag_agrees: bool,
    pub detail: String,
}

/// Compare one BSM valuation against the independent recomputation.
/// Pure function; testable without a running pricer.
pub fn compare_bsm(inputs: &BsmInputs, valuation: &BsmValuation, ale: f64) -> BsmValidation {
    // Independent Black–Scholes call: C = S·N(d1) − K·e^(−rT)·N(d2),
    // d1 = (ln(S/K) + (r + σ²/2)T) / (σ√T), d2 = d1 − σ√T.
    let (s, k, t, r, sigma) = (
        inputs.spot,
        inputs.strike,
        inputs.time_to_deadline_years,
        inputs.risk_free_rate,
        inputs.volatility,
    );
    let (d1, d2, call, delta) = if t <= 0.0 || sigma <= 0.0 {
        // Degenerate: intrinsic value.
        let call = (s - k).max(0.0);
        (0.0, 0.0, call, if s > k { 1.0 } else { 0.0 })
    } else {
        let sqrt_t = t.sqrt();
        let d1 = ((s / k).ln() + (r + 0.5 * sigma * sigma) * t) / (sigma * sqrt_t);
        let d2 = d1 - sigma * sqrt_t;
        let call = s * norm_cdf(d1) - k * (-r * t).exp() * norm_cdf(d2);
        let delta = norm_cdf(d1);
        (d1, d2, call, delta)
    };
    let close = |a: f64, b: f64| (a - b).abs() <= 1e-6 * (1.0 + b.abs());
    let option_value_agrees = close(valuation.option_value, call);
    let delta_agrees = close(valuation.delta, delta);
    // Independent disagreement flag at the harness's 0.25 threshold (see
    // the module docs: no threshold is recorded in the committed tree).
    let relative = if ale > 0.0 {
        (valuation.option_value - ale).abs() / ale
    } else {
        0.0
    };
    let expected_flag = relative > 0.25;
    let flag_agrees = valuation.disagrees_with_fair == expected_flag;
    BsmValidation {
        option_value_agrees,
        delta_agrees,
        flag_agrees,
        detail: format!(
            "option value {:.2} vs {:.2}; delta {:.4} vs {:.4}; d1 {:.4}; d2 {:.4}; relative diff {:.3}, flag {} vs {}",
            valuation.option_value,
            call,
            valuation.delta,
            delta,
            d1,
            d2,
            relative,
            valuation.disagrees_with_fair,
            expected_flag
        ),
    }
}

/// Validate one BSM pricing against the independent recomputation. A
/// `Scaffold` error would surface as `Err(ValidationError::Blocked(..))`.
pub fn validate_bsm(inputs: &BsmInputs, ale: f64) -> Result<BsmValidation, ValidationError> {
    let valuation: BsmValuation = match price_delay_option(inputs) {
        Ok(v) => v,
        Err(MitredError::Scaffold(msg)) => {
            return Err(ValidationError::Blocked(format!(
                "mitred-economics::price_delay_option is scaffold-only at this commit: {msg}"
            )));
        }
        Err(e) => {
            return Err(ValidationError::OptimizerFailed(
                "mitred-economics::price_delay_option".to_string(),
                e.to_string(),
            ));
        }
    };
    // price_delay_option leaves disagrees_with_fair false (it has no ALE
    // to compare against); the flag is set by reconcile_bsm_fairu.
    // Validate the full intended pipeline, not the pricer alone —
    // comparing the unreconciled flag would fail whenever the relative
    // difference exceeds the threshold, however correct the pricing.
    let valuation = reconcile_bsm_fairu(&valuation, ale);
    Ok(compare_bsm(inputs, &valuation, ale))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitred_quantify::{Distribution, FindingQuantification, InputQuality, LossMagnitude};

    fn test_finding() -> FindingQuantification {
        FindingQuantification {
            finding_id: "F-1".to_string(),
            lef: Distribution::Point(0.5),
            lm: LossMagnitude {
                primary: Distribution::Point(50_000.0),
                secondary: Distribution::Point(0.0),
            },
            controls: vec![],
            input_quality: InputQuality::Estimated,
        }
    }

    fn test_inputs() -> GovernorInputs {
        GovernorInputs {
            ale_exposure: 100_000.0,
            mitigation_cost: 20_000.0,
            volatility: 0.4,
            risk_aversion_lambda: 1.0,
            horizon_days: 30,
            deadlines: vec![],
            start_date: Some("2026-01-01".to_string()),
        }
    }

    const START: &str = "2026-01-01";

    /// Build the schedule the reference itself would produce: dates from
    /// the reference, expected cost from the reference impact, frontier
    /// from the reference trajectory at λ multiples. This is the schedule
    /// a correct governor should agree with.
    fn reference_schedule(inputs: &GovernorInputs) -> GovernorSchedule {
        let (trades, _horizon, _start) = reference_trades(inputs, START).unwrap();
        let dates = reference_dates(inputs, START).unwrap();
        let eta = inputs.mitigation_cost / inputs.ale_exposure;
        let expected_cost = eta * trades.iter().map(|v| v * v).sum::<f64>();
        let mut frontier = Vec::new();
        for mult in [0.125, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0] {
            let mut varied = inputs.clone();
            varied.risk_aversion_lambda = inputs.risk_aversion_lambda * mult;
            let (vt, _h, _s) = reference_trades(&varied, START).unwrap();
            let cost = eta * vt.iter().map(|v| v * v).sum::<f64>();
            let mut holding = inputs.ale_exposure;
            let mut sum_hold = 0.0;
            for v in &vt {
                holding -= v;
                sum_hold += holding;
            }
            let risk = sum_hold / (vt.len().max(1) as f64) / inputs.ale_exposure;
            frontier.push((cost, risk));
        }
        GovernorSchedule {
            dates,
            expected_cost,
            residual_risk: 0.0,
            frontier,
        }
    }

    #[test]
    fn norm_cdf_known_values() {
        assert!((norm_cdf(0.0) - 0.5).abs() < 1e-7);
        assert!((norm_cdf(1.96) - 0.975).abs() < 1e-4);
        assert!((norm_cdf(-1.96) - 0.025).abs() < 1e-4);
    }

    #[test]
    fn reference_trades_sum_to_exposure() {
        let inputs = test_inputs();
        let (trades, horizon, _start) = reference_trades(&inputs, START).unwrap();
        assert_eq!(horizon, 30);
        let sum: f64 = trades.iter().sum();
        assert!((sum - inputs.ale_exposure).abs() < 1e-6 * inputs.ale_exposure);
        assert!(trades.iter().all(|v| *v >= 0.0));
    }

    #[test]
    fn reference_beats_naive_baselines() {
        let inputs = test_inputs();
        let (trades, horizon, _start) = reference_trades(&inputs, START).unwrap();
        let t = horizon as usize;
        let ref_total = ac_objective(&inputs, &trades);
        let mut immediate = vec![0.0; t];
        immediate[0] = inputs.ale_exposure;
        let linear = vec![inputs.ale_exposure / (t.max(1) as f64); t];
        let immediate_total = ac_objective(&inputs, &immediate);
        let linear_total = ac_objective(&inputs, &linear);
        assert!(
            ref_total < immediate_total,
            "ref {ref_total} vs immediate {immediate_total}"
        );
        assert!(
            ref_total < linear_total,
            "ref {ref_total} vs linear {linear_total}"
        );
    }

    #[test]
    fn reference_free_mitigation_is_day_zero() {
        let mut inputs = test_inputs();
        inputs.mitigation_cost = 0.0;
        let dates = reference_dates(&inputs, START).unwrap();
        assert_eq!(dates, vec!["2026-01-01".to_string()]);
    }

    #[test]
    fn reference_deadline_compresses_horizon() {
        let mut inputs = test_inputs();
        inputs.deadlines = vec!["2026-01-11".to_string()];
        let dates = reference_dates(&inputs, START).unwrap();
        assert_eq!(dates.len(), 10);
        assert_eq!(dates.last().unwrap(), "2026-01-11");
    }

    #[test]
    fn compare_schedule_agrees_with_reference() {
        let inputs = test_inputs();
        let schedule = reference_schedule(&inputs);
        let v = compare_schedule(&inputs, &schedule, START).unwrap();
        assert_eq!((v.matrix.fp, v.matrix.fn_), (0, 0), "{}", v.to_markdown());
        assert!(
            (v.cost_ratio_vs_reference - 1.0).abs() < 1e-6,
            "cost ratio {}",
            v.cost_ratio_vs_reference
        );
        assert!(v.all_checks_passed(), "{}", v.to_markdown());
    }

    #[test]
    fn compare_schedule_detects_empty_schedule_on_overflow() {
        // Extreme risk aversion overflows sinh(kappa*T): the reference
        // says everything is mitigated on day 1, so a governor that
        // reports an empty schedule (zero cost, zero residual risk) is
        // self-contradictory — nothing scheduled, yet fully mitigated.
        // The comparison must catch it, not agree with it.
        let mut inputs = test_inputs();
        inputs.risk_aversion_lambda = 1_000_000.0;
        let empty = GovernorSchedule {
            dates: vec![],
            expected_cost: 0.0,
            residual_risk: 0.0,
            frontier: vec![],
        };
        let v = compare_schedule(&inputs, &empty, START).unwrap();
        assert_eq!(
            v.matrix.fn_,
            1,
            "reference day 1 must be missed: {}",
            v.to_markdown()
        );
        assert_eq!(v.cost_ratio_vs_reference, 0.0, "{}", v.to_markdown());
        assert!(!v.all_checks_passed(), "{}", v.to_markdown());
    }

    #[test]
    fn governor_validates_against_independent_reference() {
        // The governor is implemented (it was a scaffold stub when this
        // crate was written): the live path must run it and agree with
        // the independent Almgren-Chriss reference, not report Blocked.
        let inputs = test_inputs();
        let v = validate_governor(&inputs, &test_finding(), START)
            .expect("real governor validates, not Blocked");
        assert!(v.all_checks_passed(), "{}", v.to_markdown());
    }

    #[test]
    fn bsm_validates_against_independent_recomputation() {
        let inputs = BsmInputs {
            spot: 100_000.0,
            strike: 80_000.0,
            time_to_deadline_years: 0.5,
            risk_free_rate: 0.04,
            volatility: 0.4,
        };
        let v = validate_bsm(&inputs, 90_000.0).expect("real pricer validates, not Blocked");
        assert!(v.option_value_agrees, "{}", v.detail);
        assert!(v.delta_agrees, "{}", v.detail);
        assert!(v.flag_agrees, "{}", v.detail);
    }

    #[test]
    fn compare_bsm_agrees_with_independent_computation() {
        let inputs = BsmInputs {
            spot: 100_000.0,
            strike: 80_000.0,
            time_to_deadline_years: 0.5,
            risk_free_rate: 0.04,
            volatility: 0.4,
        };
        // A valuation built from the independent computation itself.
        let d1 = ((inputs.spot / inputs.strike).ln()
            + (inputs.risk_free_rate + 0.5 * inputs.volatility * inputs.volatility)
                * inputs.time_to_deadline_years)
            / (inputs.volatility * inputs.time_to_deadline_years.sqrt());
        let d2 = d1 - inputs.volatility * inputs.time_to_deadline_years.sqrt();
        let call = inputs.spot * norm_cdf(d1)
            - inputs.strike
                * (-inputs.risk_free_rate * inputs.time_to_deadline_years).exp()
                * norm_cdf(d2);
        let valuation = BsmValuation {
            option_value: call,
            delta: norm_cdf(d1),
            // Vega = S * phi(d1) * sqrt(T), from the same independent d1.
            vega: inputs.spot
                * (-0.5 * d1 * d1).exp()
                / (2.0 * std::f64::consts::PI).sqrt()
                * inputs.time_to_deadline_years.sqrt(),
            d1,
            d2,
            disagrees_with_fair: (call - 90_000.0).abs() / 90_000.0 > 0.25,
        };
        let v = compare_bsm(&inputs, &valuation, 90_000.0);
        assert!(v.option_value_agrees, "{}", v.detail);
        assert!(v.delta_agrees, "{}", v.detail);
        assert!(v.flag_agrees, "{}", v.detail);
    }

    #[test]
    fn compare_bsm_detects_wrong_flag() {
        let inputs = BsmInputs {
            spot: 100_000.0,
            strike: 80_000.0,
            time_to_deadline_years: 0.5,
            risk_free_rate: 0.04,
            volatility: 0.4,
        };
        let valuation = BsmValuation {
            option_value: 90_000.0, // exactly the FAIR ALE: relative diff 0, flag must be false
            delta: 0.5,
            vega: 0.0, // not compared in this fixture
            d1: 0.0,
            d2: 0.0,
            disagrees_with_fair: true, // wrong
        };
        let v = compare_bsm(&inputs, &valuation, 90_000.0);
        assert!(!v.flag_agrees, "{}", v.detail);
    }
}
