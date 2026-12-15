//! Almgren-Chriss mitigation scheduling — temporary vs "permanent"
//! impact, mapped to disruption cost vs exposure accrual.
//!
//! AC's classic trade-off, mapped literally per docs/economics.md:
//!   - mitigation *executed fast* → operational-disruption cost per
//!     step (the temporary-impact analog, η·(Δx)²),
//!   - mitigation *executed slow* → prolonged exposure — the
//!     permanent-impact analog here is the expected-loss accrual while
//!     exposure remains (σ·x per step).
//!
//! The optimizer is the classic AC closed form: with κ = √(λσ²/η),
//! the exposure at step k is x_k = X·sinh(κ(T − t_k))/sinh(κT) over a
//! T-step horizon of t_k = k steps. Limits are explicit: λ = 0 falls
//! back to the linear schedule; a horizon shorter than one step, a
//! first step later than the earliest early-warning/notification
//! deadline, or non-positive risk/impact parameters are typed
//! refusals — a schedule that cannot honour its deadline clock is an
//! `ImpossibleDeadline`, never a quietly rounded plan.
//!
//! MATCHGOITHM-AC coupling (2026-12-15): the matchgorithm k-means
//! risk tier over `[fan_in, fan_out, heat]` ([`crate::coupling`])
//! supplies a bounded **urgency multiplier** `u ∈ [0.5, 2.0]` that
//! modulates the schedule SHAPE through the temporary-impact
//! parameter: η enters the closed form as `η_eff = η / u`, so
//! `κ = √(λσ²·u/η) = κ_unmodulated·√u` — a Tier-1 surface (u ≥ 1)
//! front-loads harder, a Tier-3 surface (u < 1) gets a smoother
//! curve. σ is deliberately untouched (it is the CVSS/LEF exposure
//! accrual; the tier must not re-price it) and the cost ledger stays
//! on the true η (the cutover identity `η = cutover/X²` is a cost
//! fact, not a schedule-shape knob). First-approximation coupling:
//! risk-driven urgency, not a full causal model.
//!
//! Falsifiability note (PR #9 discipline, adopted): the schedule is a
//! decision aid on contracted assumptions — preregistered baselines
//! ("mitigate immediately" = front-load all; "mitigate at deadline" =
//! back-load all) are priced alongside it in the report, and a run
//! that cannot distinguish schedules reports `Inconclusive`.

use crate::provenance::Provenance;
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// One step of the execution schedule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcStep {
    /// Step index (1-based: step k runs through day k).
    pub step: u32,
    /// The day the step completes (1-based; day 1 = 24 h).
    pub day: u32,
    /// Exposure executed (currency of exposure eliminated).
    pub executed: f64,
    /// Exposure remaining after the step.
    pub remaining_exposure: f64,
    /// Disruption cost of this step's action (η·(Δx)²).
    pub disruption_cost: f64,
    /// Expected loss accrued by holding `remaining` exposure
    /// through the next step (σ·x — the permanent-impact analog).
    pub residual_expected_loss: f64,
}

/// The optimized schedule for one mitigation portfolio.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcSchedule {
    /// Surface of record.
    pub surface_id: String,
    /// Steps, in order (front-loaded per κ).
    pub steps: Vec<AcStep>,
    /// Exposure at the start (currency).
    pub exposure: f64,
    /// The exposure-elimination rate (the AC κ).
    pub kappa: f64,
    /// The daily hazard rate the schedule ran with (σ = LEF/365 —
    /// the documented construction; carried for the cost ledger).
    pub sigma_per_day: f64,
    /// Total disruption cost Σ η(Δx)².
    pub total_disruption: f64,
    /// Total expected-loss accrual Σ σ·x over the schedule.
    pub total_residual_loss: f64,
    /// Schedule cost = disruption + accrual (the exact decomposition).
    pub total_cost: f64,
    /// The horizon the schedule was fitted to, in days.
    pub horizon_days: u32,
    /// The hard deadline the schedule honours (front-load clock), hours.
    pub front_load_deadline_hours: u32,
    /// Preregistered baseline A: mitigate immediately — front-load
    /// everything into day 1. Priced for comparison, recorded.
    pub baseline_immediate_cost: f64,
    /// Preregistered baseline B: mitigate at the deadline — hold the
    /// exposure to the horizon, then act. Priced for comparison.
    pub baseline_deadline_cost: f64,
    /// Whether the optimized schedule beats BOTH baselines on cost
    /// (falsifiability discipline: otherwise the schedule is reported
    /// as not supported — the honest `Inconclusive`).
    pub beats_baselines: bool,
    /// Provenance of the AC adaptation (open methodology).
    pub provenance: Provenance,
}

/// One surface's scheduling inputs — tenant numbers plus the loss
/// volatility from the surface's loss curve.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcInputs {
    /// Surface of record.
    pub surface_id: String,
    /// Exposure to eliminate (currency) — the FAIR-U expected loss on
    /// the schedule horizon.
    pub exposure: f64,
    /// Risk aversion λ (the tenant's risk appetite).
    pub lambda: f64,
    /// Loss volatility per day (currency) — from the loss curve.
    pub sigma_per_day: f64,
    /// Temporary-impact coefficient: full-front-loading the whole
    /// exposure into one step costs exactly the tenant's cutover
    /// cost, so η = cutover/exposure² (documented construction).
    pub eta: f64,
    /// The coupling's urgency multiplier u ∈ [0.5, 2.0]
    /// (`crate::coupling`): the schedule-shape knob only. η enters
    /// the closed form as η_eff = η/u, so κ = κ_unmodulated·√u — a
    /// Tier-1 surface front-loads harder, a Tier-3 surface smoother.
    /// The cost ledger (disruption η(Δx)², the cutover identity,
    /// the baselines) stays on the TRUE η: a cost fact, not a knob.
    /// The uncoupled path schedules at u = 1 (the neutral multiplier).
    pub urgency: f64,
    /// Scheduling horizon, in days (the deadline-bound window).
    pub horizon_days: u32,
    /// The earliest applicable early-warning/notification deadline,
    /// in hours (the front-load clock: the NIS2 24 h early warning
    /// must state containment measures, Art. 23(4) — so step 1 must
    /// land inside it).
    pub front_load_deadline_hours: u32,
}

/// Build the AC inputs from tenant numbers (the η construction is
/// documented here once: front-loading the whole exposure into one
/// step costs exactly the cutover cost the tenant declared).
pub fn ac_inputs_from_tenant(
    surface_id: &str,
    exposure: f64,
    lambda: f64,
    sigma_per_day: f64,
    cutover_cost: f64,
    horizon_days: u32,
    front_load_deadline_hours: u32,
) -> Result<AcInputs, MitredError> {
    if exposure <= 0.0 {
        return Err(MitredError::Economics(format!(
            "surface {surface_id}: exposure {exposure} must be positive to schedule"
        )));
    }
    if cutover_cost <= 0.0 {
        return Err(MitredError::Economics(format!(
            "surface {surface_id}: cutover cost {cutover_cost} must be positive"
        )));
    }
    let eta = cutover_cost / (exposure * exposure);
    assert!(eta.is_finite() && eta > 0.0, "η stays finite and positive");
    Ok(AcInputs {
        surface_id: surface_id.to_string(),
        exposure,
        lambda,
        sigma_per_day,
        eta,
        // The uncoupled default: the neutral multiplier, recorded —
        // never an implied coupling (see `with_urgency`).
        urgency: crate::coupling::DEFAULT_URGENCY,
        horizon_days,
        front_load_deadline_hours,
    })
}

/// Attach the coupling's urgency multiplier — the schedule-shape seam
/// where the matchgorithm k-means tier meets the AC scheduler. Out of
/// bounds (or non-finite) is a typed refusal: an unbounded u would
/// silently re-price the schedule shape past the contracted interval.
pub fn with_urgency(mut inputs: AcInputs, urgency: f64) -> Result<AcInputs, MitredError> {
    if !crate::coupling::is_bounded_urgency(urgency) {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: urgency multiplier {urgency} outside the contracted interval [{}, {}] — the coupling's bounded scaling refuses, it never stretches",
            inputs.surface_id,
            crate::coupling::URGENCY_MIN,
            crate::coupling::URGENCY_MAX
        )));
    }
    inputs.urgency = urgency;
    Ok(inputs)
}

/// The exposure remaining after `k` of `n` steps — the AC closed
/// form in its exponent-stable arrangement:
/// `x_k/X = e^(−κk)·(1 − e^(−2κ(T−k)))/(1 − e^(−2κT))`,
/// which is the sinh ratio without the sinh overflow (κT large
/// collapses to `e^(−κk)`; κ → 0 collapses to the linear schedule,
/// the documented degradation for λ = 0).
#[must_use]
fn remaining_exposure(exposure: f64, k: u32, n: u32, kappa: f64) -> f64 {
    assert!(n >= 1, "at least one step");
    assert!(k <= n, "k within the horizon");
    if !kappa.is_finite() || kappa <= 0.0 {
        // Linear: exposure decays uniformly.
        return exposure * f64::from(n - k) / f64::from(n);
    }
    if k == n {
        return 0.0;
    }
    let big_t = f64::from(n);
    let numerator = (-2.0 * kappa * f64::from(n - k)).exp();
    let denominator = (-2.0 * kappa * big_t).exp();
    assert!(
        numerator <= 1.0 && denominator <= 1.0 && numerator.is_finite() && denominator.is_finite(),
        "exponent arguments stay in the lower half-plane"
    );
    let ratio = (-kappa * f64::from(k)).exp() * (1.0 - numerator) / (1.0 - denominator);
    assert!(
        ratio.is_finite() && (0.0..=1.0).contains(&ratio),
        "decay ratio in [0, 1]"
    );
    exposure * ratio
}

/// The optimized AC schedule for one surface, under the hard deadline
/// constraints. Every refusal is typed; the deadline checks are gates,
/// not decorations.
/// The gate + κ block: deadline feasibility and the decay rate.
fn binding_and_kappa(inputs: &AcInputs) -> Result<(u32, f64), MitredError> {
    validate_inputs(inputs)?;
    let horizon_days = inputs.horizon_days;
    // The first step completes at day 1 (24 h). A front-load clock
    // tighter than one day cannot be honoured by a day-granular
    // schedule — a typed refusal, never a rounding.
    if inputs.front_load_deadline_hours < 24 {
        return Err(MitredError::Economics(format!(
            "surface {}: impossible deadline — the day-granular schedule's first step completes at 24 h, the binding early-warning/notification clock is {} h (shorten nothing silently)",
            inputs.surface_id, inputs.front_load_deadline_hours
        )));
    }
    if f64::from(horizon_days) * 24.0 < f64::from(inputs.front_load_deadline_hours) {
        // The first step completes at day 1 (24 h). A front-load clock
        // below that cannot be honoured on a day-granular schedule.
        return Err(MitredError::Economics(format!(
            "surface {}: impossible deadline — the day-granular schedule's first step completes at 24 h, the binding early-warning/notification deadline is {} h (NIS2/CER/SG-PDPA clocks are documented in the deadline registry; shorten nothing silently)",
            inputs.surface_id, inputs.front_load_deadline_hours
        )));
    }
    let kappa = if inputs.lambda > 0.0 && inputs.sigma_per_day > 0.0 {
        // The coupling's shape knob: η_eff = η/u ⇒ κ_eff =
        // √(λσ²·u/η) = κ_unmodulated·√u (front-load with urgency).
        // The cost ledger below stays on the true η.
        (inputs.lambda * inputs.sigma_per_day * inputs.sigma_per_day * inputs.urgency / inputs.eta)
            .sqrt()
    } else {
        // Documented limit: no risk aversion and/or no volatility →
        // the linear schedule.
        0.0
    };
    if !kappa.is_finite() {
        return Err(MitredError::Economics(format!(
            "surface {}: κ non-finite (λ·σ²/η out of range)",
            inputs.surface_id
        )));
    }
    Ok((horizon_days, kappa))
}

/// The per-step execution loop: the AC trajectory, one step per day.
fn build_ac_steps(inputs: &AcInputs, n: u32, kappa: f64) -> Vec<AcStep> {
    let mut steps = Vec::with_capacity(n as usize);
    let mut prev = inputs.exposure;
    for k in 1..=n {
        let x_after = remaining_exposure(inputs.exposure, k, n, kappa);
        let executed = prev - x_after;
        assert!(executed >= -1e-9, "execution is non-increasing in exposure");
        let disruption = inputs.eta * executed * executed;
        let residual = inputs.sigma_per_day * x_after;
        steps.push(AcStep {
            step: k,
            day: k,
            executed: executed.max(0.0),
            remaining_exposure: x_after,
            disruption_cost: disruption,
            residual_expected_loss: residual,
        });
        prev = x_after;
    }
    assert!(
        (prev.abs() < 1e-6 * inputs.exposure.max(1.0)),
        "the schedule clears the exposure"
    );
    assert_eq!(steps.len(), n as usize, "one step per day");
    steps
}

pub fn optimize_schedule(inputs: &AcInputs) -> Result<AcSchedule, MitredError> {
    let (n, kappa) = binding_and_kappa(inputs)?;
    let steps = build_ac_steps(inputs, n, kappa);
    let total_disruption: f64 = steps.iter().map(|s| s.disruption_cost).sum();
    let total_residual_loss: f64 = steps.iter().map(|s| s.residual_expected_loss).sum();
    // Preregistered baselines (falsifiability discipline, recorded
    // with the schedule — not computed after the fact):
    //   A. mitigate immediately — execute everything in step 1, no
    //      accrual window;
    //   B. mitigate at the deadline — hold the exposure to the
    //      horizon (accrue σ·x every day), then execute in full.
    let execute_all = inputs.eta * inputs.exposure * inputs.exposure;
    let immediate = execute_all;
    let deadline_base =
        (inputs.sigma_per_day * inputs.exposure * f64::from(n) + execute_all).max(0.0);
    let total_cost = total_disruption + total_residual_loss;
    let beats = total_cost < immediate && total_cost < deadline_base && immediate > 0.0;
    assert!(
        total_cost.is_finite() && total_cost >= 0.0,
        "schedule cost finite"
    );
    Ok(AcSchedule {
        surface_id: inputs.surface_id.clone(),
        steps,
        exposure: inputs.exposure,
        kappa,
        sigma_per_day: inputs.sigma_per_day,
        total_disruption,
        total_residual_loss,
        total_cost,
        horizon_days: n,
        front_load_deadline_hours: inputs.front_load_deadline_hours,
        baseline_immediate_cost: immediate,
        baseline_deadline_cost: deadline_base,
        beats_baselines: beats,
        provenance: Provenance::new(
            "Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation",
            "adaptation per docs/economics.md mapping table",
            "temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule",
        ),
    })
}

/// Input validation (typed refusals, one pass).
fn validate_inputs(inputs: &AcInputs) -> Result<(), MitredError> {
    if inputs.lambda < 0.0 || !inputs.lambda.is_finite() {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: risk aversion λ {} must be finite and non-negative",
            inputs.surface_id, inputs.lambda
        )));
    }
    if inputs.sigma_per_day < 0.0 || !inputs.sigma_per_day.is_finite() {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: daily loss vol σ {} must be finite and non-negative",
            inputs.surface_id, inputs.sigma_per_day
        )));
    }
    if !inputs.eta.is_finite() || inputs.eta <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: temporary-impact η {} must be finite and positive",
            inputs.surface_id, inputs.eta
        )));
    }
    if !crate::coupling::is_bounded_urgency(inputs.urgency) {
        return Err(MitredError::InvalidInput(format!(
            "surface {}: urgency multiplier {} must stay inside [{}, {}] (the coupling's bounded scaling)",
            inputs.surface_id,
            inputs.urgency,
            crate::coupling::URGENCY_MIN,
            crate::coupling::URGENCY_MAX
        )));
    }
    if inputs.horizon_days == 0 {
        return Err(MitredError::Economics(format!(
            "surface {}: impossible deadline — the scheduling horizon is zero days",
            inputs.surface_id
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs() -> AcInputs {
        AcInputs {
            surface_id: "phr-vault".to_string(),
            exposure: 100_000.0,
            lambda: 2.0,
            sigma_per_day: 800.0,
            eta: 10_000.0 / (100_000.0 * 100_000.0),
            urgency: crate::coupling::DEFAULT_URGENCY,
            horizon_days: 30,
            front_load_deadline_hours: 24,
        }
    }

    #[test]
    fn schedule_clears_the_exposure_and_costs_sum_exactly() {
        let schedule = optimize_schedule(&inputs()).expect("schedule");
        assert_eq!(schedule.steps.len(), 30);
        let executed_sum: f64 = schedule.steps.iter().map(|s| s.executed).sum();
        assert!(
            (executed_sum - 100_000.0).abs() < 1e-6,
            "steps execute the exposure"
        );
        let cost = schedule.total_disruption + schedule.total_residual_loss;
        assert!(
            (cost - schedule.total_cost).abs() < 1e-6,
            "cost decomposition is exact"
        );
        assert!(schedule.kappa.is_finite() && schedule.kappa > 0.0);
    }

    #[test]
    fn front_loading_is_faster_when_risk_averse() {
        // A schedule must execute more in step 1 than a linear plan
        // would (the κ > 0 front-load), and the first step must land
        // inside the 24 h clock (day 1).
        let schedule = optimize_schedule(&inputs()).expect("schedule");
        let first = &schedule.steps[0];
        assert_eq!(first.day, 1);
        let linear_first_share = 100_000.0 / f64::from(schedule.horizon_days);
        assert!(
            first.executed > linear_first_share,
            "risk-aversion front-loads step 1 ({} vs linear {})",
            first.executed,
            linear_first_share
        );
    }

    #[test]
    fn zero_lambda_degrades_to_the_linear_schedule() {
        let linear = AcInputs {
            lambda: 0.0,
            ..inputs()
        };
        let schedule = optimize_schedule(&linear).expect("linear schedule");
        assert_eq!(schedule.kappa, 0.0);
        let first = &schedule.steps[0];
        let share = 100_000.0 / f64::from(schedule.horizon_days);
        assert!(
            (first.executed - share).abs() / share < 1e-9,
            "linear schedule: uniform daily execution"
        );
    }

    #[test]
    fn impossible_deadlines_are_typed_refusals() {
        // A 6-hour front-load clock cannot be honoured by a
        // day-granular schedule — a typed refusal, never a rounding.
        let hong_kong_style = AcInputs {
            front_load_deadline_hours: 6,
            ..inputs()
        };
        let err = optimize_schedule(&hong_kong_style).expect_err("refused");
        assert!(matches!(err, MitredError::Economics(ref m) if m.contains("impossible deadline")));
        // A zero-day horizon is impossible too.
        let zero = AcInputs {
            horizon_days: 0,
            ..inputs()
        };
        assert!(matches!(
            optimize_schedule(&zero),
            Err(MitredError::Economics(_))
        ));
    }

    #[test]
    fn invalid_parameters_are_typed_refusals() {
        let negative_lambda = AcInputs {
            lambda: -1.0,
            ..inputs()
        };
        assert!(matches!(
            optimize_schedule(&negative_lambda),
            Err(MitredError::InvalidInput(_))
        ));
        let nan_sigma = AcInputs {
            sigma_per_day: f64::NAN,
            ..inputs()
        };
        assert!(matches!(
            optimize_schedule(&nan_sigma),
            Err(MitredError::InvalidInput(_))
        ));
    }

    #[test]
    fn tenant_inputs_build_with_documented_eta() {
        let built = ac_inputs_from_tenant("phr-vault", 120_000.0, 2.0, 900.0, 10_000.0, 30, 24)
            .expect("tenant inputs");
        assert!((built.eta - 10_000.0 / (120_000.0 * 120_000.0)).abs() < 1e-24);
        assert!(built.eta > 0.0 && built.eta.is_finite());
        // The uncoupled path carries the neutral multiplier, recorded.
        assert_eq!(built.urgency, crate::coupling::DEFAULT_URGENCY);
    }

    #[test]
    fn the_urgency_multiplier_modulates_kappa_exactly() {
        // κ_eff = κ·√u for both ends of the contracted interval — a
        // GRADUAL regime (κT ≈ 1.8), so the shape ordering is
        // meaningful: the tests' other fixture (η → 0) sits in the
        // saturated regime where every κ executes everything on day 1.
        let gradual = AcInputs {
            lambda: 2.0,
            sigma_per_day: 0.03,
            eta: 0.5,
            ..inputs()
        };
        let neutral = optimize_schedule(&gradual).expect("neutral schedule");
        let front = optimize_schedule(&with_urgency(gradual.clone(), 2.0).expect("tier-1 u"))
            .expect("front-loaded schedule");
        let smooth = optimize_schedule(&with_urgency(gradual.clone(), 0.5).expect("tier-3 u"))
            .expect("smoothed schedule");
        for schedule in [&neutral, &front, &smooth] {
            assert!(
                schedule.steps.iter().all(|s| s.disruption_cost.is_finite()),
                "the ledger stays finite under modulation"
            );
            assert!(
                (schedule.total_disruption + schedule.total_residual_loss - schedule.total_cost)
                    .abs()
                    < 1e-6,
                "cost decomposition stays exact under modulation"
            );
        }
        assert!((front.kappa - neutral.kappa * 2.0_f64.sqrt()).abs() < 1e-9);
        assert!((smooth.kappa - neutral.kappa * 0.5_f64.sqrt()).abs() < 1e-9);
        // Front-loading means MORE execution in step 1; the smoothed
        // tier schedules LESS than the neutral κ.
        assert!(front.steps[0].executed > neutral.steps[0].executed);
        assert!(smooth.steps[0].executed < neutral.steps[0].executed);
        // The cost facts the tier must NOT re-price: the baselines
        // stay on the true η (the cutover identity), identical values.
        assert_eq!(
            front.baseline_immediate_cost,
            neutral.baseline_immediate_cost
        );
        assert_eq!(
            smooth.baseline_deadline_cost,
            neutral.baseline_deadline_cost
        );
    }

    #[test]
    fn out_of_bounds_urgency_is_a_typed_refusal() {
        for u in [0.4, 2.1, -1.0, f64::NAN, f64::INFINITY] {
            assert!(
                matches!(with_urgency(inputs(), u), Err(MitredError::InvalidInput(_))),
                "u {u} refused at the seam"
            );
            // Direct construction is caught by the single-pass
            // validation too (the boundary stands even when the
            // builder is bypassed).
            let direct = AcInputs {
                urgency: u,
                ..inputs()
            };
            assert!(
                matches!(
                    optimize_schedule(&direct),
                    Err(MitredError::InvalidInput(_))
                ),
                "u {u} refused at the validation pass"
            );
        }
    }

    #[test]
    fn deadline_horizon_wins_over_the_quarter() {
        // A binding final-report window of 30 days must be honoured:
        // the schedule's horizon is 30 days, its last step day 30.
        let schedule = optimize_schedule(&inputs()).expect("schedule");
        assert_eq!(schedule.horizon_days, 30);
        assert_eq!(schedule.steps.last().expect("tail").day, 30);
        assert_eq!(schedule.front_load_deadline_hours, 24);
    }
}

/// The urgency multiplier's property contract at the schedule seam:
/// any u in the contracted interval schedules, κ scales exactly by
/// √u inside the [κ·√u_min, κ·√u_max] cone, the trajectory clears the
/// exposure, and the cost ledger stays on the true η. Property tests
/// at the coupling's trust boundary (the MATCHGOITHM-AC proptest
/// suite, mirrored in `crate::coupling`).
#[cfg(test)]
mod prop_suite {
    use super::*;
    use proptest::prelude::*;

    /// The baseline scheduling inputs (the tests' neutral fixture,
    /// self-contained here: the urgency is the value under test).
    fn baseline(lambda: f64) -> AcInputs {
        AcInputs {
            surface_id: "phr-vault".to_string(),
            exposure: 100_000.0,
            lambda,
            sigma_per_day: 800.0,
            eta: 10_000.0 / (100_000.0 * 100_000.0),
            urgency: crate::coupling::DEFAULT_URGENCY,
            horizon_days: 30,
            front_load_deadline_hours: 24,
        }
    }

    proptest! {
        #[test]
        fn urgency_modulates_the_schedule_within_the_contracted_cone(
            u in crate::coupling::URGENCY_MIN..=crate::coupling::URGENCY_MAX,
            lambda in 0.01f64..10.0,
        ) {
            prop_assume!(u.is_finite());
            let inputs = with_urgency(baseline(lambda), u)
                .map_err(|e| TestCaseError::fail(format!("urgency seam refused {u}: {e}")))?;
            let neutral = optimize_schedule(&baseline(lambda))
                .map_err(|e| TestCaseError::fail(format!("neutral schedule failed: {e}")))?;
            let schedule = optimize_schedule(&inputs)
                .map_err(|e| TestCaseError::fail(format!("schedule failed: {e}")))?;
            // The κ cone: κ_eff = κ·√u exactly (η_eff = η/u in the
            // closed form), the front-loaded shape inside the bounds.
            prop_assert!((schedule.kappa - neutral.kappa * u.sqrt()).abs() < 1e-9,
                "κ_eff {} = κ·√u (neutral κ {})", schedule.kappa, neutral.kappa);
            // The trajectory clears the exposure on any tier.
            let executed: f64 = schedule.steps.iter().map(|s| s.executed).sum();
            prop_assert!((executed - inputs.exposure).abs() < 1e-6,
                "the modulated schedule executes the exposure (Σexecuted {executed})");
            // The ledger stays on the true η: identical baseline
            // immediates across every u (a cost fact, not a knob).
            prop_assert_eq!(schedule.baseline_immediate_cost, neutral.baseline_immediate_cost);
            // Costs finite and exact in decomposition.
            prop_assert!((schedule.total_disruption + schedule.total_residual_loss
                - schedule.total_cost).abs() < 1e-6, "cost decomposition exact");
            prop_assert!(schedule.total_cost.is_finite(), "total cost finite");
        }

        #[test]
        fn out_of_bounds_urgency_is_always_refused(
            under in -10.0f64..crate::coupling::URGENCY_MIN,
            over in crate::coupling::URGENCY_MAX..10.0f64,
        ) {
            prop_assert!(matches!(
                with_urgency(baseline(2.0), under),
                Err(MitredError::InvalidInput(_))
            ));
            prop_assert!(matches!(
                with_urgency(baseline(2.0), over),
                Err(MitredError::InvalidInput(_))
            ));
        }
    }
}
