//! Board-facing Almgren-Chriss execution timeline (Leo directive,
//! 2026-12-18): directors get, per material exposure, an optimal
//! mitigation trajectory, an execute-by date, a cost-of-delay curve
//! and the stated consequences of inaction — in the validated
//! dictionary's common language, with calibration explicit on every
//! figure. Board artefact first; engineering detail beneath it, not
//! instead of it. Design record: `docs/board-timeline.md`.
//!
//! Mapping: position = open exposure; market impact = disruption /
//! rushed-change cost of mitigating fast (temporary) and lasting
//! disruption (permanent); volatility = exploitation/threat dynamics
//! over the exposure window. The model, objective, optimisation and
//! execute-by derivation are documented in [`model`].
//!
//! Honesty rules, inherited from `mitred-hybrid` / `mitred-pdf`:
//! every numeric input is a [`CalibratedF64`] (no bare numbers),
//! calibration propagates worst-first, a refused input refuses the
//! whole computation, uncalibrated inputs produce a banner that
//! cannot be omitted (type-enforced in [`render::BoardSection`]),
//! and no date is fabricated — every date is the caller-supplied
//! start date plus a derived offset, with inputs printed alongside.
//! Dictionary references are emitted only for term ids that exist in
//! `mitred-pdf` dictionary v1.0.0; missing terms are a recorded
//! proposal ([`render::PROPOSED_DICTIONARY_TERMS`]), never emitted.

#![forbid(unsafe_code)]

pub mod calibration;
pub mod date;
pub mod model;
pub mod render;

pub use calibration::{CalibratedF64, CalibrationState};
pub use date::Date;
pub use model::{
    BindingConstraint, BoardInputs, BoardTimeline, CostOfDelayPoint, Currency, Deadline, ExecuteBy,
    FindingStatus, SensitivityRow, Trajectory, TrajectoryPoint, compute_timeline,
    temporary_impact_from_cutover,
};
pub use render::{BoardSection, build_board_section};

use std::fmt;

/// Typed refusals. Fail-closed throughout: invalid inputs, refused
/// calibration, impossible deadlines and unknown dictionary terms
/// are errors with reasons, never quietly rounded plans.
#[derive(Debug, Clone, PartialEq)]
pub enum BoardError {
    /// An input carried `CalibrationState::Refused`; the whole
    /// computation is refused, naming the field.
    Refused { field: &'static str, reason: String },
    /// A numeric input was non-finite or out of its stated range.
    InvalidNumber { field: &'static str, value: f64 },
    /// A required text field was empty or malformed.
    InvalidText { field: &'static str, reason: String },
    /// The horizon cannot honour the stated deadline/window.
    ImpossibleDeadline { reason: String },
    /// The optimiser produced a path that failed shape validation;
    /// it is refused rather than emitted.
    InfeasibleTrajectory { reason: String },
    /// The artefact could not be rendered as stated.
    RenderRefused { reason: String },
}

impl fmt::Display for BoardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BoardError::Refused { field, reason } => {
                write!(
                    f,
                    "refused: input {field} carries refused calibration ({reason})"
                )
            }
            BoardError::InvalidNumber { field, value } => {
                write!(f, "invalid number for {field}: {value}")
            }
            BoardError::InvalidText { field, reason } => {
                write!(f, "invalid text for {field}: {reason}")
            }
            BoardError::ImpossibleDeadline { reason } => {
                write!(f, "impossible deadline: {reason}")
            }
            BoardError::InfeasibleTrajectory { reason } => {
                write!(f, "infeasible trajectory: {reason}")
            }
            BoardError::RenderRefused { reason } => {
                write!(f, "render refused: {reason}")
            }
        }
    }
}

impl std::error::Error for BoardError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{
        KNOWN_DICTIONARY_TERMS, PROPOSED_DICTIONARY_TERMS, validate_dictionary_refs,
    };

    fn uncal(value: f64) -> CalibratedF64 {
        CalibratedF64::uncalibrated(value, "illustrative test input, not fitted to loss data")
            .expect("uncalibrated input")
    }

    /// Small hand-computable fixture: X=100, η=0.01 (cutover 100),
    /// h=0.02/day, N=2. One interior point x₁ with closed form
    /// x₁ = (2ηX − h)/(4η + 2λσ²/X).
    fn hand_inputs(lambda: f64, sigma: f64, hazard: f64) -> BoardInputs {
        BoardInputs {
            exposure_id: "hand-case".to_string(),
            title: "Hand case".to_string(),
            status: FindingStatus::Candidate,
            currency: Currency::Eur,
            start_date: Date::parse("2026-12-18").expect("date"),
            horizon_days: 2,
            deadline: None,
            exposure: uncal(100.0),
            hazard_per_day: uncal(hazard),
            volatility_per_sqrt_day: uncal(sigma),
            risk_aversion: uncal(lambda),
            temporary_impact_eta: uncal(0.01),
            permanent_impact_gamma: uncal(0.0),
            delay_threshold: uncal(1.0),
            consequence_notes: vec![],
        }
    }

    /// Board-scale fixture (also the payment-processor worked
    /// scenario's numbers): X=EUR 1,000,000, cutover EUR 400,000
    /// (η=4e-7), γ=1e-7, h=0.001/day, σ=0.03, λ=2, N=30,
    /// threshold EUR 10,000. All illustrative, all UNCALIBRATED.
    fn board_inputs() -> BoardInputs {
        let exposure = uncal(1_000_000.0);
        let eta = temporary_impact_from_cutover(&uncal(400_000.0), &exposure).expect("eta");
        BoardInputs {
            exposure_id: "board-fixture".to_string(),
            title: "Board fixture exposure".to_string(),
            status: FindingStatus::Candidate,
            currency: Currency::Eur,
            start_date: Date::parse("2026-12-18").expect("date"),
            horizon_days: 30,
            deadline: None,
            exposure,
            hazard_per_day: uncal(0.001),
            volatility_per_sqrt_day: uncal(0.03),
            risk_aversion: uncal(2.0),
            temporary_impact_eta: eta,
            permanent_impact_gamma: uncal(1e-7),
            delay_threshold: uncal(10_000.0),
            consequence_notes: vec![],
        }
    }

    #[test]
    fn trajectory_hand_case_risk_neutral_vs_risk_averse() {
        // Risk-neutral (λ=0), h=0.02: x₁ = (2·0.01·100 − 0.02)/(4·0.01)
        // = 1.98/0.04 = 49.5 — front-loaded past the linear 50,
        // because expected-loss accrual is a real cost even at λ=0.
        let neutral = compute_timeline(&hand_inputs(0.0, 0.1, 0.02)).expect("timeline");
        let x1_neutral = neutral.trajectory.points[1].remaining_exposure;
        assert!((x1_neutral - 49.5).abs() < 1e-9, "x1 neutral {x1_neutral}");
        // Risk-averse (λ=10, σ=0.1): b = λσ²/X = 0.001,
        // x₁ = 1.98/(0.04 + 0.002) = 47.142857… — strictly more
        // front-loaded than risk-neutral. Volatility only bites
        // through λ: at λ=0 the σ above changed nothing.
        let averse = compute_timeline(&hand_inputs(10.0, 0.1, 0.02)).expect("timeline");
        let x1_averse = averse.trajectory.points[1].remaining_exposure;
        assert!(
            (x1_averse - 1.98 / 0.042).abs() < 1e-9,
            "x1 averse {x1_averse}"
        );
        assert!(x1_averse < x1_neutral && x1_neutral < 50.0);
        // λ=0 and h=0 is the ac.rs limit: the linear schedule.
        let linear = compute_timeline(&hand_inputs(0.0, 0.0, 0.0)).expect("timeline");
        assert!((linear.trajectory.points[1].remaining_exposure - 50.0).abs() < 1e-9);
        // Dates derive from the caller-supplied start, no clock.
        assert_eq!(neutral.trajectory.points[2].date.to_string(), "2026-12-20");
        assert_eq!(neutral.trajectory.cleared_offset_days, 2);
    }

    #[test]
    fn permanent_impact_prices_the_change_not_the_pace() {
        // γ adds (γ/2)X² to total cost and moves no trajectory point
        // (classic AC telescoping, stated in the docs).
        let mut with_gamma = hand_inputs(10.0, 0.1, 0.02);
        with_gamma.permanent_impact_gamma = uncal(0.004); // (0.004/2)·100² = 20
        let base = compute_timeline(&hand_inputs(10.0, 0.1, 0.02)).expect("timeline");
        let priced = compute_timeline(&with_gamma).expect("timeline");
        for (a, b) in base
            .trajectory
            .points
            .iter()
            .zip(priced.trajectory.points.iter())
        {
            assert_eq!(a.remaining_exposure, b.remaining_exposure);
        }
        assert!((priced.trajectory.permanent_impact - 20.0).abs() < 1e-9);
        assert!((priced.trajectory.total_cost - base.trajectory.total_cost - 20.0).abs() < 1e-9);
    }

    #[test]
    fn trajectory_shape_holds_across_parameter_grid() {
        // Deterministic grid sweep: every emitted trajectory is
        // non-increasing, non-negative, clears by the horizon, and
        // mitigates exactly X in total — including the early-clear
        // (active-set) regime at high hazard.
        for &hazard in &[0.0, 0.001, 0.05, 0.5, 1.0] {
            for &lambda in &[0.0, 0.5, 5.0, 50.0] {
                for &sigma in &[0.0, 0.03, 0.3] {
                    let mut inputs = board_inputs();
                    inputs.hazard_per_day = uncal(hazard);
                    inputs.risk_aversion = uncal(lambda);
                    inputs.volatility_per_sqrt_day = uncal(sigma);
                    let timeline = compute_timeline(&inputs).expect("timeline");
                    let points = &timeline.trajectory.points;
                    assert_eq!(points.len(), 31);
                    let mut mitigated = 0.0;
                    for k in 1..points.len() {
                        assert!(
                            points[k].remaining_exposure <= points[k - 1].remaining_exposure,
                            "non-increasing h={hazard} λ={lambda} σ={sigma} k={k}"
                        );
                        assert!(points[k].remaining_exposure >= 0.0);
                        mitigated += points[k].mitigated_in_step;
                    }
                    assert!((mitigated - 1_000_000.0).abs() < 1e-6);
                    assert_eq!(points[30].remaining_exposure, 0.0);
                    assert!(timeline.trajectory.total_cost.is_finite());
                }
            }
        }
        // Extreme hazard clears on day 1 rather than emitting a
        // negative or rising path.
        let mut inputs = board_inputs();
        inputs.hazard_per_day = uncal(1.0);
        let timeline = compute_timeline(&inputs).expect("timeline");
        assert_eq!(timeline.trajectory.cleared_offset_days, 1);
    }

    #[test]
    fn deadline_binding_and_impossible_deadline_refusal() {
        // Horizon beyond the stated deadline: typed refusal.
        let mut impossible = board_inputs();
        impossible.deadline = Some(Deadline {
            offset_days: 14,
            basis: "illustrative stated deadline".to_string(),
        });
        assert!(matches!(
            compute_timeline(&impossible),
            Err(BoardError::ImpossibleDeadline { .. })
        ));
        // Deadline inside the horizon with a threshold that never
        // binds: execute-by is deadline-bound, last start leaving
        // one execution day (offset 29 of 30), date derived.
        let mut bound = board_inputs();
        bound.deadline = Some(Deadline {
            offset_days: 30,
            basis: "illustrative stated deadline".to_string(),
        });
        bound.delay_threshold = uncal(1e12);
        let timeline = compute_timeline(&bound).expect("timeline");
        assert_eq!(timeline.execute_by.binding, BindingConstraint::Deadline);
        assert_eq!(timeline.execute_by.offset_days, 29);
        assert_eq!(timeline.execute_by.date.to_string(), "2027-01-16");
        assert_eq!(
            timeline.deadline_date.expect("date").to_string(),
            "2027-01-17"
        );
        // Same numbers without a deadline: horizon binds instead.
        let mut horizon_bound = board_inputs();
        horizon_bound.delay_threshold = uncal(1e12);
        let timeline = compute_timeline(&horizon_bound).expect("timeline");
        assert_eq!(timeline.execute_by.binding, BindingConstraint::Horizon);
        assert_eq!(timeline.execute_by.offset_days, 29);
        // A deadline without a stated basis is a fabricated date.
        let mut unsourced = board_inputs();
        unsourced.deadline = Some(Deadline {
            offset_days: 30,
            basis: "  ".to_string(),
        });
        assert!(matches!(
            compute_timeline(&unsourced),
            Err(BoardError::InvalidText { .. })
        ));
    }

    #[test]
    fn cost_of_delay_is_monotone_and_zero_at_zero() {
        let timeline = compute_timeline(&board_inputs()).expect("timeline");
        let curve = &timeline.cost_of_delay;
        assert_eq!(curve.len(), 30); // defer 0..=29 against the 30-day window
        assert_eq!(curve[0].incremental_cost, 0.0);
        for pair in curve.windows(2) {
            assert!(
                pair[1].incremental_cost >= pair[0].incremental_cost,
                "Δ non-decreasing at t={}",
                pair[1].defer_days
            );
            // Components sum to the total (decomposition is exact).
            let p = &pair[1];
            let sum = p.deferral_expected_loss + p.deferral_risk_penalty + p.compression_cost;
            assert!((sum - p.incremental_cost).abs() < 1e-6);
        }
        // Hand-checked landmarks (independent arithmetic, doc table):
        // Δ(1) ≈ EUR 2,809; Δ(7) ≈ EUR 19,924; Δ(14) ≈ EUR 41,962.
        assert!((curve[1].incremental_cost - 2_808.79).abs() < 1.0);
        assert!((curve[7].incremental_cost - 19_923.85).abs() < 1.0);
        assert!((curve[14].incremental_cost - 41_961.92).abs() < 1.0);
    }

    #[test]
    fn execute_by_derivation_and_volatility_sensitivity() {
        // Threshold EUR 10,000: Δ(3) ≈ 8,449 ≤ 10,000 < Δ(4), so
        // execute-by is start + 3 days = 2026-12-21, threshold-bound.
        let timeline = compute_timeline(&board_inputs()).expect("timeline");
        assert_eq!(timeline.execute_by.offset_days, 3);
        assert_eq!(timeline.execute_by.date.to_string(), "2026-12-21");
        assert_eq!(
            timeline.execute_by.binding,
            BindingConstraint::CostThreshold
        );
        assert!(timeline.execute_by.delay_cost_at_execute_by <= 10_000.0);
        assert!(timeline.execute_by.delay_cost_next_day.expect("next") > 10_000.0);
        // Sensitivity: σ halved relaxes to day 6, σ doubled pulls
        // to day 1, hazard doubled to day 2 (hand-checked).
        let offsets: Vec<u32> = timeline
            .sensitivity
            .iter()
            .map(|row| row.execute_by_offset_days)
            .collect();
        assert_eq!(offsets, vec![6, 3, 1, 2]);
        // Monotone in volatility: higher σ never relaxes the date.
        assert!(offsets[0] >= offsets[1] && offsets[1] >= offsets[2]);
    }

    #[test]
    fn renderer_calibration_banner_and_dictionary_refs() {
        let section = build_board_section(&board_inputs()).expect("section");
        let md = section.to_markdown();
        // Uncalibrated inputs: banner present, cannot be omitted,
        // and every figure labelled.
        assert!(section.banner().contains("UNCALIBRATED"));
        assert!(md.contains(section.banner()));
        assert!(md.contains("Execute by 2026-12-21"));
        assert!(md.contains("[UNCALIBRATED]"));
        assert!(md.contains("Consequences of inaction"));
        assert!(md.contains("What would change this advice"));
        // Every [[term-id]] emitted exists in dictionary v1.0.0.
        validate_dictionary_refs(&md).expect("all refs known");
        for (proposed_id, _, _) in PROPOSED_DICTIONARY_TERMS {
            assert!(
                !KNOWN_DICTIONARY_TERMS.contains(proposed_id),
                "proposed term {proposed_id} must not already exist"
            );
            assert!(
                !md.contains(&format!("[[{proposed_id}]]")),
                "proposed term {proposed_id} must not be emitted as a ref"
            );
        }
        // JSON carries banner + calibration on figures.
        let json = section.to_json().expect("json");
        assert!(json.contains("\"banner\""));
        assert!(json.contains("UNCALIBRATED"));
        assert!(json.contains("\"calibration\""));
        assert!(json.contains("\"state\": \"uncalibrated\""));
        // Calibrated inputs: banner names evidence instead.
        let mut calibrated = board_inputs();
        let ev = |v: f64| {
            CalibratedF64::calibrated(v, "fitted to named test evidence").expect("calibrated")
        };
        calibrated.exposure = ev(1_000_000.0);
        calibrated.hazard_per_day = ev(0.001);
        calibrated.volatility_per_sqrt_day = ev(0.03);
        calibrated.risk_aversion = ev(2.0);
        calibrated.temporary_impact_eta = ev(4e-7);
        calibrated.permanent_impact_gamma = ev(1e-7);
        calibrated.delay_threshold = ev(10_000.0);
        let section = build_board_section(&calibrated).expect("section");
        assert!(section.banner().contains("CALIBRATED"));
        assert!(section.banner().contains("fitted to named test evidence"));
        assert!(!section.to_markdown().contains("[[uncalibrated]]"));
    }

    #[test]
    fn refusals_are_typed_and_fail_closed() {
        // Refused calibration on any input refuses the whole thing.
        let mut refused = board_inputs();
        refused.hazard_per_day =
            CalibratedF64::refused(0.001, "no basis stated").expect("refused input");
        assert!(matches!(
            compute_timeline(&refused),
            Err(BoardError::Refused {
                field: "hazard_per_day",
                ..
            })
        ));
        // Invalid numbers, one per field class.
        for mutate in [
            (|i: &mut BoardInputs| i.exposure = uncal(0.0)) as fn(&mut BoardInputs),
            |i: &mut BoardInputs| i.hazard_per_day = uncal(1.5),
            |i: &mut BoardInputs| i.hazard_per_day = uncal(f64::NAN),
            |i: &mut BoardInputs| i.volatility_per_sqrt_day = uncal(-0.1),
            |i: &mut BoardInputs| i.risk_aversion = uncal(-1.0),
            |i: &mut BoardInputs| i.temporary_impact_eta = uncal(0.0),
            |i: &mut BoardInputs| i.permanent_impact_gamma = uncal(-1e-7),
            |i: &mut BoardInputs| i.delay_threshold = uncal(-1.0),
            |i: &mut BoardInputs| i.horizon_days = 0,
        ] {
            let mut inputs = board_inputs();
            mutate(&mut inputs);
            assert!(compute_timeline(&inputs).is_err(), "refused: {inputs:?}");
        }
        // Unknown dictionary term in a consequence note refuses.
        let mut bad_note = board_inputs();
        bad_note.consequence_notes = vec!["See [[execute-by-date]] for details.".to_string()];
        assert!(matches!(
            build_board_section(&bad_note),
            Err(BoardError::InvalidText { .. })
        ));
        // Calibrated without evidence cannot be constructed or
        // deserialized.
        assert!(CalibrationState::calibrated("").is_err());
        let forged: Result<CalibratedF64, _> = serde_json::from_str(
            r#"{"value": 1.0, "calibration": {"state": "calibrated", "justification": ""}}"#,
        );
        assert!(forged.is_err());
        // A bare number cannot deserialize as an input.
        let bare: Result<CalibratedF64, _> = serde_json::from_str("1.0");
        assert!(bare.is_err());
    }

    /// Leo's worked scenario (2026-12-18): a payment processor shows
    /// a payment as not received; the policy engine failed half-open
    /// (degraded enforcement, inconsistent state — neither
    /// [[fail-closed]] nor cleanly open); the bank confirms the
    /// transaction never went through. Board question: consequences
    /// if this is not dealt with for a month? Illustrative inputs,
    /// all UNCALIBRATED; the scenario is a fixture, not a client.
    fn payment_processor_scenario() -> BoardInputs {
        let mut inputs = board_inputs();
        inputs.exposure_id = "payment-processor-half-open".to_string();
        inputs.title =
            "Payment processor policy engine failed half-open: payment shown as not received"
                .to_string();
        inputs.consequence_notes = vec![
            "The failure is half-open: enforcement was degraded and state is \
             inconsistent — neither [[fail-closed]] (refusing what cannot be proven \
             safe) nor cleanly open. Half-open is the boundary failure the \
             [[fail-closed]] ruling exists to prevent: the system kept answering \
             while no longer able to prove its answers."
                .to_string(),
            "Reconciliation inconsistency compounds daily: processor records show \
             payments not received that the bank confirms never went through, so \
             ledgers disagree and every day adds records that must be untangled \
             by hand before they can be trusted."
                .to_string(),
            "Replay and double-processing risk: a payment whose true state is \
             unknown may be retried by the customer or re-submitted by automation; \
             if the original later settles, the customer is charged twice and the \
             refund path itself becomes an [[attack-surface]] dispute."
                .to_string(),
            "Regulatory exposure is PCI DSS / NIS2-class: a payment path that \
             cannot prove its own state invites findings on integrity, logging and \
             incident handling. This page prices none of that in money and states \
             no regulatory deadline — any clock must be supplied with its basis."
                .to_string(),
            "Customer trust: 'payment not received' for money the bank says never \
             moved is the visible symptom; a month of it converts a defect into a \
             reputation, and support contacts become evidence in any later dispute."
                .to_string(),
        ];
        inputs
    }

    #[test]
    fn payment_processor_half_open_scenario_one_month() {
        let section = build_board_section(&payment_processor_scenario()).expect("section");
        let timeline = section.timeline();
        // One-month window: cost-of-delay curve runs to deferring
        // 29 of 30 days; execute-by is day 3 on the stated
        // illustrative threshold (derivation pinned above).
        assert_eq!(timeline.horizon_days, 30);
        assert_eq!(timeline.cost_of_delay.len(), 30);
        assert_eq!(timeline.execute_by.date.to_string(), "2026-12-21");
        // Do-nothing for the month: p = 1 − e^(−0.001·30) ≈ 2.96%,
        // expected loss ≈ EUR 29,554 [UNCALIBRATED] — printed in the
        // consequences, with the scenario's own notes alongside.
        let md = section.to_markdown();
        assert!(
            md.contains("2.96%") || md.contains("3.0%"),
            "do-nothing probability: {md}"
        );
        assert!(md.contains("EUR 29,554"));
        for phrase in [
            "half-open",
            "[[fail-closed]]",
            "Reconciliation inconsistency",
            "double-processing",
            "PCI DSS / NIS2-class",
            "Customer trust",
            "UNCALIBRATED",
        ] {
            assert!(md.contains(phrase), "scenario page contains {phrase:?}");
        }
        validate_dictionary_refs(&md).expect("all refs known");
        // Illustrative inputs stay labelled in JSON too.
        let json = section.to_json().expect("json");
        assert!(json.contains("payment-processor-half-open"));
        assert!(json.contains("\"state\": \"uncalibrated\""));
    }
}
