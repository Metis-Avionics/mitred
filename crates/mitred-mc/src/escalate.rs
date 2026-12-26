//! Self-healing estimation: escalation, triangulation, provenance.
//!
//! Leo's directive (2026-12-18): "The entire process should be
//! self-healing, so if we get an uncalibrated or unsupported or
//! inconclusive effort we make a best effort estimate because MC
//! gives us antithetic pairs and enough data alongside the BSM and
//! AC Scheduler, meaning that we can also self-calibrate the answers
//! autonomously."
//!
//! The pushback built into this module, accepted with the build:
//!
//! - **Escalation heals computation, not calibration.** An
//!   inconclusive run escalates automatically — more antithetic
//!   paths under a bounded budget — until it converges or the budget
//!   is spent, and then returns a best-effort estimate carrying its
//!   value, interval, provenance and labelled confidence. A board
//!   never hears a bare "inconclusive"; it hears a number, how much
//!   evidence stands behind it, and what would settle it.
//! - **Internal consistency is not empirical calibration.**
//!   Cross-engine agreement proves the maths coheres; it says
//!   nothing about whether frequency inputs match reality. The
//!   calibration state of an escalated estimate is the worst of its
//!   inputs, unchanged by any number of paths or by triangulation.
//!   Calibration upgrades only on settled outcomes, in
//!   `mitred-calibrate`, behind its evidence floor.
//! - **Divergences are findings, never averages.** When two engines
//!   price the same quantity far apart (the HL case: BSM theta
//!   understated cash delay cost >10x against the AC accrual,
//!   because cyber loss arrives by jump and BSM diffuses), the
//!   divergence is named, an owning engine is assigned per quantity,
//!   and no blended figure is produced. Averaging two engines into
//!   false confidence is refused by construction: the triangulation
//!   record has no blended-value field.

use crate::{
    CalibrationState, ConvergenceVerdict, DistributionSummary, McConfig, McError, run_antithetic,
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

// ---------------------------------------------------------------------
// Escalation policy.
// ---------------------------------------------------------------------

/// Bounded escalation budget. Every bound is a hard stop, checked
/// before a round starts; past budget the loop either returns its
/// best effort labelled as such or refuses typed, per
/// `require_converged` — it never silently truncates and never
/// claims convergence it did not earn.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EscalationPolicy {
    /// Maximum escalation rounds after the initial run (≥ 0).
    pub max_rounds: u32,
    /// Path multiplier per round (> 1; applied to pairs per batch).
    pub growth_factor: u64,
    /// Hard cap on paths in any single round. Also bounded by the
    /// crate cap [`crate::MAX_PATHS`]; the smaller wins.
    pub max_paths_per_round: u64,
    /// Optional wall-clock budget for the whole escalation, checked
    /// between rounds. `None` means paths/rounds are the only bound.
    pub max_wall_ms: Option<u64>,
    /// When true, exhausting the budget without convergence is a
    /// typed refusal. When false (the board-facing default), the
    /// best-effort estimate is returned with
    /// [`ConfidenceLabel::BestEffortInconclusive`] — a number with
    /// provenance, never a bare "inconclusive".
    pub require_converged: bool,
}

impl Default for EscalationPolicy {
    /// Four rounds of 4x growth from the small-path default reaches
    /// ~2M requested paths, so the crate cap binds first in
    /// practice; the budget is stated, not implied.
    fn default() -> Self {
        Self {
            max_rounds: 4,
            growth_factor: 4,
            max_paths_per_round: crate::MAX_PATHS,
            max_wall_ms: None,
            require_converged: false,
        }
    }
}

impl EscalationPolicy {
    pub fn validate(&self) -> Result<(), McError> {
        if self.growth_factor < 2 {
            return Err(crate::invalid(
                "escalation growth_factor must be at least 2 (a round that does not grow heals nothing)",
            ));
        }
        if self.max_paths_per_round == 0 {
            return Err(crate::invalid(
                "escalation max_paths_per_round must be positive; a zero budget is a refusal, stated as one",
            ));
        }
        Ok(())
    }
}

/// Why escalation ran (or would run). Recorded in provenance so a
/// reader can see which weakness the loop was healing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EscalationTrigger {
    /// Convergence verdict was `Inconclusive` at the stated tolerance.
    Inconclusive,
    /// Inputs carry no settled-outcome evidence. Escalation tightens
    /// the computation; the calibration label does not move.
    Uncalibrated,
    /// A quantity is unsupported by one engine and must be carried
    /// by the owning engine (see triangulation).
    Unsupported,
}

/// Labelled confidence on every escalated estimate. There is no
/// variant for a bare inconclusive with no number attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConfidenceLabel {
    /// Earned convergence at the stated tolerance within budget.
    Converged,
    /// Budget spent without earning convergence. The value and
    /// interval are the best effort the budget bought; the label
    /// says so wherever the number travels.
    BestEffortInconclusive,
}

impl ConfidenceLabel {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Converged => "CONVERGED",
            Self::BestEffortInconclusive => "BEST_EFFORT_INCONCLUSIVE",
        }
    }
}

/// One escalation round's evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EscalationRound {
    pub round: u32,
    pub paths_run: u64,
    pub pairs: u64,
    pub mean: f64,
    pub standard_error: f64,
    pub relative_standard_error: Option<f64>,
    pub effective_paths: f64,
    pub verdict: ConvergenceVerdict,
}

/// Provenance for one estimate: inputs, engines, rounds,
/// agreement/divergence, calibration state. This is the record that
/// flows into the report schema annex; the board layer carries the
/// decision in executive language only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EstimateProvenance {
    /// What was estimated, in words ("expected annual loss").
    pub quantity: String,
    pub value: f64,
    pub unit: String,
    pub ci95_low: f64,
    pub ci95_high: f64,
    pub confidence: ConfidenceLabel,
    /// Worst of the inputs, unchanged by escalation or agreement.
    pub calibration_state: CalibrationState,
    pub triggers: Vec<EscalationTrigger>,
    pub rounds: Vec<EscalationRound>,
    /// Engines that priced this quantity (triangulation fills this).
    pub engines: Vec<String>,
    /// Named divergences against other engines, if any.
    pub divergences: Vec<DivergenceFinding>,
    /// What would settle this estimate empirically.
    pub settles_with: String,
}

/// An escalated estimate: the final distribution plus its provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EscalatedEstimate {
    pub summary: DistributionSummary,
    pub provenance: EstimateProvenance,
}

/// Run an antithetic estimator, escalating paths automatically while
/// the verdict is inconclusive and budget remains.
///
/// `calibration_inputs` are combined worst-first; escalation never
/// raises the result. `settles_with` names the empirical evidence
/// that would calibrate the estimate (settled outcomes), printed in
/// provenance so "uncalibrated" always arrives with its remedy.
///
/// # Errors
/// Invalid policy/config, a non-finite estimator value (unsupported
/// shapes fail closed — no number is fabricated), or budget
/// exhaustion under `require_converged`.
#[allow(clippy::too_many_arguments)]
pub fn escalate_estimate<F>(
    quantity: &str,
    unit: &str,
    dim: usize,
    base_config: &McConfig,
    policy: &EscalationPolicy,
    calibration_inputs: &[CalibrationState],
    settles_with: &str,
    f: F,
) -> Result<EscalatedEstimate, McError>
where
    F: Fn(&[f64]) -> Result<f64, McError> + Sync,
{
    policy.validate()?;
    base_config.validate()?;
    if quantity.trim().is_empty() || unit.trim().is_empty() || settles_with.trim().is_empty() {
        return Err(crate::invalid(
            "escalated estimate requires quantity, unit and settles_with — provenance is not optional",
        ));
    }
    let calibration_state = CalibrationState::worst_of(calibration_inputs);
    let mut triggers = Vec::new();
    if calibration_state == CalibrationState::Uncalibrated {
        triggers.push(EscalationTrigger::Uncalibrated);
    }
    let started = Instant::now();
    let path_cap = policy.max_paths_per_round.min(crate::MAX_PATHS);
    let mut config = *base_config;
    let mut rounds = Vec::new();
    let mut round = 0u32;
    let summary = loop {
        let summary = run_antithetic(dim, &config, calibration_state, &f)?;
        let d = &summary.diagnostics;
        rounds.push(EscalationRound {
            round,
            paths_run: d.paths_run,
            pairs: d.pairs,
            mean: d.mean,
            standard_error: d.standard_error,
            relative_standard_error: d.relative_standard_error,
            effective_paths: d.effective_paths,
            verdict: d.verdict,
        });
        if d.verdict == ConvergenceVerdict::Converged {
            break summary;
        }
        if !triggers.contains(&EscalationTrigger::Inconclusive) {
            triggers.push(EscalationTrigger::Inconclusive);
        }
        // Budget checks before another round is bought.
        let next_pairs = config.pairs_per_batch.saturating_mul(policy.growth_factor);
        let next_paths = next_pairs.saturating_mul(config.batches).saturating_mul(2);
        let time_spent = policy
            .max_wall_ms
            .is_some_and(|budget| started.elapsed().as_millis() as u64 >= budget);
        if round >= policy.max_rounds || next_paths > path_cap || time_spent {
            if policy.require_converged {
                return Err(McError::EscalationRefused(format!(
                    "escalation budget exhausted after {} round(s), {} paths in the final round, verdict still inconclusive at relative tolerance {}; refusing rather than reporting an unconverged estimate as settled",
                    rounds.len(),
                    d.paths_run,
                    config.relative_tolerance
                )));
            }
            break summary;
        }
        config.pairs_per_batch = next_pairs;
        round += 1;
    };
    let confidence = match summary.diagnostics.verdict {
        ConvergenceVerdict::Converged => ConfidenceLabel::Converged,
        ConvergenceVerdict::Inconclusive => ConfidenceLabel::BestEffortInconclusive,
    };
    let provenance = EstimateProvenance {
        quantity: quantity.to_string(),
        value: summary.mean,
        unit: unit.to_string(),
        ci95_low: summary.diagnostics.ci95_low,
        ci95_high: summary.diagnostics.ci95_high,
        confidence,
        calibration_state,
        triggers,
        rounds,
        engines: vec![EngineKind::MonteCarlo.label().to_string()],
        divergences: Vec::new(),
        settles_with: settles_with.to_string(),
    };
    Ok(EscalatedEstimate {
        summary,
        provenance,
    })
}

// ---------------------------------------------------------------------
// Triangulation: MC + BSM + AC on the same exposure.
// ---------------------------------------------------------------------

/// The three engines that price an exposure from different sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EngineKind {
    MonteCarlo,
    BlackScholesMerton,
    AlmgrenChriss,
}

impl EngineKind {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::MonteCarlo => "monte-carlo",
            Self::BlackScholesMerton => "black-scholes-merton",
            Self::AlmgrenChriss => "almgren-chriss",
        }
    }
}

/// Quantities an exposure is priced in. Each has exactly one owning
/// engine; other engines' figures for the same quantity are
/// cross-checks, never co-owners and never averaged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuantityKind {
    /// Expected loss over a stated horizon. Owner: Monte Carlo
    /// (the distribution is the estimate).
    ExpectedLoss,
    /// Cash cost of one day's delay. Owner: Almgren-Chriss (hazard
    /// accrual lives there; BSM theta carries none).
    DelayCostPerDay,
    /// Value of waiting before committing. Owner: Black-Scholes-
    /// Merton (option value is its native quantity).
    ValueOfWaiting,
    /// Single-event loss magnitude. Owner: Monte Carlo.
    SingleEventLoss,
}

impl QuantityKind {
    #[must_use]
    pub fn owning_engine(&self) -> EngineKind {
        match self {
            Self::ExpectedLoss | Self::SingleEventLoss => EngineKind::MonteCarlo,
            Self::DelayCostPerDay => EngineKind::AlmgrenChriss,
            Self::ValueOfWaiting => EngineKind::BlackScholesMerton,
        }
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::ExpectedLoss => "expected-loss",
            Self::DelayCostPerDay => "delay-cost-per-day",
            Self::ValueOfWaiting => "value-of-waiting",
            Self::SingleEventLoss => "single-event-loss",
        }
    }
}

/// One engine's figure for one quantity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineEstimate {
    pub engine: EngineKind,
    pub quantity: QuantityKind,
    pub value: f64,
    pub unit: String,
    pub calibration_state: CalibrationState,
}

/// A named cross-engine divergence. A finding, not a rounding
/// difference: it carries the owning engine whose figure stands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DivergenceFinding {
    pub name: String,
    pub quantity: QuantityKind,
    pub owning_engine: EngineKind,
    pub owner_value: f64,
    pub challenger_engine: EngineKind,
    pub challenger_value: f64,
    /// Larger / smaller, always > the stated tolerance ratio.
    pub ratio: f64,
    pub explanation: String,
}

/// Triangulation outcome. Note the absence of any blended value:
/// agreement is recorded, divergence is named, the owning engine's
/// figure stands per quantity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriangulationRecord {
    /// Quantities where every engine that priced them agreed within
    /// the stated tolerance ratio.
    pub agreements: Vec<QuantityKind>,
    pub divergences: Vec<DivergenceFinding>,
    /// Quantities no engine priced — unsupported, stated rather
    /// than silently absent.
    pub unsupported: Vec<QuantityKind>,
    /// Worst calibration across all estimates. Agreement does not
    /// raise it; only settled outcomes do, elsewhere.
    pub calibration_state: CalibrationState,
}

/// Triangulate engine estimates of the same exposure.
///
/// `tolerance_ratio` (> 1) is the stated agreement bound: two
/// figures for one quantity agree when larger/smaller ≤ ratio.
/// Quantities priced only by non-owning engines still triangulate
/// (the owner is recorded as absent via `unsupported` only when no
/// engine priced the quantity at all).
///
/// # Errors
/// Non-finite or negative values, a tolerance ratio ≤ 1, or an empty
/// estimate set — triangulation over nothing is refused.
pub fn triangulate(
    estimates: &[EngineEstimate],
    tolerance_ratio: f64,
) -> Result<TriangulationRecord, McError> {
    if estimates.is_empty() {
        return Err(crate::invalid(
            "triangulation requires at least one engine estimate; agreement over nothing is not agreement",
        ));
    }
    if !tolerance_ratio.is_finite() || tolerance_ratio <= 1.0 {
        return Err(crate::invalid(format!(
            "tolerance_ratio {tolerance_ratio} must be finite and > 1"
        )));
    }
    for e in estimates {
        if !e.value.is_finite() || e.value < 0.0 {
            return Err(crate::invalid(format!(
                "{} estimate for {} is not a finite non-negative figure: {}",
                e.engine.label(),
                e.quantity.label(),
                e.value
            )));
        }
        if e.unit.trim().is_empty() {
            return Err(crate::invalid(format!(
                "{} estimate for {} carries no unit",
                e.engine.label(),
                e.quantity.label()
            )));
        }
    }
    let quantities = [
        QuantityKind::ExpectedLoss,
        QuantityKind::DelayCostPerDay,
        QuantityKind::ValueOfWaiting,
        QuantityKind::SingleEventLoss,
    ];
    let mut agreements = Vec::new();
    let mut divergences = Vec::new();
    let mut unsupported = Vec::new();
    for quantity in quantities {
        let priced: Vec<&EngineEstimate> = estimates
            .iter()
            .filter(|e| e.quantity == quantity)
            .collect();
        if priced.is_empty() {
            unsupported.push(quantity);
            continue;
        }
        let owner = quantity.owning_engine();
        let owner_estimate = priced.iter().find(|e| e.engine == owner);
        let mut diverged = false;
        for challenger in &priced {
            if challenger.engine == owner {
                continue;
            }
            // Compare against the owner when present, else against
            // the first priced figure (owner absence is itself
            // recorded by the divergence name).
            let (reference_engine, reference_value) = match owner_estimate {
                Some(o) => (o.engine, o.value),
                None => (priced[0].engine, priced[0].value),
            };
            if challenger.engine == reference_engine {
                continue;
            }
            let (larger, smaller) = if reference_value >= challenger.value {
                (reference_value, challenger.value)
            } else {
                (challenger.value, reference_value)
            };
            let ratio = if smaller > 0.0 {
                larger / smaller
            } else if larger > 0.0 {
                f64::INFINITY
            } else {
                1.0
            };
            if ratio > tolerance_ratio {
                diverged = true;
                divergences.push(DivergenceFinding {
                    name: format!(
                        "{}-{}-divergence",
                        quantity.label(),
                        challenger.engine.label()
                    ),
                    quantity,
                    owning_engine: owner,
                    owner_value: reference_value,
                    challenger_engine: challenger.engine,
                    challenger_value: challenger.value,
                    ratio,
                    explanation: format!(
                        "{} prices {} at {} {} against the owning engine's {} {}; ratio {:.1}x exceeds the stated {:.1}x agreement bound. The owning engine's figure stands; the divergence is a finding about model shape, never averaged away.",
                        challenger.engine.label(),
                        quantity.label(),
                        challenger.value,
                        challenger.unit,
                        reference_value,
                        challenger.unit,
                        ratio,
                        tolerance_ratio
                    ),
                });
            }
        }
        if !diverged {
            agreements.push(quantity);
        }
    }
    Ok(TriangulationRecord {
        agreements,
        divergences,
        unsupported,
        calibration_state: CalibrationState::worst_of(
            &estimates
                .iter()
                .map(|e| e.calibration_state)
                .collect::<Vec<_>>(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noisy_config() -> McConfig {
        McConfig {
            seed: 7,
            pairs_per_batch: 8,
            batches: 8,
            relative_tolerance: 0.01,
            parallel: false,
        }
    }

    #[test]
    fn escalation_heals_inconclusive_with_more_paths() {
        // exp(z) has real variance; 128 paths cannot meet 1% rel SE,
        // escalated rounds can. The loop must buy paths until the
        // verdict is earned, and record every round.
        let est = escalate_estimate(
            "expected loss",
            "GBP",
            1,
            &noisy_config(),
            &EscalationPolicy::default(),
            &[CalibrationState::Uncalibrated],
            "settled finding outcomes scored against predictions",
            |z| Ok(z[0].exp()),
        )
        .expect("escalates to convergence");
        assert_eq!(est.provenance.confidence, ConfidenceLabel::Converged);
        assert!(est.provenance.rounds.len() > 1, "escalation rounds ran");
        assert_eq!(
            est.provenance.rounds[0].verdict,
            ConvergenceVerdict::Inconclusive
        );
        let last = est.provenance.rounds.last().unwrap();
        assert_eq!(last.verdict, ConvergenceVerdict::Converged);
        assert!(last.paths_run > est.provenance.rounds[0].paths_run);
        assert!(
            est.provenance
                .triggers
                .contains(&EscalationTrigger::Inconclusive)
        );
        // Analytic mean of exp(z), z~N(0,1) is exp(0.5) ≈ 1.6487;
        // the converged estimate must sit near it.
        assert!((est.provenance.value - 1.648_721_270_7).abs() < 0.05);
    }

    #[test]
    fn escalation_never_raises_calibration() {
        // Uncalibrated inputs stay UNCALIBRATED however many paths
        // the loop buys and however clean the convergence: internal
        // consistency is not empirical calibration.
        let est = escalate_estimate(
            "expected loss",
            "GBP",
            1,
            &noisy_config(),
            &EscalationPolicy::default(),
            &[
                CalibrationState::HeldOutVerified,
                CalibrationState::Uncalibrated,
            ],
            "settled outcomes",
            |z| Ok(z[0].exp()),
        )
        .expect("runs");
        assert_eq!(est.provenance.confidence, ConfidenceLabel::Converged);
        assert_eq!(
            est.provenance.calibration_state,
            CalibrationState::Uncalibrated
        );
        assert!(
            est.provenance
                .triggers
                .contains(&EscalationTrigger::Uncalibrated)
        );
    }

    #[test]
    fn budget_exhaustion_returns_best_effort_labelled_never_bare() {
        // One round only, tight tolerance: cannot converge. The
        // result is a number with interval, provenance and the
        // BEST_EFFORT_INCONCLUSIVE label — not a bare inconclusive.
        let policy = EscalationPolicy {
            max_rounds: 0,
            ..EscalationPolicy::default()
        };
        let est = escalate_estimate(
            "expected loss",
            "GBP",
            1,
            &noisy_config(),
            &policy,
            &[CalibrationState::Uncalibrated],
            "settled outcomes",
            |z| Ok(z[0].exp()),
        )
        .expect("best effort returned");
        assert_eq!(
            est.provenance.confidence,
            ConfidenceLabel::BestEffortInconclusive
        );
        assert!(est.provenance.value.is_finite() && est.provenance.value > 0.0);
        assert!(est.provenance.ci95_high > est.provenance.ci95_low);
        assert_eq!(est.provenance.rounds.len(), 1);
    }

    #[test]
    fn require_converged_refuses_past_budget() {
        let policy = EscalationPolicy {
            max_rounds: 0,
            require_converged: true,
            ..EscalationPolicy::default()
        };
        let err = escalate_estimate(
            "expected loss",
            "GBP",
            1,
            &noisy_config(),
            &policy,
            &[CalibrationState::Uncalibrated],
            "settled outcomes",
            |z| Ok(z[0].exp()),
        )
        .expect_err("refuses past budget");
        assert!(matches!(err, McError::EscalationRefused(_)), "{err}");
    }

    #[test]
    fn path_cap_and_time_budget_bound_escalation() {
        // Path cap below the first escalation step: no second round.
        let policy = EscalationPolicy {
            max_paths_per_round: 128,
            ..EscalationPolicy::default()
        };
        let est = escalate_estimate(
            "expected loss",
            "GBP",
            1,
            &noisy_config(),
            &policy,
            &[CalibrationState::Uncalibrated],
            "settled outcomes",
            |z| Ok(z[0].exp()),
        )
        .expect("best effort");
        assert_eq!(est.provenance.rounds.len(), 1);
        // Zero wall budget: escalation stops after the initial run.
        let policy = EscalationPolicy {
            max_wall_ms: Some(0),
            ..EscalationPolicy::default()
        };
        let est = escalate_estimate(
            "expected loss",
            "GBP",
            1,
            &noisy_config(),
            &policy,
            &[CalibrationState::Uncalibrated],
            "settled outcomes",
            |z| Ok(z[0].exp()),
        )
        .expect("best effort");
        assert_eq!(est.provenance.rounds.len(), 1);
        // Invalid policy shapes refuse typed.
        let bad = EscalationPolicy {
            growth_factor: 1,
            ..EscalationPolicy::default()
        };
        assert!(
            escalate_estimate(
                "q",
                "GBP",
                1,
                &noisy_config(),
                &bad,
                &[CalibrationState::Uncalibrated],
                "settled outcomes",
                |z| Ok(z[0].exp()),
            )
            .is_err()
        );
    }

    #[test]
    fn unsupported_estimator_fails_closed_no_fabricated_number() {
        let err = escalate_estimate(
            "expected loss",
            "GBP",
            1,
            &noisy_config(),
            &EscalationPolicy::default(),
            &[CalibrationState::Uncalibrated],
            "settled outcomes",
            |_| Err(crate::invalid("quantity unsupported by this estimator")),
        )
        .expect_err("unsupported fails closed");
        assert!(err.to_string().contains("unsupported"), "{err}");
    }

    #[test]
    fn triangulation_names_hl_theta_divergence_owner_ac() {
        // HL case-study figures: AC delay accrual £37,551/day owns
        // delay cost; BSM theta £711/day challenger. Ratio >10x is a
        // named divergence, AC figure stands, nothing averaged.
        let record = triangulate(
            &[
                EngineEstimate {
                    engine: EngineKind::AlmgrenChriss,
                    quantity: QuantityKind::DelayCostPerDay,
                    value: 37_551.0,
                    unit: "GBP/day".to_string(),
                    calibration_state: CalibrationState::Uncalibrated,
                },
                EngineEstimate {
                    engine: EngineKind::BlackScholesMerton,
                    quantity: QuantityKind::DelayCostPerDay,
                    value: 711.0,
                    unit: "GBP/day".to_string(),
                    calibration_state: CalibrationState::Uncalibrated,
                },
                EngineEstimate {
                    engine: EngineKind::MonteCarlo,
                    quantity: QuantityKind::ExpectedLoss,
                    value: 7_700_000.0,
                    unit: "GBP/year".to_string(),
                    calibration_state: CalibrationState::Uncalibrated,
                },
                EngineEstimate {
                    engine: EngineKind::BlackScholesMerton,
                    quantity: QuantityKind::ValueOfWaiting,
                    value: 613_000.0,
                    unit: "GBP/quarter".to_string(),
                    calibration_state: CalibrationState::Uncalibrated,
                },
            ],
            2.0,
        )
        .expect("triangulates");
        assert_eq!(record.divergences.len(), 1);
        let d = &record.divergences[0];
        assert_eq!(d.owning_engine, EngineKind::AlmgrenChriss);
        assert_eq!(d.owner_value, 37_551.0);
        assert!(d.ratio > 10.0, "ratio {}", d.ratio);
        assert!(record.agreements.contains(&QuantityKind::ExpectedLoss));
        assert!(record.agreements.contains(&QuantityKind::ValueOfWaiting));
        assert!(record.unsupported.contains(&QuantityKind::SingleEventLoss));
        // Agreement never raises calibration.
        assert_eq!(record.calibration_state, CalibrationState::Uncalibrated);
    }

    #[test]
    fn triangulation_agreement_within_tolerance_and_refusals() {
        let record = triangulate(
            &[
                EngineEstimate {
                    engine: EngineKind::MonteCarlo,
                    quantity: QuantityKind::ExpectedLoss,
                    value: 100.0,
                    unit: "GBP".to_string(),
                    calibration_state: CalibrationState::FittedUnverified,
                },
                EngineEstimate {
                    engine: EngineKind::BlackScholesMerton,
                    quantity: QuantityKind::ExpectedLoss,
                    value: 150.0,
                    unit: "GBP".to_string(),
                    calibration_state: CalibrationState::Uncalibrated,
                },
            ],
            2.0,
        )
        .expect("agrees within 2x");
        assert!(record.divergences.is_empty());
        assert_eq!(record.calibration_state, CalibrationState::Uncalibrated);
        assert!(triangulate(&[], 2.0).is_err());
        assert!(
            triangulate(
                &[EngineEstimate {
                    engine: EngineKind::MonteCarlo,
                    quantity: QuantityKind::ExpectedLoss,
                    value: f64::NAN,
                    unit: "GBP".to_string(),
                    calibration_state: CalibrationState::Uncalibrated,
                }],
                2.0,
            )
            .is_err()
        );
    }
}
