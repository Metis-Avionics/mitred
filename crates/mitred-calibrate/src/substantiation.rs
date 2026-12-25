//! Substantiation evidence: independent operational evidence that a
//! remediation actually changed the outcome, checked against the
//! mitigation trajectory that was projected for it.
//!
//! Origin: Jason McGill pack proposal (2026-12-18) — an independent
//! observer (e.g. OpsWatch driving Chromium against the live surface)
//! verifies at a checkpoint whether the expected mitigation
//! materialised, challenging the projected remaining exposure and cost
//! of delay with expected-vs-substantiated reduction. This module is
//! the engine-side record type and its fail-closed validation only:
//! no observer, browser, transport or persistence lives here, and
//! nothing in this module asserts that any particular observer *is*
//! independent — that attestation is a field the caller must supply
//! and stand behind, and calibration refuses to consume a record
//! without it.
//!
//! Contract, fail-closed throughout:
//!
//! * Percentages are finite and in `[0, 100]`.
//! * A non-[`SubstantiationVerdict::Inconclusive`] verdict requires at
//!   least one evidence reference with a SHA-256 hash, and an
//!   independent observer. A substantiated claim with no evidence is
//!   refused, never downgraded silently.
//! * The verdict must agree with the numbers, within
//!   [`SUBSTANTIATION_TOLERANCE_PCT_POINTS`] (or a caller-supplied
//!   tolerance): `Substantiated` means substantiated mitigation met
//!   the projection (exceeding it is substantiated, and the excess is
//!   named); `Partial` means real but materially short mitigation;
//!   `Refuted` means materially no mitigation where material
//!   mitigation was projected. A verdict the numbers contradict is
//!   refused — the record cannot launder a shortfall into a success.
//! * Divergence is named, not buried: [`SubstantiationRecord::divergence`]
//!   returns `AsProjected` / `Shortfall` / `Exceeded` / `Inconclusive`
//!   with the gap in percentage points.
//! * `Inconclusive` is first-class and inert: it cannot count toward
//!   the settled-outcome floor, cannot move a calibration parameter,
//!   and cannot reprice remaining exposure
//!   ([`SubstantiationRecord::repricing`] refuses). This mirrors
//!   `mitred-eval`, where inconclusive evidence carries exactly zero
//!   weight and is never coerced.
//! * Eligible (non-inconclusive, validated) records ingest into
//!   calibration as settled outcomes under the same rule as the rest
//!   of this crate: below the minimum settled floor
//!   ([`crate::state::MIN_SETTLED_DEFAULT`] by default) the update is
//!   refused and the parameter is left untouched. One record is one
//!   settled outcome; resubmitting the same
//!   `(action_ref, checkpoint_day, observer)` checkpoint in one batch
//!   is refused, so a single checkpoint cannot inflate the floor.
//!   Deduplication across batches / persistence is the integrator's
//!   responsibility and is not claimed here.
//!
//! Ingestion shape: the settled quantity is the mitigation ratio
//! `substantiated / expected`, folded into a mitigation-effectiveness
//! parameter by [`calibrate_mitigation_effectiveness`] with the usual
//! per-update bound. The record is deliberately **not** converted
//! into a binary [`crate::state::SettledOutcome`]: an expected
//! mitigation percentage is not a probability that a claim holds, and
//! feeding it into the hazard/volatility mapping as one would corrupt
//! that calibration. Partial magnitude is retained in the record,
//! the divergence and the repricing, not flattened to a boolean.

use crate::state::{MIN_SETTLED_DEFAULT, ParameterState, UpdateRecord};
use crate::{CalibrateError, invalid, require_finite};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Default tolerance, in percentage points, within which substantiated
/// mitigation counts as meeting the projection. A policy constant, not
/// a measured quantity: callers with a stricter or looser checkpoint
/// policy pass their own to
/// [`SubstantiationRecord::validate_with_tolerance`].
pub const SUBSTANTIATION_TOLERANCE_PCT_POINTS: f64 = 5.0;

/// What the independent evidence showed at the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubstantiationVerdict {
    /// Substantiated mitigation met (or exceeded) the projection.
    Substantiated,
    /// Real mitigation, materially short of the projection.
    Partial,
    /// Materially no mitigation where material mitigation was projected.
    Refuted,
    /// Evidence could not settle the checkpoint. Inert: no calibration
    /// weight, no repricing, never coerced into another verdict.
    Inconclusive,
}

impl SubstantiationVerdict {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Substantiated => "substantiated",
            Self::Partial => "partial",
            Self::Refuted => "refuted",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// One piece of observer evidence: where it lives and the hash that
/// pins its content. The hash is validated for shape (64 hex chars);
/// verifying that the referenced artifact actually hashes to it is
/// the integrator's job at ingest — this crate owns no storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Reference to the evidence artifact (URI, object key, report id).
    pub reference: String,
    /// SHA-256 of the artifact, 64 hex characters.
    pub sha256_hex: String,
}

/// Where this record came from. Plain provenance, all fields required:
/// an unattributed substantiation claim is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubstantiationProvenance {
    /// System that produced the observation (e.g. an OpsWatch runner).
    pub source_system: String,
    /// How the outcome was observed (e.g. browser journey, probe set).
    pub method: String,
    /// Caller-supplied recording stamp (this crate owns no clock).
    pub recorded_at: String,
}

/// Inputs needed to reprice remaining exposure and cost of delay from
/// a substantiated mitigation percentage. All values are the caller's
/// model inputs, carried explicitly so the repricing is auditable;
/// this module does no loss modelling of its own.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemainingExposureInputs {
    /// Expected loss exposure before this remediation action, in
    /// `currency` units. Non-negative.
    pub baseline_expected_loss: f64,
    /// Currency / unit label for every monetary figure in the record.
    pub currency: String,
    /// Cost of delay per day at the *baseline* (unmitigated) exposure.
    /// Repriced by the substantiated remaining fraction. Non-negative.
    pub cost_of_delay_per_day_at_baseline: f64,
    /// Horizon over which delay cost divergence is totalled, in days.
    pub delay_horizon_days: u32,
}

/// Remaining exposure repriced from substantiated evidence, alongside
/// what the projection said it would be. Positive divergences mean
/// the substantiated position is worse than projected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExposureRepricing {
    pub currency: String,
    /// `baseline × (1 − substantiated%)`.
    pub remaining_exposure: f64,
    /// `baseline × (1 − expected%)` — the projected trajectory.
    pub projected_remaining_exposure: f64,
    /// `remaining − projected`; positive = shortfall still exposed.
    pub exposure_divergence: f64,
    /// Delay cost per day at the substantiated remaining fraction.
    pub repriced_cost_of_delay_per_day: f64,
    /// Delay cost per day at the projected remaining fraction.
    pub projected_cost_of_delay_per_day: f64,
    /// `(repriced − projected) × delay_horizon_days`; positive = delay
    /// costs more than the projection claimed.
    pub delay_cost_divergence_over_horizon: f64,
}

/// Expected-vs-substantiated divergence, named. Gaps are in percentage
/// points of mitigation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum MitigationDivergence {
    /// Within tolerance of the projection.
    AsProjected { gap_pct_points: f64 },
    /// Substantiated mitigation fell short of the projection.
    Shortfall { gap_pct_points: f64 },
    /// Substantiated mitigation beat the projection.
    Exceeded { gap_pct_points: f64 },
    /// Checkpoint not settled; no divergence is claimed.
    Inconclusive,
}

/// One checkpoint substantiation record: projected mitigation vs
/// independently substantiated mitigation for one remediation action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubstantiationRecord {
    /// The remediation action being checked. Required, non-empty.
    pub action_ref: String,
    /// The finding the action remediates, if tracked separately.
    pub finding_ref: Option<String>,
    /// Days since the remediation action started (0 = baseline).
    pub checkpoint_day: u32,
    /// Mitigation the projected trajectory claimed by this checkpoint,
    /// in percent of baseline exposure. In `[0, 100]`.
    pub expected_mitigated_pct: f64,
    /// Mitigation the independent evidence substantiates, in percent
    /// of baseline exposure. In `[0, 100]`. For an inconclusive
    /// checkpoint this figure carries no weight anywhere.
    pub substantiated_mitigated_pct: f64,
    /// Observer evidence artifacts. Required (non-empty) for every
    /// verdict except `Inconclusive`.
    pub evidence: Vec<EvidenceRef>,
    /// Who/what observed the outcome. Required, non-empty.
    pub observer: String,
    /// Caller attestation that the observer is independent of the
    /// party that performed/projected the remediation. Required true
    /// for any calibration-eligible verdict; this crate cannot verify
    /// independence, only refuse to proceed without the attestation.
    pub observer_independent: bool,
    pub verdict: SubstantiationVerdict,
    pub remaining_exposure: RemainingExposureInputs,
    pub provenance: SubstantiationProvenance,
}

fn require_non_empty(name: &str, value: &str) -> Result<(), CalibrateError> {
    if value.trim().is_empty() {
        Err(invalid(format!("{name} must be non-empty")))
    } else {
        Ok(())
    }
}

fn require_pct(name: &str, value: f64) -> Result<f64, CalibrateError> {
    require_finite(name, value)?;
    if !(0.0..=100.0).contains(&value) {
        return Err(invalid(format!("{name} {value} outside [0, 100]")));
    }
    Ok(value)
}

impl SubstantiationRecord {
    /// Validate under the default tolerance. Fail-closed: any
    /// contradiction or missing attestation is a typed refusal.
    pub fn validate(&self) -> Result<(), CalibrateError> {
        self.validate_with_tolerance(SUBSTANTIATION_TOLERANCE_PCT_POINTS)
    }

    /// Validate under a caller-supplied tolerance (percentage points,
    /// finite, in `[0, 100]`).
    pub fn validate_with_tolerance(&self, tolerance_pct_points: f64) -> Result<(), CalibrateError> {
        require_pct("tolerance_pct_points", tolerance_pct_points)?;
        require_non_empty("action_ref", &self.action_ref)?;
        if let Some(finding_ref) = &self.finding_ref {
            require_non_empty("finding_ref", finding_ref)?;
        }
        require_pct("expected_mitigated_pct", self.expected_mitigated_pct)?;
        require_pct(
            "substantiated_mitigated_pct",
            self.substantiated_mitigated_pct,
        )?;
        require_non_empty("observer", &self.observer)?;
        require_non_empty("provenance.source_system", &self.provenance.source_system)?;
        require_non_empty("provenance.method", &self.provenance.method)?;
        require_non_empty("provenance.recorded_at", &self.provenance.recorded_at)?;
        require_non_empty(
            "remaining_exposure.currency",
            &self.remaining_exposure.currency,
        )?;
        for (name, value) in [
            (
                "remaining_exposure.baseline_expected_loss",
                self.remaining_exposure.baseline_expected_loss,
            ),
            (
                "remaining_exposure.cost_of_delay_per_day_at_baseline",
                self.remaining_exposure.cost_of_delay_per_day_at_baseline,
            ),
        ] {
            require_finite(name, value)?;
            if value < 0.0 {
                return Err(invalid(format!("{name} {value} is negative")));
            }
        }
        for (i, evidence) in self.evidence.iter().enumerate() {
            require_non_empty(&format!("evidence[{i}].reference"), &evidence.reference)?;
            let hash = &evidence.sha256_hex;
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid(format!(
                    "evidence[{i}].sha256_hex must be 64 hex characters, got {hash:?}"
                )));
            }
        }

        if self.verdict == SubstantiationVerdict::Inconclusive {
            // Inert by construction: no evidence or independence is
            // demanded, and (see calibration_eligible / repricing) the
            // record can move nothing.
            return Ok(());
        }

        if self.evidence.is_empty() {
            return Err(invalid(format!(
                "verdict {} requires at least one evidence reference; \
                 an unevidenced substantiation claim is refused",
                self.verdict.label()
            )));
        }
        if !self.observer_independent {
            return Err(invalid(format!(
                "verdict {} requires an independent observer; \
                 self-attested remediation cannot substantiate itself",
                self.verdict.label()
            )));
        }

        let expected = self.expected_mitigated_pct;
        let substantiated = self.substantiated_mitigated_pct;
        let tol = tolerance_pct_points;
        let consistent = match self.verdict {
            SubstantiationVerdict::Substantiated => substantiated >= expected - tol,
            SubstantiationVerdict::Partial => substantiated > tol && substantiated < expected - tol,
            SubstantiationVerdict::Refuted => substantiated <= tol && expected > tol,
            SubstantiationVerdict::Inconclusive => unreachable!("returned above"),
        };
        if !consistent {
            return Err(invalid(format!(
                "verdict {} contradicts the numbers: expected {expected}% mitigated, \
                 substantiated {substantiated}%, tolerance {tol} percentage points",
                self.verdict.label()
            )));
        }
        Ok(())
    }

    /// Whether this record may count as a settled outcome for
    /// calibration: validated and not inconclusive. Inconclusive can
    /// never upgrade calibration, however many such records arrive.
    pub fn calibration_eligible(&self) -> Result<bool, CalibrateError> {
        self.validate()?;
        Ok(self.verdict != SubstantiationVerdict::Inconclusive)
    }

    /// The named expected-vs-substantiated divergence. Assumes a
    /// validated record for the verdict-consistency reading; the gap
    /// itself is plain arithmetic on the two percentages.
    #[must_use]
    pub fn divergence(&self) -> MitigationDivergence {
        if self.verdict == SubstantiationVerdict::Inconclusive {
            return MitigationDivergence::Inconclusive;
        }
        let gap = self.substantiated_mitigated_pct - self.expected_mitigated_pct;
        if gap < -SUBSTANTIATION_TOLERANCE_PCT_POINTS {
            MitigationDivergence::Shortfall {
                gap_pct_points: -gap,
            }
        } else if gap > SUBSTANTIATION_TOLERANCE_PCT_POINTS {
            MitigationDivergence::Exceeded {
                gap_pct_points: gap,
            }
        } else {
            MitigationDivergence::AsProjected {
                gap_pct_points: gap.abs(),
            }
        }
    }

    /// Reprice remaining exposure and cost of delay from the
    /// substantiated percentage, against the projected trajectory.
    /// Refused for an inconclusive checkpoint: remaining exposure is
    /// not repriced on evidence that settled nothing.
    pub fn repricing(&self) -> Result<ExposureRepricing, CalibrateError> {
        self.validate()?;
        if self.verdict == SubstantiationVerdict::Inconclusive {
            return Err(invalid(
                "inconclusive checkpoint cannot reprice remaining exposure",
            ));
        }
        let inputs = &self.remaining_exposure;
        let remaining_fraction = 1.0 - self.substantiated_mitigated_pct / 100.0;
        let projected_fraction = 1.0 - self.expected_mitigated_pct / 100.0;
        let remaining_exposure = inputs.baseline_expected_loss * remaining_fraction;
        let projected_remaining_exposure = inputs.baseline_expected_loss * projected_fraction;
        let repriced_cost_of_delay_per_day =
            inputs.cost_of_delay_per_day_at_baseline * remaining_fraction;
        let projected_cost_of_delay_per_day =
            inputs.cost_of_delay_per_day_at_baseline * projected_fraction;
        Ok(ExposureRepricing {
            currency: inputs.currency.clone(),
            remaining_exposure,
            projected_remaining_exposure,
            exposure_divergence: remaining_exposure - projected_remaining_exposure,
            repriced_cost_of_delay_per_day,
            projected_cost_of_delay_per_day,
            delay_cost_divergence_over_horizon: (repriced_cost_of_delay_per_day
                - projected_cost_of_delay_per_day)
                * f64::from(inputs.delay_horizon_days),
        })
    }

    /// `substantiated / expected`: 1.0 = trajectory held, below 1 =
    /// mitigation effectiveness was over-projected. Refused when the
    /// projection claimed no mitigation (ratio undefined), and for
    /// inconclusive checkpoints (nothing settled to form a ratio from).
    pub fn mitigation_ratio(&self) -> Result<f64, CalibrateError> {
        self.validate()?;
        if self.verdict == SubstantiationVerdict::Inconclusive {
            return Err(invalid(
                "inconclusive checkpoint has no settled mitigation ratio",
            ));
        }
        if self.expected_mitigated_pct <= 0.0 {
            return Err(CalibrateError::ZeroDenominator(format!(
                "action {} checkpoint day {}: expected mitigation is 0%; ratio undefined",
                self.action_ref, self.checkpoint_day
            )));
        }
        Ok(self.substantiated_mitigated_pct / self.expected_mitigated_pct)
    }
}

/// The calibration-eligible records in a batch: every record is
/// validated (an invalid record refuses the whole batch — no partial
/// ingest), inconclusive records are excluded, and a repeated
/// `(action_ref, checkpoint_day, observer)` checkpoint among the
/// eligible records is refused so one checkpoint cannot inflate the
/// settled floor.
pub fn eligible_settled(
    records: &[SubstantiationRecord],
) -> Result<Vec<&SubstantiationRecord>, CalibrateError> {
    let mut seen: HashSet<(&str, u32, &str)> = HashSet::new();
    let mut eligible = Vec::new();
    for record in records {
        if !record.calibration_eligible()? {
            continue;
        }
        let key = (
            record.action_ref.as_str(),
            record.checkpoint_day,
            record.observer.as_str(),
        );
        if !seen.insert(key) {
            return Err(invalid(format!(
                "duplicate settled checkpoint for action {} day {} by observer {}; \
                 one checkpoint counts once toward the settled floor",
                record.action_ref, record.checkpoint_day, record.observer
            )));
        }
        eligible.push(record);
    }
    Ok(eligible)
}

/// Fold a substantiation batch into a mitigation-effectiveness
/// parameter: factor = mean mitigation ratio over the eligible
/// settled records, bounded per update to `[0.5, 2]` (the crate's
/// usual bound), refused — parameter untouched — below `min_settled`
/// eligible records. Inconclusive records contribute nothing to the
/// count, so an all-inconclusive batch is thin data, however large.
pub fn calibrate_mitigation_effectiveness(
    effectiveness: &mut ParameterState,
    records: &[SubstantiationRecord],
    min_settled: u64,
    updated_at: &str,
) -> Result<UpdateRecord, CalibrateError> {
    let eligible = eligible_settled(records)?;
    if (eligible.len() as u64) < min_settled {
        return Err(CalibrateError::InsufficientEvidence {
            settled: eligible.len() as u64,
            required: min_settled,
        });
    }
    // Measure everything before mutating anything.
    let mut ratio_sum = 0.0;
    for record in &eligible {
        ratio_sum += record.mitigation_ratio()?;
    }
    let factor = ratio_sum / eligible.len() as f64;
    effectiveness.apply_bounded_factor(
        factor,
        eligible.len() as u64,
        min_settled,
        0.5,
        2.0,
        updated_at,
    )
}

/// Default-floor ([`MIN_SETTLED_DEFAULT`]) convenience wrapper.
pub fn calibrate_mitigation_effectiveness_default(
    effectiveness: &mut ParameterState,
    records: &[SubstantiationRecord],
    updated_at: &str,
) -> Result<UpdateRecord, CalibrateError> {
    calibrate_mitigation_effectiveness(effectiveness, records, MIN_SETTLED_DEFAULT, updated_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::CalibrationState;

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn record(
        expected: f64,
        substantiated: f64,
        verdict: SubstantiationVerdict,
    ) -> SubstantiationRecord {
        SubstantiationRecord {
            action_ref: "action-1".to_string(),
            finding_ref: Some("finding-1".to_string()),
            checkpoint_day: 30,
            expected_mitigated_pct: expected,
            substantiated_mitigated_pct: substantiated,
            evidence: vec![EvidenceRef {
                reference: "opswatch://runs/1".to_string(),
                sha256_hex: HASH.to_string(),
            }],
            observer: "opswatch".to_string(),
            observer_independent: true,
            verdict,
            remaining_exposure: RemainingExposureInputs {
                baseline_expected_loss: 1_000_000.0,
                currency: "EUR".to_string(),
                cost_of_delay_per_day_at_baseline: 2_000.0,
                delay_horizon_days: 30,
            },
            provenance: SubstantiationProvenance {
                source_system: "opswatch-chromium".to_string(),
                method: "browser journey against live surface".to_string(),
                recorded_at: "2026-12-18".to_string(),
            },
        }
    }

    #[test]
    fn substantiated_record_validates_diverges_and_reprices() {
        // Projected 80% mitigated by day 30, substantiated 60%: partial,
        // 20-point shortfall, remaining exposure repriced upward.
        let partial = record(80.0, 60.0, SubstantiationVerdict::Partial);
        partial.validate().unwrap();
        assert!(partial.calibration_eligible().unwrap());
        assert_eq!(
            partial.divergence(),
            MitigationDivergence::Shortfall {
                gap_pct_points: 20.0
            }
        );
        let repricing = partial.repricing().unwrap();
        for (actual, expected) in [
            (repricing.remaining_exposure, 400_000.0),
            (repricing.projected_remaining_exposure, 200_000.0),
            (repricing.exposure_divergence, 200_000.0),
            (repricing.repriced_cost_of_delay_per_day, 800.0),
            (repricing.projected_cost_of_delay_per_day, 400.0),
            (repricing.delay_cost_divergence_over_horizon, 12_000.0),
        ] {
            assert!((actual - expected).abs() < 1e-6, "{actual} != {expected}");
        }
        assert!((partial.mitigation_ratio().unwrap() - 0.75).abs() < 1e-12);

        // Met and exceeded projections are both substantiated, named so.
        let met = record(80.0, 78.0, SubstantiationVerdict::Substantiated);
        met.validate().unwrap();
        assert_eq!(
            met.divergence(),
            MitigationDivergence::AsProjected {
                gap_pct_points: 2.0
            }
        );
        let exceeded = record(50.0, 90.0, SubstantiationVerdict::Substantiated);
        exceeded.validate().unwrap();
        assert_eq!(
            exceeded.divergence(),
            MitigationDivergence::Exceeded {
                gap_pct_points: 40.0
            }
        );
        assert!(exceeded.repricing().unwrap().exposure_divergence < 0.0);
    }

    #[test]
    fn validation_is_fail_closed() {
        // Percentages outside [0, 100] / non-finite.
        for bad in [
            record(101.0, 50.0, SubstantiationVerdict::Partial),
            record(80.0, -1.0, SubstantiationVerdict::Partial),
            record(f64::NAN, 50.0, SubstantiationVerdict::Partial),
            record(80.0, f64::INFINITY, SubstantiationVerdict::Substantiated),
        ] {
            assert!(bad.validate().is_err());
        }
        // Substantiated with no evidence: refused, not downgraded.
        let mut no_evidence = record(80.0, 80.0, SubstantiationVerdict::Substantiated);
        no_evidence.evidence.clear();
        assert!(no_evidence.validate().is_err());
        // Malformed evidence hash.
        let mut bad_hash = record(80.0, 80.0, SubstantiationVerdict::Substantiated);
        bad_hash.evidence[0].sha256_hex = "not-a-hash".to_string();
        assert!(bad_hash.validate().is_err());
        // Self-attested observer cannot substantiate.
        let mut self_attested = record(80.0, 80.0, SubstantiationVerdict::Substantiated);
        self_attested.observer_independent = false;
        assert!(self_attested.validate().is_err());
        // Verdict contradicting the numbers, in each direction.
        for bad in [
            record(80.0, 20.0, SubstantiationVerdict::Substantiated),
            record(80.0, 2.0, SubstantiationVerdict::Partial),
            record(80.0, 40.0, SubstantiationVerdict::Refuted),
            record(80.0, 78.0, SubstantiationVerdict::Partial),
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        // Refuted done honestly validates.
        record(80.0, 2.0, SubstantiationVerdict::Refuted)
            .validate()
            .unwrap();
        // Missing provenance / observer / action ref.
        let mut unattributed = record(80.0, 80.0, SubstantiationVerdict::Substantiated);
        unattributed.provenance.method.clear();
        assert!(unattributed.validate().is_err());
        let mut anonymous = record(80.0, 80.0, SubstantiationVerdict::Substantiated);
        anonymous.observer.clear();
        assert!(anonymous.validate().is_err());
    }

    #[test]
    fn inconclusive_is_inert_and_cannot_upgrade_calibration() {
        let mut inconclusive = record(80.0, 80.0, SubstantiationVerdict::Inconclusive);
        inconclusive.evidence.clear();
        inconclusive.observer_independent = false;
        inconclusive.validate().unwrap();
        assert!(!inconclusive.calibration_eligible().unwrap());
        assert_eq!(
            inconclusive.divergence(),
            MitigationDivergence::Inconclusive
        );
        assert!(inconclusive.repricing().is_err());
        assert!(inconclusive.mitigation_ratio().is_err());

        // 100 inconclusive records are still zero settled outcomes.
        let batch: Vec<_> = (0..100)
            .map(|i| {
                let mut r = inconclusive.clone();
                r.action_ref = format!("action-{i}");
                r
            })
            .collect();
        let mut effectiveness =
            ParameterState::asserted("mitigation_effectiveness", 1.0, 0.01, 4.0).unwrap();
        let before = effectiveness.clone();
        assert_eq!(
            calibrate_mitigation_effectiveness_default(&mut effectiveness, &batch, "2026-12-18"),
            Err(CalibrateError::InsufficientEvidence {
                settled: 0,
                required: MIN_SETTLED_DEFAULT
            })
        );
        assert_eq!(effectiveness, before, "parameter untouched");
        assert_eq!(
            effectiveness.calibration_state,
            CalibrationState::Uncalibrated
        );
    }

    #[test]
    fn settled_batch_ingests_under_the_floor_and_refuses_duplicates() {
        // 30 distinct partial checkpoints at ratio 0.75: effectiveness
        // is fitted down to 0.75, labelled FITTED_UNVERIFIED.
        let batch: Vec<_> = (0..30)
            .map(|i| {
                let mut r = record(80.0, 60.0, SubstantiationVerdict::Partial);
                r.action_ref = format!("action-{i}");
                r
            })
            .collect();
        let mut effectiveness =
            ParameterState::asserted("mitigation_effectiveness", 1.0, 0.01, 4.0).unwrap();
        let update =
            calibrate_mitigation_effectiveness_default(&mut effectiveness, &batch, "2026-12-18")
                .unwrap();
        assert!((effectiveness.value - 0.75).abs() < 1e-12);
        assert_eq!(effectiveness.evidence_count, 30);
        assert_eq!(
            effectiveness.calibration_state,
            CalibrationState::FittedUnverified
        );
        assert_eq!(update.settled_in_batch, 30);

        // 29 eligible + inconclusive padding still misses the floor.
        let mut thin = batch[..29].to_vec();
        thin.push(record(80.0, 80.0, SubstantiationVerdict::Inconclusive));
        let mut effectiveness =
            ParameterState::asserted("mitigation_effectiveness", 1.0, 0.01, 4.0).unwrap();
        assert_eq!(
            calibrate_mitigation_effectiveness_default(&mut effectiveness, &thin, "t"),
            Err(CalibrateError::InsufficientEvidence {
                settled: 29,
                required: 30
            })
        );

        // The same checkpoint resubmitted cannot inflate the floor.
        let mut duplicated = batch.clone();
        duplicated.push(batch[0].clone());
        assert!(eligible_settled(&duplicated).is_err());

        // One invalid record refuses the whole batch.
        let mut poisoned = batch.clone();
        poisoned[3].evidence.clear();
        assert!(eligible_settled(&poisoned).is_err());
    }

    #[test]
    fn serde_round_trip_preserves_the_record() {
        let original = record(80.0, 60.0, SubstantiationVerdict::Partial);
        let json = serde_json::to_string(&original).unwrap();
        assert!(json.contains("\"partial\""));
        let restored: SubstantiationRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, original);
        restored.validate().unwrap();
    }
}
