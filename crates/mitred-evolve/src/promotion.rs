//! Promotion gate (spec §9): challenger vs incumbent on held-out settled
//! outcomes, no auto-promotion, rollback always available to a human.

use crate::{DEFAULT_COMPLEXITY_CAP, DEFAULT_MIN_SETTLED, EvidenceKind, EvidenceRef, EvolveError};
use serde::{Deserialize, Serialize};

/// One architecture judged on held-out evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldOutEvaluation {
    pub genome_hash: String,
    pub evidence: EvidenceRef,
    pub fitness: f64,
    pub brier: f64,
    pub complexity: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PromotionConfig {
    /// Required fitness margin over the incumbent.
    pub margin: f64,
    /// How much worse challenger Brier may be before refusal.
    pub brier_tolerance: f64,
    pub min_settled: usize,
    pub complexity_cap: u64,
}

impl Default for PromotionConfig {
    fn default() -> Self {
        Self {
            margin: 0.01,
            brier_tolerance: 0.005,
            min_settled: DEFAULT_MIN_SETTLED,
            complexity_cap: DEFAULT_COMPLEXITY_CAP,
        }
    }
}

/// The gate's recommendation. It never installs anything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionDecision {
    PromoteEligible,
    RetainIncumbent { reason: String },
    Refused { reason: String },
}

/// Evaluate the gate. `evolution_snapshot_hash` is the snapshot the
/// challenger was evolved on; held-out evidence must be a different
/// snapshot, settled (never synthetic), above the evidence floors, and the
/// challenger's provenance chain must verify.
pub fn evaluate_promotion(
    challenger: &HeldOutEvaluation,
    incumbent: &HeldOutEvaluation,
    evolution_snapshot_hash: &str,
    challenger_chain_verified: bool,
    config: &PromotionConfig,
) -> PromotionDecision {
    let refused = |reason: String| PromotionDecision::Refused { reason };
    // Gate configuration itself is untrusted input: a negative or
    // non-finite margin/tolerance would promote without improvement.
    if !config.margin.is_finite() || config.margin < 0.0 {
        return refused("promotion margin is negative or non-finite".into());
    }
    if !config.brier_tolerance.is_finite() || config.brier_tolerance < 0.0 {
        return refused("brier tolerance is negative or non-finite".into());
    }
    if evolution_snapshot_hash.trim().is_empty()
        || challenger.evidence.snapshot_hash.trim().is_empty()
        || incumbent.evidence.snapshot_hash.trim().is_empty()
    {
        return refused("snapshot hash is empty; held-out identity is unproven".into());
    }
    if challenger.evidence.kind != EvidenceKind::Settled
        || incumbent.evidence.kind != EvidenceKind::Settled
    {
        return refused("synthetic evidence cannot promote".into());
    }
    if challenger.evidence.snapshot_hash == evolution_snapshot_hash
        || incumbent.evidence.snapshot_hash == evolution_snapshot_hash
    {
        return refused(
            "held-out snapshot equals evolution snapshot: grading on the training set".into(),
        );
    }
    if challenger.evidence.snapshot_hash != incumbent.evidence.snapshot_hash {
        return refused("challenger and incumbent judged on different held-out snapshots".into());
    }
    if let Err(e) = challenger.evidence.check_floors(config.min_settled) {
        return refused(e.to_string());
    }
    // The incumbent's evidence must meet the floors too: beating a
    // floor-less baseline proves nothing.
    if let Err(e) = incumbent.evidence.check_floors(config.min_settled) {
        return refused(format!("incumbent evidence below floor: {e}"));
    }
    if !challenger_chain_verified {
        return refused("challenger provenance chain does not verify".into());
    }
    if challenger.complexity > config.complexity_cap {
        return refused(format!(
            "challenger complexity {} exceeds hard cap {}",
            challenger.complexity, config.complexity_cap
        ));
    }
    if !challenger.fitness.is_finite()
        || !incumbent.fitness.is_finite()
        || !challenger.brier.is_finite()
        || !incumbent.brier.is_finite()
    {
        return refused("non-finite fitness/Brier in held-out evaluation".into());
    }
    if challenger.brier > incumbent.brier + config.brier_tolerance {
        return PromotionDecision::RetainIncumbent {
            reason: format!(
                "challenger Brier {:.6} worse than incumbent {:.6} by more than tolerance {:.6}: calibration regression refused",
                challenger.brier, incumbent.brier, config.brier_tolerance
            ),
        };
    }
    if challenger.fitness < incumbent.fitness + config.margin {
        return PromotionDecision::RetainIncumbent {
            reason: format!(
                "challenger fitness {:.6} does not beat incumbent {:.6} by margin {:.6}",
                challenger.fitness, incumbent.fitness, config.margin
            ),
        };
    }
    PromotionDecision::PromoteEligible
}

/// A recorded human approval. Promotion without one is refused; approval
/// naming a different challenger is refused.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromotionApproval {
    pub approver: String,
    pub challenger_hash: String,
}

/// Incumbent registry with rollback (spec §9).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Registry {
    pub incumbent_hash: String,
    pub previous_hash: Option<String>,
}

impl Registry {
    pub fn new(incumbent_hash: String) -> Self {
        Self {
            incumbent_hash,
            previous_hash: None,
        }
    }

    /// Apply a `PromoteEligible` decision under recorded human approval.
    pub fn apply_promotion(
        &mut self,
        decision: &PromotionDecision,
        challenger_hash: &str,
        approval: Option<&PromotionApproval>,
    ) -> Result<(), EvolveError> {
        if *decision != PromotionDecision::PromoteEligible {
            return Err(EvolveError::PromotionRefused(
                "decision is not PromoteEligible; no auto-promotion".into(),
            ));
        }
        let approval = approval.ok_or_else(|| {
            EvolveError::PromotionRefused("no recorded human approval; no auto-promotion".into())
        })?;
        if approval.approver.trim().is_empty() {
            return Err(EvolveError::PromotionRefused("approver is empty".into()));
        }
        if approval.challenger_hash != challenger_hash {
            return Err(EvolveError::PromotionRefused(
                "approval names a different challenger hash".into(),
            ));
        }
        self.previous_hash = Some(self.incumbent_hash.clone());
        self.incumbent_hash = challenger_hash.to_string();
        Ok(())
    }

    /// Roll back to the previous incumbent. Needs no fitness argument:
    /// reverting to a known architecture is always permitted by a human.
    pub fn rollback(&mut self) -> Result<String, EvolveError> {
        let previous = self.previous_hash.take().ok_or_else(|| {
            EvolveError::PromotionRefused("no previous incumbent to roll back to".into())
        })?;
        let displaced = std::mem::replace(&mut self.incumbent_hash, previous);
        self.previous_hash = Some(displaced);
        Ok(self.incumbent_hash.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256_hex;

    fn held_out(fitness: f64, brier: f64) -> HeldOutEvaluation {
        HeldOutEvaluation {
            genome_hash: sha256_hex(b"genome"),
            evidence: EvidenceRef {
                kind: EvidenceKind::Settled,
                snapshot_hash: sha256_hex(b"held-out"),
                settled_count: 150,
                verified_count: 60,
                refuted_count: 90,
            },
            fitness,
            brier,
            complexity: 2312,
        }
    }

    fn evolution_snapshot() -> String {
        sha256_hex(b"evolution-snapshot")
    }

    #[test]
    fn eligible_challenger_passes_gate_but_needs_approval() {
        let challenger = held_out(0.70, 0.10);
        let incumbent = held_out(0.65, 0.11);
        let decision = evaluate_promotion(
            &challenger,
            &incumbent,
            &evolution_snapshot(),
            true,
            &PromotionConfig::default(),
        );
        assert_eq!(decision, PromotionDecision::PromoteEligible);

        let mut registry = Registry::new(sha256_hex(b"incumbent"));
        // No approval: refused. The gate never auto-promotes.
        assert!(
            registry
                .apply_promotion(&decision, &challenger.genome_hash, None)
                .is_err()
        );
        // Approval for a different hash: refused.
        let wrong = PromotionApproval {
            approver: "leo".into(),
            challenger_hash: sha256_hex(b"other"),
        };
        assert!(
            registry
                .apply_promotion(&decision, &challenger.genome_hash, Some(&wrong))
                .is_err()
        );
        // Recorded approval naming the challenger: applied, rollback works.
        let approval = PromotionApproval {
            approver: "leo".into(),
            challenger_hash: challenger.genome_hash.clone(),
        };
        registry
            .apply_promotion(&decision, &challenger.genome_hash, Some(&approval))
            .unwrap();
        assert_eq!(registry.incumbent_hash, challenger.genome_hash);
        let restored = registry.rollback().unwrap();
        assert_eq!(restored, sha256_hex(b"incumbent"));
    }

    #[test]
    fn margin_and_brier_guard_retain_incumbent() {
        let incumbent = held_out(0.65, 0.11);
        // Fitness win inside the margin.
        let close = held_out(0.655, 0.10);
        assert!(matches!(
            evaluate_promotion(
                &close,
                &incumbent,
                &evolution_snapshot(),
                true,
                &PromotionConfig::default()
            ),
            PromotionDecision::RetainIncumbent { .. }
        ));
        // Fitness win bought with worse calibration.
        let miscalibrated = held_out(0.75, 0.13);
        assert!(matches!(
            evaluate_promotion(
                &miscalibrated,
                &incumbent,
                &evolution_snapshot(),
                true,
                &PromotionConfig::default()
            ),
            PromotionDecision::RetainIncumbent { .. }
        ));
    }

    #[test]
    fn refusals_synthetic_same_snapshot_thin_evidence_broken_chain_over_cap() {
        let incumbent = held_out(0.65, 0.11);
        let config = PromotionConfig::default();

        let mut synthetic = held_out(0.90, 0.05);
        synthetic.evidence.kind = EvidenceKind::SyntheticFixture;
        assert!(matches!(
            evaluate_promotion(&synthetic, &incumbent, &evolution_snapshot(), true, &config),
            PromotionDecision::Refused { .. }
        ));

        let mut same_snapshot = held_out(0.90, 0.05);
        same_snapshot.evidence.snapshot_hash = evolution_snapshot();
        let mut incumbent_same = incumbent.clone();
        incumbent_same.evidence.snapshot_hash = evolution_snapshot();
        assert!(matches!(
            evaluate_promotion(
                &same_snapshot,
                &incumbent_same,
                &evolution_snapshot(),
                true,
                &config
            ),
            PromotionDecision::Refused { .. }
        ));

        let mut thin = held_out(0.90, 0.05);
        thin.evidence.settled_count = 30;
        thin.evidence.verified_count = 15;
        thin.evidence.refuted_count = 15;
        let mut incumbent_thin = incumbent.clone();
        incumbent_thin.evidence = thin.evidence.clone();
        assert!(matches!(
            evaluate_promotion(&thin, &incumbent_thin, &evolution_snapshot(), true, &config),
            PromotionDecision::Refused { .. }
        ));

        let challenger = held_out(0.90, 0.05);
        assert!(matches!(
            evaluate_promotion(
                &challenger,
                &incumbent,
                &evolution_snapshot(),
                false,
                &config
            ),
            PromotionDecision::Refused { .. }
        ));

        let mut over_cap = held_out(0.90, 0.05);
        over_cap.complexity = config.complexity_cap + 1;
        assert!(matches!(
            evaluate_promotion(&over_cap, &incumbent, &evolution_snapshot(), true, &config),
            PromotionDecision::Refused { .. }
        ));
    }

    #[test]
    fn rollback_without_previous_refused() {
        let mut registry = Registry::new(sha256_hex(b"incumbent"));
        assert!(registry.rollback().is_err());
    }
}
