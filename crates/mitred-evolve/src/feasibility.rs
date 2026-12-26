//! Candidate feasibility against hard constraints + movement
//! definition (disposition 2026-12-19: the GA stage of Leo's
//! recalled pipeline — "genetic algorithm constrains/defines
//! forward/backward movement" — was absent; the old audit's "GA
//! never checked feasibility" was still true).
//!
//! A candidate genome is **feasible** when it validates (gene
//! ranges, allowed values, complexity cap — [`Genome::validate`])
//! AND satisfies every [`GeneConstraint`]: a hard bound on one gene
//! quantity, same grammar shape as `mitred-matchgorithm`'s
//! constraints (`<quantity> <=|>=|== <int>`) but typed over genome
//! genes, since this crate stays sibling-dependency-free.
//!
//! **Movement** between two genomes is defined on complexity (the
//! spec §3.3 units — the axis trim/grow/prune move along):
//!
//! - [`Movement::Forward`] — complexity increases (grow direction:
//!   more capacity, more cost; the direction the complexity cap and
//!   hard constraints exist to bound).
//! - [`Movement::Backward`] — complexity decreases (trim/prune
//!   direction: less capacity, less cost).
//! - [`Movement::Lateral`] — equal complexity, different genome
//!   (reallocation without growth).
//! - [`Movement::Stationary`] — identical genome (clone/elite).
//!
//! Feasibility is checked on entry to the population in
//! [`crate::evolve::run_evolution`]: infeasible candidates are
//! rejected (death penalty, bounded resampling) and counted in the
//! run report; exhausting the resampling bound refuses the run
//! typed. The evidence floor is untouched — feasibility never
//! substitutes for settled evidence.

use crate::{EvolveError, Genome};
use serde::{Deserialize, Serialize};

/// Bounded resampling per population slot when breeding rejects an
/// infeasible candidate (bounded-loop discipline).
pub const MAX_FEASIBILITY_ATTEMPTS: usize = 32;

/// A gene quantity a hard constraint can bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gene {
    Layers,
    LatentWidth,
    DegreeCap,
    Heads,
    /// Active feature groups (popcount of the feature mask).
    FeatureCount,
    /// Active edge types (popcount of the edge-type mask).
    EdgeTypeCount,
    /// Spec §3.3 complexity units.
    Complexity,
}

impl Gene {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Layers => "layers",
            Self::LatentWidth => "latent_width",
            Self::DegreeCap => "degree_cap",
            Self::Heads => "heads",
            Self::FeatureCount => "feature_count",
            Self::EdgeTypeCount => "edge_type_count",
            Self::Complexity => "complexity",
        }
    }

    /// The quantity's value in a genome.
    pub fn value(self, genome: &Genome) -> u64 {
        match self {
            Self::Layers => u64::from(genome.layers),
            Self::LatentWidth => u64::from(genome.latent_width),
            Self::DegreeCap => u64::from(genome.degree_cap),
            Self::Heads => u64::from(genome.heads),
            Self::FeatureCount => u64::from(genome.feature_mask.count_ones()),
            Self::EdgeTypeCount => u64::from(genome.edge_type_mask.count_ones()),
            Self::Complexity => genome.complexity(),
        }
    }
}

/// Comparison operator of a hard gene constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneOp {
    Le,
    Ge,
    Eq,
}

impl GeneOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Le => "<=",
            Self::Ge => ">=",
            Self::Eq => "==",
        }
    }

    fn holds(self, value: u64, rhs: u64) -> bool {
        match self {
            Self::Le => value <= rhs,
            Self::Ge => value >= rhs,
            Self::Eq => value == rhs,
        }
    }
}

/// One hard constraint: `<gene> <op> <rhs>`. Hard means hard — a
/// candidate violating it never enters the population, whatever its
/// fitness would have been.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneConstraint {
    pub gene: Gene,
    pub op: GeneOp,
    pub rhs: u64,
}

impl GeneConstraint {
    /// True when `genome` satisfies this constraint.
    pub fn holds(&self, genome: &Genome) -> bool {
        self.op.holds(self.gene.value(genome), self.rhs)
    }

    /// Human-readable violation, naming quantity, value and bound.
    fn violation(&self, genome: &Genome) -> String {
        format!(
            "{} {} {} violated (candidate {})",
            self.gene.as_str(),
            self.op.as_str(),
            self.rhs,
            self.gene.value(genome)
        )
    }
}

/// The feasibility verdict for one candidate: feasible, or every
/// violation named (never just the first, never silent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feasibility {
    pub feasible: bool,
    pub violations: Vec<String>,
}

/// Check one candidate against genome validity (incl. the
/// complexity cap) and every hard gene constraint.
pub fn check_candidate(
    genome: &Genome,
    constraints: &[GeneConstraint],
    complexity_cap: u64,
) -> Feasibility {
    let mut violations: Vec<String> = Vec::new();
    if let Err(e) = genome.validate(complexity_cap) {
        violations.push(e.to_string());
    }
    for constraint in constraints {
        if !constraint.holds(genome) {
            violations.push(constraint.violation(genome));
        }
    }
    Feasibility {
        feasible: violations.is_empty(),
        violations,
    }
}

/// Direction of movement from one genome to another, on the
/// complexity axis (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Movement {
    /// Complexity increases (grow).
    Forward,
    /// Complexity decreases (trim/prune).
    Backward,
    /// Equal complexity, different genome.
    Lateral,
    /// Identical genome.
    Stationary,
}

/// Classify the movement `from → to`. Pure definition; use
/// [`movement_allowed`] for the feasibility-checked form.
pub fn classify_movement(from: &Genome, to: &Genome) -> Movement {
    if from == to {
        return Movement::Stationary;
    }
    match to.complexity().cmp(&from.complexity()) {
        std::cmp::Ordering::Greater => Movement::Forward,
        std::cmp::Ordering::Less => Movement::Backward,
        std::cmp::Ordering::Equal => Movement::Lateral,
    }
}

/// Feasibility-checked movement: the destination must be feasible
/// under the hard constraints and cap, or the movement is refused
/// typed with every violation named. Forward movement into
/// infeasibility is exactly what the hard stage exists to prevent.
pub fn movement_allowed(
    from: &Genome,
    to: &Genome,
    constraints: &[GeneConstraint],
    complexity_cap: u64,
) -> Result<Movement, EvolveError> {
    let verdict = check_candidate(to, constraints, complexity_cap);
    if !verdict.feasible {
        return Err(EvolveError::InfeasibleCandidate(
            verdict.violations.join("; "),
        ));
    }
    Ok(classify_movement(from, to))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_COMPLEXITY_CAP;

    fn constraint(gene: Gene, op: GeneOp, rhs: u64) -> GeneConstraint {
        GeneConstraint { gene, op, rhs }
    }

    #[test]
    fn default_genome_feasible_under_no_constraints() {
        let g = Genome::default_genome();
        let v = check_candidate(&g, &[], DEFAULT_COMPLEXITY_CAP);
        assert!(v.feasible && v.violations.is_empty());
    }

    #[test]
    fn every_violation_is_named_not_just_the_first() {
        let g = Genome::default_genome(); // layers 2, width 8, heads 1
        let constraints = [
            constraint(Gene::Layers, GeneOp::Le, 1),
            constraint(Gene::LatentWidth, GeneOp::Ge, 32),
            constraint(Gene::Heads, GeneOp::Eq, 1), // holds
        ];
        let v = check_candidate(&g, &constraints, DEFAULT_COMPLEXITY_CAP);
        assert!(!v.feasible);
        assert_eq!(v.violations.len(), 2);
        assert!(v.violations[0].contains("layers <= 1"));
        assert!(v.violations[1].contains("latent_width >= 32"));
    }

    #[test]
    fn invalid_genome_is_infeasible_even_with_no_constraints() {
        let mut g = Genome::default_genome();
        g.layers = 99;
        let v = check_candidate(&g, &[], DEFAULT_COMPLEXITY_CAP);
        assert!(!v.feasible);
        // Over-cap is infeasible too.
        let v = check_candidate(&Genome::default_genome(), &[], 1);
        assert!(!v.feasible);
    }

    #[test]
    fn complexity_and_mask_count_constraints_bind() {
        let g = Genome::default_genome();
        let cap = [constraint(Gene::Complexity, GeneOp::Le, g.complexity() - 1)];
        assert!(!check_candidate(&g, &cap, DEFAULT_COMPLEXITY_CAP).feasible);
        let features = [constraint(
            Gene::FeatureCount,
            GeneOp::Eq,
            u64::from(g.feature_mask.count_ones()),
        )];
        assert!(check_candidate(&g, &features, DEFAULT_COMPLEXITY_CAP).feasible);
    }

    #[test]
    fn movement_directions_are_defined_on_complexity() {
        let base = Genome::default_genome();
        assert_eq!(classify_movement(&base, &base), Movement::Stationary);
        let mut bigger = base;
        bigger.latent_width = 16;
        assert!(bigger.complexity() > base.complexity());
        assert_eq!(classify_movement(&base, &bigger), Movement::Forward);
        assert_eq!(classify_movement(&bigger, &base), Movement::Backward);
        // Lateral: same complexity, different genome — flip activation
        // (complexity does not depend on it).
        let mut flipped = base;
        flipped.activation = flipped.activation.flipped();
        assert_eq!(flipped.complexity(), base.complexity());
        assert_eq!(classify_movement(&base, &flipped), Movement::Lateral);
    }

    #[test]
    fn forward_movement_into_infeasibility_is_refused_typed() {
        let base = Genome::default_genome();
        let mut bigger = base;
        bigger.latent_width = 64;
        let constraints = [constraint(Gene::LatentWidth, GeneOp::Le, 16)];
        let err =
            movement_allowed(&base, &bigger, &constraints, DEFAULT_COMPLEXITY_CAP).unwrap_err();
        assert!(matches!(err, EvolveError::InfeasibleCandidate(_)));
        assert!(err.to_string().contains("latent_width <= 16"));
        // Backward movement to a feasible genome is allowed.
        assert_eq!(
            movement_allowed(&bigger, &base, &constraints, DEFAULT_COMPLEXITY_CAP).unwrap(),
            Movement::Backward
        );
    }
}
