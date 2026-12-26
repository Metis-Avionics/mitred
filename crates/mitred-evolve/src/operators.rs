//! Structural operators: trim, grow, prune, mutate, crossover (spec §4).
//! Seeded, pure, and fail-closed: an inapplicable operator is a typed
//! refusal, never a silent clone.

use crate::{
    ALLOWED_DEGREE_CAPS, ALLOWED_HEADS, ALLOWED_WIDTHS, EDGE_TYPES, EvolveError, FEATURE_GROUPS,
    Genome, SplitMix64, step_down, step_up,
};
use serde::{Deserialize, Serialize};

/// The structural change an event records (spec §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operator {
    Initial,
    Elite,
    Clone,
    Trim,
    Grow,
    Prune,
    Mutate,
    Crossover,
    Repair,
}

impl Operator {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Elite => "elite",
            Self::Clone => "clone",
            Self::Trim => "trim",
            Self::Grow => "grow",
            Self::Prune => "prune",
            Self::Mutate => "mutate",
            Self::Crossover => "crossover",
            Self::Repair => "repair",
        }
    }
}

/// Trim: shrink capacity — latent width or heads one allowed step down
/// (seeded choice among applicable moves).
pub fn trim(genome: &Genome, rng: &mut SplitMix64, cap: u64) -> Result<Genome, EvolveError> {
    genome.validate(cap)?;
    let mut moves: Vec<Genome> = Vec::new();
    if let Some(w) = step_down(genome.latent_width, &ALLOWED_WIDTHS) {
        let mut g = *genome;
        g.latent_width = w;
        while !g.latent_width.is_multiple_of(g.heads) {
            g.heads /= 2;
        }
        moves.push(g);
    }
    if let Some(h) = step_down(genome.heads, &ALLOWED_HEADS) {
        let mut g = *genome;
        g.heads = h;
        moves.push(g);
    }
    if moves.is_empty() {
        return Err(EvolveError::OperatorNotApplicable("trim"));
    }
    let child = moves[rng.next_below(moves.len())];
    child.validate(cap)?;
    Ok(child)
}

/// Grow: add capacity — one more layer or latent width one step up
/// (seeded choice). Grow over the complexity cap is refused, not
/// trimmed back: the refusal is evidence the cap binds (spec §4.2).
pub fn grow(genome: &Genome, rng: &mut SplitMix64, cap: u64) -> Result<Genome, EvolveError> {
    genome.validate(cap)?;
    let mut moves: Vec<Genome> = Vec::new();
    if genome.layers < 4 {
        let mut g = *genome;
        g.layers += 1;
        moves.push(g);
    }
    if let Some(w) = step_up(genome.latent_width, &ALLOWED_WIDTHS) {
        let mut g = *genome;
        g.latent_width = w;
        moves.push(g);
    }
    if moves.is_empty() {
        return Err(EvolveError::OperatorNotApplicable("grow"));
    }
    let child = moves[rng.next_below(moves.len())];
    let complexity = child.complexity();
    if complexity > cap {
        return Err(EvolveError::ComplexityCapExceeded { complexity, cap });
    }
    child.validate(cap)?;
    Ok(child)
}

/// Prune: clear one active feature-group or edge-type bit (seeded choice
/// among bits whose mask would stay non-empty). The last bit of a mask is
/// unprunable.
pub fn prune(genome: &Genome, rng: &mut SplitMix64, cap: u64) -> Result<Genome, EvolveError> {
    genome.validate(cap)?;
    let mut moves: Vec<Genome> = Vec::new();
    if genome.feature_mask.count_ones() > 1 {
        for bit in 0..FEATURE_GROUPS {
            if genome.feature_mask & (1 << bit) != 0 {
                let mut g = *genome;
                g.feature_mask &= !(1 << bit);
                moves.push(g);
            }
        }
    }
    if genome.edge_type_mask.count_ones() > 1 {
        for bit in 0..EDGE_TYPES {
            if genome.edge_type_mask & (1 << bit) != 0 {
                let mut g = *genome;
                g.edge_type_mask &= !(1 << bit);
                moves.push(g);
            }
        }
    }
    if moves.is_empty() {
        return Err(EvolveError::OperatorNotApplicable("prune"));
    }
    let child = moves[rng.next_below(moves.len())];
    child.validate(cap)?;
    Ok(child)
}

/// Mutate: seeded choice of one gene to perturb, then repair (spec §4.4).
pub fn mutate(genome: &Genome, rng: &mut SplitMix64, cap: u64) -> Result<Genome, EvolveError> {
    genome.validate(cap)?;
    let mut g = *genome;
    match rng.next_below(7) {
        0 => {
            // layers ±1 (repair clamps)
            if rng.next_below(2) == 0 {
                g.layers = g.layers.saturating_sub(1);
            } else {
                g.layers += 1;
            }
        }
        1 => g.latent_width = step_either(g.latent_width, &ALLOWED_WIDTHS, rng),
        2 => g.degree_cap = step_either(g.degree_cap, &ALLOWED_DEGREE_CAPS, rng),
        3 => g.heads = step_either(g.heads, &ALLOWED_HEADS, rng),
        4 => g.activation = g.activation.flipped(),
        5 => {
            let bit = rng.next_below(FEATURE_GROUPS as usize) as u32;
            g.feature_mask ^= 1 << bit;
        }
        _ => {
            let bit = rng.next_below(EDGE_TYPES as usize) as u32;
            g.edge_type_mask ^= 1 << bit;
        }
    }
    g.repair(cap)
}

fn step_either(value: u32, allowed: &[u32], rng: &mut SplitMix64) -> u32 {
    if rng.next_below(2) == 0 {
        step_down(value, allowed).unwrap_or(value)
    } else {
        step_up(value, allowed).unwrap_or(value)
    }
}

/// Uniform crossover: seeded coin per gene, per-bit for masks, then
/// repair. Crossover of a genome with itself is refused.
pub fn crossover(
    a: &Genome,
    b: &Genome,
    rng: &mut SplitMix64,
    cap: u64,
) -> Result<Genome, EvolveError> {
    a.validate(cap)?;
    b.validate(cap)?;
    if a == b {
        return Err(EvolveError::SelfCrossover);
    }
    let pick = |rng: &mut SplitMix64| rng.next_below(2) == 0;
    let mut child = Genome {
        layers: if pick(rng) { a.layers } else { b.layers },
        latent_width: if pick(rng) {
            a.latent_width
        } else {
            b.latent_width
        },
        degree_cap: if pick(rng) {
            a.degree_cap
        } else {
            b.degree_cap
        },
        heads: if pick(rng) { a.heads } else { b.heads },
        activation: if pick(rng) {
            a.activation
        } else {
            b.activation
        },
        feature_mask: 0,
        edge_type_mask: 0,
    };
    for bit in 0..FEATURE_GROUPS {
        let src = if pick(rng) { a } else { b };
        child.feature_mask |= src.feature_mask & (1 << bit);
    }
    for bit in 0..EDGE_TYPES {
        let src = if pick(rng) { a } else { b };
        child.edge_type_mask |= src.edge_type_mask & (1 << bit);
    }
    child.repair(cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Activation, DEFAULT_COMPLEXITY_CAP};

    const CAP: u64 = DEFAULT_COMPLEXITY_CAP;

    #[test]
    fn trim_shrinks_and_is_seeded_deterministic() {
        let g = Genome {
            latent_width: 32,
            heads: 4,
            ..Genome::default_genome()
        };
        let a = trim(&g, &mut SplitMix64::new(7), CAP).unwrap();
        let b = trim(&g, &mut SplitMix64::new(7), CAP).unwrap();
        assert_eq!(a, b);
        assert!(a.latent_width < g.latent_width || a.heads < g.heads);
        assert!(a.complexity() < g.complexity());
        a.validate(CAP).unwrap();
    }

    #[test]
    fn trim_refused_at_minimum() {
        let g = Genome {
            latent_width: 4,
            heads: 1,
            ..Genome::default_genome()
        };
        assert!(matches!(
            trim(&g, &mut SplitMix64::new(1), CAP),
            Err(EvolveError::OperatorNotApplicable("trim"))
        ));
    }

    #[test]
    fn grow_adds_capacity() {
        let g = Genome::default_genome();
        for seed in 0..16 {
            let child = grow(&g, &mut SplitMix64::new(seed), CAP).unwrap();
            assert!(child.layers > g.layers || child.latent_width > g.latent_width);
            assert!(child.complexity() > g.complexity());
            child.validate(CAP).unwrap();
        }
    }

    #[test]
    fn grow_over_cap_refused_not_trimmed() {
        // At the cap exactly: any grow exceeds it.
        let g = Genome::default_genome();
        let cap = g.complexity();
        for seed in 0..16 {
            assert!(matches!(
                grow(&g, &mut SplitMix64::new(seed), cap),
                Err(EvolveError::ComplexityCapExceeded { .. })
            ));
        }
    }

    #[test]
    fn grow_refused_at_maximum() {
        let g = Genome {
            layers: 4,
            latent_width: 64,
            heads: 1,
            feature_mask: 1,
            edge_type_mask: 1,
            ..Genome::default_genome()
        };
        assert!(matches!(
            grow(&g, &mut SplitMix64::new(1), CAP),
            Err(EvolveError::OperatorNotApplicable("grow"))
        ));
    }

    #[test]
    fn prune_clears_exactly_one_bit() {
        let g = Genome::default_genome();
        for seed in 0..16 {
            let child = prune(&g, &mut SplitMix64::new(seed), CAP).unwrap();
            let cleared = (g.feature_mask ^ child.feature_mask).count_ones()
                + (g.edge_type_mask ^ child.edge_type_mask).count_ones();
            assert_eq!(cleared, 1);
            assert!(child.complexity() < g.complexity());
            child.validate(CAP).unwrap();
        }
    }

    #[test]
    fn prune_refused_when_masks_minimal() {
        let g = Genome {
            feature_mask: 1,
            edge_type_mask: 1,
            ..Genome::default_genome()
        };
        assert!(matches!(
            prune(&g, &mut SplitMix64::new(1), CAP),
            Err(EvolveError::OperatorNotApplicable("prune"))
        ));
    }

    #[test]
    fn mutate_always_valid_and_seeded_deterministic() {
        let g = Genome::default_genome();
        for seed in 0..64 {
            let a = mutate(&g, &mut SplitMix64::new(seed), CAP).unwrap();
            let b = mutate(&g, &mut SplitMix64::new(seed), CAP).unwrap();
            assert_eq!(a, b);
            a.validate(CAP).unwrap();
            assert!(a.complexity() <= CAP);
        }
    }

    #[test]
    fn crossover_genes_come_from_parents() {
        let a = Genome::default_genome();
        let b = Genome {
            layers: 3,
            latent_width: 16,
            degree_cap: 16,
            heads: 2,
            activation: Activation::Relu,
            feature_mask: 0b1010_1010_1010_1010,
            edge_type_mask: 0b1010_1010_1010,
        };
        for seed in 0..32 {
            let child = crossover(&a, &b, &mut SplitMix64::new(seed), CAP).unwrap();
            child.validate(CAP).unwrap();
            assert!(child.layers == a.layers || child.layers == b.layers);
            assert!(child.activation == a.activation || child.activation == b.activation);
            // Mask bits only where a parent had them (repair may restore
            // bit 0 of an empty mask; both parents have bit patterns
            // covering that case here only if empty — assert subset or
            // the documented bit-0 restoration).
            let allowed_f = a.feature_mask | b.feature_mask | 1;
            assert_eq!(child.feature_mask & !allowed_f, 0);
            let allowed_e = a.edge_type_mask | b.edge_type_mask | 1;
            assert_eq!(child.edge_type_mask & !allowed_e, 0);
        }
    }

    #[test]
    fn crossover_with_self_refused() {
        let g = Genome::default_genome();
        assert!(matches!(
            crossover(&g, &g, &mut SplitMix64::new(1), CAP),
            Err(EvolveError::SelfCrossover)
        ));
    }

    #[test]
    fn operators_reject_invalid_genome() {
        let bad = Genome {
            layers: 0,
            ..Genome::default_genome()
        };
        assert!(trim(&bad, &mut SplitMix64::new(1), CAP).is_err());
        assert!(grow(&bad, &mut SplitMix64::new(1), CAP).is_err());
        assert!(prune(&bad, &mut SplitMix64::new(1), CAP).is_err());
        assert!(mutate(&bad, &mut SplitMix64::new(1), CAP).is_err());
    }
}
