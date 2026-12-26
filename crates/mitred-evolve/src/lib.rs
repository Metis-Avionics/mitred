//! mitred-evolve: genetic architecture evolution for the MITRED
//! cybersecurity GNN — specification proof crate.
//!
//! Leo's initial uncommitted GNN research (2026-12-18) proposed a GNN that
//! trims, grows and prunes itself through a genetic algorithm, in his words
//! "grossly underspecified". This crate proves small cases of the fresh
//! specification in `docs/genetic-gnn-spec.md`, written independently from
//! that one-sentence description. It is **not** a self-modifying GNN: it
//! contains no GNN, no training, and no verdict type.
//!
//! Hard rules, inherited from the GNN design (`THELIGI-GNN.md` §3.1):
//! **the GNN proposes, evidence disposes.** Fitness comes only from settled
//! verification outcomes, never from a GNN self-score; evolution refuses
//! below a minimum settled-evidence floor; complexity is hard-capped;
//! there is no auto-promotion. Plain data only, no sibling dependencies.
#![forbid(unsafe_code)]

pub mod evolve;
pub mod feasibility;
pub mod operators;
pub mod promotion;
pub mod provenance;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Feature groups in the genome mask (spec §3.2; bit order is versioned).
pub const FEATURE_GROUPS: u32 = 16;
/// Edge types in the genome mask (spec §3.2).
pub const EDGE_TYPES: u32 = 12;
/// Allowed latent widths.
pub const ALLOWED_WIDTHS: [u32; 5] = [4, 8, 16, 32, 64];
/// Allowed degree caps.
pub const ALLOWED_DEGREE_CAPS: [u32; 5] = [4, 8, 16, 32, 64];
/// Allowed head counts.
pub const ALLOWED_HEADS: [u32; 4] = [1, 2, 4, 8];
/// Default complexity hard cap, in complexity units (spec §3.3).
pub const DEFAULT_COMPLEXITY_CAP: u64 = 65_536;
/// Hard floor under any configurable minimum-settled-evidence threshold.
pub const MIN_SETTLED_FLOOR: usize = 20;
/// Default minimum settled outcomes before evolution may run (spec §2.3).
pub const DEFAULT_MIN_SETTLED: usize = 100;
/// Minimum outcomes of each class (verified / refuted) for fitness.
pub const MIN_PER_CLASS: usize = 10;
/// Named graph every architecture-change quad is emitted into (spec §8).
pub const GNN_GRAPH: &str = "urn:mitred:graph:gnn";

/// Typed, fail-closed errors. Nothing in this crate silently clones,
/// clamps, or substitutes when a request cannot be honoured.
#[derive(Debug, Clone, PartialEq)]
pub enum EvolveError {
    InvalidGenome(String),
    InvalidConfig(String),
    InvalidEvidence(String),
    OperatorNotApplicable(&'static str),
    ComplexityCapExceeded {
        complexity: u64,
        cap: u64,
    },
    SelfCrossover,
    InsufficientSettledEvidence {
        settled: usize,
        required: usize,
    },
    InsufficientClassBalance {
        verified: usize,
        refuted: usize,
    },
    EvidenceChanged {
        expected: String,
        observed: String,
    },
    EvidenceExhausted {
        settled: usize,
        required_new: usize,
    },
    PromotionRefused(String),
    /// Candidate violates hard gene constraints (feasibility.rs);
    /// message names every violation.
    InfeasibleCandidate(String),
}

impl fmt::Display for EvolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGenome(r) => write!(f, "invalid genome: {r}"),
            Self::InvalidConfig(r) => write!(f, "invalid config: {r}"),
            Self::InvalidEvidence(r) => write!(f, "invalid evidence: {r}"),
            Self::OperatorNotApplicable(op) => {
                write!(f, "operator {op} not applicable (refused, no silent clone)")
            }
            Self::ComplexityCapExceeded { complexity, cap } => {
                write!(
                    f,
                    "complexity {complexity} exceeds hard cap {cap} (refused)"
                )
            }
            Self::SelfCrossover => write!(f, "crossover of a genome with itself refused"),
            Self::InsufficientSettledEvidence { settled, required } => write!(
                f,
                "insufficient settled evidence: {settled} settled, {required} required; evolution refused (fail-closed)"
            ),
            Self::InsufficientClassBalance { verified, refuted } => write!(
                f,
                "insufficient class balance: {verified} verified / {refuted} refuted, {MIN_PER_CLASS} of each required; refused"
            ),
            Self::EvidenceChanged { expected, observed } => write!(
                f,
                "evidence snapshot changed mid-run: pinned {expected}, observed {observed}; run aborted"
            ),
            Self::EvidenceExhausted {
                settled,
                required_new,
            } => write!(
                f,
                "settled evidence exhausted: re-evolution on the same snapshot needs {required_new} new settled outcomes (have {settled} total); refused"
            ),
            Self::PromotionRefused(r) => write!(f, "promotion refused: {r}"),
            Self::InfeasibleCandidate(r) => {
                write!(f, "infeasible candidate refused (hard constraints): {r}")
            }
        }
    }
}

impl std::error::Error for EvolveError {}

/// SHA-256 of `bytes`, lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// splitmix64: the only randomness in this crate, fully seeded
/// (after mitred-matchgorithm `rng.rs`, reimplemented to stay standalone).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n`. `n` must be non-zero (callers guarantee it).
    pub fn next_below(&mut self, n: usize) -> usize {
        debug_assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }

    /// True with probability `permille / 1000`.
    pub fn next_permille(&mut self, permille: u32) -> bool {
        permille > 0 && (self.next_u64() % 1000) < u64::from(permille)
    }
}

/// Hidden activation gene. Only the two activations the design record
/// names: GeLU (default) and ReLU (switchable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Activation {
    Gelu,
    Relu,
}

impl Activation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gelu => "gelu",
            Self::Relu => "relu",
        }
    }

    pub fn flipped(self) -> Self {
        match self {
            Self::Gelu => Self::Relu,
            Self::Relu => Self::Gelu,
        }
    }
}

/// An architecture genome: a description of a model that could be trained.
/// It carries no weights and scores nothing by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genome {
    pub layers: u32,
    pub latent_width: u32,
    pub degree_cap: u32,
    pub heads: u32,
    pub activation: Activation,
    /// One bit per feature group (spec §3.2); non-empty.
    pub feature_mask: u32,
    /// One bit per edge type (spec §3.2); non-empty.
    pub edge_type_mask: u32,
}

impl Genome {
    /// The design-record default: 2 layers, latent 8, degree cap 32,
    /// 1 head, GeLU, all features and relations.
    pub fn default_genome() -> Self {
        Self {
            layers: 2,
            latent_width: 8,
            degree_cap: 32,
            heads: 1,
            activation: Activation::Gelu,
            feature_mask: (1 << FEATURE_GROUPS) - 1,
            edge_type_mask: (1 << EDGE_TYPES) - 1,
        }
    }

    /// Deterministic complexity units (spec §3.3):
    /// `edge_types · (features · width + (layers−1) · width²) + heads · width`.
    pub fn complexity(&self) -> u64 {
        let features = u64::from(self.feature_mask.count_ones());
        let edges = u64::from(self.edge_type_mask.count_ones());
        let width = u64::from(self.latent_width);
        let layers = u64::from(self.layers.max(1));
        edges * (features * width + (layers - 1) * width * width) + u64::from(self.heads) * width
    }

    /// Canonical encoding; the version prefix bumps on any gene or
    /// bit-meaning change.
    pub fn canonical(&self) -> String {
        format!(
            "mitred-evolve/genome/v1|{}|{}|{}|{}|{}|{}|{}",
            self.layers,
            self.latent_width,
            self.degree_cap,
            self.heads,
            self.activation.as_str(),
            self.feature_mask,
            self.edge_type_mask
        )
    }

    /// SHA-256 of the canonical encoding, lowercase hex.
    pub fn hash(&self) -> String {
        sha256_hex(self.canonical().as_bytes())
    }

    /// Fail-closed validation. Never repairs; see [`Genome::repair`].
    pub fn validate(&self, complexity_cap: u64) -> Result<(), EvolveError> {
        if !(1..=4).contains(&self.layers) {
            return Err(EvolveError::InvalidGenome(format!(
                "layers {} outside 1..=4",
                self.layers
            )));
        }
        if !ALLOWED_WIDTHS.contains(&self.latent_width) {
            return Err(EvolveError::InvalidGenome(format!(
                "latent_width {} not in {ALLOWED_WIDTHS:?}",
                self.latent_width
            )));
        }
        if !ALLOWED_DEGREE_CAPS.contains(&self.degree_cap) {
            return Err(EvolveError::InvalidGenome(format!(
                "degree_cap {} not in {ALLOWED_DEGREE_CAPS:?}",
                self.degree_cap
            )));
        }
        if !ALLOWED_HEADS.contains(&self.heads) {
            return Err(EvolveError::InvalidGenome(format!(
                "heads {} not in {ALLOWED_HEADS:?}",
                self.heads
            )));
        }
        if !self.latent_width.is_multiple_of(self.heads) {
            return Err(EvolveError::InvalidGenome(format!(
                "heads {} does not divide latent_width {}",
                self.heads, self.latent_width
            )));
        }
        if self.feature_mask == 0 {
            return Err(EvolveError::InvalidGenome("feature_mask is empty".into()));
        }
        if self.feature_mask >> FEATURE_GROUPS != 0 {
            return Err(EvolveError::InvalidGenome(format!(
                "feature_mask {:#x} has bits beyond {FEATURE_GROUPS} groups",
                self.feature_mask
            )));
        }
        if self.edge_type_mask == 0 {
            return Err(EvolveError::InvalidGenome("edge_type_mask is empty".into()));
        }
        if self.edge_type_mask >> EDGE_TYPES != 0 {
            return Err(EvolveError::InvalidGenome(format!(
                "edge_type_mask {:#x} has bits beyond {EDGE_TYPES} edge types",
                self.edge_type_mask
            )));
        }
        let complexity = self.complexity();
        if complexity > complexity_cap {
            return Err(EvolveError::ComplexityCapExceeded {
                complexity,
                cap: complexity_cap,
            });
        }
        Ok(())
    }

    /// Explicit, deterministic repair (spec §3.4): snap to allowed values
    /// (ties toward smaller), clamp layers, clear undefined mask bits,
    /// restore bit 0 of an empty mask, reduce heads until they divide the
    /// width, trim width stepwise under cap pressure. Fails rather than
    /// returning an over-cap genome.
    pub fn repair(&self, complexity_cap: u64) -> Result<Self, EvolveError> {
        let mut g = *self;
        g.layers = g.layers.clamp(1, 4);
        g.latent_width = snap(g.latent_width, &ALLOWED_WIDTHS);
        g.degree_cap = snap(g.degree_cap, &ALLOWED_DEGREE_CAPS);
        g.heads = snap(g.heads, &ALLOWED_HEADS);
        g.feature_mask &= (1 << FEATURE_GROUPS) - 1;
        if g.feature_mask == 0 {
            g.feature_mask = 1;
        }
        g.edge_type_mask &= (1 << EDGE_TYPES) - 1;
        if g.edge_type_mask == 0 {
            g.edge_type_mask = 1;
        }
        while !g.latent_width.is_multiple_of(g.heads) {
            // heads are powers of two; step down until divisibility holds.
            g.heads /= 2;
        }
        while g.complexity() > complexity_cap {
            match step_down(g.latent_width, &ALLOWED_WIDTHS) {
                Some(w) => {
                    g.latent_width = w;
                    while !g.latent_width.is_multiple_of(g.heads) {
                        g.heads /= 2;
                    }
                }
                None => {
                    return Err(EvolveError::ComplexityCapExceeded {
                        complexity: g.complexity(),
                        cap: complexity_cap,
                    });
                }
            }
        }
        g.validate(complexity_cap)?;
        Ok(g)
    }
}

/// Nearest allowed value; ties toward the smaller (complexity wins ties).
fn snap(value: u32, allowed: &[u32]) -> u32 {
    let mut best = allowed[0];
    for &candidate in allowed {
        let d = candidate.abs_diff(value);
        let best_d = best.abs_diff(value);
        if d < best_d {
            best = candidate;
        }
    }
    best
}

/// One allowed step down, if any.
pub(crate) fn step_down(value: u32, allowed: &[u32]) -> Option<u32> {
    allowed.iter().rev().find(|&&a| a < value).copied()
}

/// One allowed step up, if any.
pub(crate) fn step_up(value: u32, allowed: &[u32]) -> Option<u32> {
    allowed.iter().find(|&&a| a > value).copied()
}

/// Where fitness evidence came from. Synthetic evidence is labelled
/// end-to-end and can never promote (spec §2.1, §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Settled,
    SyntheticFixture,
}

/// A pinned reference to the evidence a run is judged on: snapshot hash
/// plus settled counts by class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub kind: EvidenceKind,
    /// SHA-256 of the canonical settled-evidence serialisation, hex.
    pub snapshot_hash: String,
    pub settled_count: usize,
    pub verified_count: usize,
    pub refuted_count: usize,
}

impl EvidenceRef {
    pub fn validate(&self) -> Result<(), EvolveError> {
        let h = &self.snapshot_hash;
        if h.len() != 64
            || !h
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(EvolveError::InvalidEvidence(format!(
                "snapshot_hash {h:?} is not 64 lowercase hex chars"
            )));
        }
        if self.verified_count + self.refuted_count != self.settled_count {
            return Err(EvolveError::InvalidEvidence(format!(
                "verified {} + refuted {} != settled {}",
                self.verified_count, self.refuted_count, self.settled_count
            )));
        }
        Ok(())
    }

    /// The §2.3 floors: `min_settled` (itself floored at
    /// [`MIN_SETTLED_FLOOR`]) and [`MIN_PER_CLASS`] of each class.
    pub fn check_floors(&self, min_settled: usize) -> Result<(), EvolveError> {
        self.validate()?;
        if min_settled < MIN_SETTLED_FLOOR {
            return Err(EvolveError::InvalidConfig(format!(
                "min_settled {min_settled} below hard floor {MIN_SETTLED_FLOOR}"
            )));
        }
        if self.settled_count < min_settled {
            return Err(EvolveError::InsufficientSettledEvidence {
                settled: self.settled_count,
                required: min_settled,
            });
        }
        if self.verified_count < MIN_PER_CLASS || self.refuted_count < MIN_PER_CLASS {
            return Err(EvolveError::InsufficientClassBalance {
                verified: self.verified_count,
                refuted: self.refuted_count,
            });
        }
        Ok(())
    }
}

/// One settled verification outcome with the probability the candidate
/// carried *before* the verdict. This is the only fitness input type:
/// there is no API accepting an unlabelled GNN score (spec §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SettledPrediction {
    pub probability: f64,
    pub verified: bool,
}

/// Fitness components, always reported separately; the scalar is for
/// selection only (spec §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FitnessComponents {
    pub settled: usize,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub brier: f64,
    pub complexity: u64,
    pub fitness: f64,
}

/// Scalarisation weights (spec §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FitnessConfig {
    /// Complexity-penalty weight λ.
    pub lambda: f64,
    pub complexity_cap: u64,
}

impl Default for FitnessConfig {
    fn default() -> Self {
        Self {
            lambda: 0.05,
            complexity_cap: DEFAULT_COMPLEXITY_CAP,
        }
    }
}

impl FitnessConfig {
    pub fn validate(&self) -> Result<(), EvolveError> {
        if !self.lambda.is_finite() || !(0.0..=1.0).contains(&self.lambda) {
            return Err(EvolveError::InvalidConfig(format!(
                "lambda {} outside finite 0..=1",
                self.lambda
            )));
        }
        if self.complexity_cap == 0 {
            return Err(EvolveError::InvalidConfig("complexity_cap is zero".into()));
        }
        Ok(())
    }
}

/// The selection scalar: `0.5·F1 + 0.5·(1−Brier) − λ·complexity/cap`.
pub fn scalar_fitness(f1: f64, brier: f64, complexity: u64, config: &FitnessConfig) -> f64 {
    0.5 * f1 + 0.5 * (1.0 - brier)
        - config.lambda * (complexity as f64 / config.complexity_cap as f64)
}

/// Fitness components from settled predictions at threshold 0.5.
/// Pure arithmetic: usable for reporting at any `n ≥ 1`, but selection and
/// promotion enforce the §2.3 floors separately. Ordered f64 accumulation
/// for determinism.
pub fn compute_fitness(
    genome: &Genome,
    predictions: &[SettledPrediction],
    config: &FitnessConfig,
) -> Result<FitnessComponents, EvolveError> {
    config.validate()?;
    genome.validate(config.complexity_cap)?;
    if predictions.is_empty() {
        return Err(EvolveError::InsufficientSettledEvidence {
            settled: 0,
            required: 1,
        });
    }
    let (mut tp, mut fp, mut tn, mut fn_) = (0usize, 0usize, 0usize, 0usize);
    let mut brier_sum = 0.0f64;
    for p in predictions {
        if !p.probability.is_finite() || !(0.0..=1.0).contains(&p.probability) {
            return Err(EvolveError::InvalidEvidence(format!(
                "probability {} outside finite 0..=1",
                p.probability
            )));
        }
        let predicted_positive = p.probability >= 0.5;
        match (predicted_positive, p.verified) {
            (true, true) => tp += 1,
            (true, false) => fp += 1,
            (false, false) => tn += 1,
            (false, true) => fn_ += 1,
        }
        let outcome = if p.verified { 1.0 } else { 0.0 };
        let d = p.probability - outcome;
        brier_sum += d * d;
    }
    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        0.0
    };
    let recall = if tp + fn_ > 0 {
        tp as f64 / (tp + fn_) as f64
    } else {
        0.0
    };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };
    let brier = brier_sum / predictions.len() as f64;
    let complexity = genome.complexity();
    Ok(FitnessComponents {
        settled: predictions.len(),
        tp,
        fp,
        tn,
        fn_,
        precision,
        recall,
        f1,
        brier,
        complexity,
        fitness: scalar_fitness(f1, brier, complexity, config),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-12, "{a} != {b}");
    }

    #[test]
    fn default_genome_valid_and_complexity_hand_computed() {
        let g = Genome::default_genome();
        g.validate(DEFAULT_COMPLEXITY_CAP).unwrap();
        // 12 edge types · (16 features · 8 + 1 · 64) + 1 · 8 = 12·192 + 8
        assert_eq!(g.complexity(), 2312);
    }

    #[test]
    fn maximal_genome_exceeds_default_cap() {
        let g = Genome {
            layers: 4,
            latent_width: 64,
            degree_cap: 64,
            heads: 8,
            activation: Activation::Gelu,
            feature_mask: (1 << FEATURE_GROUPS) - 1,
            edge_type_mask: (1 << EDGE_TYPES) - 1,
        };
        // 12 · (16·64 + 3·4096) + 8·64 = 12·13312 + 512
        assert_eq!(g.complexity(), 160_256);
        assert!(matches!(
            g.validate(DEFAULT_COMPLEXITY_CAP),
            Err(EvolveError::ComplexityCapExceeded { .. })
        ));
    }

    #[test]
    fn validation_rejects_each_bound() {
        let base = Genome::default_genome();
        let cap = DEFAULT_COMPLEXITY_CAP;
        for bad in [
            Genome { layers: 0, ..base },
            Genome { layers: 5, ..base },
            Genome {
                latent_width: 12,
                ..base
            },
            Genome {
                degree_cap: 7,
                ..base
            },
            Genome { heads: 3, ..base },
            Genome {
                latent_width: 4,
                heads: 8,
                ..base
            },
            Genome {
                feature_mask: 0,
                ..base
            },
            Genome {
                feature_mask: 1 << FEATURE_GROUPS,
                ..base
            },
            Genome {
                edge_type_mask: 0,
                ..base
            },
            Genome {
                edge_type_mask: 1 << EDGE_TYPES,
                ..base
            },
        ] {
            assert!(bad.validate(cap).is_err(), "{bad:?} should be invalid");
        }
    }

    #[test]
    fn repair_snaps_clamps_and_restores_minimal_mask() {
        let g = Genome {
            layers: 9,
            latent_width: 12, // tie 8/16 -> smaller 8
            degree_cap: 48,   // tie 32/64 -> smaller 32
            heads: 8,         // 8 divides 8, ok
            activation: Activation::Relu,
            feature_mask: 0,
            edge_type_mask: (1 << EDGE_TYPES) | 0b101,
        };
        let r = g.repair(DEFAULT_COMPLEXITY_CAP).unwrap();
        assert_eq!(r.layers, 4);
        assert_eq!(r.latent_width, 8);
        assert_eq!(r.degree_cap, 32);
        assert_eq!(r.feature_mask, 1);
        assert_eq!(r.edge_type_mask, 0b101);
        r.validate(DEFAULT_COMPLEXITY_CAP).unwrap();
    }

    #[test]
    fn repair_trims_width_under_cap_pressure() {
        let g = Genome {
            layers: 4,
            latent_width: 64,
            degree_cap: 32,
            heads: 8,
            activation: Activation::Gelu,
            feature_mask: (1 << FEATURE_GROUPS) - 1,
            edge_type_mask: (1 << EDGE_TYPES) - 1,
        };
        let r = g.repair(DEFAULT_COMPLEXITY_CAP).unwrap();
        assert!(r.complexity() <= DEFAULT_COMPLEXITY_CAP);
        assert!(r.latent_width < 64);
        r.validate(DEFAULT_COMPLEXITY_CAP).unwrap();
    }

    #[test]
    fn repair_fails_when_even_minimal_genome_over_cap() {
        let g = Genome::default_genome();
        assert!(g.repair(1).is_err());
    }

    #[test]
    fn genome_hash_deterministic_and_sensitive() {
        let a = Genome::default_genome();
        let b = Genome { layers: 3, ..a };
        assert_eq!(a.hash(), a.hash());
        assert_ne!(a.hash(), b.hash());
        assert_eq!(a.hash().len(), 64);
    }

    #[test]
    fn fitness_hand_computed() {
        // Small genome: complexity = 1·(4·4 + 0) + 1·4 = 20.
        let genome = Genome {
            layers: 1,
            latent_width: 4,
            degree_cap: 32,
            heads: 1,
            activation: Activation::Gelu,
            feature_mask: 0b1111,
            edge_type_mask: 0b1,
        };
        assert_eq!(genome.complexity(), 20);
        let predictions = [
            SettledPrediction {
                probability: 0.9,
                verified: true,
            },
            SettledPrediction {
                probability: 0.8,
                verified: true,
            },
            SettledPrediction {
                probability: 0.4,
                verified: true,
            },
            SettledPrediction {
                probability: 0.2,
                verified: false,
            },
            SettledPrediction {
                probability: 0.6,
                verified: false,
            },
            SettledPrediction {
                probability: 0.1,
                verified: false,
            },
        ];
        let config = FitnessConfig {
            lambda: 0.05,
            complexity_cap: 1000,
        };
        let c = compute_fitness(&genome, &predictions, &config).unwrap();
        assert_eq!((c.tp, c.fp, c.tn, c.fn_), (2, 1, 2, 1));
        approx(c.precision, 2.0 / 3.0);
        approx(c.recall, 2.0 / 3.0);
        approx(c.f1, 2.0 / 3.0);
        // Brier: (.01+.04+.36+.04+.36+.01)/6 = 0.82/6
        approx(c.brier, 0.82 / 6.0);
        // fitness = 0.5·(2/3) + 0.5·(1−0.82/6) − 0.05·(20/1000) = 0.764
        approx(c.fitness, 0.764);
    }

    #[test]
    fn fitness_rejects_bad_probability_and_empty() {
        let g = Genome::default_genome();
        let config = FitnessConfig::default();
        assert!(compute_fitness(&g, &[], &config).is_err());
        let bad = [SettledPrediction {
            probability: 1.5,
            verified: true,
        }];
        assert!(compute_fitness(&g, &bad, &config).is_err());
        let nan = [SettledPrediction {
            probability: f64::NAN,
            verified: false,
        }];
        assert!(compute_fitness(&g, &nan, &config).is_err());
    }

    #[test]
    fn evidence_floors_fail_closed() {
        let hash = sha256_hex(b"snapshot");
        let small = EvidenceRef {
            kind: EvidenceKind::Settled,
            snapshot_hash: hash.clone(),
            settled_count: 10,
            verified_count: 5,
            refuted_count: 5,
        };
        assert!(matches!(
            small.check_floors(DEFAULT_MIN_SETTLED),
            Err(EvolveError::InsufficientSettledEvidence { .. })
        ));
        // The floor itself cannot be configured away.
        assert!(matches!(
            small.check_floors(5),
            Err(EvolveError::InvalidConfig(_))
        ));
        let one_class = EvidenceRef {
            kind: EvidenceKind::Settled,
            snapshot_hash: hash.clone(),
            settled_count: 100,
            verified_count: 95,
            refuted_count: 5,
        };
        assert!(matches!(
            one_class.check_floors(DEFAULT_MIN_SETTLED),
            Err(EvolveError::InsufficientClassBalance { .. })
        ));
        let ok = EvidenceRef {
            kind: EvidenceKind::Settled,
            snapshot_hash: hash,
            settled_count: 100,
            verified_count: 40,
            refuted_count: 60,
        };
        ok.check_floors(DEFAULT_MIN_SETTLED).unwrap();
    }

    #[test]
    fn splitmix64_deterministic() {
        let mut a = SplitMix64::new(0x4D45_5449);
        let mut b = SplitMix64::new(0x4D45_5449);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }
}
