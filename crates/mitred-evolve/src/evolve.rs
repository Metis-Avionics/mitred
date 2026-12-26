//! The evolution loop (spec §5–§7): seeded, ordered evaluation against one
//! pinned evidence snapshot, elitism, tournament selection, and the four
//! stopping conditions. Output is a challenger *recommendation*; nothing
//! here installs a model.

use crate::feasibility::{GeneConstraint, MAX_FEASIBILITY_ATTEMPTS, check_candidate};
use crate::operators::{Operator, crossover, mutate};
use crate::provenance::{EventChain, EventEvidence};
use crate::{
    DEFAULT_COMPLEXITY_CAP, DEFAULT_MIN_SETTLED, EvidenceKind, EvidenceRef, EvolveError,
    FitnessConfig, Genome, SplitMix64,
};
use serde::{Deserialize, Serialize};

/// A previous run on (possibly) the same snapshot, for the
/// settled-evidence-exhaustion rule (spec §6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviousRun {
    pub snapshot_hash: String,
    pub settled_count: usize,
}

/// Run configuration. All bounds validated fail-closed before generation 0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvolutionConfig {
    pub seed: u64,
    pub population_size: usize,
    pub max_generations: u32,
    /// Integer permille rates keep the run free of float-config ambiguity.
    pub mutation_permille: u32,
    pub crossover_permille: u32,
    pub plateau_epsilon: f64,
    pub plateau_patience: u32,
    pub min_settled: usize,
    pub min_new_settled: usize,
    pub fitness: FitnessConfig,
    /// Hard gene constraints every candidate must satisfy to enter
    /// the population (feasibility.rs). Empty = validity + cap only.
    #[serde(default)]
    pub hard_constraints: Vec<GeneConstraint>,
    /// The pinned evidence this run is judged on.
    pub evidence: EvidenceRef,
    pub previous_run: Option<PreviousRun>,
}

impl EvolutionConfig {
    pub fn new(seed: u64, evidence: EvidenceRef) -> Self {
        Self {
            seed,
            population_size: 16,
            max_generations: 50,
            mutation_permille: 300,
            crossover_permille: 700,
            plateau_epsilon: 1e-4,
            plateau_patience: 5,
            min_settled: DEFAULT_MIN_SETTLED,
            min_new_settled: 25,
            fitness: FitnessConfig::default(),
            hard_constraints: Vec::new(),
            evidence,
            previous_run: None,
        }
    }

    pub fn validate(&self) -> Result<(), EvolveError> {
        if !(4..=64).contains(&self.population_size) {
            return Err(EvolveError::InvalidConfig(format!(
                "population_size {} outside 4..=64",
                self.population_size
            )));
        }
        if !(1..=200).contains(&self.max_generations) {
            return Err(EvolveError::InvalidConfig(format!(
                "max_generations {} outside 1..=200",
                self.max_generations
            )));
        }
        if self.mutation_permille > 1000 || self.crossover_permille > 1000 {
            return Err(EvolveError::InvalidConfig(
                "mutation/crossover permille above 1000".into(),
            ));
        }
        if !self.plateau_epsilon.is_finite() || self.plateau_epsilon < 0.0 {
            return Err(EvolveError::InvalidConfig(format!(
                "plateau_epsilon {} not finite and non-negative",
                self.plateau_epsilon
            )));
        }
        if self.plateau_patience == 0 {
            return Err(EvolveError::InvalidConfig(
                "plateau_patience is zero".into(),
            ));
        }
        if self.hard_constraints.len() > 64 {
            return Err(EvolveError::InvalidConfig(format!(
                "{} hard constraints exceeds cap 64",
                self.hard_constraints.len()
            )));
        }
        self.fitness.validate()?;
        // Evidence floors, including the hard floor under min_settled.
        self.evidence.check_floors(self.min_settled)?;
        check_evidence_freshness(
            self.previous_run.as_ref(),
            &self.evidence,
            self.min_new_settled,
        )
    }
}

/// Settled-evidence exhaustion across runs (spec §6.4): re-evolving on the
/// same snapshot requires `min_new_settled` new settled outcomes. New
/// evidence is the only legitimate reason to re-evolve.
pub fn check_evidence_freshness(
    previous: Option<&PreviousRun>,
    evidence: &EvidenceRef,
    min_new_settled: usize,
) -> Result<(), EvolveError> {
    if let Some(prev) = previous
        && prev.snapshot_hash == evidence.snapshot_hash
        && evidence.settled_count < prev.settled_count + min_new_settled
    {
        return Err(EvolveError::EvidenceExhausted {
            settled: evidence.settled_count,
            required_new: min_new_settled,
        });
    }
    Ok(())
}

/// What an evaluator returns for one genome. The snapshot hash and settled
/// count are checked against the pinned evidence on every evaluation:
/// fitness comparisons across different evidence are invalid.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Evaluation {
    pub fitness: f64,
    pub f1: f64,
    pub brier: f64,
    pub complexity: u64,
    pub settled_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Individual {
    pub genome: Genome,
    pub evaluation: Evaluation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenerationRecord {
    pub generation: u32,
    pub best_fitness: f64,
    pub best_genome_hash: String,
    pub best_complexity: u64,
}

/// Why a run stopped (spec §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    GenerationLimit,
    FitnessPlateau,
    ComplexityCap,
}

/// The run report: full config, per-generation best, Pareto front, final
/// population, event chain, and a challenger recommendation. Serialises
/// deterministically — two runs with the same seed/snapshot/config produce
/// byte-identical JSON (tested).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    pub config: EvolutionConfig,
    /// True when judged on a synthetic landscape; such a run can never
    /// promote and its numbers are not detection performance.
    pub synthetic: bool,
    pub generations: Vec<GenerationRecord>,
    pub final_population: Vec<Individual>,
    /// Genome hashes on the Pareto front (max F1, min Brier, min
    /// complexity) of the final population, sorted.
    pub pareto_front: Vec<String>,
    /// Candidates rejected by hard-constraint feasibility checking
    /// during breeding (death penalty count; 0 with no constraints
    /// binding). Recorded, never silent.
    #[serde(default)]
    pub feasibility_rejections: usize,
    pub challenger: Genome,
    pub challenger_evaluation: Evaluation,
    pub stop_reason: StopReason,
    pub event_chain: EventChain,
}

/// Run evolution. `evaluate` judges one genome against the pinned evidence
/// and also returns the snapshot hash it actually used, which is checked
/// against the pin on every call (mid-run evidence change aborts).
pub fn run_evolution<F>(
    initial: &Genome,
    config: &EvolutionConfig,
    mut evaluate: F,
) -> Result<RunReport, EvolveError>
where
    F: FnMut(&Genome) -> Result<(Evaluation, String), EvolveError>,
{
    config.validate()?;
    let cap = config.fitness.complexity_cap;
    initial.validate(cap)?;
    // Hard-constraint feasibility (feasibility.rs): the incumbent
    // itself must be feasible; breeding rejects infeasible
    // candidates. Evidence floors already ran in validate() —
    // feasibility never substitutes for settled evidence.
    let initial_verdict = check_candidate(initial, &config.hard_constraints, cap);
    if !initial_verdict.feasible {
        return Err(EvolveError::InfeasibleCandidate(
            initial_verdict.violations.join("; "),
        ));
    }
    let mut feasibility_rejections: usize = 0;
    let mut rng = SplitMix64::new(config.seed);
    let mut chain = EventChain::new();
    let snapshot = config.evidence.snapshot_hash.clone();
    let settled = config.evidence.settled_count;

    // Initial population: the stated incumbent/default plus seeded mutants.
    let mut population: Vec<Genome> = vec![*initial];
    chain.append(
        0,
        Operator::Initial,
        vec![],
        initial.hash(),
        &snapshot,
        settled,
        EventEvidence::default(),
    );
    while population.len() < config.population_size {
        let mut child = mutate(initial, &mut rng, cap)?;
        let mut attempts = 1;
        while !check_candidate(&child, &config.hard_constraints, cap).feasible {
            feasibility_rejections += 1;
            if attempts >= MAX_FEASIBILITY_ATTEMPTS {
                return Err(EvolveError::InfeasibleCandidate(format!(
                    "initial population: no feasible mutant in {MAX_FEASIBILITY_ATTEMPTS} attempts under {} hard constraints",
                    config.hard_constraints.len()
                )));
            }
            attempts += 1;
            child = mutate(initial, &mut rng, cap)?;
        }
        chain.append(
            0,
            Operator::Mutate,
            vec![initial.hash()],
            child.hash(),
            &snapshot,
            settled,
            EventEvidence::default(),
        );
        population.push(child);
    }

    let mut generations: Vec<GenerationRecord> = Vec::new();
    let mut best_ever = f64::NEG_INFINITY;
    let mut generations_without_improvement: u32 = 0;
    let mut final_population: Vec<Individual> = Vec::new();
    let mut stop_reason = StopReason::GenerationLimit;

    for generation in 0..config.max_generations {
        // Ordered evaluation, population-index order.
        let mut evaluated: Vec<Individual> = Vec::with_capacity(population.len());
        for genome in &population {
            let (evaluation, observed_snapshot) = evaluate(genome)?;
            if observed_snapshot != snapshot || evaluation.settled_count != settled {
                return Err(EvolveError::EvidenceChanged {
                    expected: snapshot.clone(),
                    observed: observed_snapshot,
                });
            }
            if !evaluation.fitness.is_finite()
                || !evaluation.f1.is_finite()
                || !evaluation.brier.is_finite()
            {
                return Err(EvolveError::InvalidEvidence(
                    "evaluator returned non-finite fitness components".into(),
                ));
            }
            if evaluation.complexity > cap {
                return Err(EvolveError::ComplexityCapExceeded {
                    complexity: evaluation.complexity,
                    cap,
                });
            }
            evaluated.push(Individual {
                genome: *genome,
                evaluation,
            });
        }
        let best_idx = best_index(&evaluated);
        let best = &evaluated[best_idx];
        generations.push(GenerationRecord {
            generation,
            best_fitness: best.evaluation.fitness,
            best_genome_hash: best.genome.hash(),
            best_complexity: best.evaluation.complexity,
        });
        final_population = evaluated.clone();

        // Stopping conditions (spec §6), in order: complexity cap,
        // plateau, generation limit.
        if best.evaluation.complexity >= cap {
            stop_reason = StopReason::ComplexityCap;
            break;
        }
        if best.evaluation.fitness > best_ever + config.plateau_epsilon {
            best_ever = best.evaluation.fitness;
            generations_without_improvement = 0;
        } else {
            generations_without_improvement += 1;
            if generations_without_improvement >= config.plateau_patience {
                stop_reason = StopReason::FitnessPlateau;
                break;
            }
        }
        if generation + 1 >= config.max_generations {
            stop_reason = StopReason::GenerationLimit;
            break;
        }

        // Breed the next generation: elite first, then tournament
        // selection, crossover, mutation — one seeded stream, fixed order.
        let elite = evaluated[best_idx].genome;
        let mut next: Vec<Genome> = vec![elite];
        chain.append(
            generation + 1,
            Operator::Elite,
            vec![elite.hash()],
            elite.hash(),
            &snapshot,
            settled,
            evidence_of(&evaluated[best_idx]),
        );
        while next.len() < config.population_size {
            // Feasibility-checked breeding (feasibility.rs): produce
            // a candidate, check it against the hard constraints,
            // reject + resample bounded times. Chain events append
            // only for the accepted candidate, in the original
            // order — with no constraints binding, the first attempt
            // always accepts and the seeded stream is unchanged.
            let mut attempts = 0usize;
            let (child, operator, parents, mutation) = loop {
                attempts += 1;
                let parent_a = tournament(&evaluated, &mut rng);
                let (mut child, operator, parents) = if rng.next_permille(config.crossover_permille)
                {
                    let parent_b = tournament(&evaluated, &mut rng);
                    if parent_a.genome != parent_b.genome {
                        let child = crossover(&parent_a.genome, &parent_b.genome, &mut rng, cap)?;
                        (
                            child,
                            Operator::Crossover,
                            vec![parent_a.genome.hash(), parent_b.genome.hash()],
                        )
                    } else {
                        (
                            parent_a.genome,
                            Operator::Clone,
                            vec![parent_a.genome.hash()],
                        )
                    }
                } else {
                    (
                        parent_a.genome,
                        Operator::Clone,
                        vec![parent_a.genome.hash()],
                    )
                };
                let mut mutation: Option<(String, Genome)> = None;
                if rng.next_permille(config.mutation_permille) {
                    let mutated = mutate(&child, &mut rng, cap)?;
                    mutation = Some((child.hash(), mutated));
                    child = mutated;
                }
                if check_candidate(&child, &config.hard_constraints, cap).feasible {
                    break (child, operator, parents, mutation);
                }
                feasibility_rejections += 1;
                if attempts >= MAX_FEASIBILITY_ATTEMPTS {
                    return Err(EvolveError::InfeasibleCandidate(format!(
                        "breeding: no feasible candidate in {MAX_FEASIBILITY_ATTEMPTS} attempts under {} hard constraints",
                        config.hard_constraints.len()
                    )));
                }
            };
            // The pre-mutation child hash for the crossover/clone
            // event: the mutation record carries it when present.
            let pre_mutation_hash = mutation
                .as_ref()
                .map(|(hash, _)| hash.clone())
                .unwrap_or_else(|| child.hash());
            chain.append(
                generation + 1,
                operator,
                parents,
                pre_mutation_hash,
                &snapshot,
                settled,
                EventEvidence::default(),
            );
            if let Some((parent_hash, mutated)) = mutation {
                chain.append(
                    generation + 1,
                    Operator::Mutate,
                    vec![parent_hash],
                    mutated.hash(),
                    &snapshot,
                    settled,
                    EventEvidence::default(),
                );
            }
            next.push(child);
        }
        population = next;
    }

    let best_idx = best_index(&final_population);
    let challenger = final_population[best_idx].genome;
    let challenger_evaluation = final_population[best_idx].evaluation;
    Ok(RunReport {
        synthetic: config.evidence.kind == EvidenceKind::SyntheticFixture,
        pareto_front: pareto_front(&final_population),
        config: config.clone(),
        generations,
        final_population,
        feasibility_rejections,
        challenger,
        challenger_evaluation,
        stop_reason,
        event_chain: chain,
    })
}

fn evidence_of(individual: &Individual) -> EventEvidence {
    EventEvidence {
        fitness: Some(individual.evaluation.fitness),
        f1: Some(individual.evaluation.f1),
        brier: Some(individual.evaluation.brier),
        complexity: Some(individual.evaluation.complexity),
    }
}

/// Best by fitness; ties by genome hash (lexicographic), then index.
fn best_index(population: &[Individual]) -> usize {
    let mut best = 0usize;
    for i in 1..population.len() {
        let (a, b) = (&population[i], &population[best]);
        if a.evaluation.fitness > b.evaluation.fitness
            || (a.evaluation.fitness == b.evaluation.fitness && a.genome.hash() < b.genome.hash())
        {
            best = i;
        }
    }
    best
}

/// Tournament of 3, seeded; same tie-breaking as [`best_index`].
fn tournament<'a>(population: &'a [Individual], rng: &mut SplitMix64) -> &'a Individual {
    let mut best = rng.next_below(population.len());
    for _ in 1..3 {
        let i = rng.next_below(population.len());
        let (a, b) = (&population[i], &population[best]);
        if a.evaluation.fitness > b.evaluation.fitness
            || (a.evaluation.fitness == b.evaluation.fitness && a.genome.hash() < b.genome.hash())
        {
            best = i;
        }
    }
    &population[best]
}

/// Non-dominated genome hashes: max F1, min Brier, min complexity.
fn pareto_front(population: &[Individual]) -> Vec<String> {
    let mut front: Vec<String> = Vec::new();
    for (i, a) in population.iter().enumerate() {
        let dominated = population.iter().enumerate().any(|(j, b)| {
            i != j
                && b.evaluation.f1 >= a.evaluation.f1
                && b.evaluation.brier <= a.evaluation.brier
                && b.evaluation.complexity <= a.evaluation.complexity
                && (b.evaluation.f1 > a.evaluation.f1
                    || b.evaluation.brier < a.evaluation.brier
                    || b.evaluation.complexity < a.evaluation.complexity)
        });
        if !dominated {
            front.push(a.genome.hash());
        }
    }
    front.sort();
    front.dedup();
    front
}

/// Convenience: default complexity cap re-exported for callers building
/// configs.
pub const fn default_cap() -> u64 {
    DEFAULT_COMPLEXITY_CAP
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{scalar_fitness, sha256_hex};

    /// Labelled synthetic landscape: fitness peaks at a target genome.
    /// Synthetic only — mechanics proof, not detection performance.
    fn synthetic_evidence() -> EvidenceRef {
        EvidenceRef {
            kind: EvidenceKind::SyntheticFixture,
            snapshot_hash: sha256_hex(b"synthetic-landscape-v1"),
            settled_count: 120,
            verified_count: 60,
            refuted_count: 60,
        }
    }

    fn synthetic_evaluator(
        config: &EvolutionConfig,
    ) -> impl FnMut(&Genome) -> Result<(Evaluation, String), EvolveError> {
        let fitness_config = config.fitness;
        let snapshot = config.evidence.snapshot_hash.clone();
        let settled = config.evidence.settled_count;
        move |genome: &Genome| {
            // Distance from a synthetic optimum (2 layers, width 16).
            let layer_distance = genome.layers.abs_diff(2) as f64;
            let width_distance = (genome.latent_width as f64).log2() - 4.0;
            let distance = layer_distance + width_distance.abs();
            let f1 = (0.9 - 0.1 * distance).clamp(0.0, 1.0);
            let brier = (0.05 + 0.03 * distance).clamp(0.0, 1.0);
            let complexity = genome.complexity();
            Ok((
                Evaluation {
                    fitness: scalar_fitness(f1, brier, complexity, &fitness_config),
                    f1,
                    brier,
                    complexity,
                    settled_count: settled,
                },
                snapshot.clone(),
            ))
        }
    }

    fn synthetic_config() -> EvolutionConfig {
        let mut config = EvolutionConfig::new(0x4D45_5449, synthetic_evidence());
        config.population_size = 12;
        config.max_generations = 20;
        config
    }

    #[test]
    fn synthetic_run_improves_and_chain_verifies() {
        let config = synthetic_config();
        let report = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        )
        .unwrap();
        assert!(report.synthetic);
        assert!(report.event_chain.verify());
        let first = report.generations.first().unwrap().best_fitness;
        let last = report.generations.last().unwrap().best_fitness;
        assert!(
            last >= first,
            "elitism: best fitness monotone {first} -> {last}"
        );
        report
            .challenger
            .validate(config.fitness.complexity_cap)
            .unwrap();
        assert!(!report.pareto_front.is_empty());
    }

    #[test]
    fn deterministic_replay_byte_identical() {
        let config = synthetic_config();
        let a = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        )
        .unwrap();
        let b = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        )
        .unwrap();
        let a_json = serde_json::to_string(&a).unwrap();
        let b_json = serde_json::to_string(&b).unwrap();
        assert_eq!(a_json, b_json);
        assert_eq!(a.event_chain.head_hash(), b.event_chain.head_hash());
        assert_eq!(a.event_chain.to_quads(), b.event_chain.to_quads());
    }

    #[test]
    fn refuses_when_settled_count_insufficient() {
        let mut evidence = synthetic_evidence();
        evidence.kind = EvidenceKind::Settled;
        evidence.settled_count = 10; // today's register scale
        evidence.verified_count = 5;
        evidence.refuted_count = 5;
        let config = EvolutionConfig::new(1, evidence);
        let result = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        );
        assert!(matches!(
            result,
            Err(EvolveError::InsufficientSettledEvidence {
                settled: 10,
                required: 100
            })
        ));
    }

    #[test]
    fn generation_limit_stopping() {
        let mut config = synthetic_config();
        config.max_generations = 3;
        config.plateau_patience = 100;
        let report = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        )
        .unwrap();
        assert_eq!(report.stop_reason, StopReason::GenerationLimit);
        assert_eq!(report.generations.len(), 3);
    }

    #[test]
    fn plateau_stopping_on_constant_landscape() {
        let mut config = synthetic_config();
        config.plateau_patience = 2;
        config.max_generations = 50;
        let snapshot = config.evidence.snapshot_hash.clone();
        let settled = config.evidence.settled_count;
        let report = run_evolution(&Genome::default_genome(), &config, |genome| {
            Ok((
                Evaluation {
                    fitness: 0.5,
                    f1: 0.5,
                    brier: 0.25,
                    complexity: genome.complexity(),
                    settled_count: settled,
                },
                snapshot.clone(),
            ))
        })
        .unwrap();
        assert_eq!(report.stop_reason, StopReason::FitnessPlateau);
        // Generation 0 sets the best; two unimproved generations trigger.
        assert_eq!(report.generations.len(), 3);
    }

    #[test]
    fn complexity_cap_stopping() {
        let mut config = synthetic_config();
        // Cap exactly at the initial genome's complexity; initial mutants
        // are repaired under it, and the elite sits at the cap.
        config.fitness.complexity_cap = Genome::default_genome().complexity();
        let snapshot = config.evidence.snapshot_hash.clone();
        let settled = config.evidence.settled_count;
        // Fitness strictly increases with complexity, so the best genome
        // is the one at the cap.
        let report = run_evolution(&Genome::default_genome(), &config, |genome| {
            let complexity = genome.complexity();
            Ok((
                Evaluation {
                    fitness: complexity as f64,
                    f1: 0.5,
                    brier: 0.25,
                    complexity,
                    settled_count: settled,
                },
                snapshot.clone(),
            ))
        })
        .unwrap();
        assert_eq!(report.stop_reason, StopReason::ComplexityCap);
    }

    #[test]
    fn evidence_change_mid_run_aborts() {
        let config = synthetic_config();
        let settled = config.evidence.settled_count;
        let mut calls = 0usize;
        let result = run_evolution(&Genome::default_genome(), &config, |genome| {
            calls += 1;
            let snapshot = if calls > 5 {
                sha256_hex(b"different-snapshot")
            } else {
                config.evidence.snapshot_hash.clone()
            };
            Ok((
                Evaluation {
                    fitness: 0.5,
                    f1: 0.5,
                    brier: 0.25,
                    complexity: genome.complexity(),
                    settled_count: settled,
                },
                snapshot,
            ))
        });
        assert!(matches!(result, Err(EvolveError::EvidenceChanged { .. })));
    }

    #[test]
    fn evidence_exhaustion_refuses_rerun_without_new_settled() {
        let mut config = synthetic_config();
        config.previous_run = Some(PreviousRun {
            snapshot_hash: config.evidence.snapshot_hash.clone(),
            settled_count: 120,
        });
        let result = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        );
        assert!(matches!(result, Err(EvolveError::EvidenceExhausted { .. })));

        // With enough new settled outcomes on a new snapshot, it runs.
        let mut config = synthetic_config();
        config.previous_run = Some(PreviousRun {
            snapshot_hash: sha256_hex(b"older-snapshot"),
            settled_count: 90,
        });
        run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        )
        .unwrap();
    }

    #[test]
    fn config_bounds_fail_closed() {
        let mut config = synthetic_config();
        config.population_size = 3;
        assert!(config.validate().is_err());
        let mut config = synthetic_config();
        config.min_settled = 5; // below hard floor
        assert!(config.validate().is_err());
        let mut config = synthetic_config();
        config.mutation_permille = 1001;
        assert!(config.validate().is_err());
    }
    #[test]
    fn hard_constraints_bind_every_candidate_in_the_run() {
        use crate::feasibility::{Gene, GeneOp, check_candidate};
        let mut config = synthetic_config();
        // Width cap 8: the synthetic optimum (width 16) is infeasible;
        // no candidate may enter the population above the cap.
        config.hard_constraints = vec![GeneConstraint {
            gene: Gene::LatentWidth,
            op: GeneOp::Le,
            rhs: 8,
        }];
        let report = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        )
        .unwrap();
        assert!(
            report
                .final_population
                .iter()
                .all(|i| i.genome.latent_width <= 8)
        );
        assert!(
            check_candidate(
                &report.challenger,
                &config.hard_constraints,
                config.fitness.complexity_cap
            )
            .feasible
        );
        assert!(report.event_chain.verify());
    }

    #[test]
    fn infeasible_incumbent_refuses_typed() {
        use crate::feasibility::{Gene, GeneOp};
        let mut config = synthetic_config();
        config.hard_constraints = vec![GeneConstraint {
            gene: Gene::Layers,
            op: GeneOp::Ge,
            rhs: 4,
        }];
        let result = run_evolution(
            &Genome::default_genome(), // 2 layers: infeasible
            &config,
            synthetic_evaluator(&config),
        );
        assert!(matches!(result, Err(EvolveError::InfeasibleCandidate(_))));
    }

    #[test]
    fn evidence_floor_refusal_retained_with_constraints() {
        use crate::feasibility::{Gene, GeneOp};
        let mut config = synthetic_config();
        config.hard_constraints = vec![GeneConstraint {
            gene: Gene::Layers,
            op: GeneOp::Le,
            rhs: 4,
        }];
        config.evidence.settled_count = 30;
        config.evidence.verified_count = 15;
        config.evidence.refuted_count = 15;
        // Feasible incumbent, satisfiable constraints — still refused
        // below the settled-evidence floor.
        let result = run_evolution(
            &Genome::default_genome(),
            &config,
            synthetic_evaluator(&config),
        );
        assert!(matches!(
            result,
            Err(EvolveError::InsufficientSettledEvidence { .. })
        ));
    }
}
