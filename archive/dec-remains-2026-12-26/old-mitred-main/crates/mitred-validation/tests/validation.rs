//! Integration tests for the validation harness.
//!
//! These assert structural properties only — feasibility, determinism,
//! matrix sums, GA never losing to greedy — never the numbers themselves.
//! The numbers go in `docs/validation-results.md`, where they can be
//! argued about; the tests guard the harness's own correctness.

use mitred_quantify::{Distribution, FindingQuantification, InputQuality, LossMagnitude};
use mitred_validation::economics::{BsmInputs, GovernorInputs, validate_bsm, validate_governor};
use mitred_validation::method::{GeneticOptimizer, GreedyOptimizer};
use mitred_validation::optimizer::PreferenceOptimizer;
use mitred_validation::regression::{LabeledFixture, corpus_manifest, generate_problem};
use mitred_validation::runner::{LabeledProblem, validate};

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

fn small_problems() -> Vec<LabeledProblem> {
    [
        (11, "S-slack-short-001", 10, 4, 2, 0.8),
        (12, "S-balanced-short-001", 10, 4, 3, 1.0),
        (13, "S-tight-short-001", 12, 4, 2, 1.5),
    ]
    .into_iter()
    .map(|(seed, id, n, r, k, tau)| {
        LabeledProblem::label(generate_problem(seed, id, n, r, k, tau).unwrap()).unwrap()
    })
    .collect()
}

#[test]
fn ga_is_feasible_deterministic_and_not_worse_than_greedy() {
    let problems = small_problems();
    let ga = GeneticOptimizer::new(42);
    let greedy = GreedyOptimizer::new(42);
    for labeled in &problems {
        let a = ga.solve(&labeled.problem).unwrap();
        let b = ga.solve(&labeled.problem).unwrap();
        assert_eq!(a, b, "GA must be deterministic on {}", labeled.problem.id);
        assert!(
            a.check(&labeled.problem).is_feasible(),
            "GA solution must be feasible on {}",
            labeled.problem.id
        );
        let g = greedy.solve(&labeled.problem).unwrap();
        assert!(
            g.check(&labeled.problem).is_feasible(),
            "greedy solution must be feasible on {}",
            labeled.problem.id
        );
        assert!(
            a.first_choice_count(&labeled.problem) >= g.first_choice_count(&labeled.problem),
            "GA must not lose to greedy on first choices ({})",
            labeled.problem.id
        );
    }
}

#[test]
fn runner_matrices_sum_and_report_round_trips() {
    let problems = small_problems();
    let ga = GeneticOptimizer::new(42);
    let report = validate(&ga, &problems);
    assert!(report.failed_problems.is_empty());
    assert!(report.capacity_violations.is_empty());
    let overall = report.overall();
    // Every (person, resource) pair on a preference list is exactly one of
    // TP/FP/FN/TN.
    let pairs: usize = problems
        .iter()
        .map(|p| {
            p.problem
                .people
                .iter()
                .map(|x| x.preferences.len())
                .sum::<usize>()
        })
        .sum();
    assert_eq!(
        (overall.tp + overall.fp + overall.fn_ + overall.tn) as usize,
        pairs
    );
    // The markdown renders and mentions every band we ran.
    let md = report.to_markdown();
    for band in ["S-slack-short", "S-balanced-short", "S-tight-short"] {
        assert!(md.contains(band), "report should mention band {band}");
    }
}

#[test]
fn corpus_manifest_and_fixture_round_trip() {
    let manifest = corpus_manifest().unwrap();
    assert_eq!(manifest.len(), 11);
    assert!(manifest.iter().any(|e| e.path == "MysteryiousHounslow"));

    let problem = generate_problem(21, "S-slack-short-001", 10, 4, 2, 0.8).unwrap();
    let labeled = LabeledProblem::label(problem).unwrap();
    let fixture = LabeledFixture {
        problem: labeled.problem.clone(),
        optimum: labeled.optimum.clone(),
    };
    let json = serde_json::to_string(&fixture).unwrap();
    let loaded = mitred_validation::regression::load_labeled_fixture(&json).unwrap();
    assert_eq!(loaded.problem, labeled.problem);
    assert_eq!(loaded.optimum, labeled.optimum);
}

#[test]
fn governor_validates_against_independent_reference() {
    // run_governor was a scaffold stub at 48fe06d when this crate was
    // written; the native implementation has landed, so the live path
    // must run it and agree with the independent reference.
    let inputs = GovernorInputs {
        ale_exposure: 100_000.0,
        mitigation_cost: 20_000.0,
        volatility: 0.4,
        risk_aversion_lambda: 1.0,
        horizon_days: 30,
        deadlines: vec![],
        start_date: Some("2026-01-01".to_string()),
    };
    let v = validate_governor(&inputs, &test_finding(), "2026-01-01")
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
