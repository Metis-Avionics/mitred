//! Run the full validation and print the markdown report.
//!
//! Runs the reimplemented Matchgorithm method (genetic optimizer, seed 42)
//! and the greedy baseline over every labeled fixture in
//! `regression/problems/`, then validates the economics governor and the
//! BSM-vs-FAIR-U pricing against independent re-derivations, and prints
//! the markdown report (confusion matrices per band + heatmaps) to stdout.
//!
//! This is a report, not a gate: exit code is 0 as long as the harness
//! itself runs. The numbers speak; anything the numbers show is written
//! up in `optimizer-validation/docs/validation-results.md`.
//!
//! Usage: `cargo run -p mitred-validation --release --example run_validation`

use std::fs;
use std::path::PathBuf;

use mitred_quantify::{Distribution, FindingQuantification, InputQuality, LossMagnitude};
use mitred_validation::economics::{BsmInputs, GovernorInputs, validate_bsm, validate_governor};
use mitred_validation::method::{GeneticOptimizer, GreedyOptimizer};
use mitred_validation::regression::load_labeled_fixture;
use mitred_validation::runner::validate;

/// A minimal finding to feed the governor: one exposure, no controls,
/// estimated quality — the same shape as the economics crate's own tests.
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let problems_dir = manifest_dir.join("regression/problems");
    let mut fixtures = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(&problems_dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "json") {
            let json = fs::read_to_string(&path)?;
            fixtures.push(load_labeled_fixture(&json)?);
        }
    }
    if fixtures.is_empty() {
        return Err(
            "no fixtures found in regression/problems/ — run generate_fixtures first".into(),
        );
    }

    // --- Target (a): the Matchgorithm method, reimplemented. ---
    println!("# Optimizer validation report\n");
    println!("## Target A — Matchgorithm method (reimplementation)\n");
    let ga = GeneticOptimizer::new(42);
    let ga_report = validate(&ga, &fixtures);
    println!("{}", ga_report.to_markdown());
    let greedy = GreedyOptimizer::new(42);
    let greedy_report = validate(&greedy, &fixtures);
    println!("\n## Target A baseline — greedy\n");
    println!("{}", greedy_report.to_markdown());

    // --- Target (b): the economics governor. ---
    // The governor is implemented, so these run the live validation
    // against the independent reference and print the matrix.
    println!("\n## Target B — economics governor (Almgren-Chriss)\n");
    let cases: [(GovernorInputs, &str); 3] = [
        (
            GovernorInputs {
                ale_exposure: 100_000.0,
                mitigation_cost: 20_000.0,
                volatility: 0.4,
                risk_aversion_lambda: 1.0,
                horizon_days: 30,
                deadlines: vec![],
                start_date: Some("2026-01-01".to_string()),
            },
            "2026-01-01",
        ),
        (
            GovernorInputs {
                ale_exposure: 500_000.0,
                mitigation_cost: 0.0,
                volatility: 0.2,
                risk_aversion_lambda: 1.0,
                horizon_days: 10,
                deadlines: vec![],
                start_date: Some("2026-03-01".to_string()),
            },
            "2026-03-01",
        ),
        (
            GovernorInputs {
                ale_exposure: 100_000.0,
                mitigation_cost: 20_000.0,
                volatility: 0.4,
                risk_aversion_lambda: 1.0,
                horizon_days: 30,
                deadlines: vec!["2026-01-11".to_string()],
                start_date: Some("2026-01-01".to_string()),
            },
            "2026-01-01",
        ),
    ];
    for (i, (inputs, start_date)) in cases.iter().enumerate() {
        match validate_governor(inputs, &test_finding(), start_date) {
            Ok(v) => println!("### Case {}\n{}", i + 1, v.to_markdown()),
            Err(e) => println!("### Case {}\n\n{e}\n", i + 1),
        }
    }

    // --- Target (b2): BSM vs FAIR-U. ---
    println!("\n## Target B2 — BSM vs FAIR-U delay option\n");
    let bsm = BsmInputs {
        spot: 100_000.0,
        strike: 80_000.0,
        time_to_deadline_years: 0.5,
        risk_free_rate: 0.04,
        volatility: 0.4,
    };
    match validate_bsm(&bsm, 90_000.0) {
        Ok(b) => {
            println!("option value agrees: {}", b.option_value_agrees);
            println!("delta agrees: {}", b.delta_agrees);
            println!("disagreement flag agrees: {}", b.flag_agrees);
            println!("{}", b.detail);
        }
        Err(e) => println!("{e}\n"),
    }
    Ok(())
}
