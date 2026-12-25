//! Monte Carlo self-healing escalation (pre-registered round two).
//! Usage: mc_escalation <crates-root>
//! Entries are the four arm modules; goal is the top coupling node.
//! Antithetic seed pairs; convergence at 10k/50k/100k/200k walks
//! per entry. Calibration state unchanged by simulation volume.
use mitred_analysis::hypergraph::build_hypergraph;
use mitred_analysis::pathfind::monte_carlo_paths;

fn main() {
    let root = std::env::args().nth(1).expect("root arg");
    let graph = build_hypergraph(std::path::Path::new(&root)).expect("hypergraph builds");
    let goal = graph
        .scores
        .iter()
        .max_by(|a, b| a.hypergraph.partial_cmp(&b.hypergraph).unwrap())
        .expect("scores")
        .path
        .clone();
    println!(
        "modules={} hyperedges={} goal={goal}",
        graph.modules.len(),
        graph.hyperedges.len()
    );
    let entries = [
        ("hypergraph", "api/src/collections.rs"),
        ("pairwise", "api/src/items.rs"),
        ("loc", "auth/src/login.rs"),
        ("random", "api/src/relations.rs"),
    ];
    for (arm, entry) in entries {
        if entry == goal {
            println!(
                "{arm} entry={entry} is the goal node: reached_fraction=1.0 by construction, path_cost=0"
            );
            continue;
        }
        let mut prev: Option<f64> = None;
        for walks in [10_000usize, 50_000, 100_000, 200_000] {
            // Antithetic pair: seed and complemented seed, half walks each.
            let (b1, f1) = monte_carlo_paths(&graph, entry, &goal, walks / 2, 12, 20261219);
            let (b2, f2) = monte_carlo_paths(&graph, entry, &goal, walks / 2, 12, !20261219u64);
            let frac = (f1 + f2) / 2.0;
            let se = (frac * (1.0 - frac) / walks as f64).sqrt();
            let best = [b1, b2]
                .into_iter()
                .flatten()
                .map(|p| p.total_cost)
                .fold(f64::INFINITY, f64::min);
            let movement = prev.map(|p| {
                if p > 0.0 {
                    ((frac - p) / p).abs()
                } else {
                    frac
                }
            });
            println!(
                "{arm} entry={entry} walks={walks} reached_fraction={frac:.5} se={se:.5} best_path_cost={} movement_vs_prev={}",
                if best.is_finite() {
                    format!("{best:.3}")
                } else {
                    "none".into()
                },
                movement
                    .map(|m| format!("{m:.4}"))
                    .unwrap_or_else(|| "n/a".into())
            );
            prev = Some(frac);
        }
    }
    println!("confidence=BEST_EFFORT_INCONCLUSIVE calibration=unchanged-by-simulation");
}
