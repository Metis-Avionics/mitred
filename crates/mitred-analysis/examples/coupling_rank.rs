//! Rank modules of a Rust tree by hypergraph coupling + baselines.
//! Usage: coupling_rank <root> [top_n]
use mitred_analysis::hypergraph::{build_hypergraph, rank_by};

fn main() {
    let root = std::env::args().nth(1).expect("root arg");
    let top: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(15);
    let graph = build_hypergraph(std::path::Path::new(&root)).expect("hypergraph builds");
    println!(
        "modules={} hyperedges={}",
        graph.modules.len(),
        graph.hyperedges.len()
    );
    for (label, key) in [
        (
            "hypergraph",
            (|s: &mitred_analysis::hypergraph::CouplingScore| s.hypergraph) as fn(&_) -> f64,
        ),
        (
            "hypergraph-r3-resolved",
            (|s: &mitred_analysis::hypergraph::CouplingScore| s.hypergraph_resolved)
                as fn(&_) -> f64,
        ),
        (
            "pairwise",
            |s: &mitred_analysis::hypergraph::CouplingScore| s.pairwise_degree as f64,
        ),
        ("loc", |s: &mitred_analysis::hypergraph::CouplingScore| {
            s.loc as f64
        }),
    ] {
        println!("== {label} top {top}");
        for path in rank_by(&graph, key).into_iter().take(top) {
            let s = graph.scores.iter().find(|s| s.path == path).expect("score");
            println!(
                "H2={:>9.1} H3={:>8.2} deg={:>3} loc={:>5} fan_in={:>3} fan_out={:>3} {}",
                s.hypergraph,
                s.hypergraph_resolved,
                s.pairwise_degree,
                s.loc,
                s.fan_in,
                s.fan_out,
                s.path
            );
        }
    }
}
