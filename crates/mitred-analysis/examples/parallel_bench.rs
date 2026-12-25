//! Round-five lane B: serial-vs-parallel hypergraph build timing
//! with bit-identity hash of scores+hyperedges (ordered collection
//! must make thread count invisible in output).
//! Usage: parallel_bench <root> [reps]
//! Thread count via RAYON_NUM_THREADS.
use mitred_analysis::hypergraph::build_hypergraph;
use std::time::Instant;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn main() {
    let root = std::env::args().nth(1).expect("root arg");
    let reps: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let mut times = Vec::new();
    let mut hash = 0u64;
    let (mut modules, mut edges) = (0, 0);
    for _ in 0..reps {
        let t = Instant::now();
        let graph = build_hypergraph(std::path::Path::new(&root)).expect("hypergraph builds");
        times.push(t.elapsed().as_secs_f64());
        modules = graph.modules.len();
        edges = graph.hyperedges.len();
        let json = serde_json::to_string(&(&graph.scores, &graph.hyperedges)).expect("json");
        hash = fnv1a(json.as_bytes());
    }
    times.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    println!(
        "root={root} modules={modules} hyperedges={edges} reps={reps} \
         median_s={:.4} min_s={:.4} hash={hash:016x}",
        times[times.len() / 2],
        times[0]
    );
}
