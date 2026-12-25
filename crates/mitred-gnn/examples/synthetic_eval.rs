//! Prints the synthetic-fixture evaluation as JSON.
//! SYNTHETIC ONLY — not detection performance on any real codebase.
fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x4D45_5449);
    match mitred_gnn::evaluate_synthetic(seed) {
        Ok(report) => println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("report serialises")
        ),
        Err(e) => {
            eprintln!("evaluation refused: {e}");
            std::process::exit(1);
        }
    }
}
