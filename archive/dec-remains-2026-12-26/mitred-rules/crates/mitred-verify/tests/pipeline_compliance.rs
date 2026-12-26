//! Retroactive compliance: bounty candidates checked against pipeline
//! rules (Leo 2026-12-19). Gaps closed 2026-12-19: A1 D3FEND+ATLAS N/A,
//! Turborepo canary hashes+cleanup+CAPEC-37+D3FEND. Both now promote.
use mitred_verify::pipeline_rules::{CandidateRecord, promote};

fn load(s: &str) -> CandidateRecord {
    serde_json::from_str(s).expect("fixture parses")
}

#[test]
fn a1_promotes_after_gap_closure() {
    let c = load(include_str!("fixtures/a1-nextjs.json"));
    assert_eq!(promote(&c).unwrap().id(), "A1-nextjs-image-cache-poisoning");
}

#[test]
fn turborepo_promotes_after_gap_closure() {
    let c = load(include_str!("fixtures/turborepo.json"));
    assert_eq!(promote(&c).unwrap().id(), "turborepo-strict-mode-credentials");
}
