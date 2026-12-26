//! Retroactive compliance: bounty candidates checked against pipeline
//! rules (Leo 2026-12-19). Gaps refuse promotion — named, not waived.
use mitred_verify::pipeline_rules::{CandidateRecord, RuleRefusal, promote};

fn load(s: &str) -> CandidateRecord {
    serde_json::from_str(s).expect("fixture parses")
}

#[test]
fn a1_refused_only_on_d3fend_and_atlas_gaps() {
    let c = load(include_str!("fixtures/a1-nextjs.json"));
    let refusals = promote(&c).unwrap_err();
    assert_eq!(
        refusals,
        vec![
            RuleRefusal::FrameworkIncomplete("D3FEND"),
            RuleRefusal::FrameworkIncomplete("ATLAS-or-NA-reason"),
        ],
        "A1 verification/cross-check/fix otherwise satisfy the rules"
    );
}

#[test]
fn turborepo_refused_on_hash_cleanup_capec_d3fend_gaps() {
    let c = load(include_str!("fixtures/turborepo.json"));
    let refusals = promote(&c).unwrap_err();
    assert!(refusals.contains(&RuleRefusal::HashVerdictMismatch));
    assert!(refusals.contains(&RuleRefusal::CleanupNotRecorded));
    assert!(refusals.contains(&RuleRefusal::FrameworkIncomplete("CAPEC")));
    assert!(refusals.contains(&RuleRefusal::FrameworkIncomplete("D3FEND")));
}
