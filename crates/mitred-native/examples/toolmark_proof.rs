//! Proof driver: parse captured Toolmark NDJSON through the adapter and
//! emit canonical observations + policy records as JSON. Args:
//! <ndjson-file> <scope-origin> <observed-at>
use mitred_native::toolmark::{ScopeAllowlist, VerificationStatus, parse_ndjson, policy_record};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let raw = std::fs::read_to_string(&a[1]).expect("read ndjson");
    let scope = ScopeAllowlist::new(vec![a[2].clone()]);
    let obs = parse_ndjson(&raw, &scope, &a[3]).expect("parse");
    let policies: Vec<_> = obs
        .iter()
        .map(|o| policy_record(o, o.verification_status))
        .collect();
    println!(
        "{}",
        serde_json::json!({"observations": obs, "policy_records": policies,
        "leads_unconfirmed": obs.iter().filter(|o| o.verification_status == VerificationStatus::UnconfirmedLead).count()})
    );
}
