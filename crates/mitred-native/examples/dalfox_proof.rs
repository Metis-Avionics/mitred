//! Proof driver: parse captured Dalfox JSON through the adapter and emit
//! canonical observations + policy records as JSON. Args:
//! <json-file> <scope-origin> <target> <observed-at> <binary-sha256>
//! With no args, prints the absence state (lane closed, core unaffected).
use mitred_native::dalfox::{DalfoxConfig, parse_output, policy_record, scan_plan};
use mitred_native::toolmark::ScopeAllowlist;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 6 {
        let c = DalfoxConfig::default();
        let scope = ScopeAllowlist::new(vec!["http://127.0.0.1:18081".into()]);
        let plan = scan_plan(&c, &scope, "http://127.0.0.1:18081/search?q=t", "proof");
        println!(
            "{}",
            serde_json::json!({"lane_state": format!("{:?}", c.lane_state()),
            "plan_refused": plan.is_err()})
        );
        return;
    }
    let raw = std::fs::read_to_string(&a[1]).expect("read dalfox json");
    let scope = ScopeAllowlist::new(vec![a[2].clone()]);
    let obs = parse_output(&raw, &scope, &a[3], &a[4], &a[5]).expect("parse");
    let policies: Vec<_> = obs
        .iter()
        .map(|o| policy_record(o, o.verification_status))
        .collect();
    println!(
        "{}",
        serde_json::json!({"observations": obs, "policy_records": policies})
    );
}
