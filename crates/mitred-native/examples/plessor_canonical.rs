//! Parse captured Plessor NDJSON through the adapter into canonical
//! observations. Args: raw-file origin privilege pack-sha256.
use mitred_native::plessor::{ExecutionContext, PrivilegeContext, parse_ndjson};
use mitred_native::toolmark::ScopeAllowlist;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let raw = std::fs::read_to_string(&args[1]).expect("raw ndjson");
    let scope = ScopeAllowlist::new(vec![args[2].clone()]);
    let privilege = if args[3] == "admin" {
        PrivilegeContext::Admin
    } else {
        PrivilegeContext::NonAdmin
    };
    let parsed = parse_ndjson(
        &raw,
        &scope,
        "2026-12-25T07:55:00Z",
        &args[4],
        privilege,
        ExecutionContext::Functional,
    )
    .expect("adapter parse");
    println!("{}", serde_json::to_string_pretty(&parsed).expect("json"));
}
