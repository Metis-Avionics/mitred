//! Native-subset baseline for lane agreement measurement: passive
//! checks on `/`, reflected-marker on a caller path template, and the
//! curated Nuclei corpus through the native executor, against one
//! loopback fixture. Prints a JSON summary (not a findings artifact).
//!
//! Usage: native_baseline <http://127.0.0.1:PORT> <path-template-with-{value}> <templates-dir>

use mitred_native::active::reflected_marker;
use mitred_native::http::{LoopbackTarget, Request, send};
use mitred_native::nuclei::{TemplateOutcome, execute, parse_template};
use mitred_native::passive::check_response;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: native_baseline <loopback-origin> <path-template> <templates-dir>");
        std::process::exit(2);
    }
    let target = LoopbackTarget::parse(&args[1]).expect("loopback target");
    let timeout = Duration::from_secs(5);

    let resp = send(&target, &Request::get("/"), timeout).expect("capture /");
    let passive: Vec<String> = check_response(&resp).iter().map(|o| o.id.clone()).collect();

    let marker = reflected_marker(&target, &args[2], "mitredmarker20261219", timeout)
        .expect("reflected marker probe");

    let mut matched = Vec::new();
    let mut not_matched = Vec::new();
    let mut unsupported = Vec::new();
    let mut errors = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&args[3])
        .expect("templates dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    entries.sort();
    for path in entries {
        let yaml = std::fs::read_to_string(&path).expect("template readable");
        let template = parse_template(&yaml).expect("template parses");
        match execute(&template, &target, timeout) {
            TemplateOutcome::Matched { observation, .. } => matched.push(observation.id.clone()),
            TemplateOutcome::NotMatched { template_id, .. } => not_matched.push(template_id),
            TemplateOutcome::Unsupported {
                template_id,
                reasons,
            } => unsupported.push(format!("{template_id}: {}", reasons.join("; "))),
            TemplateOutcome::Error {
                template_id,
                detail,
            } => errors.push(format!("{template_id}: {detail}")),
        }
    }

    println!(
        "{}",
        serde_json::json!({
            "target": target.origin(),
            "passive_observations": passive,
            "reflected_marker": {
                "verdict": format!("{:?}", marker.verdict),
                "detail": marker.detail,
            },
            "nuclei_native": {
                "matched": matched,
                "not_matched": not_matched,
                "unsupported": unsupported,
                "errors": errors,
            }
        })
    );
}
