//! Port of baseline_diff.py — the strict weekly ZAP gate: fail (exit 2)
//! on NEW observations at/above a severity threshold vs the committed
//! baseline, fingerprinted by tool_id + title + request-path prefix.

use pyjson::{Json, parse, py_str};
use std::collections::HashSet;

use crate::argparse::{Opt, Spec, parse as parse_args};
use crate::help::{BASELINE_HELP, BASELINE_USAGE};
use crate::util::read_text;

const SPEC: Spec = Spec {
    prog: "baseline_diff.py",
    usage: BASELINE_USAGE,
    help: BASELINE_HELP,
    opts: &[
        Opt { name: "--baseline", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--findings", choices: None, required: true, is_flag: false, default: None },
        Opt {
            name: "--min-severity",
            choices: Some(&["info", "low", "medium", "high", "critical"]),
            required: false,
            is_flag: false,
            default: Some("high"),
        },
    ],
    positional: None,
};

fn severity_rank(severity: &str) -> Option<i64> {
    match severity {
        "info" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

pub fn fingerprint(observation: &Json) -> String {
    let excerpt = observation
        .get("request_excerpt")
        .map(py_str)
        .unwrap_or_default();
    let path = excerpt.split(' ').next().unwrap_or("");
    format!(
        "{}|{}|{}",
        observation.get("tool_id").map(py_str).unwrap_or_else(|| "None".into()),
        observation.get("title").map(py_str).unwrap_or_else(|| "None".into()),
        path
    )
}

fn load(path: &str) -> Result<Json, String> {
    // Python lets read/parse errors propagate (traceback, exit 1); the port
    // prints the same exception text on one line. See README divergences.
    let text = read_text(path)?;
    parse(&text).map_err(|e| e.display())
}

pub fn run(args: &[String]) -> i32 {
    let parsed = parse_args(&SPEC, args);
    let baseline_path = parsed.get("--baseline").expect("required").to_string();
    let findings_path = parsed.get("--findings").expect("required").to_string();
    let min_severity = parsed.get("--min-severity").expect("defaulted").to_string();

    let baseline = match load(&baseline_path) {
        Ok(v) => v,
        Err(error) => {
            eprintln!("baseline_diff: {}", error);
            return 1;
        }
    };
    let current = match load(&findings_path) {
        Ok(v) => v,
        Err(error) => {
            eprintln!("baseline_diff: {}", error);
            return 1;
        }
    };

    let pin = Json::Str("mitred.findings/v1".to_string());
    if !matches!(baseline.get("schema"), Some(s) if s.py_eq(&pin))
        || !matches!(current.get("schema"), Some(s) if s.py_eq(&pin))
    {
        eprintln!("baseline_diff: both files must be mitred.findings/v1");
        return 1;
    }

    let threshold = severity_rank(&min_severity).expect("argparse choices");
    let baseline_observations = match baseline.get("observations") {
        Some(Json::Arr(items)) => items.clone(),
        _ => vec![],
    };
    let current_observations = match current.get("observations") {
        Some(Json::Arr(items)) => items.clone(),
        _ => vec![],
    };
    let seen: HashSet<String> = baseline_observations.iter().map(fingerprint).collect();
    let new_findings: Vec<&Json> = current_observations
        .iter()
        .filter(|observation| {
            let rank = observation
                .get("severity")
                .and_then(|s| s.as_str())
                .and_then(severity_rank)
                .unwrap_or(-1);
            rank >= threshold && !seen.contains(&fingerprint(observation))
        })
        .collect();

    println!(
        "baseline_diff: {} current observations vs {} baseline-fingerprinted; threshold >= {}",
        current_observations.len(),
        baseline_observations.len(),
        min_severity
    );
    if !new_findings.is_empty() {
        eprintln!(
            "baseline_diff: STRICT GATE FAILED — {} new high-risk observation(s) not in the committed baseline (triage them, then extend .zap/baseline-full.json by PR if they are accepted noise):",
            new_findings.len()
        );
        for observation in &new_findings {
            let excerpt = observation
                .get("request_excerpt")
                .map(py_str)
                .unwrap_or_default();
            let excerpt_prefix: String = excerpt.chars().take(160).collect();
            eprintln!(
                "  - [{}] {} (tool_id={}) :: {}",
                observation.get("severity").map(py_str).unwrap_or_else(|| "None".into()),
                observation.get("title").map(py_str).unwrap_or_else(|| "None".into()),
                observation.get("tool_id").map(py_str).unwrap_or_else(|| "None".into()),
                excerpt_prefix
            );
        }
        return 2;
    }
    println!("baseline_diff: PASS — no new high-risk observations vs baseline");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_shape() {
        let obs = parse(
            r#"{"tool_id": "40018", "title": "XSS", "request_excerpt": "http://x/y GET param"}"#,
        )
        .unwrap();
        assert_eq!(fingerprint(&obs), "40018|XSS|http://x/y");
        let empty = parse(r#"{"tool_id": "1", "title": "t"}"#).unwrap();
        assert_eq!(fingerprint(&empty), "1|t|");
    }
}
