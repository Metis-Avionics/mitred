//! Bounty-enforcement fixtures (be-1..be-3, spec v1.1).
//! Dates are generated relative to today so the tests stay valid as the
//! freshness windows (30 days) slide: the complete candidate uses today's
//! date; the expired fixture uses today-120d.

use policy_check_rs::*;
use serde_json::{Value, json};
use std::path::PathBuf;

fn spec() -> Value {
    // Crate lives at <pack>/rust/policy-check-rs; the pack spec is at
    // <pack>/spec/org-baseline.spec.toml.
    let spec_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/org-baseline.spec.toml");
    let text = std::fs::read_to_string(&spec_path).expect("spec file");
    let tv: toml::Value = toml::from_str(&text).expect("spec parses");
    toml_to_json(&tv)
}

fn iso(days_ago: i64) -> String {
    let (y, m, d) = civil_from_days(today_days() - days_ago);
    format!("{y:04}-{m:02}-{d:02}")
}

fn complete_candidate() -> Value {
    json!({
        "target": "example/programme-target",
        "candidate_id": "test-complete",
        "known_cve_corpus": {
            "sources": ["NVD API 2.0", "GitHub Advisory Database"],
            "snapshot_date": iso(0),
            "records_pulled": 1234,
            "match_result": "NO_MATCH",
            "matched_ids": []
        },
        "gate_d": {
            "verdict": "NON-DUPLICATE",
            "checked_at": iso(0),
            "search_evidence": {
                "sources": ["HackerOne disclosed reports"],
                "queries": ["example surface root cause"],
                "nearest_prior": "none covering this surface",
                "difference": "Different root cause and surface from every disclosed prior."
            }
        },
        "gate_c": {
            "classification": "CONFIRMED_SECURITY",
            "classified_at": iso(0),
            "basis": "Reproduced with control; boundary crossed."
        }
    })
}

fn run(candidate: Option<Value>) -> Value {
    let mut evidence = json!({});
    if let Some(c) = candidate {
        evidence["submission_candidate"] = c;
    }
    let ledger = std::env::temp_dir().join("policy-check-rs-test-ledger.jsonl");
    evaluate("fixture", None, &spec(), &evidence, &ledger)
}

fn status(report: &Value, rid: &str) -> String {
    report["rules"][rid]["status"]
        .as_str()
        .unwrap_or("")
        .to_string()
}
fn detail(report: &Value, rid: &str) -> String {
    report["rules"][rid]["detail"]
        .as_str()
        .unwrap_or("")
        .to_string()
}
fn blocking(report: &Value) -> Vec<String> {
    report["blocking"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn complete_candidate_passes_all_three_legs() {
    let r = run(Some(complete_candidate()));
    assert_eq!(status(&r, "be-1"), "PASS", "{}", detail(&r, "be-1"));
    assert_eq!(status(&r, "be-2"), "PASS", "{}", detail(&r, "be-2"));
    assert_eq!(status(&r, "be-3"), "PASS", "{}", detail(&r, "be-3"));
    for rid in ["be-1", "be-2", "be-3"] {
        assert!(
            !blocking(&r).contains(&rid.to_string()),
            "{rid} must not block"
        );
    }
}

#[test]
fn no_candidate_means_not_applicable() {
    let r = run(None);
    for rid in ["be-1", "be-2", "be-3"] {
        assert_eq!(status(&r, rid), "NOT-APPLICABLE");
        assert!(!blocking(&r).contains(&rid.to_string()));
    }
}

#[test]
fn missing_cve_leg_refuses_be1() {
    let mut c = complete_candidate();
    c.as_object_mut().unwrap().remove("known_cve_corpus");
    let r = run(Some(c));
    assert_eq!(status(&r, "be-1"), "UNPROVABLE");
    assert!(blocking(&r).contains(&"be-1".to_string()));
    assert!(detail(&r, "be-1").contains("be-1 REFUSED"));
}

#[test]
fn expired_cve_snapshot_refuses_be1() {
    let mut c = complete_candidate();
    c["known_cve_corpus"]["snapshot_date"] = json!(iso(120));
    let r = run(Some(c));
    assert_eq!(status(&r, "be-1"), "UNPROVABLE");
    assert!(blocking(&r).contains(&"be-1".to_string()));
}

#[test]
fn cve_match_fails_be1() {
    let mut c = complete_candidate();
    c["known_cve_corpus"]["match_result"] = json!("MATCH");
    c["known_cve_corpus"]["matched_ids"] = json!(["CVE-2026-0001"]);
    let r = run(Some(c));
    assert_eq!(status(&r, "be-1"), "FAIL");
    assert!(blocking(&r).contains(&"be-1".to_string()));
}

#[test]
fn missing_gate_d_refuses_be2() {
    let mut c = complete_candidate();
    c.as_object_mut().unwrap().remove("gate_d");
    let r = run(Some(c));
    assert_eq!(status(&r, "be-2"), "UNPROVABLE");
    assert!(blocking(&r).contains(&"be-2".to_string()));
}

#[test]
fn gate_d_without_search_evidence_refuses_be2() {
    let mut c = complete_candidate();
    c["gate_d"]
        .as_object_mut()
        .unwrap()
        .remove("search_evidence");
    let r = run(Some(c));
    assert_eq!(status(&r, "be-2"), "UNPROVABLE");
    assert!(blocking(&r).contains(&"be-2".to_string()));
}

#[test]
fn regression_nextjs_duplicate_refuses_be2() {
    let mut c = complete_candidate();
    c["gate_d"]["verdict"] = json!("DUPLICATE");
    c["gate_d"]["search_evidence"]["nearest_prior"] =
        json!("HackerOne #3884838 (submitted 2026-07-23, Informative)");
    let r = run(Some(c));
    assert_eq!(status(&r, "be-2"), "FAIL", "{}", detail(&r, "be-2"));
    assert!(blocking(&r).contains(&"be-2".to_string()));
    // The other legs were fine in December — the refusal must be be-2's alone.
    assert_eq!(status(&r, "be-1"), "PASS");
    assert_eq!(status(&r, "be-3"), "PASS");
}

#[test]
fn regression_turborepo_duplicate_refuses_be2() {
    let mut c = complete_candidate();
    c["gate_d"]["verdict"] = json!("DUPLICATE");
    c["gate_d"]["search_evidence"]["nearest_prior"] =
        json!("HackerOne #3750161 (submitted 2026-05-21, Informative)");
    let r = run(Some(c));
    assert_eq!(status(&r, "be-2"), "FAIL");
    assert!(blocking(&r).contains(&"be-2".to_string()));
}

#[test]
fn missing_gate_c_refuses_be3() {
    let mut c = complete_candidate();
    c.as_object_mut().unwrap().remove("gate_c");
    let r = run(Some(c));
    assert_eq!(status(&r, "be-3"), "UNPROVABLE");
    assert!(blocking(&r).contains(&"be-3".to_string()));
}

#[test]
fn regression_directus_classification_refuses_be3() {
    let mut c = complete_candidate();
    c["gate_c"]["classification"] = json!("ENGINEERING_OBSERVATION");
    let r = run(Some(c));
    assert_eq!(status(&r, "be-3"), "FAIL", "{}", detail(&r, "be-3"));
    assert!(blocking(&r).contains(&"be-3".to_string()));
    assert_eq!(status(&r, "be-1"), "PASS");
    assert_eq!(status(&r, "be-2"), "PASS");
}
