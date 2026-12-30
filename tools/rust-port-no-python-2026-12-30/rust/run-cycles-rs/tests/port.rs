//! Unit tests for the run_cycles port (crate scope: run-cycles-rs).

use run_cycles_rs::*;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

fn stages(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

#[test]
fn uuid5_matches_python() {
    // Computed with Python:
    //   uuid.uuid5(uuid.NAMESPACE_URL,
    //     "mitred-cycle|mitred|2026-12-30T00:00:00+00:00|abc123")
    //   -> 4dae9238-64de-5aa2-bfd9-a4f9dafba087
    assert_eq!(
        make_cycle_id("mitred", "2026-12-30T00:00:00+00:00", "abc123"),
        "4dae9238-64de-5aa2-bfd9-a4f9dafba087"
    );
}

#[test]
fn substance_empty_cycle_is_false() {
    let s = stages(&[
        ("enumerate", json!({"file_count": 0})),
        ("scan", json!({"files_scanned": 0, "pattern_counts": {"unwrap": 0}})),
        ("quantify", json!({"commits": 0, "pattern_leads": 0})),
    ]);
    assert!(!cycle_substance(&s));
}

#[test]
fn substance_via_file_count() {
    let s = stages(&[("enumerate", json!({"file_count": 3}))]);
    assert!(cycle_substance(&s));
}

#[test]
fn substance_via_pattern_leads_in_counts() {
    let s = stages(&[(
        "scan",
        json!({"files_scanned": 0, "pattern_counts": {"todo": 2}}),
    )]);
    assert!(cycle_substance(&s));
}

#[test]
fn substance_via_ci_candidates_fallback() {
    // scan payload without pattern_counts falls back to `candidates`.
    let s = stages(&[("scan", json!({"candidates": 1}))]);
    assert!(cycle_substance(&s));
    let s0 = stages(&[("scan", json!({"candidates": 0}))]);
    assert!(!cycle_substance(&s0));
}

fn silver_record(repo: &str, stage: &str, mode: &str, payload: Value, hash: &str) -> Value {
    json!({
        "repo": repo, "stage": stage, "tenant": "metis-avionics",
        "received_at": NOW, "cycle_id": "cid", "content_hash": hash,
        "prev_hash": "GENESIS", "payload": payload,
        "lineage": {"bronze_hash": hash}, "mode": mode,
    })
}

fn outcomes(repo: &str, mode: &str) -> HashMap<String, String> {
    HashMap::from([(repo.to_string(), mode.to_string())])
}

#[test]
fn to_gold_full_with_substance() {
    let silver = vec![
        silver_record("r", "enumerate", "full", json!({"file_count": 5}), "aa"),
        silver_record("r", "report", "full", json!({"report_ready": true}), "bb"),
    ];
    let (gold, refused) = to_gold(&silver, &outcomes("r", "full_local_static"));
    assert_eq!(gold.len(), 1);
    assert!(refused.is_empty());
    assert_eq!(gold[0]["mode"], "full");
    assert_eq!(gold[0]["gold_type"], "full");
    assert_eq!(gold[0]["report_ready"], true);
    assert_eq!(gold[0]["substance"], true);
    assert_eq!(gold[0]["producer_mode"], "full_local_static");
    assert_eq!(gold[0]["silver_parent_hash"], "bb");
}

#[test]
fn to_gold_full_empty_cycle_forces_not_ready() {
    let silver = vec![
        silver_record("r", "enumerate", "full", json!({"file_count": 0}), "aa"),
        silver_record(
            "r",
            "scan",
            "full",
            json!({"files_scanned": 0, "pattern_counts": {}}),
            "cc",
        ),
        silver_record("r", "report", "full", json!({"report_ready": true}), "bb"),
    ];
    let (gold, _) = to_gold(&silver, &outcomes("r", "full_local_static"));
    assert_eq!(gold.len(), 1);
    assert_eq!(gold[0]["gold_type"], "empty_cycle");
    assert_eq!(gold[0]["report_ready"], false);
    assert_eq!(gold[0]["substance"], false);
}

#[test]
fn to_gold_ci_evidence_is_distinct_type() {
    let silver = vec![silver_record(
        "r",
        "report",
        "ci_evidence",
        json!({"report_ready": true, "mode": "ci_evidence_summary"}),
        "bb",
    )];
    let (gold, _) = to_gold(&silver, &outcomes("r", "ci_evidence_only"));
    assert_eq!(gold.len(), 1);
    assert_eq!(gold[0]["mode"], "ci_evidence");
    assert_eq!(gold[0]["gold_type"], "ci_evidence");
    assert_eq!(gold[0]["producer_mode"], "ci_evidence_only");
    // CI gold carries no `substance` key (mirrors the Python).
    assert!(gold[0].get("substance").is_none());
}

#[test]
fn gold_refusal_on_missing_silver_parent() {
    // The Python to_gold in-loop refusal is unreachable by construction
    // (it iterates silver itself; its own comment says so). The
    // enforceable refusal surfaces are the lineage checker and the
    // daf-medallion gold_from_silver constructor — both tested here.
    let silver = vec![silver_record("r", "report", "full", json!({}), "bb")];
    let orphan = json!({"repo": "r", "silver_parent_hash": "missing-hash"});
    let violations = daf_medallion::quarantine::gold_lineage_violations(
        std::slice::from_ref(&orphan),
        &silver,
    );
    assert_eq!(violations.len(), 1);
    assert!(
        daf_medallion::quarantine::gold_from_silver(&silver, "missing-hash").is_err()
    );
    assert!(
        daf_medallion::quarantine::gold_from_silver(&silver, "bb").is_ok()
    );
    // And a well-formed to_gold output has zero violations.
    let (gold, refused) = to_gold(&silver, &outcomes("r", "full_local_static"));
    assert!(refused.is_empty());
    assert!(
        daf_medallion::quarantine::gold_lineage_violations(&gold, &silver).is_empty()
    );
}

#[test]
fn artefact_dir_classification() {
    assert!(is_artefact_dir("target"));
    assert!(is_artefact_dir(".git"));
    assert!(is_artefact_dir("threat-graph.oxigraph"));
    assert!(!is_artefact_dir("src"));
}
