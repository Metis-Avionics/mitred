//! Named tests for the tricky semantics of the Python originals
//! (build_v81.py / validate_corpus.py), corpus-tools-rs crate scope.

use corpus_tools_rs::{build_v81, py_dumps_sorted, py_float_repr, validate, Json};

fn parse(s: &str) -> Json {
    Json::from(serde_json::from_str::<serde_json::Value>(s).unwrap())
}

fn rule_failures(report: &Json, rule: &str) -> u64 {
    match report.get("rules").and_then(|r| r.get(rule)).and_then(|r| r.get("failures")) {
        Some(Json::UInt(n)) => *n,
        other => panic!("no failures count for {rule}: {other:?}"),
    }
}

fn valid_row(id: &str) -> Json {
    parse(&format!(
        r#"{{"id": "{id}", "primary_label": "x", "provenance": {{"source": "s", "source_refs": [], "stratum": null}}, "training": {{"eligible": false}}, "policy": {{"suppression_allowed": false}}}}"#
    ))
}

#[test]
fn string_provenance_row_fails_r4_r5_r6() {
    let mut row = valid_row("A-1");
    row.set("provenance", Json::Str("some-source".to_string()));
    let report = validate(&[row], "mem");
    assert_eq!(rule_failures(&report, "R4_provenance_dict"), 1);
    assert_eq!(rule_failures(&report, "R5_provenance_source"), 1);
    assert_eq!(rule_failures(&report, "R6_provenance_shape"), 1);
    // ... and no other rule fires for an otherwise-valid row.
    for rule in ["R1_id", "R2_id_unique", "R3_primary_label", "R7_training_dict", "R8_training_eligible", "R9_suppression"] {
        assert_eq!(rule_failures(&report, rule), 0, "{rule}");
    }
    assert_eq!(report.get("rows_failing_any_rule"), Some(&Json::UInt(1)));
}

#[test]
fn build_normalises_string_provenance_and_row_then_passes() {
    let mut row = valid_row("A-1");
    row.set("provenance", Json::Str("orig-string".to_string()));
    let (out, counts) = build_v81(&[row]);
    assert_eq!(counts.provenance_normalised, 1);
    let prov = out[0].get("provenance").unwrap();
    assert_eq!(prov.get("source"), Some(&Json::Str("orig-string".to_string())));
    assert_eq!(prov.get("original_value"), Some(&Json::Str("orig-string".to_string())));
    assert_eq!(prov.get("original_shape"), Some(&Json::Str("bare_string".to_string())));
    assert_eq!(prov.get("normalised"), Some(&Json::Bool(true)));
    assert_eq!(prov.get("stratum"), Some(&Json::Null));
    assert_eq!(prov.get("source_refs"), Some(&Json::Arr(vec![])));
    let report = validate(&out, "mem");
    assert_eq!(report.get("rows_passing_all_rules"), Some(&Json::UInt(1)));
}

#[test]
fn eligible_backfill_when_absent_in_training_dict() {
    let mut row = valid_row("A-1");
    row.set("training", parse(r#"{"note": "n"}"#));
    let (out, counts) = build_v81(&[row]);
    assert_eq!(counts.eligible_backfilled, 1);
    assert_eq!(counts.training_dict_created, 0);
    let tr = out[0].get("training").unwrap();
    assert_eq!(tr.get("eligible"), Some(&Json::Bool(false)));
    assert_eq!(tr.get("eligible_backfilled"), Some(&Json::Bool(true)));
    assert!(matches!(tr.get("reason"), Some(Json::Str(r)) if r.contains("training.eligible absent in corpus v8")));
    // Pre-existing training fields are preserved.
    assert_eq!(tr.get("note"), Some(&Json::Str("n".to_string())));
}

#[test]
fn eligible_backfill_preserves_existing_reason_via_setdefault() {
    let mut row = valid_row("A-1");
    row.set("training", parse(r#"{"reason": "keep me"}"#));
    let (out, _) = build_v81(&[row]);
    assert_eq!(
        out[0].get("training").unwrap().get("reason"),
        Some(&Json::Str("keep me".to_string()))
    );
}

#[test]
fn eligible_true_and_false_preserved_untouched() {
    let mut t = valid_row("T-1");
    t.set("training", parse(r#"{"eligible": true}"#));
    let mut f = valid_row("F-1");
    f.set("training", parse(r#"{"eligible": false}"#));
    let (out, counts) = build_v81(&[t, f]);
    assert_eq!(counts.eligible_true_preserved, 1);
    assert_eq!(counts.eligible_false_preserved, 1);
    assert_eq!(counts.eligible_backfilled, 0);
    // No backfill marker is added to preserved rows.
    assert_eq!(out[0].get("training").unwrap().get("eligible_backfilled"), None);
    assert_eq!(out[1].get("training").unwrap().get("eligible_backfilled"), None);
}

#[test]
fn training_null_creates_dict_and_counts_both() {
    let mut row = valid_row("A-1");
    row.set("training", Json::Null);
    let (out, counts) = build_v81(&[row]);
    assert_eq!(counts.training_dict_created, 1);
    assert_eq!(counts.eligible_backfilled, 1);
    let tr = out[0].get("training").unwrap();
    assert_eq!(tr.get("eligible"), Some(&Json::Bool(false)));
    assert!(matches!(tr.get("reason"), Some(Json::Str(r)) if r.contains("training was null/absent in corpus v8")));
}

#[test]
fn suppression_rule_requires_exactly_false() {
    // Exactly false passes.
    let report = validate(&[valid_row("A-1")], "mem");
    assert_eq!(rule_failures(&report, "R9_suppression"), 0);
    // true fails.
    let mut row = valid_row("A-2");
    row.set("policy", parse(r#"{"suppression_allowed": true}"#));
    assert_eq!(rule_failures(&validate(&[row], "mem"), "R9_suppression"), 1);
    // 0 is not False under Python `is False` identity: fails.
    let mut row = valid_row("A-3");
    row.set("policy", parse(r#"{"suppression_allowed": 0}"#));
    assert_eq!(rule_failures(&validate(&[row], "mem"), "R9_suppression"), 1);
    // Missing policy fails.
    let mut row = valid_row("A-4");
    if let Json::Obj(entries) = &mut row {
        entries.retain(|(k, _)| k != "policy");
    }
    assert_eq!(rule_failures(&validate(&[row], "mem"), "R9_suppression"), 1);
}

#[test]
fn duplicate_id_fails_r2_once_per_extra_occurrence() {
    let rows = vec![valid_row("DUP"), valid_row("DUP"), valid_row("DUP"), valid_row("OK")];
    let report = validate(&rows, "mem");
    assert_eq!(rule_failures(&report, "R2_id_unique"), 2);
    assert_eq!(report.get("rows_failing_any_rule"), Some(&Json::UInt(1)));
    assert_eq!(report.get("rows_passing_all_rules"), Some(&Json::UInt(3)));
}

#[test]
fn dumps_sorted_keys_ascii_and_default_separators() {
    let v = parse(r#"{"b": 1, "a": "café", "c": [true, null, 5.0]}"#);
    assert_eq!(
        py_dumps_sorted(&v),
        r#"{"a": "caf\u00e9", "b": 1, "c": [true, null, 5.0]}"#
    );
}

#[test]
fn float_repr_matches_python() {
    let cases = [
        (5.0, "5.0"),
        (9.8, "9.8"),
        (2.1, "2.1"),
        (0.0001, "0.0001"),
        (0.00001, "1e-05"),
        (1e16, "1e+16"),
        (1234567890123456.0, "1234567890123456.0"),
        (1.5e-7, "1.5e-07"),
        (-0.0, "-0.0"),
        (100.0, "100.0"),
    ];
    for (f, want) in cases {
        assert_eq!(py_float_repr(f), want, "float {f}");
    }
}
