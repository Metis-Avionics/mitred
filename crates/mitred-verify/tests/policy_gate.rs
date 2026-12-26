//! Policy-gate integration: dataset v2 as evidence fixture, Directus
//! case regression through the public API.

use mitred_verify::policy::{
    ComplexityContext, Execution, Label, PolicyCandidate, Privilege, Resilience, classify,
};
use serde_json::Value;

const DATASET: &str = include_str!("../fixtures/policy/dataset-v2.jsonl");

#[test]
fn dataset_v2_fixture_shape_and_directus_record() {
    let records: Vec<Value> = DATASET
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("dataset line parses"))
        .collect();
    assert_eq!(records.len(), 232, "dataset v2 record count");

    let ids: std::collections::BTreeSet<&str> =
        records.iter().filter_map(|r| r["id"].as_str()).collect();
    assert_eq!(ids.len(), records.len(), "record ids unique");

    let leo = records
        .iter()
        .find(|r| r["id"] == "MITRED-DIRECTUS-COLLECTIONS-CREATE-2026-12-19")
        .expect("Directus case record present");
    assert_eq!(leo["classification"], "SECURITY_FALSE_POSITIVE");
    assert_eq!(leo["is_cve"], false);
    assert_eq!(leo["minimum_privilege"], "admin");
    let labels: Vec<&str> = leo["labels"]
        .as_array()
        .expect("labels array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(
        labels,
        vec![
            "SECURITY_FALSE_POSITIVE",
            "ENGINEERING_OBSERVATION",
            "VERSION_SPECIFIC_BEHAVIOUR"
        ]
    );
}

#[test]
fn directus_case_regression_through_public_gate() {
    let candidate = PolicyCandidate {
        context: ComplexityContext {
            minimum_privilege: Privilege::Admin,
            execution: Execution::Performance,
            resilience: Resilience::FailClosed,
            unhappy_paths_exercised: true,
            randomised_exercised: false,
        },
        privilege_proven: true,
        boundary_crossed: false,
        reproduced: true,
        clean_control: true,
        server_completion_proven: true,
        version_specific: true,
    };
    let record = classify(&candidate);
    assert!(record.labels.contains(&Label::SecurityFalsePositive));
    assert!(record.labels.contains(&Label::EngineeringObservation));
    assert!(record.labels.contains(&Label::VersionSpecificBehaviour));
    assert!(!record.scoring_allowed);
    assert!(!record.suppression_allowed);
}
