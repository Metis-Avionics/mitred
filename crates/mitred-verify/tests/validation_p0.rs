//! Validation P0 integration: FindingPolicy wired through promotion,
//! Directus regression through the public API.

use mitred_verify::pipeline_rules::CandidateRecord;
use mitred_verify::policy::{
    ComplexityContext, Execution, Label, PolicyCandidate, Privilege, Resilience,
};
use mitred_verify::validation::{
    Confidence, Detection, FindingPolicy, LabelState, PolicyTrustStore, Provenance,
    ServerCompletion, ValidationRefusal, ValidationStatus, generate_policy_signer,
    promote_validated,
};

#[test]
fn directus_case_settles_three_labels_and_refuses_promotion() {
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
    let policy = FindingPolicy::build(
        "MITRED-DIRECTUS-COLLECTIONS-CREATE-2026-12-19",
        &candidate,
        Detection::FalsePositive,
        Provenance {
            privilege_evidence: "unauthenticated/non-admin 403, admin 200, both binaries".into(),
            execution_evidence: "ramps 1/16/64/128, monitor reads throughout".into(),
            server_completion: ServerCompletion {
                client_timeout_ms: Some(15_000),
                server_completed: Some(true),
                queue_drained: Some(true),
                recovery_ms: Some(13),
                evidence: "25/32 in DB at first poll despite 32/32 client timeouts".into(),
            },
            version_scope: "Directus 11.17.4; schema lock replaced in 12.5.0".into(),
            evidence_refs: vec!["directus-rs-reinvestigation-2026-12-25".into()],
            recorded_by: "mitred".into(),
            recorded_at: "2026-12-25T08:18:43Z".into(),
        },
        Confidence {
            value: 0.95,
            calibration_state: "evidence-calibrated".into(),
        },
        Some("2027-06-25T00:00:00Z".into()),
    )
    .expect("policy builds");
    let mut policy = policy;
    let signer = generate_policy_signer("policy-signer-p0").expect("signer");
    policy
        .sign_with(&signer, "2026-12-25T08:30:00Z")
        .expect("signs");
    let mut trust = PolicyTrustStore::new().expect("trust");
    trust
        .register_policy_signer("policy-signer-p0", signer.verifying_key_bytes().to_vec())
        .expect("registers");

    assert_eq!(
        policy.validation_status,
        ValidationStatus::SettledFalsePositive
    );
    for label in [
        Label::SecurityFalsePositive,
        Label::EngineeringObservation,
        Label::VersionSpecificBehaviour,
    ] {
        assert_eq!(policy.label_state(label), Some(LabelState::Active));
    }
    assert!(!policy.suppression_allowed);
    assert_eq!(
        policy.suppression_decision(),
        Err(ValidationRefusal::SuppressionNeverAllowed)
    );

    // Even a pipeline-complete candidate cannot promote under a
    // settled security false positive.
    let record: CandidateRecord = serde_json::from_str(
        r#"{
          "id": "MITRED-DIRECTUS-COLLECTIONS-CREATE-2026-12-19",
          "title": "collections-create burst",
          "verification": null,
          "cross_check": null,
          "fix": null
        }"#,
    )
    .expect("candidate parses");
    let refusals = promote_validated(&record, &policy, "2026-12-25T09:00:00Z", &trust).unwrap_err();
    assert!(refusals.contains(&ValidationRefusal::SecurityFalsePositiveSettled));
    assert!(refusals.contains(&ValidationRefusal::ScoringBlocked));
}
