//! Lane A unhappy-path / fail-open regressions (2026-12-25).
use mitred_verify::executor::{Weakness, binding_digest, resolve_weakness};
use mitred_verify::policy::{
    ComplexityContext, Execution, Label, PolicyCandidate, Privilege, Resilience, classify,
};
use mitred_verify::submission::{Platform, PlatformPayload, Route, SubmissionDetails};
use mitred_verify::validation::{
    Confidence, Detection, FindingPolicy, PolicyTrustStore, Provenance, ServerCompletion,
    generate_policy_signer,
};

fn provenance(completed: bool) -> Provenance {
    Provenance {
        privilege_evidence: "non-admin 200, unauthenticated 403".into(),
        execution_evidence: "fixture beside control".into(),
        server_completion: ServerCompletion {
            client_timeout_ms: Some(15_000),
            server_completed: Some(completed),
            queue_drained: Some(completed),
            recovery_ms: Some(13),
            evidence: "db poll".into(),
        },
        version_scope: "fixture 1.0".into(),
        evidence_refs: vec!["evidence-1".into()],
        recorded_by: "mitred".into(),
        recorded_at: "2026-12-25T08:00:00Z".into(),
    }
}
fn signed(policy: &mut FindingPolicy) -> PolicyTrustStore {
    let signer = generate_policy_signer("policy-signer-lane-a").expect("signer");
    policy
        .sign_with(&signer, "2026-12-25T08:30:00Z")
        .expect("signs");
    let mut trust = PolicyTrustStore::new().expect("trust");
    trust
        .register_policy_signer(
            "policy-signer-lane-a",
            signer.verifying_key_bytes().to_vec(),
        )
        .expect("registers");
    trust
}
fn tp_policy(execution: Execution, completed: bool) -> FindingPolicy {
    let candidate = PolicyCandidate {
        context: ComplexityContext {
            minimum_privilege: Privilege::NonAdmin,
            execution,
            resilience: Resilience::FailClosed,
            unhappy_paths_exercised: true,
            randomised_exercised: false,
        },
        privilege_proven: true,
        boundary_crossed: true,
        reproduced: true,
        clean_control: true,
        server_completion_proven: true,
        version_specific: false,
    };
    FindingPolicy::build(
        "F1",
        &candidate,
        Detection::TruePositive,
        provenance(completed),
        Confidence {
            value: 0.9,
            calibration_state: "argued".into(),
        },
        Some("2027-01-01T00:00:00Z".into()),
    )
    .expect("tp policy builds")
}

#[test]
fn reversed_true_positive_label_refuses_scoring() {
    let mut p = tp_policy(Execution::Functional, true);
    let trust = signed(&mut p);
    let reversed = p
        .reverse_label(Label::SecurityTruePositive, "vendor correction")
        .expect("reverse");
    assert!(
        reversed
            .assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .is_err()
    );
    let expired = p
        .expire_label(Label::SecurityTruePositive, "revalidation due")
        .expect("expire");
    assert!(
        expired
            .assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .is_err()
    );
}

#[test]
fn malformed_expiry_and_malformed_now_refuse_scoring() {
    let mut p = tp_policy(Execution::Functional, true);
    p.expires_at = Some("not-a-date".into());
    let trust = PolicyTrustStore::new().expect("trust");
    assert!(
        p.assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .is_err()
    );
    let mut p = tp_policy(Execution::Functional, true);
    let trust = signed(&mut p);
    assert!(p.assert_scoring_allowed("", &trust).is_err());
    assert!(p.assert_scoring_allowed("garbage", &trust).is_err());
    // Forged duplicate/extra label lifecycle must not pass integrity.
    let mut forged = tp_policy(Execution::Functional, true);
    forged.labels.push(forged.labels[0].clone());
    assert!(forged.validate_integrity().is_err());
}

#[test]
fn performance_measured_but_not_completed_refuses_scoring() {
    let mut p = tp_policy(Execution::Performance, false);
    let trust = signed(&mut p);
    assert!(
        p.assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .is_err()
    );
}

#[test]
fn admin_fp_without_clean_control_is_inconclusive() {
    let candidate = PolicyCandidate {
        context: ComplexityContext {
            minimum_privilege: Privilege::Admin,
            execution: Execution::Functional,
            resilience: Resilience::FailClosed,
            unhappy_paths_exercised: false,
            randomised_exercised: false,
        },
        privilege_proven: true,
        boundary_crossed: false,
        reproduced: true,
        clean_control: false,
        server_completion_proven: false,
        version_specific: false,
    };
    assert_eq!(classify(&candidate).labels, vec![Label::Inconclusive]);
}

fn details() -> SubmissionDetails {
    SubmissionDetails {
        program: "prog".into(),
        asset: "api.example".into(),
        endpoint: "/x".into(),
        cwe_ids: vec!["CWE-345".into()],
        cvss_vector: "CVSS:4.0/AV:N".into(),
        cvss_score_tenths: 70,
        summary: "s".into(),
        reproduction: "r".into(),
        impact: "impact-a".into(),
        fix: "f".into(),
        attachments: vec![],
        credit: "c".into(),
        policy_checked_on: "2026-12-25".into(),
        confidentiality: "private".into(),
    }
}

#[test]
fn approval_binding_covers_asset_cwe_and_impact() {
    let payload = PlatformPayload {
        platform: Platform::HackerOne,
        route: Route::Api,
        fingerprint: "fp".into(),
        fields: vec![],
        body_markdown: "body".into(),
        warnings: vec![],
    };
    let base = binding_digest(&payload, &details());
    let mut retargeted = details();
    retargeted.asset = "other.example".into();
    assert_ne!(base, binding_digest(&payload, &retargeted));
    let mut recwe = details();
    recwe.cwe_ids = vec!["CWE-79".into()];
    assert_ne!(base, binding_digest(&payload, &recwe));
    let mut reimpact = details();
    reimpact.impact = "impact-b".into();
    assert_ne!(base, binding_digest(&payload, &reimpact));
}

#[test]
fn ambiguous_weakness_refuses_instead_of_first_match() {
    let weaknesses = vec![
        Weakness {
            id: "1".into(),
            name: "a".into(),
            external_id: Some("CWE-79".into()),
        },
        Weakness {
            id: "2".into(),
            name: "b".into(),
            external_id: Some("cwe-79".into()),
        },
    ];
    assert!(resolve_weakness(&weaknesses, "CWE-79").is_err());
}
