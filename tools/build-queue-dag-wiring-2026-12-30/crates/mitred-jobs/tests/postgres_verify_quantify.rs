//! Real-Postgres durable queue proof for verify + quantify lanes.
//! Run:
//!   DATABASE_URL=postgres://... \
//!   cargo test -p mitred-jobs --features postgres \
//!     --test postgres_verify_quantify -- --ignored
#![cfg(feature = "postgres")]
use apalis::prelude::*;
use mitred_jobs::*;
use mitred_mc::CalibrationState;
use mitred_quantify::{
    ControlEffect, Distribution, FindingQuantification, InputQuality, LossMagnitude,
};
use mitred_verify::pipeline_rules::{
    CandidateRecord, CrossCheck, FixRecord, Quantity, VerificationEvidence,
};
use mitred_verify::policy::{ComplexityContext, Execution, PolicyCandidate, Privilege, Resilience};
use mitred_verify::validation::{
    Confidence, Detection, FindingPolicy, Provenance, ServerCompletion,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn verify_job(key: &str) -> VerifyJob {
    let policy_candidate = PolicyCandidate {
        context: ComplexityContext {
            minimum_privilege: Privilege::NonAdmin,
            execution: Execution::Functional,
            resilience: Resilience::FailClosed,
            unhappy_paths_exercised: true,
            randomised_exercised: true,
        },
        privilege_proven: true,
        boundary_crossed: true,
        reproduced: true,
        clean_control: true,
        server_completion_proven: false,
        version_specific: false,
    };
    let policy = FindingPolicy::build(
        "X1",
        &policy_candidate,
        Detection::TruePositive,
        Provenance {
            privilege_evidence: "non-admin proven".into(),
            execution_evidence: "fixture beside control".into(),
            server_completion: ServerCompletion {
                client_timeout_ms: None,
                server_completed: None,
                queue_drained: None,
                recovery_ms: None,
                evidence: String::new(),
            },
            version_scope: "fixture 1.0".into(),
            evidence_refs: vec!["pg-proof".into()],
            recorded_by: "mitred-jobs-test".into(),
            recorded_at: "2026-12-25T12:00:00Z".into(),
        },
        Confidence {
            value: 0.9,
            calibration_state: "argued".into(),
        },
        None,
    )
    .unwrap();
    VerifyJob {
        tenant: "t1".into(),
        idempotency_key: key.into(),
        policy_version: format!("policy-v{}", policy.version),
        suppression_allowed: false,
        now_iso: "2026-12-25T12:30:00Z".into(),
        candidate: CandidateRecord {
            id: "X1".into(),
            title: "t".into(),
            verification: Some(VerificationEvidence {
                fixture_executed: true,
                control_executed: true,
                control_clean: true,
                attack_sha256: "a".repeat(64),
                observed_sha256: "a".repeat(64),
                control_sha256: "b".repeat(64),
                reproduced_runs: 2,
                cleanup_recorded: true,
            }),
            cross_check: Some(CrossCheck {
                primary_method: "e2e fixture".into(),
                second_method: "static code reading".into(),
                second_method_agrees: true,
                attack_ids: vec!["T1491.001".into()],
                cwe_ids: vec!["CWE-345".into()],
                capec_ids: vec!["CAPEC-141".into()],
                d3fend_ids: vec!["D3-ACH".into()],
                atlas: "N/A: no ML surface".into(),
                defence: "unambiguous encoding".into(),
                quantities: vec![Quantity {
                    name: "cvss".into(),
                    calibration_state: "argued".into(),
                    interval: "6.3-7.0".into(),
                    provenance: "precondition-dependent".into(),
                }],
                scope_authorised: true,
                roe_compliant: true,
                confidentiality_recorded: true,
            }),
            fix: Some(FixRecord {
                proposal: "length-prefix fields".into(),
                fix_in_scope: false,
                out_of_scope_reason: "third-party code".into(),
                regression_fails_pre_fix: false,
                regression_passes_post_fix: false,
            }),
        },
        policy_candidate,
        finding_policy: policy,
        steps: [
            ("repro", VerifyStepKind::Reproduction),
            ("control", VerifyStepKind::Control),
            ("cross", VerifyStepKind::CrossCheck),
            ("fix", VerifyStepKind::FixRegression),
        ]
        .into_iter()
        .map(|(name, kind)| VerifyStep {
            name: name.into(),
            kind,
            idempotent: true,
        })
        .collect(),
        max_attempts: 3,
    }
}

fn quantify_job(chain: &str) -> QuantifyJob {
    let strata = vec![HypergraphStratum {
        name: "all".into(),
        weight: 1.0,
        loss_multiplier: 1.0,
    }];
    QuantifyJob {
        tenant: "t1".into(),
        chain_id: chain.into(),
        idempotency_key: format!("{chain}:r0"),
        policy_version: "policy-2026-12-25".into(),
        suppression_allowed: false,
        finding: FindingQuantification {
            finding_id: "X1".into(),
            lef: Distribution::Lognormal {
                median: 0.5,
                sigma: 0.5,
            },
            lm: LossMagnitude {
                primary: Distribution::Triangular {
                    min: 10_000.0,
                    mode: 50_000.0,
                    max: 200_000.0,
                },
                secondary: Distribution::Point(5_000.0),
            },
            controls: vec![ControlEffect {
                control_id: "AC-2".into(),
                lef_multiplier: 0.5,
                lm_multiplier: 0.8,
            }],
            input_quality: InputQuality::Estimated,
        },
        currency: "EUR".into(),
        seed: 42,
        pairs_per_batch: 256,
        batches: 8,
        relative_tolerance: 0.05,
        parallel: true,
        calibration: ["lef", "lm_primary", "lm_secondary", "AC-2"]
            .into_iter()
            .map(|name| QuantityCalibration {
                name: name.into(),
                state: CalibrationState::Uncalibrated,
                provenance: "pg proof fixture".into(),
            })
            .collect(),
        guidance_hash: guidance_hash(&strata),
        strata,
        escalation: EscalationBudget {
            max_rounds: 0,
            ..EscalationBudget::default()
        },
        settles_with: "settled loss outcomes".into(),
        gpu_tolerance: None,
        max_attempts: 3,
    }
}

#[tokio::test]
#[ignore = "needs real Postgres via DATABASE_URL"]
async fn postgres_verify_and_quantify_complete_and_dedupe() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = apalis_postgres::PgPool::connect(&url).await.unwrap();
    apalis_postgres::PostgresStorage::setup(&pool)
        .await
        .unwrap();
    let pid = std::process::id();

    // Verify lane: duplicate push, one promoted outcome.
    let mut verify_backend = apalis_postgres::PostgresStorage::new(&pool);
    let vjob = verify_job(&format!("pg-verify-{pid}"));
    verify_backend.push(vjob.clone()).await.unwrap();
    verify_backend.push(vjob).await.unwrap();
    let vledger: SharedVerifyLedger = Arc::new(Mutex::new(VerifyLedger::default()));
    run_verify_postgres_worker(verify_backend, vledger.clone(), 2, async {
        tokio::time::sleep(Duration::from_secs(8)).await;
        Ok::<(), std::io::Error>(())
    })
    .await;
    {
        let l = vledger.lock().unwrap();
        assert_eq!(
            l.outcomes.len(),
            1,
            "verify duplicate deduped: {:?}",
            l.outcomes
        );
        assert_eq!(l.deduped, 1);
        assert_eq!(l.outcomes[0].status, "promoted");
        assert!(l.outcomes[0].scoring_allowed);
    }

    // Quantify lane: duplicate push, one estimate outcome.
    let mut quantify_backend = apalis_postgres::PostgresStorage::new(&pool);
    let qjob = quantify_job(&format!("pg-quantify-{pid}"));
    quantify_backend.push(qjob.clone()).await.unwrap();
    quantify_backend.push(qjob).await.unwrap();
    let qledger: SharedQuantifyLedger = Arc::new(Mutex::new(QuantifyLedger::default()));
    run_quantify_postgres_worker(quantify_backend, qledger.clone(), 2, async {
        tokio::time::sleep(Duration::from_secs(8)).await;
        Ok::<(), std::io::Error>(())
    })
    .await;
    let l = qledger.lock().unwrap();
    assert_eq!(
        l.outcomes.len(),
        1,
        "quantify duplicate deduped: {:?}",
        l.outcomes
    );
    assert_eq!(l.deduped, 1);
    assert!(l.outcomes[0].ale_mean.is_some_and(|m| m > 0.0));
    assert_eq!(l.outcomes[0].calibration_state, "UNCALIBRATED");
}
