//! Named integration tests: determinism, artifact roundtrip, candidate
//! clamp + API surface, autoencoder loss decrease, synthetic eval.

use mitred_gnn::{
    HyperParams, ModelArtifact, PRIOR_MAX, PRIOR_MIN, ProposalState, SnapshotCaps, SourceKind,
    SourceRecord, TrainingProvenance, clamp_prior, evaluate_synthetic, parse_nquads,
    propose_candidates, synthetic_fixture, train,
};

fn fixture_artifact(seed: u64) -> (mitred_gnn::Snapshot, ModelArtifact) {
    let (text, _) = synthetic_fixture();
    let snapshot = parse_nquads(&text, SnapshotCaps::default()).unwrap();
    let provenance = TrainingProvenance {
        sources: vec![SourceRecord {
            kind: SourceKind::Synthetic,
            label: "synthetic_planted_anomaly_fixture".to_string(),
            hash: mitred_gnn::snapshot::hash_text(&text),
        }],
    };
    let artifact = train(&snapshot, HyperParams::default(), seed, provenance).unwrap();
    (snapshot, artifact)
}

#[test]
fn determinism_train_twice_byte_identical() {
    let (_, a) = fixture_artifact(0x4D45_5449);
    let (_, b) = fixture_artifact(0x4D45_5449);
    assert_eq!(a.to_json().unwrap(), b.to_json().unwrap());
    assert_eq!(a.artifact_hash, b.artifact_hash);
    let (_, c) = fixture_artifact(0x4D45_544A);
    assert_ne!(a.artifact_hash, c.artifact_hash);
}

#[test]
fn artifact_roundtrip_and_tamper_refused() {
    let (_, artifact) = fixture_artifact(42);
    let json = artifact.to_json().unwrap();
    let loaded = ModelArtifact::from_json(&json).unwrap();
    assert_eq!(loaded.artifact_hash, artifact.artifact_hash);
    assert_eq!(loaded.weights, artifact.weights);
    // Tamper with a weight: hash check must refuse, fail-closed.
    let tampered = json.replacen(
        &format!("{:.17e}", artifact.weights[0]),
        "9.99000000000000000e0",
        1,
    );
    assert_ne!(tampered, json);
    assert!(ModelArtifact::from_json(&tampered).is_err());
}

#[test]
fn autoencoder_loss_decreases_on_fixture() {
    let (_, artifact) = fixture_artifact(0x4D45_5449);
    let stats = &artifact.train_stats;
    assert!(
        stats.final_train_loss < stats.initial_train_loss,
        "initial={} final={}",
        stats.initial_train_loss,
        stats.final_train_loss
    );
    assert!(stats.best_holdout_loss.is_finite());
    assert!(stats.epochs_run >= 1 && stats.epochs_run <= 200);
}

#[test]
fn candidate_prior_clamped_and_labelled_uncalibrated() {
    assert_eq!(clamp_prior(1.0), PRIOR_MAX);
    assert_eq!(clamp_prior(0.0), PRIOR_MIN);
    assert_eq!(clamp_prior(-5.0), PRIOR_MIN);
    assert_eq!(clamp_prior(5.0), PRIOR_MAX);
    assert_eq!(clamp_prior(f64::NAN), 0.5);

    let (snapshot, artifact) = fixture_artifact(7);
    let proposals = propose_candidates(&artifact, &snapshot, 10, &[]).unwrap();
    assert!(!proposals.is_empty());
    for p in &proposals {
        assert!((PRIOR_MIN..=PRIOR_MAX).contains(&p.prior));
        assert_eq!(p.calibration, "UNCALIBRATED");
        assert_eq!(p.origin, "gnn");
        assert_eq!(p.state, ProposalState::ProposedUnverified);
        assert_eq!(p.snapshot_hash, snapshot.snapshot_hash);
        assert_eq!(p.artifact_hash, artifact.artifact_hash);
    }
}

#[test]
fn api_surface_proposals_cannot_represent_a_verdict() {
    // Exhaustive match: ProposalState has exactly one variant. If a
    // verdict-like variant is ever added, this test stops compiling
    // until a reviewer consciously updates it.
    let state = ProposalState::ProposedUnverified;
    let label = match state {
        ProposalState::ProposedUnverified => "proposed_unverified",
    };
    assert_eq!(label, "proposed_unverified");

    // Serialised proposals carry no verdict/finding/severity fields.
    let (snapshot, artifact) = fixture_artifact(7);
    let proposals = propose_candidates(&artifact, &snapshot, 3, &[]).unwrap();
    let json = serde_json::to_string(&proposals).unwrap();
    for forbidden in ["\"verdict\"", "\"finding\"", "\"severity\"", "\"verified\""] {
        assert!(
            !json.contains(forbidden),
            "proposal JSON contains {forbidden}"
        );
    }
    assert!(json.contains("proposed_unverified"));
}

#[test]
fn synthetic_eval_reports_measured_numbers() {
    let report = evaluate_synthetic(0x4D45_5449).unwrap();
    assert_eq!(report.scope, "synthetic_planted_anomaly_fixture");
    assert_eq!(report.planted_anomalies, 12);
    assert_eq!(report.collections, 48);
    assert!((0.0..=1.0).contains(&report.gnn_precision_at_k));
    assert!((0.0..=1.0).contains(&report.baseline_precision_at_k));
    // Recorded for docs; printed under --nocapture. No accuracy claim
    // beyond this labelled synthetic fixture is made by asserting here.
    println!(
        "SYNTHETIC ONLY: gnn_precision@{}={:.4} baseline_precision@{}={:.4} beats={}",
        report.k,
        report.gnn_precision_at_k,
        report.k,
        report.baseline_precision_at_k,
        report.gnn_beats_baseline
    );
}

#[test]
fn provenance_synthetic_labelled_synthetic() {
    let (_, artifact) = fixture_artifact(1);
    let json = artifact.to_json().unwrap();
    assert!(json.contains("\"synthetic\""));
    assert_eq!(artifact.provenance.sources[0].kind, SourceKind::Synthetic);
}
