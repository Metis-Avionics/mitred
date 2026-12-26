//! Synthetic planted-anomaly evaluation harness.
//!
//! SYNTHETIC ONLY. This measures whether the training code learns
//! structure on a fixture with known planted anomalies (collections
//! whose expected guard edge was removed). It is not detection
//! performance, not accuracy on any real codebase, and must never be
//! quoted as such. The deterministic baseline is scored on the same
//! fixture; if the GNN does not beat it, the report says so plainly.

use serde::{Deserialize, Serialize};

use crate::GnnError;
use crate::candidate::{baseline_scores, propose_candidates, rank_by_score};
use crate::model::{HyperParams, SourceKind, SourceRecord, TrainingProvenance, train};
use crate::snapshot::{SnapshotCaps, hash_text, parse_nquads};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticEvalReport {
    /// Always "synthetic_planted_anomaly_fixture".
    pub scope: String,
    pub seed: u64,
    pub collections: usize,
    pub planted_anomalies: usize,
    pub k: usize,
    pub gnn_precision_at_k: f64,
    pub baseline_precision_at_k: f64,
    pub gnn_beats_baseline: bool,
    pub initial_train_loss: f64,
    pub final_train_loss: f64,
    pub best_holdout_loss: f64,
    pub epochs_run: usize,
}

/// Build the fixture N-Quads and the planted-anomaly subject ids.
///
/// Structure: 4 groups; each group has a shared policy, technique and
/// role. Each collection links to a unique handler and field, its
/// group's technique (usually), role, and policy via a guards edge.
/// Planted anomalies have the guards edge removed. Some normal
/// collections lack a technique edge (framework gap) and field counts
/// vary, so the degree+framework-gap baseline cannot separate planted
/// anomalies trivially — that is the point of the comparison.
#[must_use]
pub fn synthetic_fixture() -> (String, Vec<String>) {
    let mut text = String::new();
    let mut planted = Vec::new();
    let groups = 4;
    let per_group = 12;
    for g in 0..groups {
        for i in 0..per_group {
            let c = format!("https://fixture/collection/g{g}c{i}");
            let is_planted = i % 4 == 3; // 3 per group, 12 total
            let quad = |text: &mut String, s: &str, p: &str, o: &str| {
                text.push_str(&format!(
                    "<{s}> <{p}> <{o}> <https://fixture/graph/codebase> .\n"
                ));
            };
            quad(
                &mut text,
                &c,
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                "https://fixture/Collection",
            );
            quad(
                &mut text,
                &c,
                "https://fixture/handled_by",
                &format!("https://fixture/handler/g{g}c{i}"),
            );
            quad(
                &mut text,
                &format!("https://fixture/handler/g{g}c{i}"),
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                "https://fixture/Handler",
            );
            quad(
                &mut text,
                &format!("https://fixture/role/g{g}"),
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                "https://fixture/Role",
            );
            quad(
                &mut text,
                &format!("https://fixture/attack/T{g}"),
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                "https://fixture/Technique",
            );
            quad(
                &mut text,
                &format!("https://fixture/policy/g{g}"),
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                "https://fixture/Policy",
            );
            // Vary field count 1..=3 deterministically.
            for fld in 0..(1 + (i % 3)) {
                quad(
                    &mut text,
                    &c,
                    "https://fixture/contains",
                    &format!("https://fixture/field/g{g}c{i}f{fld}"),
                );
                quad(
                    &mut text,
                    &format!("https://fixture/field/g{g}c{i}f{fld}"),
                    "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                    "https://fixture/Field",
                );
            }
            quad(
                &mut text,
                &c,
                "https://fixture/accessible_by",
                &format!("https://fixture/role/g{g}"),
            );
            // Framework mapping present except some normal collections.
            if is_planted || i != 0 {
                quad(
                    &mut text,
                    &c,
                    "https://fixture/maps_to",
                    &format!("https://fixture/attack/T{g}"),
                );
            }
            if is_planted {
                planted.push(c.clone());
            } else {
                quad(
                    &mut text,
                    &c,
                    "https://fixture/guards",
                    &format!("https://fixture/policy/g{g}"),
                );
            }
        }
    }
    (text, planted)
}

/// Train on the synthetic fixture and compare GNN vs baseline
/// precision@k at ranking planted anomalies among collections.
///
/// # Errors
/// Propagates snapshot/training errors.
pub fn evaluate_synthetic(seed: u64) -> Result<SyntheticEvalReport, GnnError> {
    let (text, planted) = synthetic_fixture();
    let snapshot = parse_nquads(&text, SnapshotCaps::default())?;
    let provenance = TrainingProvenance {
        sources: vec![SourceRecord {
            kind: SourceKind::Synthetic,
            label: "synthetic_planted_anomaly_fixture".to_string(),
            hash: hash_text(&text),
        }],
    };
    let artifact = train(&snapshot, HyperParams::default(), seed, provenance)?;

    let k = planted.len();
    let proposals = propose_candidates(
        &artifact,
        &snapshot,
        snapshot.nodes.len(),
        &["https://fixture/Collection"],
    )?;
    let gnn_hits = proposals
        .iter()
        .take(k)
        .filter(|p| planted.contains(&p.subject))
        .count();

    let scores = baseline_scores(&snapshot);
    let ranked = rank_by_score(&snapshot, &scores);
    let baseline_hits = ranked
        .iter()
        .filter(|&&i| {
            snapshot.nodes[i].declared_type.as_deref() == Some("https://fixture/Collection")
        })
        .take(k)
        .filter(|&&i| planted.contains(&snapshot.nodes[i].id))
        .count();

    let collections = snapshot
        .nodes
        .iter()
        .filter(|n| n.declared_type.as_deref() == Some("https://fixture/Collection"))
        .count();
    let gnn_precision = gnn_hits as f64 / k as f64;
    let baseline_precision = baseline_hits as f64 / k as f64;
    Ok(SyntheticEvalReport {
        scope: "synthetic_planted_anomaly_fixture".to_string(),
        seed,
        collections,
        planted_anomalies: planted.len(),
        k,
        gnn_precision_at_k: gnn_precision,
        baseline_precision_at_k: baseline_precision,
        gnn_beats_baseline: gnn_precision > baseline_precision,
        initial_train_loss: artifact.train_stats.initial_train_loss,
        final_train_loss: artifact.train_stats.final_train_loss,
        best_holdout_loss: artifact.train_stats.best_holdout_loss,
        epochs_run: artifact.train_stats.epochs_run,
    })
}
