//! Candidate generation: the GNN proposes, evidence disposes.
//!
//! [`CandidateProposal`] is the only output type. It cannot represent a
//! verdict: its state enum has exactly one variant
//! ([`ProposalState::ProposedUnverified`]), there is no constructor for
//! any finding/verdict type, and there is no suppression API — ranking
//! orders a probe queue, it never deletes deterministic candidates.
//! Priors are clamped to [0.01, 0.99] and labelled UNCALIBRATED; they
//! feed the Bayesian prior and the verification queue, nothing else.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::GnnError;
use crate::graph::node_facts;
use crate::math::sigmoid;
use crate::model::{ModelArtifact, embed};
use crate::snapshot::Snapshot;

/// Prior clamp bounds. A GNN prior can never make verification a
/// formality, nor bury a candidate below the deterministic floor.
pub const PRIOR_MIN: f64 = 0.01;
pub const PRIOR_MAX: f64 = 0.99;

#[must_use]
pub fn clamp_prior(p: f64) -> f64 {
    if p.is_nan() {
        return 0.5;
    }
    p.clamp(PRIOR_MIN, PRIOR_MAX)
}

/// The only state a proposal can be in. Deliberately a single-variant
/// enum: adding a verdict state here would be a type-level change a
/// reviewer cannot miss, and the test suite pins the API surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalState {
    ProposedUnverified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateProposal {
    /// Subject node id (the surface to look at first).
    pub subject: String,
    /// Node the model expected an edge to, but none exists
    /// (e.g. an expected guard/policy neighbour).
    pub expected_neighbour: String,
    pub hypothesis_kind: String,
    /// UNCALIBRATED prior in [0.01, 0.99] for the Bayesian loop.
    pub prior: f64,
    pub calibration: String,
    pub origin: String,
    pub state: ProposalState,
    /// Model's link probability for the missing edge (raw score).
    pub predicted_link_probability: f64,
    /// Mean reconstruction error over the subject's existing edges.
    pub subject_reconstruction_error: f64,
    pub rationale: Vec<String>,
    pub snapshot_hash: String,
    pub artifact_hash: String,
}

/// Per-node anomaly score: mean (1 - p) over existing incident edges.
/// High = the node's actual neighbourhood surprises the model.
#[must_use]
pub fn node_anomaly_scores(emb: &[Vec<f64>], snapshot: &Snapshot) -> Vec<f64> {
    let n = snapshot.nodes.len();
    let mut sum = vec![0.0; n];
    let mut count = vec![0_usize; n];
    let mut seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    for e in &snapshot.edges {
        if e.subject == e.object {
            continue;
        }
        let key = if e.subject < e.object {
            (e.subject, e.object)
        } else {
            (e.object, e.subject)
        };
        if !seen.insert(key) {
            continue;
        }
        let s: f64 = emb[key.0].iter().zip(&emb[key.1]).map(|(a, b)| a * b).sum();
        let err = 1.0 - sigmoid(s);
        sum[key.0] += err;
        sum[key.1] += err;
        count[key.0] += 1;
        count[key.1] += 1;
    }
    (0..n)
        .map(|i| {
            if count[i] == 0 {
                1.0 // isolated node: maximally unexplained, recorded as such
            } else {
                sum[i] / count[i] as f64
            }
        })
        .collect()
}

/// Generate top-k candidate proposals: missing-typical-relation
/// anomalies — a neighbour kind most kind-peers connect to (e.g. a
/// guard/policy) that this subject lacks entirely — scored by the
/// model's best predicted link probability to a node of that kind,
/// ranked with deterministic tie-breaking by subject id. Subjects
/// with complete typical structure yield no proposal here; the
/// deterministic candidate lane still covers them (union, never
/// suppression).
///
/// Only subjects whose kind is in `surface_kinds` are proposed when
/// that list is non-empty; otherwise every node is eligible. This
/// orders a queue; it suppresses nothing.
///
/// # Errors
/// [`GnnError::Artifact`] if the snapshot does not match the artifact.
pub fn propose_candidates(
    artifact: &ModelArtifact,
    snapshot: &Snapshot,
    top_k: usize,
    surface_kinds: &[&str],
) -> Result<Vec<CandidateProposal>, GnnError> {
    let emb = embed(artifact, snapshot)?;
    let facts = node_facts(snapshot);
    let anomaly = node_anomaly_scores(&emb, snapshot);
    let n = snapshot.nodes.len();

    let existing: BTreeSet<(usize, usize)> = snapshot
        .edges
        .iter()
        .filter(|e| e.subject != e.object)
        .map(|e| {
            if e.subject < e.object {
                (e.subject, e.object)
            } else {
                (e.object, e.subject)
            }
        })
        .collect();

    // Missing-typical-relation candidates: a neighbour kind that at
    // least a quarter of the subject's kind-peers (and at least 2 of
    // them) connect to, but this subject has no edge to any node of
    // that kind. Score = best predicted link probability to a node of
    // the missing kind. Restricting to observed kind-pairs avoids the
    // dot-product decoder's same-kind similarity swamping the ranking
    // (collections embed near collections; a collection-collection
    // "missing edge" is not missing expected structure).
    let mut present_kinds: Vec<BTreeSet<&str>> = vec![BTreeSet::new(); n];
    for &(a, b) in &existing {
        present_kinds[a].insert(facts[b].kind.as_str());
        present_kinds[b].insert(facts[a].kind.as_str());
    }
    // peer support: subject_kind -> neighbour_kind -> #subjects having it
    let mut support: std::collections::BTreeMap<&str, std::collections::BTreeMap<&str, usize>> =
        std::collections::BTreeMap::new();
    let mut peer_count: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for i in 0..n {
        *peer_count.entry(facts[i].kind.as_str()).or_default() += 1;
        for k in &present_kinds[i] {
            *support
                .entry(facts[i].kind.as_str())
                .or_default()
                .entry(k)
                .or_default() += 1;
        }
    }
    // (subject, expected_neighbour, predicted_p, missing_kind)
    let mut best: Vec<(usize, usize, f64, String)> = Vec::new();
    for u in 0..n {
        if !surface_kinds.is_empty() && !surface_kinds.contains(&facts[u].kind.as_str()) {
            continue;
        }
        let peers = peer_count[facts[u].kind.as_str()];
        let Some(typical) = support.get(facts[u].kind.as_str()) else {
            continue;
        };
        for (missing_kind, &count) in typical {
            if present_kinds[u].contains(missing_kind) {
                continue;
            }
            if count < 2 || count * 4 < peers {
                continue;
            }
            let mut best_v: Option<(usize, f64)> = None;
            for v in 0..n {
                if v == u || facts[v].kind != *missing_kind {
                    continue;
                }
                let s: f64 = emb[u].iter().zip(&emb[v]).map(|(a, b)| a * b).sum();
                let p = sigmoid(s);
                let better = match best_v {
                    None => true,
                    Some((bv, bp)) => p > bp || (p == bp && v < bv),
                };
                if better {
                    best_v = Some((v, p));
                }
            }
            if let Some((v, p)) = best_v {
                best.push((u, v, p, (*missing_kind).to_string()));
            }
        }
    }

    let mut proposals: Vec<CandidateProposal> = best
        .into_iter()
        .map(|(u, v, p, missing_kind)| {
            let f = &facts[u];
            let mut rationale = vec![
                format!("missing typical neighbour kind {missing_kind}"),
                format!("expected-but-absent edge to {}", snapshot.nodes[v].id),
                format!("predicted_link_probability={p:.4}"),
                format!("subject_reconstruction_error={:.4}", anomaly[u]),
                format!("degree_in={} degree_out={}", f.in_degree, f.out_degree),
                format!("kind={}", f.kind),
                format!("guard_present={}", f.guard_present),
            ];
            let frameworks: Vec<&str> = crate::graph::FRAMEWORK_FLAGS
                .iter()
                .zip(f.framework_present.iter())
                .filter(|(_, present)| **present)
                .map(|(name, _)| *name)
                .collect();
            rationale.push(format!(
                "frameworks_present={}",
                if frameworks.is_empty() {
                    "none".to_string()
                } else {
                    frameworks.join(",")
                }
            ));
            CandidateProposal {
                subject: snapshot.nodes[u].id.clone(),
                expected_neighbour: snapshot.nodes[v].id.clone(),
                hypothesis_kind: "missing_expected_structure".to_string(),
                prior: clamp_prior(p),
                calibration: "UNCALIBRATED".to_string(),
                origin: "gnn".to_string(),
                state: ProposalState::ProposedUnverified,
                predicted_link_probability: p,
                subject_reconstruction_error: anomaly[u],
                rationale,
                snapshot_hash: snapshot.snapshot_hash.clone(),
                artifact_hash: artifact.artifact_hash.clone(),
            }
        })
        .collect();

    proposals.sort_by(|a, b| {
        b.predicted_link_probability
            .partial_cmp(&a.predicted_link_probability)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.subject.cmp(&b.subject))
    });
    proposals.truncate(top_k);
    Ok(proposals)
}

/// Deterministic baseline scorer: degree + framework-gap heuristic.
/// This is the bar the GNN must beat on the synthetic fixture (and,
/// later, on real verification outcomes) or it stays off.
#[must_use]
pub fn baseline_scores(snapshot: &Snapshot) -> Vec<f64> {
    let facts = node_facts(snapshot);
    let max_deg = facts
        .iter()
        .map(|f| f.in_degree + f.out_degree)
        .max()
        .unwrap_or(0)
        .max(1) as f64;
    facts
        .iter()
        .map(|f| {
            let framework_gap = if f.framework_present.iter().any(|p| *p) {
                0.0
            } else {
                1.0
            };
            let low_degree = 1.0 - (f.in_degree + f.out_degree) as f64 / max_deg;
            0.5 * framework_gap + 0.5 * low_degree
        })
        .collect()
}

/// Rank node indices by score descending, tie-break by node id.
#[must_use]
pub fn rank_by_score(snapshot: &Snapshot, scores: &[f64]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..snapshot.nodes.len()).collect();
    idx.sort_by(|&a, &b| {
        scores[b]
            .partial_cmp(&scores[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| snapshot.nodes[a].id.cmp(&snapshot.nodes[b].id))
    });
    idx
}
