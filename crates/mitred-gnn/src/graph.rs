//! CSR adjacency (degree cap 32, deterministic truncation recorded in
//! stats) and deterministic structural node features, z-scored.
//! Features are structural only: degrees, capped kind one-hot, and
//! framework/guard presence flags. No text, no secrets.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::snapshot::{NodeKind, Snapshot};

/// Feature schema version; artifacts refuse mismatched snapshots.
pub const FEATURE_SCHEMA_VERSION: u32 = 1;
/// Kind one-hot width cap (top kinds by count, then name; rest = other).
pub const KIND_ONE_HOT_CAP: usize = 8;
/// Framework presence flags, in fixed order.
pub const FRAMEWORK_FLAGS: [&str; 5] = ["attack", "atlas", "capec", "cwe", "d3fend"];

/// Feature width: log in-degree, log out-degree, kind one-hot
/// (cap + other), framework flags. Guard presence is deliberately NOT
/// a feature: it would encode the missing-edge label the autoencoder
/// is meant to surface (a node missing its guard would embed away
/// from policies precisely because the guard is missing).
pub const FEATURE_DIM: usize = 2 + (KIND_ONE_HOT_CAP + 1) + FRAMEWORK_FLAGS.len();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CsrStats {
    pub degree_cap: usize,
    /// Neighbour entries dropped by the cap, summed over nodes.
    pub truncated_neighbour_entries: usize,
    pub nodes_at_cap: usize,
    pub max_degree_before_cap: usize,
}

/// Undirected CSR adjacency for mean aggregation. Neighbours are sorted
/// by node index and deduplicated; truncation keeps the smallest
/// indices (deterministic) and is recorded in [`CsrStats`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CsrAdjacency {
    pub row_ptr: Vec<usize>,
    pub col_idx: Vec<usize>,
    pub stats: CsrStats,
}

impl CsrAdjacency {
    #[must_use]
    pub fn neighbours(&self, node: usize) -> &[usize] {
        &self.col_idx[self.row_ptr[node]..self.row_ptr[node + 1]]
    }
}

#[must_use]
pub fn build_csr(snapshot: &Snapshot, degree_cap: usize) -> CsrAdjacency {
    let n = snapshot.nodes.len();
    let mut sets: Vec<std::collections::BTreeSet<usize>> =
        (0..n).map(|_| std::collections::BTreeSet::new()).collect();
    for edge in &snapshot.edges {
        if edge.subject != edge.object {
            sets[edge.subject].insert(edge.object);
            sets[edge.object].insert(edge.subject);
        }
    }
    let mut row_ptr = Vec::with_capacity(n + 1);
    let mut col_idx = Vec::new();
    let mut truncated = 0_usize;
    let mut at_cap = 0_usize;
    let mut max_deg = 0_usize;
    row_ptr.push(0);
    for set in &sets {
        max_deg = max_deg.max(set.len());
        if set.len() > degree_cap {
            truncated += set.len() - degree_cap;
            at_cap += 1;
        }
        col_idx.extend(set.iter().take(degree_cap));
        row_ptr.push(col_idx.len());
    }
    CsrAdjacency {
        row_ptr,
        col_idx,
        stats: CsrStats {
            degree_cap,
            truncated_neighbour_entries: truncated,
            nodes_at_cap: at_cap,
            max_degree_before_cap: max_deg,
        },
    }
}

fn kind_label(snapshot: &Snapshot, node: usize) -> String {
    let n = &snapshot.nodes[node];
    if let Some(t) = &n.declared_type {
        return t.clone();
    }
    match n.kind {
        NodeKind::LiteralHash => "literal".to_string(),
        NodeKind::Blank => "blank".to_string(),
        NodeKind::Iri => "unknown".to_string(),
    }
}

/// Per-node structural facts used by features, baseline, and rationale.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeFacts {
    pub in_degree: usize,
    pub out_degree: usize,
    pub kind: String,
    /// Presence per [`FRAMEWORK_FLAGS`] order (incident predicate or
    /// neighbour id mentions the framework).
    pub framework_present: [bool; 5],
    pub guard_present: bool,
}

#[must_use]
pub fn node_facts(snapshot: &Snapshot) -> Vec<NodeFacts> {
    let n = snapshot.nodes.len();
    let mut facts: Vec<NodeFacts> = (0..n)
        .map(|i| NodeFacts {
            in_degree: 0,
            out_degree: 0,
            kind: kind_label(snapshot, i),
            framework_present: [false; 5],
            guard_present: false,
        })
        .collect();
    for edge in &snapshot.edges {
        facts[edge.subject].out_degree += 1;
        facts[edge.object].in_degree += 1;
        let pred = edge.predicate.to_lowercase();
        let subj = snapshot.nodes[edge.subject].id.to_lowercase();
        let obj = snapshot.nodes[edge.object].id.to_lowercase();
        for (fi, flag) in FRAMEWORK_FLAGS.iter().enumerate() {
            if pred.contains(flag) || subj.contains(flag) || obj.contains(flag) {
                facts[edge.subject].framework_present[fi] = true;
                facts[edge.object].framework_present[fi] = true;
            }
        }
        if pred.contains("guard") || pred.contains("policy") || pred.contains("permission") {
            facts[edge.subject].guard_present = true;
            facts[edge.object].guard_present = true;
        }
    }
    facts
}

/// Z-scored structural feature matrix, row per node, [`FEATURE_DIM`]
/// wide. Column order is fixed by [`FEATURE_SCHEMA_VERSION`].
#[must_use]
pub fn build_features(snapshot: &Snapshot, facts: &[NodeFacts]) -> Vec<Vec<f64>> {
    // Top kinds by (-count, name), capped; deterministic.
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for f in facts {
        *counts.entry(f.kind.as_str()).or_default() += 1;
    }
    let mut kinds: Vec<(&str, usize)> = counts.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let top: Vec<&str> = kinds
        .iter()
        .take(KIND_ONE_HOT_CAP)
        .map(|(k, _)| *k)
        .collect();

    let mut raw: Vec<Vec<f64>> = facts
        .iter()
        .map(|f| {
            let mut row = vec![0.0; FEATURE_DIM];
            row[0] = (1.0 + f.in_degree as f64).ln();
            row[1] = (1.0 + f.out_degree as f64).ln();
            let pos = top.iter().position(|k| *k == f.kind);
            row[2 + pos.unwrap_or(KIND_ONE_HOT_CAP)] = 1.0;
            for (fi, present) in f.framework_present.iter().enumerate() {
                row[2 + KIND_ONE_HOT_CAP + 1 + fi] = if *present { 1.0 } else { 0.0 };
            }
            row
        })
        .collect();

    // Z-score per column; constant columns become 0.
    let n = raw.len() as f64;
    if n > 0.0 {
        for col in 0..FEATURE_DIM {
            let mean = raw.iter().map(|r| r[col]).sum::<f64>() / n;
            let var = raw.iter().map(|r| (r[col] - mean).powi(2)).sum::<f64>() / n;
            let std = var.sqrt();
            for row in &mut raw {
                row[col] = if std < 1e-12 {
                    0.0
                } else {
                    (row[col] - mean) / std
                };
            }
        }
    }
    let _ = snapshot;
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{SnapshotCaps, parse_nquads};

    #[test]
    fn csr_construction_sorted_dedup_undirected() {
        let text = "\
<https://ex/a> <https://ex/p> <https://ex/b> .
<https://ex/a> <https://ex/q> <https://ex/b> .
<https://ex/c> <https://ex/p> <https://ex/a> .
<https://ex/a> <https://ex/p> <https://ex/a> .
";
        let snap = parse_nquads(text, SnapshotCaps::default()).unwrap();
        let csr = build_csr(&snap, 32);
        // Nodes sorted: a=0,b=1,c=2. a neighbours {b,c}, self-loop dropped.
        assert_eq!(csr.neighbours(0), &[1, 2]);
        assert_eq!(csr.neighbours(1), &[0]);
        assert_eq!(csr.neighbours(2), &[0]);
        assert_eq!(csr.stats.truncated_neighbour_entries, 0);
    }

    #[test]
    fn csr_degree_cap_truncation_recorded() {
        let mut text = String::new();
        for i in 0..40 {
            text.push_str(&format!(
                "<https://ex/hub> <https://ex/p> <https://ex/n{i:02}> .\n"
            ));
        }
        let snap = parse_nquads(&text, SnapshotCaps::default()).unwrap();
        let csr = build_csr(&snap, 32);
        let hub = snap
            .nodes
            .iter()
            .position(|n| n.id.ends_with("hub"))
            .unwrap();
        assert_eq!(csr.neighbours(hub).len(), 32);
        assert_eq!(csr.stats.truncated_neighbour_entries, 8);
        assert_eq!(csr.stats.nodes_at_cap, 1);
        assert_eq!(csr.stats.max_degree_before_cap, 40);
        // Deterministic: smallest indices kept.
        assert!(csr.neighbours(hub).windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn features_zscored_and_framework_flags() {
        let text = "\
<https://ex/a> <https://ex/maps_to> <https://ex/attack/T1068> .
<https://ex/a> <https://ex/guards> <https://ex/policy/p> .
<https://ex/b> <https://ex/p> <https://ex/c> .
";
        let snap = parse_nquads(text, SnapshotCaps::default()).unwrap();
        let facts = node_facts(&snap);
        let a = snap
            .nodes
            .iter()
            .position(|n| n.id.ends_with("/a"))
            .unwrap();
        assert!(facts[a].framework_present[0]); // attack
        assert!(facts[a].guard_present);
        let feats = build_features(&snap, &facts);
        assert_eq!(feats.len(), snap.nodes.len());
        assert!(feats.iter().all(|r| r.len() == FEATURE_DIM));
        assert!(feats.iter().flatten().all(|v| v.is_finite()));
    }
}
