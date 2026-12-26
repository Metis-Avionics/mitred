//! Graph vocabulary — node kinds, predicates, nodes, edges.
//!
//! Relocated from the discarded `mitred-graph` scaffold crate
//! (disposition 2026-12-19, docs/disposition-2026-12-19.md): the
//! scaffold's store/builder (`build_graph`, `open_store`) never
//! implemented anything — `mitred-live` is the real graph — but this
//! vocabulary has a named consumer (`mitred-scanners` ontology
//! emission, CLI ingest-findings), so the types live here in core
//! instead of being discarded with the crate. IRIs and predicate
//! names are unchanged (`urn:mitred:<kind>:<id>`), so emitted
//! documents stay byte-compatible.

use serde::{Deserialize, Serialize};

/// Node kinds in the graph. The IRI is `urn:mitred:<kind>:<id>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    Attack,
    Tactic,
    Mitigation,
    Capec,
    Cwe,
    D3fend,
    Surface,
    Test,
    Component,
    Cluster,
    Db,
}

impl NodeKind {
    /// The kind segment of the node IRI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attack => "attack",
            Self::Tactic => "tactic",
            Self::Mitigation => "mitigation",
            Self::Capec => "capec",
            Self::Cwe => "cwe",
            Self::D3fend => "d3fend",
            Self::Surface => "surface",
            Self::Test => "test",
            Self::Component => "component",
            Self::Cluster => "cluster",
            Self::Db => "db",
        }
    }

    /// Build the node IRI: `urn:mitred:<kind>:<id>`.
    pub fn iri(self, id: &str) -> String {
        format!("urn:mitred:{}:{id}", self.as_str())
    }
}

/// Graph predicates — the PoC's vocabulary.
///
/// Oxigraph form is the `urn:mitred:<predicate>` IRI; the HelixDB
/// mirror uses the relationship types in [`Predicate::cypher`]
/// (only the operational-subgraph edges have a Cypher form).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Predicate {
    Exploits,
    Mitigates,
    Counters,
    HasTactic,
    ExploitedBy,
    Tests,
    Contains,
    DependsOn,
}

impl Predicate {
    /// The predicate name (Oxigraph: `urn:mitred:<name>`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exploits => "exploits",
            Self::Mitigates => "mitigates",
            Self::Counters => "counters",
            Self::HasTactic => "has-tactic",
            Self::ExploitedBy => "exploited-by",
            Self::Tests => "tests",
            Self::Contains => "contains",
            Self::DependsOn => "depends-on",
        }
    }

    /// The full Oxigraph predicate IRI.
    pub fn iri(self) -> String {
        format!("urn:mitred:{}", self.as_str())
    }

    /// The HelixDB relationship type, if the edge exists in the
    /// operational mirror. `Tests` mirrors as `TESTED_BY`
    /// (surface → test), `Contains` as `CONTAINS`.
    pub fn cypher(self) -> Option<&'static str> {
        match self {
            Self::Exploits => Some("EXPLOITS"),
            Self::Tests => Some("TESTED_BY"),
            Self::Contains => Some("CONTAINS"),
            _ => None,
        }
    }
}

/// One node of the threat graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    /// Node IRI: `urn:mitred:<kind>:<id>` — see [`NodeKind::iri`].
    pub id: String,
    /// Node kind.
    pub kind: NodeKind,
    /// Human-readable label.
    pub label: String,
    /// Fan-in: distinct importers (blast radius). Node property.
    pub fan_in: Option<u32>,
    /// Fan-out: distinct imports (coupling). Node property.
    pub fan_out: Option<u32>,
    /// True when the node is a hub (fan-in above the gate threshold).
    pub hub: bool,
    /// True when the node lies on an attack path.
    pub on_attack_path: bool,
    /// True when the node has an RLS/authz mapping (DB elements).
    pub rls_mapped: bool,
    /// True when the node is covered by a named test.
    pub covered_by_test: bool,
}

impl GraphNode {
    /// Build a node with the PoC IRI scheme and default properties.
    pub fn new(kind: NodeKind, id: &str, label: &str) -> Self {
        Self {
            id: kind.iri(id),
            kind,
            label: label.to_string(),
            fan_in: None,
            fan_out: None,
            hub: false,
            on_attack_path: false,
            rls_mapped: false,
            covered_by_test: false,
        }
    }
}

/// One edge of the threat graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    /// Source node IRI.
    pub from: String,
    /// Target node IRI.
    pub to: String,
    /// Relationship — the PoC predicate vocabulary.
    pub relation: Predicate,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_iris_follow_the_poc_scheme() {
        assert_eq!(
            NodeKind::Attack.iri("T1059.001"),
            "urn:mitred:attack:T1059.001"
        );
        assert_eq!(NodeKind::Cwe.iri("CWE-89"), "urn:mitred:cwe:CWE-89");
        assert_eq!(
            NodeKind::Surface.iri("redis-plaintext"),
            "urn:mitred:surface:redis-plaintext"
        );
        assert_eq!(
            NodeKind::Db.iri("thesix-authority"),
            "urn:mitred:db:thesix-authority"
        );
    }

    #[test]
    fn predicates_have_poc_names_and_cypher_forms() {
        assert_eq!(Predicate::Exploits.iri(), "urn:mitred:exploits");
        assert_eq!(Predicate::Exploits.cypher(), Some("EXPLOITS"));
        assert_eq!(Predicate::Tests.cypher(), Some("TESTED_BY"));
        assert_eq!(Predicate::Contains.cypher(), Some("CONTAINS"));
        assert_eq!(Predicate::Mitigates.cypher(), None);
    }

    #[test]
    fn graph_node_defaults_are_unflagged() {
        let node = GraphNode::new(NodeKind::Surface, "x", "X");
        assert_eq!(node.id, "urn:mitred:surface:x");
        assert!(!node.hub && !node.on_attack_path && !node.rls_mapped && !node.covered_by_test);
        assert!(node.fan_in.is_none() && node.fan_out.is_none());
    }
}
