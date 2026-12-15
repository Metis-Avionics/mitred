//! Threat graph — the assess stage's graph.
//!
//! Purpose: build mitred's own threat graph from the enumeration
//! (`mitred-enumerate`) plus the ingested MITRE datasets
//! (`mitred-ingest`): ATT&CK techniques, D3FEND countermeasures,
//! CAPEC attack patterns and CWE weaknesses, mapped to the
//! enumerated codebases and databases — with Navigator heatmaps and
//! cluster analysis (`mitred-analysis`) on top. Assessment comes
//! BEFORE any exploitation: the graph says which codebases and
//! databases are vulnerable and how.
//!
//! Storage dogfoods theDAF's framework: the graph lives in theSix's
//! L5 tiers — in-process Oxigraph (RDF quads) or live HelixDB
//! (Cypher) — reached through `daf-six` when the `daf-six` feature
//! is enabled. Without that feature the crate still compiles: the
//! graph types and the mapping logic are independent of the store.
//!
//! ## Graph schema (ported from the PoC)
//!
//! The schema is the threat-graph PoC's schema
//! (`~/workspace/metis/threat-graph/`, README "Graph schema"),
//! so the Rust graph is compatible with the PoC outputs — the
//! PoC's Oxigraph store (20,896 quads) and HelixDB mirror are
//! readable by this crate's queries, and vice versa:
//!
//! - Node IRIs: `urn:mitred:<kind>:<id>` — see [`NodeKind`].
//! - Predicates: [`Predicate`] — `exploits`, `mitigates`,
//!   `counters`, `has-tactic`, `exploited-by`, `tests`,
//!   `contains`, `depends-on`, plus the literal properties
//!   `kind`, `label`, `hub`, `on-attack-path`, `rls-mapped`,
//!   `covered-by-test`, and `fan-in` / `fan-out` as node
//!   properties (fan-in = blast radius, fan-out = coupling).
//! - HelixDB mirror: label `MitredNode`, edges `EXPLOITS`,
//!   `TESTED_BY`, `CONTAINS` — see [`Predicate::cypher`].
//! - The Oxigraph store is the durable copy; the HelixDB mirror
//!   is operational only (in-memory — rebuild after a restart).
//!
//! ## Coverage honesty
//!
//! D3FEND covers only ~51% of live ATT&CK techniques in the PoC
//! (363/706 — a lower bound; the D3FEND website inference is
//! richer and not downloadable). ATT&CK mitigations cover 84.3%.
//! The gate is "every technique in OUR surface mapped and covered
//! or explicitly recorded uncovered" — not 100% of ATT&CK.
//!
//! Status: SCAFFOLD — not implemented. The PoC's working graph
//! builder (`~/workspace/metis/threat-graph/`, `graph/normalized/*.json`,
//! `graph/graph.json`) is the reference implementation to port; see
//! docs/migration.md.

#![forbid(unsafe_code)]

use mitred_core::MitredError;
use mitred_enumerate::Enumeration;
use serde::{Deserialize, Serialize};

/// Which L5 store the threat graph lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GraphStore {
    /// In-process Oxigraph store (RDF quads), path from `[stores.oxigraph]`.
    Oxigraph,
    /// Live HelixDB, POST /v2/cypher, URL from `[stores.helixdb]`.
    HelixDb,
}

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

/// One attack-surface entry: a hand-verified entry point, its
/// ATT&CK/CAPEC/CWE mapping, and its test coverage.
///
/// The surface file is instance-specific (per repo): the generic
/// core lifts as-is and only the config + surface change per repo
/// (see docs/architecture.md).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceEntry {
    /// Entry id, e.g. `redis-plaintext`.
    pub id: String,
    /// ATT&CK technique ids mapped to this entry.
    pub techniques: Vec<String>,
    /// CWE ids mapped to this entry.
    pub cwes: Vec<String>,
    /// Named tests covering this entry, if any.
    pub covered_by_tests: Vec<String>,
}

impl SurfaceEntry {
    /// True when the entry has at least one ATT&CK, CAPEC or CWE mapping.
    pub fn is_mapped(&self) -> bool {
        !self.techniques.is_empty() || !self.cwes.is_empty()
    }

    /// True when at least one named test covers the entry.
    pub fn is_test_covered(&self) -> bool {
        !self.covered_by_tests.is_empty()
    }
}

/// The threat graph: nodes + edges + coverage accounting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    /// The attack surface this graph was built from.
    pub surface: Vec<SurfaceEntry>,
    /// Fraction of enumerated entry points with an ATT&CK/CWE
    /// mapping (gate: `min_surface_mapped`, default 1.0).
    pub surface_mapped: f64,
    /// Entry points with no mapping yet — the gate is "every
    /// technique in OUR surface mapped, or explicitly recorded
    /// uncovered", not 100% of ATT&CK.
    pub unmapped_entry_points: Vec<String>,
}

impl ThreatGraph {
    /// True when every enumerated entry point is mapped.
    pub fn fully_mapped(&self) -> bool {
        self.unmapped_entry_points.is_empty()
    }
}

/// Build the threat graph from an enumeration + ingested datasets.
/// Scaffold — not implemented.
///
/// Ports the PoC builder: load `graph/normalized/*.json`, join
/// ATT&CK ↔ D3FEND ↔ CAPEC ↔ CWE, attach the enumerated repos,
/// modules and databases, and write the graph into the configured
/// L5 store — using the PoC's node IRIs and predicates above, so
/// the Rust graph stays compatible with the PoC outputs.
pub fn build_graph(
    _enumeration: &Enumeration,
    _config: &mitred_config::Config,
) -> Result<ThreatGraph, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_graph::build_graph is scaffold-only: port the PoC graph builder (threat-graph/)",
    ))
}

/// Open the configured L5 store (Oxigraph or HelixDB).
/// Scaffold — not implemented. Requires the `daf-six` feature for
/// the live path; the in-process Oxigraph path needs theSix's
/// `oxigraph` feature.
pub fn open_store(_config: &mitred_config::Config) -> Result<GraphStore, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_graph::open_store is scaffold-only: L5 store wiring not implemented yet",
    ))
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
    fn surface_entry_mapping_rules() {
        let mapped = SurfaceEntry {
            id: "redis-plaintext".to_string(),
            techniques: vec!["T1552".to_string()],
            cwes: vec![],
            covered_by_tests: vec![],
        };
        assert!(mapped.is_mapped());
        assert!(!mapped.is_test_covered());
        let unmapped = SurfaceEntry {
            id: "x".to_string(),
            techniques: vec![],
            cwes: vec![],
            covered_by_tests: vec![],
        };
        assert!(!unmapped.is_mapped());
    }

    #[test]
    fn empty_graph_is_not_fully_mapped_until_checked() {
        let graph = ThreatGraph::default();
        assert!(graph.fully_mapped());
        assert_eq!(graph.surface_mapped, 0.0);
    }

    #[test]
    fn build_graph_is_scaffold() {
        let enumeration = Enumeration {
            engagement: "test".to_string(),
            repos: vec![],
            databases: vec![],
            osint_entities: vec![],
        };
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            build_graph(&enumeration, &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
