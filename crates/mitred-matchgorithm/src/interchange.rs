//! The directus-rs interchange contract — `mitred.interchange.v1`.
//!
//! The hypergraph the (later-wave) directus-rs schema emitter must
//! satisfy and mitred-matchgorithm consumes:
//!
//! - **Nodes** are directus-rs surfaces: `collection`, `field`,
//!   `relation`, `policy`, `permission`, `agent` — each optionally
//!   carrying exposure metadata: `tactics` (ATT&CK tactic ids the
//!   surface is exposed to), `cwes` (weaknesses its schema can
//!   embody), a `parent` (field/relation → owning collection), and
//!   relation `target`.
//! - **Edges** carry `fan-out` (collection → its fields/relations),
//!   `fan-in` (relation → referenced collection) and
//!   `policy-coverage` (permission → policy, policy → governed
//!   collection).
//!
//! The contract is machine-checked (see `validate`): every edge
//! endpoint exists, ids are unique, kinds are from the enum, parents
//! and permission references resolve, and fan-in/fan-out stay inside
//! the configured limits. The contract's fixture is
//! `fixtures/interchange/v1.json` (committed, versioned) — the
//! validator and the validated-use-case acceptance test both run
//! against it.
//!
//! Determinism: nodes and edges keep document order; the mapping and
//! report stages sort anything they emit.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The contract string the fixture must carry verbatim.
pub const INTERCHANGE_CONTRACT: &str = "mitred.interchange.v1";

/// Surface node kinds — the directus-rs object vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeKind {
    Collection,
    Field,
    Relation,
    Policy,
    Permission,
    Agent,
}

impl NodeKind {
    /// The contract's kind string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Collection => "collection",
            Self::Field => "field",
            Self::Relation => "relation",
            Self::Policy => "policy",
            Self::Permission => "permission",
            Self::Agent => "agent",
        }
    }
}

/// Edge kinds — fan-in/fan-out + policy coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeKind {
    /// Collection → its field/relation children (fan-out).
    FanOut,
    /// Relation → referenced collection (fan-in).
    FanIn,
    /// Permission → policy, or policy → governed collection.
    PolicyCoverage,
}

impl EdgeKind {
    /// The contract's kind string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FanOut => "fan-out",
            Self::FanIn => "fan-in",
            Self::PolicyCoverage => "policy-coverage",
        }
    }
}

/// One surface node of the interchange graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterchangeNode {
    /// Stable node id, e.g. `col:messages`, `fld:users.password_hash`.
    pub id: String,
    /// The directus-rs object kind.
    pub kind: NodeKind,
    /// Human label.
    pub label: String,
    /// Owning collection (field/relation nodes).
    #[serde(default)]
    pub parent: Option<String>,
    /// Referenced collection (relation nodes).
    #[serde(default)]
    pub target: Option<String>,
    /// Governing policy (permission nodes).
    #[serde(default)]
    pub policy: Option<String>,
    /// Governed collection (permission nodes).
    #[serde(default)]
    pub collection: Option<String>,
    /// Permission action (permission nodes): create/read/update/delete.
    #[serde(default)]
    pub action: Option<String>,
    /// ATT&CK tactic ids the emitter rates this surface exposed to.
    #[serde(default)]
    pub tactics: Vec<String>,
    /// CWE ids the surface's schema can embody.
    #[serde(default)]
    pub cwes: Vec<String>,
}

/// One edge of the interchange graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterchangeEdge {
    /// Source node id (must exist).
    pub from: String,
    /// Target node id (must exist).
    pub to: String,
    /// The edge kind.
    pub kind: EdgeKind,
}

/// The parsed interchange document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Interchange {
    /// Contract discriminator — must equal [`INTERCHANGE_CONTRACT`].
    pub contract: String,
    /// Who generated the graph (recorded, not enforced).
    #[serde(default)]
    pub generated_by: String,
    #[serde(default)]
    pub license: String,
    /// Surface + support nodes, document order.
    #[serde(default)]
    pub nodes: Vec<InterchangeNode>,
    /// Edges, document order.
    #[serde(default)]
    pub edges: Vec<InterchangeEdge>,
}

/// Limits for `validate`, from `mitred.toml [contracts.interchange]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractLimits {
    /// Highest acceptable fan-in on any node (blast-radius bound).
    pub max_fan_in: u32,
    /// Highest acceptable fan-out on any node (coupling bound).
    pub max_fan_out: u32,
}

impl Default for ContractLimits {
    fn default() -> Self {
        Self {
            max_fan_in: 12,
            max_fan_out: 10,
        }
    }
}

/// Parse an interchange document from JSON (trust boundary).
pub fn parse(text: &str) -> Result<Interchange, MitredError> {
    let doc: Interchange = serde_json::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("interchange: invalid JSON: {e}")))?;
    if doc.contract != INTERCHANGE_CONTRACT {
        return Err(MitredError::InvalidInput(format!(
            "interchange: contract {:?} is not {:?}",
            doc.contract, INTERCHANGE_CONTRACT
        )));
    }
    assert!(
        doc.nodes.len() <= 10_000 && doc.edges.len() <= 100_000,
        "interchange size stays bounded"
    );
    Ok(doc)
}

/// Machine-check the contract rules. Returns the id → node index.
/// Fails closed on: duplicate ids, unknown edge endpoints, unknown
/// parent/policy/collection references, malformed tactic ids, and
/// fan-in/fan-out beyond limits. The empty graph is valid.
pub fn validate(
    doc: &Interchange,
    limits: &ContractLimits,
) -> Result<BTreeMap<String, usize>, MitredError> {
    assert!(
        limits.max_fan_in > 0 && limits.max_fan_out > 0,
        "limits are positive"
    );
    let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (i, node) in doc.nodes.iter().enumerate() {
        assert!(!node.id.is_empty(), "serde contract: ids are strings");
        if node.id.is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "interchange: node {i} has an empty id"
            )));
        }
        if by_id.insert(node.id.clone(), i).is_some() {
            return Err(MitredError::InvalidInput(format!(
                "interchange: duplicate node id {}",
                node.id
            )));
        }
        for t in &node.tactics {
            if !t.starts_with("TA") || t.len() != 6 {
                return Err(MitredError::InvalidInput(format!(
                    "interchange: node {} carries malformed tactic id {t:?}",
                    node.id
                )));
            }
        }
        for w in &node.cwes {
            if !w.starts_with("CWE-") {
                return Err(MitredError::InvalidInput(format!(
                    "interchange: node {} carries malformed cwe id {w:?}",
                    node.id
                )));
            }
        }
    }
    for node in &doc.nodes {
        check_reference(&by_id, node.id.as_str(), node.parent.as_deref(), "parent")?;
        check_reference(&by_id, node.id.as_str(), node.target.as_deref(), "target")?;
        check_reference(&by_id, node.id.as_str(), node.policy.as_deref(), "policy")?;
        check_reference(
            &by_id,
            node.id.as_str(),
            node.collection.as_deref(),
            "collection",
        )?;
    }
    let mut fan_out = BTreeMap::<&str, u32>::new();
    let mut fan_in = BTreeMap::<&str, u32>::new();
    for edge in &doc.edges {
        if !by_id.contains_key(&edge.from) || !by_id.contains_key(&edge.to) {
            return Err(MitredError::InvalidInput(format!(
                "interchange: edge {} -> {} references unknown nodes",
                edge.from, edge.to
            )));
        }
        let out = fan_out.entry(edge.from.as_str()).or_insert(0);
        *out += 1;
        let inn = fan_in.entry(edge.to.as_str()).or_insert(0);
        *inn += 1; // bounded: parse caps edges at 100_000
    }
    for (id, count) in &fan_out {
        if *count > limits.max_fan_out {
            return Err(MitredError::InvalidInput(format!(
                "interchange: node {id} fan-out {count} exceeds limit {}",
                limits.max_fan_out
            )));
        }
    }
    for (id, count) in &fan_in {
        if *count > limits.max_fan_in {
            return Err(MitredError::InvalidInput(format!(
                "interchange: node {id} fan-in {count} exceeds limit {}",
                limits.max_fan_in
            )));
        }
    }
    Ok(by_id)
}

/// One optional-reference check.
fn check_reference(
    by_id: &BTreeMap<String, usize>,
    node_id: &str,
    reference: Option<&str>,
    label: &str,
) -> Result<(), MitredError> {
    if let Some(target) = reference {
        if !by_id.contains_key(target) {
            return Err(MitredError::InvalidInput(format!(
                "interchange: node {node_id} {label} {target} does not resolve"
            )));
        }
        assert!(!target.is_empty(), "references are non-empty when present");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../fixtures/interchange/v1.json");

    #[test]
    fn parses_and_validates_the_shipped_fixture() {
        let doc = parse(FIXTURE).expect("fixture parses");
        assert_eq!(doc.contract, INTERCHANGE_CONTRACT);
        let by_id = validate(&doc, &ContractLimits::default()).expect("fixture validates");
        assert_eq!(by_id.len(), doc.nodes.len());
        // The surface vocabulary is present.
        for kind in [
            NodeKind::Collection,
            NodeKind::Field,
            NodeKind::Relation,
            NodeKind::Policy,
            NodeKind::Permission,
            NodeKind::Agent,
        ] {
            let s = kind.as_str();
            assert!(
                doc.nodes.iter().any(|n| n.kind.as_str() == s),
                "kind {s} present"
            );
        }
        // Edge vocabulary present.
        assert!(doc.edges.iter().any(|e| e.kind == EdgeKind::FanOut));
        assert!(doc.edges.iter().any(|e| e.kind == EdgeKind::FanIn));
        assert!(doc.edges.iter().any(|e| e.kind == EdgeKind::PolicyCoverage));
    }

    #[test]
    fn negative_suite_rejects_malformed_documents() {
        // Wrong contract discriminator.
        let bad = r#"{"contract":"mitred.interchange.v0","nodes":[]}"#;
        assert!(parse(bad).is_err());
        // Not JSON.
        assert!(parse("nope").is_err());
        // Duplicate ids.
        let dup = r#"{"contract":"mitred.interchange.v1","nodes":[
            {"id":"a","kind":"collection","label":"x"},
            {"id":"a","kind":"policy","label":"y"}]}"#;
        assert!(validate(&parse(dup).expect("parse"), &Default::default()).is_err());
        // Edge to an unknown node.
        let dangling = r#"{"contract":"mitred.interchange.v1","nodes":[
            {"id":"a","kind":"collection","label":"x"}],
            "edges":[{"from":"a","to":"missing","kind":"fan-out"}]}"#;
        assert!(validate(&parse(dangling).expect("parse"), &Default::default()).is_err());
        // Unresolvable parent.
        let orphan = r#"{"contract":"mitred.interchange.v1","nodes":[
            {"id":"f","kind":"field","label":"x","parent":"missing"}]}"#;
        assert!(validate(&parse(orphan).expect("parse"), &Default::default()).is_err());
        // Malformed tactic id.
        let bad_tactic = r#"{"contract":"mitred.interchange.v1","nodes":[
            {"id":"a","kind":"collection","label":"x","tactics":["TA1"]}]}"#;
        assert!(validate(&parse(bad_tactic).expect("parse"), &Default::default()).is_err());
        // Malformed cwe id.
        let bad_cwe = r#"{"contract":"mitred.interchange.v1","nodes":[
            {"id":"a","kind":"collection","label":"x","cwes":["SQL-89"]}]}"#;
        assert!(validate(&parse(bad_cwe).expect("parse"), &Default::default()).is_err());
    }

    #[test]
    fn fan_limits_fail_closed() {
        let doc = r#"{"contract":"mitred.interchange.v1","nodes":[
            {"id":"a","kind":"collection","label":"x"},
            {"id":"b","kind":"policy","label":"y"}],
            "edges":[
            {"from":"a","to":"b","kind":"policy-coverage"},
            {"from":"a","to":"b","kind":"policy-coverage"},
            {"from":"a","to":"b","kind":"policy-coverage"}]}"#;
        let doc = parse(doc).expect("parses");
        let tight = ContractLimits {
            max_fan_in: 2,
            max_fan_out: 2,
        };
        assert!(validate(&doc, &tight).is_err(), "fan-out 3 > 2 refused");
        let loose = ContractLimits {
            max_fan_in: 4,
            max_fan_out: 4,
        };
        assert!(validate(&doc, &loose).is_ok());
    }

    #[test]
    fn empty_graph_is_valid() {
        let empty = r#"{"contract":"mitred.interchange.v1","nodes":[],"edges":[]}"#;
        let doc = parse(empty).expect("parses");
        assert!(validate(&doc, &Default::default()).is_ok());
    }
}
