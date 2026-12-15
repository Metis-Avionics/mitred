//! Quad emission — the catalog in the threat-graph IRI scheme.
//!
//! Emits the loadable form for the L5 stores: N-Quads lines for the
//! Oxigraph tier (the durable copy) plus the typed node/edge records
//! the HelixDB mirror expects (`MitredNode` / `EXPLOITS`, `TESTED_BY`,
//! `CONTAINS` relations; the mirror is operational-only — see
//! `mitred-graph`'s schema docs).
//!
//! IRI compatibility: the scheme is the PoC's
//! `urn:mitred:<kind>:<id>` with the documented predicates; the unit
//! tests assert the exact IRIs `mitred-graph`'s docs record, and the
//! wiring wave that attaches the live Oxigraph store will consume
//! these lines through `mitred-graph`'s APIs (this crate stays
//! store-free — recorded trade-off in docs/MATCHGOITHM.md, because
//! depending on `mitred-graph` here would drag in the `daf-six` path
//! dependency and break gating while the ambient resolve drift is
//! active).

use crate::catalog::OntologyCatalog;

/// The prefix of every mitred node IRI.
pub const IRI_PREFIX: &str = "urn:mitred:";
/// The graph name all emitted quads land in.
pub const GRAPH_NAME: &str = "urn:mitred:graph:threat";

/// One typed node of the emitted threat sub-graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitNode {
    /// Full IRI, `urn:mitred:<kind>:<id>`.
    pub iri: String,
    /// PoC node kind (`attack`, `d3fend`, `mitigation`, …).
    pub kind: &'static str,
    /// Human label (the node's `name`).
    pub label: String,
}

/// One typed edge (`exploits`, `mitigates`, `counters`, `has-tactic`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitEdge {
    /// Subject IRI.
    pub from: String,
    /// Object IRI.
    pub to: String,
    /// PoC predicate name.
    pub relation: &'static str,
}

/// The emitted sub-graph: nodes, edges and the ready N-Quads text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GraphEmission {
    pub nodes: Vec<EmitNode>,
    pub edges: Vec<EmitEdge>,
    /// N-Quads lines (one per line, `\n`-joined, no trailing newline),
    /// all named into [`GRAPH_NAME`].
    pub nquads: String,
}

/// Emit the whole catalog into the PoC IRI scheme.
#[must_use]
pub fn emit_catalog(catalog: &OntologyCatalog) -> GraphEmission {
    catalog.assert_shape();
    let mut nodes: Vec<EmitNode> = Vec::new();
    let mut edges: Vec<EmitEdge> = Vec::new();
    for tactic in &catalog.tactics {
        nodes.push(EmitNode {
            iri: node_iri("tactic", &tactic.id),
            kind: "tactic",
            label: tactic.name.clone(),
        });
    }
    for technique in &catalog.techniques {
        nodes.push(EmitNode {
            iri: node_iri("attack", &technique.id),
            kind: "attack",
            label: technique.name.clone(),
        });
        if let Some(tactic_id) = &technique.tactic {
            edges.push(EmitEdge {
                from: node_iri("attack", &technique.id),
                to: node_iri("tactic", tactic_id),
                relation: "has-tactic",
            });
        }
    }
    for mitigation in &catalog.mitigations {
        nodes.push(EmitNode {
            iri: node_iri("mitigation", &mitigation.id),
            kind: "mitigation",
            label: mitigation.name.clone(),
        });
        for target in &mitigation.mitigates {
            edges.push(EmitEdge {
                from: node_iri("mitigation", &mitigation.id),
                to: node_iri("attack", target),
                relation: "mitigates",
            });
        }
    }
    for pattern in &catalog.patterns {
        nodes.push(EmitNode {
            iri: node_iri("capec", &pattern.id),
            kind: "capec",
            label: pattern.name.clone(),
        });
        for weakness in &pattern.related_weaknesses {
            edges.push(EmitEdge {
                from: node_iri("capec", &pattern.id),
                to: node_iri("cwe", weakness),
                relation: "exploits",
            });
        }
    }
    for weakness in &catalog.weaknesses {
        nodes.push(EmitNode {
            iri: node_iri("cwe", &weakness.id),
            kind: "cwe",
            label: weakness.name.clone(),
        });
    }
    for defense in &catalog.defenses {
        nodes.push(EmitNode {
            iri: node_iri("d3fend", &defense.id),
            kind: "d3fend",
            label: defense.label.clone(),
        });
        for technique in &defense.counters {
            edges.push(EmitEdge {
                from: node_iri("d3fend", &defense.id),
                to: node_iri("attack", technique),
                relation: "counters",
            });
        }
    }
    assert!(
        !nodes.is_empty() || has_no_content(catalog),
        "an emission with no nodes must come from an empty catalog"
    );
    let mut nquads = String::new();
    for node in &nodes {
        nquads.push_str(&format!(
            "<{}> <{}:label> {} <{}>.\n",
            node.iri,
            IRI_PREFIX,
            nq_string(&node.label),
            GRAPH_NAME
        ));
    }
    for edge in &edges {
        nquads.push_str(&format!(
            "<{}> <{}{}> <{}> <{}>.\n",
            edge.from, IRI_PREFIX, edge.relation, edge.to, GRAPH_NAME
        ));
    }
    GraphEmission {
        nodes,
        edges,
        nquads,
    }
}

/// `urn:mitred:<kind>:<id>`.
#[must_use]
pub fn node_iri(kind: &str, id: &str) -> String {
    assert!(
        !kind.is_empty() && !id.is_empty(),
        "IRI parts are non-empty"
    );
    assert!(
        !id.contains(' ') && !id.contains('"'),
        "ids are IRIs, not literals"
    );
    format!("{IRI_PREFIX}{kind}:{id}")
}

/// N-Quads string literal with escapes.
fn nq_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04X}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    assert!(out.starts_with('"') && out.ends_with('"'), "literal framed");
    out
}

/// True when the catalog carries nothing at all.
fn has_no_content(catalog: &OntologyCatalog) -> bool {
    catalog.tactics.is_empty()
        && catalog.techniques.is_empty()
        && catalog.mitigations.is_empty()
        && catalog.patterns.is_empty()
        && catalog.weaknesses.is_empty()
        && catalog.defenses.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{
        Defense, Mitigation, OntologyCatalog, Pattern, Tactic, Technique, Weakness,
    };

    fn tiny_catalog() -> OntologyCatalog {
        OntologyCatalog {
            tactics: vec![Tactic {
                id: "TA0011".into(),
                name: "Command and Control".into(),
                phase_name: "command-and-control".into(),
            }],
            techniques: vec![Technique {
                id: "T1071.001".into(),
                name: "Web Protocols".into(),
                tactic: Some("TA0011".into()),
            }],
            mitigations: vec![Mitigation {
                id: "M1021".into(),
                name: "Restrict Web-Based Content".into(),
                mitigates: vec!["T1071.001".into()],
            }],
            patterns: vec![Pattern {
                id: "CAPEC-66".into(),
                name: "SQL Injection".into(),
                related_weaknesses: vec!["CWE-89".into()],
            }],
            weaknesses: vec![Weakness {
                id: "CWE-89".into(),
                name: "SQL Injection".into(),
                mitigations: vec![],
            }],
            defenses: vec![Defense {
                id: "d3f:DiskEncryption".into(),
                label: "Disk Encryption".into(),
                counters: vec!["T1110.001".into()],
            }],
        }
    }

    #[test]
    fn iris_match_the_poc_scheme() {
        // The exact IRIs mitred-graph's docs/tests record.
        assert_eq!(
            node_iri("attack", "T1059.001"),
            "urn:mitred:attack:T1059.001"
        );
        assert_eq!(node_iri("cwe", "CWE-89"), "urn:mitred:cwe:CWE-89");
        assert_eq!(
            node_iri("surface", "redis-plaintext"),
            "urn:mitred:surface:redis-plaintext"
        );
        assert_eq!(GRAPH_NAME, "urn:mitred:graph:threat");
    }

    #[test]
    fn emits_nodes_edges_and_valid_nquads() {
        let emission = emit_catalog(&tiny_catalog());
        // Six nodes, four edges (tactic/mitigation/exploit/counter).
        assert_eq!(emission.nodes.len(), 6);
        assert_eq!(emission.edges.len(), 4);
        let relations: Vec<&str> = emission.edges.iter().map(|e| e.relation).collect();
        assert!(relations.contains(&"has-tactic"));
        assert!(relations.contains(&"mitigates"));
        assert!(relations.contains(&"exploits"));
        assert!(relations.contains(&"counters"));
        assert!(emission.nquads.trim_end().ends_with('.'));
        for line in emission.nquads.lines() {
            assert!(
                line.starts_with('<'),
                "every line starts with a subject IRI"
            );
            assert!(line.ends_with('.'), "every quad line terminates");
            assert!(
                line.contains(GRAPH_NAME),
                "every quad names the threat graph"
            );
        }
        // The counters edge targets the technique IRI, not a defense.
        let counters = emission
            .edges
            .iter()
            .find(|e| e.relation == "counters")
            .expect("counters edge");
        assert_eq!(counters.to, "urn:mitred:attack:T1110.001");
    }

    #[test]
    fn escaping_survives_hostsile_labels() {
        let mut catalog = tiny_catalog();
        catalog.defenses[0].label = "Disk \"Encryption\" \\ v1\n".to_string();
        catalog.techniques[0].name = "Web\tProtocols".to_string();
        let emission = emit_catalog(&catalog);
        assert!(emission.nquads.contains("\\\"Encryption\\\" \\\\ v1\\n"));
        assert!(emission.nquads.contains("Web\\tProtocols"));
    }

    #[test]
    fn empty_catalog_emits_nothing() {
        let emission = emit_catalog(&OntologyCatalog::default());
        assert!(emission.nodes.is_empty());
        assert!(emission.edges.is_empty());
        assert!(emission.nquads.is_empty());
    }
}
