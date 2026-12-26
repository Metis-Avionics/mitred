//! Quad emission — the catalog in the threat-graph IRI scheme.
//!
//! Emits the loadable form for the L5 stores: N-Quads lines for the
//! Oxigraph tier (the durable copy) plus the typed node/edge records
//! the HelixDB mirror expects (`MitredNode` / `EXPLOITS`, `TESTED_BY`,
//! `CONTAINS` relations; the mirror is operational-only — see
//! `mitred_core::graph_vocab`'s schema docs).
//!
//! IRI compatibility: the scheme is the PoC's
//! `urn:mitred:<kind>:<id>` with the documented predicates; the unit
//! tests assert the exact IRIs `mitred_core::graph_vocab` records.
//! This crate stays store-free; `mitred-live` owns the live store.

use crate::catalog::OntologyCatalog;

/// The prefix of every mitred node IRI.
pub const IRI_PREFIX: &str = "urn:mitred:";
/// The graph name the ATT&CK/D3FEND/CAPEC/CWE quads land in.
pub const GRAPH_NAME: &str = "urn:mitred:graph:threat";
/// The graph name the ATLAS quads land in — one named graph per
/// source dataset, so provenance survives into the live knowledge
/// graph (Leo's realtime-ontology directive, 2026-12-18).
pub const ATLAS_GRAPH_NAME: &str = "urn:mitred:graph:atlas";

/// One typed node of the emitted threat sub-graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitNode {
    /// Full IRI, `urn:mitred:<kind>:<id>`.
    pub iri: String,
    /// PoC node kind (`attack`, `d3fend`, `mitigation`, …).
    pub kind: &'static str,
    /// Human label (the node's `name`).
    pub label: String,
    /// Named graph this node lands in ([`GRAPH_NAME`] or
    /// [`ATLAS_GRAPH_NAME`]).
    pub graph: &'static str,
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
    /// Named graph this edge lands in — the graph of the dataset
    /// that asserted it (an ATLAS `maps-to-attack` edge into an
    /// ATT&CK IRI still lands in the ATLAS graph: ATLAS asserted it).
    pub graph: &'static str,
}

/// The emitted sub-graph: nodes, edges and the ready N-Quads text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GraphEmission {
    pub nodes: Vec<EmitNode>,
    pub edges: Vec<EmitEdge>,
    /// N-Quads lines (one per line, `\n`-joined, no trailing newline),
    /// each named into its source dataset's graph ([`GRAPH_NAME`] or
    /// [`ATLAS_GRAPH_NAME`]).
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
            graph: GRAPH_NAME,
        });
    }
    for technique in &catalog.techniques {
        nodes.push(EmitNode {
            iri: node_iri("attack", &technique.id),
            kind: "attack",
            label: technique.name.clone(),
            graph: GRAPH_NAME,
        });
        if let Some(tactic_id) = &technique.tactic {
            edges.push(EmitEdge {
                from: node_iri("attack", &technique.id),
                to: node_iri("tactic", tactic_id),
                relation: "has-tactic",
                graph: GRAPH_NAME,
            });
        }
    }
    for mitigation in &catalog.mitigations {
        nodes.push(EmitNode {
            iri: node_iri("mitigation", &mitigation.id),
            kind: "mitigation",
            label: mitigation.name.clone(),
            graph: GRAPH_NAME,
        });
        for target in &mitigation.mitigates {
            edges.push(EmitEdge {
                from: node_iri("mitigation", &mitigation.id),
                to: node_iri("attack", target),
                relation: "mitigates",
                graph: GRAPH_NAME,
            });
        }
    }
    for pattern in &catalog.patterns {
        nodes.push(EmitNode {
            iri: node_iri("capec", &pattern.id),
            kind: "capec",
            label: pattern.name.clone(),
            graph: GRAPH_NAME,
        });
        for weakness in &pattern.related_weaknesses {
            edges.push(EmitEdge {
                from: node_iri("capec", &pattern.id),
                to: node_iri("cwe", weakness),
                relation: "exploits",
                graph: GRAPH_NAME,
            });
        }
    }
    for weakness in &catalog.weaknesses {
        nodes.push(EmitNode {
            iri: node_iri("cwe", &weakness.id),
            kind: "cwe",
            label: weakness.name.clone(),
            graph: GRAPH_NAME,
        });
    }
    for defense in &catalog.defenses {
        nodes.push(EmitNode {
            iri: node_iri("d3fend", &defense.id),
            kind: "d3fend",
            label: defense.label.clone(),
            graph: GRAPH_NAME,
        });
        for technique in &defense.counters {
            edges.push(EmitEdge {
                from: node_iri("d3fend", &defense.id),
                to: node_iri("attack", technique),
                relation: "counters",
                graph: GRAPH_NAME,
            });
        }
    }
    emit_atlas(catalog, &mut nodes, &mut edges);
    assert!(
        !nodes.is_empty() || has_no_content(catalog),
        "an emission with no nodes must come from an empty catalog"
    );
    // Rendered per named graph, threat graph first: the threat
    // emission stays a byte-for-byte prefix when ATLAS content is
    // added, and each source's quads stay contiguous for provenance.
    let mut nquads = String::new();
    for graph in [GRAPH_NAME, ATLAS_GRAPH_NAME] {
        for node in nodes.iter().filter(|node| node.graph == graph) {
            nquads.push_str(&format!(
                "<{}> <{}:label> {} <{}>.\n",
                node.iri,
                IRI_PREFIX,
                nq_string(&node.label),
                node.graph
            ));
        }
        for edge in edges.iter().filter(|edge| edge.graph == graph) {
            nquads.push_str(&format!(
                "<{}> <{}{}> <{}> <{}>.\n",
                edge.from, IRI_PREFIX, edge.relation, edge.to, edge.graph
            ));
        }
    }
    GraphEmission {
        nodes,
        edges,
        nquads,
    }
}

/// ATLAS nodes/edges into [`ATLAS_GRAPH_NAME`] — appended after the
/// threat-graph emission, which stays byte-for-byte unchanged.
/// Node kinds: `atlas-tactic`, `atlas` (techniques, so the IRI is
/// `urn:mitred:atlas:AML.T0051`), `atlas-mitigation`,
/// `atlas-case-study`. Relations: `has-tactic`, `specializes`,
/// `mitigates`, `employs`, and `maps-to-attack` for ATLAS's
/// `attack-reference` cross-mapping into the ATT&CK IRI scheme.
fn emit_atlas(catalog: &OntologyCatalog, nodes: &mut Vec<EmitNode>, edges: &mut Vec<EmitEdge>) {
    for tactic in &catalog.atlas_tactics {
        nodes.push(EmitNode {
            iri: node_iri("atlas-tactic", &tactic.id),
            kind: "atlas-tactic",
            label: tactic.name.clone(),
            graph: ATLAS_GRAPH_NAME,
        });
    }
    for technique in &catalog.atlas_techniques {
        nodes.push(EmitNode {
            iri: node_iri("atlas", &technique.id),
            kind: "atlas",
            label: technique.name.clone(),
            graph: ATLAS_GRAPH_NAME,
        });
        for tactic_id in &technique.tactics {
            edges.push(EmitEdge {
                from: node_iri("atlas", &technique.id),
                to: node_iri("atlas-tactic", tactic_id),
                relation: "has-tactic",
                graph: ATLAS_GRAPH_NAME,
            });
        }
        if let Some(parent) = &technique.parent {
            edges.push(EmitEdge {
                from: node_iri("atlas", &technique.id),
                to: node_iri("atlas", parent),
                relation: "specializes",
                graph: ATLAS_GRAPH_NAME,
            });
        }
        if let Some(attack_id) = &technique.attack_reference {
            edges.push(EmitEdge {
                from: node_iri("atlas", &technique.id),
                to: node_iri("attack", attack_id),
                relation: "maps-to-attack",
                graph: ATLAS_GRAPH_NAME,
            });
        }
    }
    for mitigation in &catalog.atlas_mitigations {
        nodes.push(EmitNode {
            iri: node_iri("atlas-mitigation", &mitigation.id),
            kind: "atlas-mitigation",
            label: mitigation.name.clone(),
            graph: ATLAS_GRAPH_NAME,
        });
        for target in &mitigation.mitigates {
            edges.push(EmitEdge {
                from: node_iri("atlas-mitigation", &mitigation.id),
                to: node_iri("atlas", target),
                relation: "mitigates",
                graph: ATLAS_GRAPH_NAME,
            });
        }
    }
    for case_study in &catalog.atlas_case_studies {
        nodes.push(EmitNode {
            iri: node_iri("atlas-case-study", &case_study.id),
            kind: "atlas-case-study",
            label: case_study.name.clone(),
            graph: ATLAS_GRAPH_NAME,
        });
        for target in &case_study.employs {
            edges.push(EmitEdge {
                from: node_iri("atlas-case-study", &case_study.id),
                to: node_iri("atlas", target),
                relation: "employs",
                graph: ATLAS_GRAPH_NAME,
            });
        }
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
        && catalog.atlas_tactics.is_empty()
        && catalog.atlas_techniques.is_empty()
        && catalog.atlas_mitigations.is_empty()
        && catalog.atlas_case_studies.is_empty()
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
            atlas_tactics: vec![],
            atlas_techniques: vec![],
            atlas_mitigations: vec![],
            atlas_case_studies: vec![],
            defenses: vec![Defense {
                id: "d3f:DiskEncryption".into(),
                label: "Disk Encryption".into(),
                counters: vec!["T1110.001".into()],
            }],
        }
    }

    #[test]
    fn iris_match_the_poc_scheme() {
        // The exact IRIs mitred-core graph vocabulary's docs/tests record.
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
    fn atlas_lands_in_its_own_named_graph() {
        use crate::catalog::{AtlasCaseStudy, AtlasMitigation, AtlasTactic, AtlasTechnique};
        let mut catalog = tiny_catalog();
        let threat_only = emit_catalog(&catalog);
        catalog.atlas_tactics = vec![AtlasTactic {
            id: "AML.TA0005".into(),
            name: "Execution".into(),
        }];
        catalog.atlas_techniques = vec![
            AtlasTechnique {
                id: "AML.T0051".into(),
                name: "LLM Prompt Injection".into(),
                tactics: vec!["AML.TA0005".into()],
                parent: None,
                maturity: Some("Realized".into()),
                attack_reference: None,
            },
            AtlasTechnique {
                id: "AML.T0051.001".into(),
                name: "Indirect".into(),
                tactics: vec!["AML.TA0005".into()],
                parent: Some("AML.T0051".into()),
                maturity: None,
                attack_reference: Some("T1059".into()),
            },
        ];
        catalog.atlas_mitigations = vec![AtlasMitigation {
            id: "AML.M0030".into(),
            name: "Restrict AI Agent Tool Invocation on Untrusted Data".into(),
            mitigates: vec!["AML.T0051".into()],
        }];
        catalog.atlas_case_studies = vec![AtlasCaseStudy {
            id: "AML.CS0020".into(),
            name: "Bing Chat Data Pirate Exercise".into(),
            kind: Some("Exercise".into()),
            employs: vec!["AML.T0051.001".into()],
        }];
        let emission = emit_catalog(&catalog);
        // Threat-graph emission is unchanged: it is a strict prefix.
        assert!(
            emission.nquads.starts_with(&threat_only.nquads),
            "existing threat quads byte-for-byte unchanged, ATLAS appended"
        );
        assert_eq!(ATLAS_GRAPH_NAME, "urn:mitred:graph:atlas");
        assert_eq!(node_iri("atlas", "AML.T0051"), "urn:mitred:atlas:AML.T0051");
        let atlas_lines: Vec<&str> = emission
            .nquads
            .lines()
            .filter(|line| line.contains(ATLAS_GRAPH_NAME))
            .collect();
        // 5 ATLAS nodes + 6 ATLAS edges (2 has-tactic, specializes,
        // maps-to-attack, mitigates, employs).
        assert_eq!(atlas_lines.len(), 11);
        assert!(
            atlas_lines
                .iter()
                .any(|line| line.contains("<urn:mitred:atlas:AML.T0051>")),
            "technique IRI present in the atlas graph"
        );
        assert!(
            atlas_lines
                .iter()
                .any(|line| line.contains("maps-to-attack")
                    && line.contains("<urn:mitred:attack:T1059>")),
            "attack-reference cross-map edge present, asserted by ATLAS"
        );
        // No ATLAS subject leaks into the threat graph.
        for line in emission.nquads.lines() {
            if line.contains("AML.") {
                assert!(
                    line.contains(ATLAS_GRAPH_NAME),
                    "ATLAS quad outside its graph: {line}"
                );
            }
        }
        assert!(
            emission
                .nodes
                .iter()
                .filter(|n| n.kind.starts_with("atlas"))
                .all(|n| n.graph == ATLAS_GRAPH_NAME)
        );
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
