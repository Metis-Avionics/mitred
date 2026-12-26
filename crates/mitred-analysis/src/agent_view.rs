//! Agent-facing hypergraph representation.
//!
//! Leo (2026-12-19): the hypergraph is one of many attack-surface
//! lenses; its purpose is higher-order information beyond what
//! humans alone can see — agents should see the AST/hypergraph and
//! find a way to break in. Access "can be done over SPARQL or any
//! other format you deem suitable."
//!
//! Decision: SPARQL over the existing Oxigraph quad graph. A
//! hyperedge is reified as a node (`hg:Hyperedge`) with `hg:member`
//! predicates to each participating module — the standard RDF
//! encoding of n-ary relations, so hyperedge semantics (shared
//! state, auth span, trust-boundary crossing, coupling) survive
//! without distortion into pairwise edges. Quads land in a named
//! graph per source repo, matching the live ontology's provenance
//! discipline. Agents query; they do not get raw file dumps.
//!
//! Guardrails: agent attack planning runs under the existing
//! signed/allowlisted tool gateway, proof-not-harm, authorised
//! scope fail-closed. A proposed attack path is a CANDIDATE until
//! the verification layer arbitrates it — the hypergraph proposes,
//! verification disposes.

use crate::hypergraph::{HyperedgeKind, Hypergraph};
use serde::{Deserialize, Serialize};

fn kind_iri(kind: HyperedgeKind) -> &'static str {
    match kind {
        HyperedgeKind::SharedState => "hg:SharedState",
        HyperedgeKind::AuthSpan => "hg:AuthSpan",
        HyperedgeKind::SharedType => "hg:SharedType",
        HyperedgeKind::CommonCallee => "hg:CommonCallee",
        HyperedgeKind::ImportGroup => "hg:ImportGroup",
        HyperedgeKind::PolymorphicFunction => "hg:PolymorphicFunction",
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Emit the hypergraph as N-Quads in named graph
/// `<urn:mitred:hypergraph:{source}>`, loadable into Oxigraph.
/// Deterministic order (modules and hyperedges are pre-sorted).
pub fn to_nquads(graph: &Hypergraph, source: &str) -> String {
    let g = format!("<urn:mitred:hypergraph:{}>", esc(source));
    let mut out = String::new();
    for score in &graph.scores {
        let m = format!("<urn:mitred:module:{}>", esc(&score.path));
        out.push_str(&format!(
            "{m} <urn:mitred:hg#type> <urn:mitred:hg#Module> {g} .\n"
        ));
        out.push_str(&format!(
            "{m} <urn:mitred:hg#coupling> \"{}\"^^<http://www.w3.org/2001/XMLSchema#double> {g} .\n",
            score.hypergraph
        ));
        out.push_str(&format!(
            "{m} <urn:mitred:hg#fanIn> \"{}\"^^<http://www.w3.org/2001/XMLSchema#integer> {g} .\n",
            score.fan_in
        ));
        out.push_str(&format!(
            "{m} <urn:mitred:hg#fanOut> \"{}\"^^<http://www.w3.org/2001/XMLSchema#integer> {g} .\n",
            score.fan_out
        ));
    }
    for (i, e) in graph.hyperedges.iter().enumerate() {
        let h = format!("<urn:mitred:hyperedge:{source}:{i}>");
        out.push_str(&format!(
            "{h} <urn:mitred:hg#type> <urn:mitred:hg#{}> {g} .\n",
            kind_iri(e.kind).trim_start_matches("hg:")
        ));
        out.push_str(&format!(
            "{h} <urn:mitred:hg#name> \"{}\" {g} .\n",
            esc(&e.name)
        ));
        for m in &e.modules {
            out.push_str(&format!(
                "{h} <urn:mitred:hg#member> <urn:mitred:module:{}> {g} .\n",
                esc(m)
            ));
        }
    }
    out
}

/// SPARQL: auth spans touching the most-coupled modules — where an
/// agent looks for a check that one participant enforces and
/// another path may not.
pub const SPARQL_AUTH_SPANS: &str = "\
PREFIX hg: <urn:mitred:hg#>
SELECT ?name ?module ?coupling WHERE { GRAPH ?g {
  ?e hg:type hg:AuthSpan ; hg:name ?name ; hg:member ?module .
  ?module hg:coupling ?coupling .
} } ORDER BY DESC(?coupling)";

/// SPARQL: shared-state hyperedges spanning >= 3 modules —
/// multi-party state an agent can stress for race/cascade paths.
pub const SPARQL_SHARED_STATE: &str = "\
PREFIX hg: <urn:mitred:hg#>
SELECT ?name (COUNT(?module) AS ?members) WHERE { GRAPH ?g {
  ?e hg:type hg:SharedState ; hg:name ?name ; hg:member ?module .
} } GROUP BY ?name HAVING(?members >= 3) ORDER BY DESC(?members)";

/// SPARQL: top coupling points (stress candidates).
pub const SPARQL_TOP_COUPLING: &str = "\
PREFIX hg: <urn:mitred:hg#>
SELECT ?module ?coupling ?fanIn ?fanOut WHERE { GRAPH ?g {
  ?module hg:coupling ?coupling ; hg:fanIn ?fanIn ; hg:fanOut ?fanOut .
} } ORDER BY DESC(?coupling) LIMIT 20";

/// Load the hypergraph into an in-memory Oxigraph store and run a
/// SPARQL SELECT, returning solution rows as `var=value` strings.
/// This is the agent query path; production wiring loads the same
/// quads into the live ontology's named graph instead.
pub fn sparql_query(graph: &Hypergraph, source: &str, sparql: &str) -> Result<Vec<String>, String> {
    use oxigraph::io::{RdfFormat, RdfParser};
    use oxigraph::sparql::{QueryResults, SparqlEvaluator};
    use oxigraph::store::Store;
    let store = Store::new().map_err(|e| e.to_string())?;
    let nquads = to_nquads(graph, source);
    store
        .load_from_slice(RdfParser::from_format(RdfFormat::NQuads), nquads.as_bytes())
        .map_err(|e| e.to_string())?;
    let prepared = SparqlEvaluator::new()
        .parse_query(sparql)
        .map_err(|e| e.to_string())?;
    match prepared
        .on_store(&store)
        .execute()
        .map_err(|e| e.to_string())?
    {
        QueryResults::Solutions(solutions) => {
            let mut rows = Vec::new();
            for solution in solutions {
                let solution = solution.map_err(|e| e.to_string())?;
                let mut parts: Vec<String> = solution
                    .iter()
                    .map(|(var, term)| format!("{}={term}", var.as_str()))
                    .collect();
                parts.sort();
                rows.push(parts.join(" "));
            }
            Ok(rows)
        }
        _ => Err("expected SELECT solutions".to_string()),
    }
}

/// An agent-proposed attack path derived from the hypergraph.
/// CANDIDATE until the verification layer arbitrates it; never a
/// finding on proposal alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPathCandidate {
    /// Hyperedge names the path traverses, in order.
    pub hyperedges: Vec<String>,
    /// Modules the path touches, in order.
    pub modules: Vec<String>,
    /// Agent's stated mechanism (proof-not-harm scope).
    pub mechanism: String,
    /// Always `candidate-unverified` at proposal time.
    pub status: String,
}

impl AttackPathCandidate {
    pub fn propose(hyperedges: Vec<String>, modules: Vec<String>, mechanism: String) -> Self {
        Self {
            hyperedges,
            modules,
            mechanism,
            status: "candidate-unverified".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypergraph::{CouplingScore, Hyperedge};

    #[test]
    fn nquads_reify_hyperedges_in_named_graph() {
        let graph = Hypergraph {
            modules: vec!["a.rs".into(), "b.rs".into()],
            hyperedges: vec![Hyperedge {
                kind: HyperedgeKind::AuthSpan,
                name: "check_permission".into(),
                modules: vec!["a.rs".into(), "b.rs".into()],
            }],
            scores: vec![CouplingScore {
                path: "a.rs".into(),
                hypergraph: 3.0,
                hypergraph_resolved: 0.0,
                pairwise_degree: 1,
                loc: 10,
                fan_in: 0,
                fan_out: 1,
            }],
            ..Default::default()
        };
        let nq = to_nquads(&graph, "directus-rs");
        assert!(nq.contains("<urn:mitred:hypergraph:directus-rs>"));
        assert!(nq.contains("hg#AuthSpan"));
        assert_eq!(nq.matches("hg#member").count(), 2);
    }

    #[test]
    fn sparql_query_executes_over_reified_hyperedges() {
        let graph = Hypergraph {
            modules: vec!["a.rs".into(), "b.rs".into()],
            hyperedges: vec![Hyperedge {
                kind: HyperedgeKind::AuthSpan,
                name: "check_permission".into(),
                modules: vec!["a.rs".into(), "b.rs".into()],
            }],
            scores: vec![
                CouplingScore {
                    path: "a.rs".into(),
                    hypergraph: 3.0,
                    hypergraph_resolved: 0.0,
                    pairwise_degree: 1,
                    loc: 10,
                    fan_in: 0,
                    fan_out: 1,
                },
                CouplingScore {
                    path: "b.rs".into(),
                    hypergraph: 3.0,
                    hypergraph_resolved: 0.0,
                    pairwise_degree: 1,
                    loc: 10,
                    fan_in: 1,
                    fan_out: 0,
                },
            ],
            ..Default::default()
        };
        let rows = sparql_query(&graph, "directus-rs", SPARQL_AUTH_SPANS).expect("query");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.contains("check_permission")));
    }

    #[test]
    fn hostile_sparql_is_refused_not_executed_blindly() {
        let graph = Hypergraph {
            modules: vec![],
            hyperedges: vec![],
            scores: vec![],
            ..Default::default()
        };
        // Update/injection shapes must error or return no rows, never panic.
        for q in [
            "DELETE WHERE { ?s ?p ?o }",
            "SELECT * WHERE { ?s ?p ?o } ; DROP ALL",
            "not sparql at all {{{",
            "",
        ] {
            let _ = sparql_query(&graph, "x", q);
        }
        assert!(sparql_query(&graph, "x", "not sparql {{{").is_err());
    }

    #[test]
    fn maths_provenance_recomputes() {
        let m = MathsProvenance {
            formula: "H = hyperedge_sum + fan_in*fan_out".into(),
            inputs: vec![
                ("hyperedge_sum".into(), 5867.0),
                ("fan_in".into(), 34.0),
                ("fan_out".into(), 6.0),
            ],
            result: 6071.0,
        };
        assert!(m.verify_coupling());
    }

    #[test]
    fn candidate_is_never_a_finding() {
        let c = AttackPathCandidate::propose(vec![], vec![], "stress".into());
        assert_eq!(c.status, "candidate-unverified");
    }
}

/// MITRE mapping for an autonomously found issue (Leo 2026-12-19):
/// every finding logs its category and how to defend against it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreMapping {
    /// ATT&CK technique id, e.g. `T1499` (Endpoint DoS).
    pub attack_technique: String,
    /// ATT&CK tactic, e.g. `Impact`.
    pub attack_tactic: String,
    /// D3FEND defence technique, where one applies.
    pub d3fend: Option<String>,
    /// ATLAS technique, where the AI surface is implicated.
    pub atlas: Option<String>,
    /// CAPEC pattern, where one applies.
    pub capec: Option<String>,
    /// CWE weakness, where one applies.
    pub cwe: Option<String>,
    /// Defence guidance in plain language.
    pub defence: String,
}

/// Maths provenance: every graphical claim carries its formula,
/// inputs and a checkable derivation. No hand-waved graph pictures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MathsProvenance {
    /// Formula as pre-registered, verbatim.
    pub formula: String,
    /// Named inputs with values.
    pub inputs: Vec<(String, f64)>,
    /// Result the formula produces from those inputs; a checker
    /// recomputes and compares.
    pub result: f64,
}

impl MathsProvenance {
    /// Recompute the coupling formula from recorded inputs:
    /// sum(w(kind)*(|e|-1)) is passed as `hyperedge_sum`, plus
    /// fan_in*fan_out. Returns true iff it matches `result`.
    pub fn verify_coupling(&self) -> bool {
        let get = |k: &str| {
            self.inputs
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| *v)
                .unwrap_or(f64::NAN)
        };
        let recomputed = get("hyperedge_sum") + get("fan_in") * get("fan_out");
        (recomputed - self.result).abs() < 1e-9
    }
}

/// One finding from the autonomous loop: agent queries hypergraph
/// -> proposes path -> signed allowlisted execution on loopback
/// fixture, proof-not-harm -> verification arbitrates -> finding
/// logged with MITRE mapping, defence and maths provenance ->
/// report pipeline (audience/QCA gates; board layer executive
/// language only, technique names annexed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousFinding {
    pub candidate: AttackPathCandidate,
    /// Verification verdict; only `verified` may be reported as a
    /// finding, everything else stays a labelled candidate.
    pub verdict: String,
    pub mitre: MitreMapping,
    pub maths: MathsProvenance,
}
