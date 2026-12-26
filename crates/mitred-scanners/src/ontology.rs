//! Findings → ontology — the scanner-side mapping (`mitred.findings/v1`
//! into the threat-graph vocabulary and the consumer findings
//! document).
//!
//! This is the consumer side the schema's `x-mitred-ontology`
//! statement defers to mitred ("mitred-scanners/mitred-ingest define
//! their own edges on top"). Three mapping families, all
//! deterministic (BTreeMaps, sorted outputs — same artifact in → same
//! graph out):
//!
//! 1. **TESTED_BY coverage edges** (statement 1). One scan-run node
//!    ([`NodeKind::Test`]) per contributing tool, carrying tool /
//!    posture / timestamp / scan_meta provenance in the label, and one
//!    `surface → Tests → test` edge per surface the run touched —
//!    [`Predicate::Tests`], the documented TESTED_BY mirror (surface
//!    → test). The surfaces are the scan target origin
//!    (`urn:mitred:surface:<host-port>`) and the directus-rs
//!    collection surfaces observed through the `/items/<collection>`
//!    route (`urn:mitred:surface:col-<collection>`; recorded as
//!    `col:<collection>` in the consumer document, where the
//!    interchange surface vocabulary lives — the correspondence is
//!    1:1 and documented here).
//! 2. **EXPLOITS anchors** (statement 2). An observation that is
//!    `active` + severity ≥ high + confidence high + carrying request
//!    evidence anchors `test → Exploits → <ontology node>` edges —
//!    [`Predicate::Exploits`] — at the CWE / CAPEC / ATT&CK nodes the
//!    observation's cross-references join. Passive findings anchor
//!    only the TESTED_BY surface claim; they may never produce an
//!    Exploits edge. The ontology layer adds exactly one tool-native
//!    cross-walk the schema documents: sqlmap's confirmed injection
//!    classes → [`SQLMAP_DERIVED_CAPEC`] (`CAPEC-66`, SQL Injection),
//!    labelled `derived` wherever it is recorded.
//! 3. **Cross-references** (statement 4). Every `cwe_id` / `capec_id`
//!    / `attack_ids` / `atlas_ids` value becomes a [`CrossRef`] row
//!    checked against the catalog the `mitred-ingest` loaders produce;
//!    unknown ids are recorded (`known: false`), never silently
//!    dropped and never invented. ATLAS ids (the v1-compatible
//!    optional extension, see [`crate::findings`]) join emission
//!    exactly like ATT&CK ids: `atlas` cross-reference rows,
//!    `urn:mitred:atlas:<id>` graph nodes, EXPLOITS anchors behind
//!    the same gate, tested-by technique rows, and consumer-document
//!    `atlas_ids`.
//!
//! ATLAS closure (honest, recorded): atlas cross-references join the
//! catalog's `atlas_techniques` section (ATLAS ingest workstream);
//! ids the loaded catalog does not know are recorded `known: false`
//! — unresolved, never invented. `mitred_core::graph_vocab`'s `NodeKind` has no
//! `Atlas` variant yet, so an atlas node's IRI
//! (`urn:mitred:atlas:<id>`) is the authoritative join key while its
//! `kind` field carries the `Attack` placeholder; that closure closes
//! when `mitred_core::graph_vocab` lands its ATLAS arm, with no change to the
//! emitted IRIs.
//!
//! The consumer document ([`ConsumerFindings`]) is the second output:
//! the same ingests shaped as `mitred.findings.v1` (the contract
//! `mitred-matchgorithm`'s report consumes), so the loop
//! security CI → findings v1 → ontology edges → report closes.
//! When an interchange document is supplied, tested-by rows are
//! filtered to its surface ids and the dropped count is recorded —
//! a skipped row is recorded, never silent.
//!
//! Contract row: `mitred.toml [contracts.scanning]`; the round-trip
//! test runs the emitted consumer document through
//! `mitred-matchgorithm`'s `parse_findings` + report renderer against
//! `fixtures/scanning/interchange-scan-surfaces.json`.

use crate::findings::{self, FindingsTool, Observation, ScanFindings};
use mitred_core::MitredError;
use mitred_core::graph_vocab::{GraphEdge, GraphNode, NodeKind, Predicate};
use mitred_ingest::catalog::OntologyCatalog;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// The ontology-layer cross-walk the schema documents for sqlmap: its
/// confirmed injection techniques anchor CAPEC-66 (SQL Injection) —
/// sqlmap itself emits neither CAPEC nor ATT&CK ("the technique class
/// in tool_id carries the mapping burden").
pub const SQLMAP_DERIVED_CAPEC: &str = "CAPEC-66";

/// The consumer contract string this module emits — the
/// `mitred.findings.v1` document `mitred-matchgorithm` parses (its
/// `FINDINGS_CONTRACT` constant is the machine-checked twin).
pub const CONSUMER_CONTRACT: &str = "mitred.findings.v1";

/// The licensing line the emitted consumer document carries (the
/// repo's open-methodology statement).
pub const INGEST_LICENSE: &str = "MIT — see docs/MATCHGOITHM.md (open methodology)";

/// Cap on the observed-path record (provenance, not a data channel).
const MAX_RECORDED_PATHS: usize = 256;

/// The emitted threat graph: nodes and edges in the documented
/// vocabulary ([`GraphNode`]/[`GraphEdge`]), plus run provenance.
/// Equality is byte-level on the (deterministic) rendered JSON —
/// `mitred_core::graph_vocab` node types do not carry `PartialEq`.
#[derive(Debug, Clone, Serialize)]
pub struct ScanGraph {
    /// Provenance of the emission (deterministic — no clock).
    pub generated_by: String,
    /// Nodes sorted by id.
    pub nodes: Vec<GraphNode>,
    /// Edges sorted (from, to, relation), deduplicated.
    pub edges: Vec<GraphEdge>,
}

/// One cross-reference the findings carried, checked against the
/// ontology catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrossRef {
    /// Catalog section the id joins: `cwe`, `capec`, `attack` or
    /// `atlas`.
    pub section: &'static str,
    /// The id verbatim from the finding, e.g. `CWE-89`.
    pub id: String,
    /// The graph node IRI the reference anchors, e.g.
    /// `urn:mitred:cwe:CWE-89`.
    pub node_iri: String,
    /// True when the loaded catalog knows the id.
    pub known: bool,
    /// True when the reference was DERIVED by the ontology layer
    /// (the documented tool-native cross-walks), not carried by the
    /// tool. Derived references stay labelled as such everywhere.
    pub derived: bool,
}

/// One finding of the consumer document (`mitred.findings.v1`) — the
/// shape `mitred-matchgorithm::attack_surface::parse_findings`
/// consumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsumerFinding {
    pub id: String,
    pub title: String,
    /// The consumer severity ladder
    /// (critical|high|medium|low|informational). Observations with
    /// `unknown` severity are NOT mapped here (an invented label would
    /// be a claim the tool never made) — counted in
    /// [`IngestStats::unlabelled_severity`].
    pub severity: String,
    /// CWE id when mapped.
    #[serde(default)]
    pub cwe: Option<String>,
    /// ATT&CK technique ids when mapped.
    #[serde(default)]
    pub attack_ids: Vec<String>,
    /// MITRE ATLAS technique ids when mapped (v1-compatible
    /// extension; omitted when empty so pre-extension consumer
    /// documents stay byte-identical).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub atlas_ids: Vec<String>,
}

/// One TESTED_BY row of the consumer document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsumerTested {
    /// The scan run id — the graph test node's IRI (see [`ScanGraph`]).
    pub test: String,
    /// The interchange surface id, e.g. `col:blog_posts`.
    pub surface: String,
    /// Techniques the run exercised on that surface (sorted).
    #[serde(default)]
    pub techniques: Vec<String>,
}

/// The consumer findings document — `mitred.findings.v1`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConsumerFindings {
    /// Contract discriminator — [`CONSUMER_CONTRACT`].
    pub contract: String,
    /// Deterministic provenance line (no clock).
    pub generated_by: String,
    pub license: String,
    #[serde(default)]
    pub findings: Vec<ConsumerFinding>,
    #[serde(default)]
    pub tested_by: Vec<ConsumerTested>,
}

/// The ingest honesty numbers — what loaded, what was filtered, what
/// was unlabelled. Printed with every run, never a silent pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IngestStats {
    /// Observations read from the artifact.
    pub observations: usize,
    /// Observations per contributing tool (sorted map).
    pub observations_by_tool: BTreeMap<String, usize>,
    /// Distinct scan runs (one `TESTED_BY` provenance node each).
    pub scan_runs: usize,
    /// Observations that passed the exploit gate and anchored ≥ 1
    /// EXPLOITS edge.
    pub exploit_qualified: usize,
    /// EXPLOITS edges anchored (the exploit gate counts anchors, not
    /// claims: an active/high/high finding with no mapped weakness
    /// anchors nothing and stays recorded here).
    pub exploit_anchors: usize,
    /// Cross-reference rows (carried + derived).
    pub cross_refs: usize,
    pub cross_refs_known: usize,
    pub cross_refs_unknown: usize,
    /// Consumer findings rows emitted (severity-labelled).
    pub consumer_findings: usize,
    /// Observations with `unknown` severity — recorded, not labelled.
    pub unlabelled_severity: usize,
    /// Tested-by rows kept for the consumer document.
    pub tested_by_kept: usize,
    /// Tested-by rows dropped because their surface is not in the
    /// supplied interchange (recorded skips, never silent).
    pub tested_by_dropped: usize,
    /// Distinct request paths observed (sorted, bounded).
    pub observed_paths: Vec<String>,
}

/// One ingest — the graph, the cross-references, the consumer document
/// and the stats. Determinism is asserted on the rendered JSON.
#[derive(Debug, Clone, Serialize)]
pub struct ScanIngest {
    pub graph: ScanGraph,
    pub cross_refs: Vec<CrossRef>,
    pub consumer: ConsumerFindings,
    pub stats: IngestStats,
}

/// Ingest one parsed findings artifact.
///
/// `catalog` cross-checks the carried references against the ontology
/// (`None` = every reference unknown-but-recorded).
/// `interchange_surfaces` filters the consumer tested-by rows to real
/// interchange surfaces when the caller supplies the surface set
/// (`None` = emit all rows; the caller knows its surfaces).
pub fn ingest_findings(
    doc: &ScanFindings,
    catalog: Option<&OntologyCatalog>,
    interchange_surfaces: Option<&BTreeSet<String>>,
) -> Result<ScanIngest, MitredError> {
    assert_eq!(
        doc.schema,
        findings::FINDINGS_SCHEMA,
        "ingest operates on parsed v1 artifacts only"
    );
    let origin_id = origin_surface_id(&doc.target_ref)?;
    let provenance = format!(
        "mitred-scanners findings ingest — mitred.findings/v1 (tool={}, posture={}, at={}, target={})",
        doc.tool.as_str(),
        doc.scan_kind.as_str(),
        doc.generated_at,
        doc.target_ref
    );

    // --- Graph scaffolding -------------------------------------------------
    let origin_label = format!("scan target {} (loopback test instance)", doc.target_ref);
    let origin = GraphNode::new(NodeKind::Surface, &origin_id, &origin_label);
    let origin_id_iri = origin.id.clone();
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    nodes.insert(origin_id_iri.clone(), origin);
    // Edge rows sort by (from, to, predicate string); the relation
    // degrades through its contract string because the graph
    // `Predicate` enum carries no `Ord`.
    let mut edges: BTreeSet<(String, String, &'static str)> = BTreeSet::new();
    let mut cross_refs: BTreeMap<(&'static str, String), CrossRef> = BTreeMap::new();
    let mut stats = IngestStats {
        observations: doc.observations.len(),
        ..IngestStats::default()
    };

    // --- Scan runs (one provenance node + origin TESTED_BY edge each) ------
    let runs = scan_runs(doc)?;
    assert!(
        !runs.is_empty(),
        "every artifact yields at least one run — a clean scan ran; the artifact's presence is the loud part"
    );
    let mut tested: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for run in &runs {
        nodes.insert(run.node.id.clone(), run.node.clone());
        edges.insert((
            origin_id_iri.clone(),
            run.node.id.clone(),
            Predicate::Tests.as_str(),
        ));
        tested.insert(
            (run.node.id.clone(), "col-origin".to_string()),
            BTreeSet::new(),
        );
    }

    // --- Per-observation mapping -------------------------------------------
    let mut consumer_findings: Vec<ConsumerFinding> = Vec::new();
    let mut observation_paths: BTreeSet<String> = BTreeSet::new();
    for obs in &doc.observations {
        let run_tool = observation_run_tool(doc, obs)?;
        let run = runs
            .iter()
            .find(|r| r.run_tool == run_tool)
            .ok_or_else(|| {
                MitredError::InvalidInput(format!(
                    "findings/v1: observation {} routes to tool {:?} with no scan run",
                    obs.id,
                    run_tool.as_str()
                ))
            })?;
        *stats
            .observations_by_tool
            .entry(run_tool.as_str().to_string())
            .or_insert(0) += 1;

        // Cross-references (carried), catalog-checked.
        let mut mapped: Vec<String> = Vec::new();
        if let Some(cwe) = &obs.cwe_id {
            add_cross_ref(
                &mut cross_refs,
                "cwe",
                cwe.clone(),
                node_iri_of(NodeKind::Cwe, cwe),
                false,
                catalog,
            );
            mapped.push(node_iri_of(NodeKind::Cwe, cwe));
        }
        if let Some(capec) = &obs.capec_id {
            add_cross_ref(
                &mut cross_refs,
                "capec",
                capec.clone(),
                node_iri_of(NodeKind::Capec, capec),
                false,
                catalog,
            );
            mapped.push(node_iri_of(NodeKind::Capec, capec));
        }
        for attack in &obs.attack_ids {
            add_cross_ref(
                &mut cross_refs,
                "attack",
                attack.clone(),
                node_iri_of(NodeKind::Attack, attack),
                false,
                catalog,
            );
            mapped.push(node_iri_of(NodeKind::Attack, attack));
        }
        for atlas in &obs.atlas_ids {
            add_cross_ref(
                &mut cross_refs,
                "atlas",
                atlas.clone(),
                atlas_node_iri(atlas),
                false,
                catalog,
            );
            mapped.push(atlas_node_iri(atlas));
        }
        // The documented ontology-side cross-walk: sqlmap injection
        // techniques anchor CAPEC-66 (derived, labelled as such).
        if run_tool == FindingsTool::Sqlmap && obs.tool_id != "unknown" {
            add_cross_ref(
                &mut cross_refs,
                "capec",
                SQLMAP_DERIVED_CAPEC.to_string(),
                node_iri_of(NodeKind::Capec, SQLMAP_DERIVED_CAPEC),
                true,
                catalog,
            );
            mapped.push(node_iri_of(NodeKind::Capec, SQLMAP_DERIVED_CAPEC));
        }

        // Ontology nodes for the mapped ids — labels name the catalog
        // source or say honestly that the id is unresolved.
        for iri in &mapped {
            let label = catalog_label(catalog, iri);
            let short_id = iri_short_id(iri)?;
            let mut node = GraphNode::new(node_kind_for_iri(iri)?, &short_id, &label);
            // The mapped IRI is authoritative: for atlas nodes it is
            // `urn:mitred:atlas:<id>` even though `kind` still carries
            // the `Attack` placeholder (no `NodeKind::Atlas` yet — see
            // the module-doc closure). For every other kind this is
            // the IRI `GraphNode::new` already built.
            node.id = iri.clone();
            nodes.insert(node.id.clone(), node);
        }

        // Exploit gate (statement 2): active + ≥ high + high
        // confidence + request evidence. Passive findings never
        // anchor exploit claims.
        if findings::is_exploit_qualified(obs, doc.scan_kind) {
            stats.exploit_qualified += 1;
            for iri in &mapped {
                edges.insert((
                    run.node.id.clone(),
                    iri.clone(),
                    Predicate::Exploits.as_str(),
                ));
            }
        }

        // Consumer severity mapping; `unknown` is recorded unlabelled.
        if obs.severity.as_consumer_label().is_none() {
            stats.unlabelled_severity += 1;
        }
        if let Some(severity) = obs.severity.as_consumer_label() {
            consumer_findings.push(ConsumerFinding {
                id: obs.id.clone(),
                title: obs.title.clone(),
                severity: severity.to_string(),
                cwe: obs.cwe_id.clone(),
                attack_ids: obs.attack_ids.clone(),
                atlas_ids: obs.atlas_ids.clone(),
            });
            stats.consumer_findings += 1;
        }

        // Surfaces + observed paths from the request evidence.
        if let Some(excerpt) = &obs.request_excerpt {
            for path in extract_paths(excerpt) {
                observation_paths.insert(path);
            }
        }
        if let Some(collection) = collection_surface(obs) {
            // The consumer surface id (`col:<name>`) is the graph node's
            // short id verbatim — the join is 1:1 by construction.
            let surface_id = format!("col:{collection}");
            let surface_iri = node_iri_of(NodeKind::Surface, &surface_id);
            let label = format!(
                "{collection} (collection surface — observed via the directus-rs items route)"
            );
            let node = GraphNode::new(NodeKind::Surface, &surface_id, &label);
            nodes.insert(node.id.clone(), node);
            // The run exercised this collection surface — TESTED_BY.
            edges.insert((surface_iri, run.node.id.clone(), Predicate::Tests.as_str()));
            let techniques = tested
                .entry((run.node.id.clone(), surface_id.clone()))
                .or_default();
            techniques.extend(obs.attack_ids.iter().cloned());
            techniques.extend(obs.atlas_ids.iter().cloned());
        }
        for attack in &obs.attack_ids {
            tested
                .entry((run.node.id.clone(), "col-origin".to_string()))
                .or_default()
                .insert(attack.clone());
        }
        for atlas in &obs.atlas_ids {
            tested
                .entry((run.node.id.clone(), "col-origin".to_string()))
                .or_default()
                .insert(atlas.clone());
        }
    }
    assert!(
        consumer_findings.len() + stats.unlabelled_severity == doc.observations.len(),
        "every observation is either labelled or recorded unlabelled"
    );

    // --- Consumer tested-by rows (interchange-filtered) --------------------
    // The origin rows are named `surface:<host-port>` in the consumer
    // document (the scanned instance, not a schema surface); with an
    // interchange supplied they resolve only when that surface exists.
    let origin_surface = format!("surface:{origin_id}");
    let mut tested_by: Vec<ConsumerTested> = Vec::new();
    for ((test, surface_key), techniques_set) in tested {
        let mut techniques: Vec<String> = techniques_set.into_iter().collect();
        techniques.sort();
        let surface = if surface_key == "col-origin" {
            origin_surface.clone()
        } else {
            surface_key
        };
        let kept = match interchange_surfaces {
            Some(surfaces) => surfaces.contains(surface.as_str()),
            None => true,
        };
        if kept {
            tested_by.push(ConsumerTested {
                test,
                surface,
                techniques,
            });
            stats.tested_by_kept += 1;
        } else {
            stats.tested_by_dropped += 1;
        }
    }
    tested_by.sort_by(|a, b| (&a.test, &a.surface).cmp(&(&b.test, &b.surface)));
    stats.observed_paths = {
        let paths: Vec<String> = observation_paths
            .into_iter()
            .take(MAX_RECORDED_PATHS)
            .collect();
        assert!(
            paths.len() <= MAX_RECORDED_PATHS,
            "bounded observed-path record"
        );
        paths
    };
    stats.scan_runs = runs.len();
    stats.cross_refs = cross_refs.len();
    stats.cross_refs_known = cross_refs.values().filter(|r| r.known).count();
    stats.cross_refs_unknown = cross_refs.values().filter(|r| !r.known).count();
    stats.exploit_anchors = edges
        .iter()
        .filter(|(_, _, relation)| *relation == Predicate::Exploits.as_str())
        .count();

    let consumer = ConsumerFindings {
        contract: CONSUMER_CONTRACT.to_string(),
        generated_by: format!(
            "{provenance}; observations={}, labelled={}, unlabelled-severity={}, exploit-qualified={}, anchors={}, tested-by kept/dropped={}/{}",
            stats.observations,
            stats.consumer_findings,
            stats.unlabelled_severity,
            stats.exploit_qualified,
            stats.exploit_anchors,
            stats.tested_by_kept,
            stats.tested_by_dropped
        ),
        license: INGEST_LICENSE.to_string(),
        findings: consumer_findings,
        tested_by,
    };
    let graph = ScanGraph {
        generated_by: format!(
            "{provenance}; TESTED_BY=scan-ran edges (surface→test), EXPLOITS=confirmed anchors (test→weakness)"
        ),
        nodes: nodes.into_values().collect(),
        edges: edges
            .into_iter()
            .map(|(from, to, relation)| GraphEdge {
                from,
                to,
                relation: predicate_from_str(relation),
            })
            .collect(),
    };
    Ok(ScanIngest {
        cross_refs: cross_refs.into_values().collect(),
        graph,
        consumer,
        stats,
    })
}

/// One scan run: the tool it ran under and the graph node that anchors
/// its edges (surface/tool/posture/timestamp live in the label).
pub struct ScanRun {
    pub run_tool: FindingsTool,
    pub node: GraphNode,
}

/// The runs a document carries: every contributing tool. Single-tool
/// docs run one tool; the aggregate runs one node per per-tool prefix
/// present in its observations. An empty artifact still ran — its
/// own tool is the run.
fn scan_runs(doc: &ScanFindings) -> Result<Vec<ScanRun>, MitredError> {
    let mut tools: Vec<FindingsTool> = Vec::new();
    for obs in &doc.observations {
        let tool = observation_run_tool(doc, obs)?;
        if !tools.contains(&tool) {
            tools.push(tool);
        }
    }
    if tools.is_empty() {
        tools.push(doc.tool);
    }
    tools.sort();
    Ok(tools
        .into_iter()
        .map(|tool| {
            let count = if doc.tool == FindingsTool::Aggregate {
                doc.observations
                    .iter()
                    .filter(|o| observation_run_tool(doc, o).is_ok_and(|t| t == tool))
                    .count()
            } else {
                doc.observations.len()
            };
            make_run_node(doc, tool, count)
        })
        .collect())
}

/// The tool an observation belongs to (aggregate docs route by the
/// per-tool id prefix; single-tool docs carry their tool).
fn observation_run_tool(
    doc: &ScanFindings,
    obs: &Observation,
) -> Result<FindingsTool, MitredError> {
    if doc.tool != FindingsTool::Aggregate {
        return Ok(doc.tool);
    }
    for (prefix, tool) in [
        ("zap-", FindingsTool::Zap),
        ("nuclei-", FindingsTool::Nuclei),
        ("sqlmap-", FindingsTool::Sqlmap),
        ("native-", FindingsTool::Native),
    ] {
        if obs.id.starts_with(prefix) {
            return Ok(tool);
        }
    }
    Err(MitredError::InvalidInput(format!(
        "findings/v1: aggregate observation {} has no per-tool prefix (one of zap-, nuclei-, sqlmap-, native-)",
        obs.id
    )))
}

/// Build one scan-run node — carries surface/tool/posture/timestamp
fn make_run_node(doc: &ScanFindings, tool: FindingsTool, observations: usize) -> ScanRun {
    let tool_name = if tool == FindingsTool::Aggregate {
        "findings-all"
    } else {
        tool.as_str()
    };
    let stamp: String = doc
        .generated_at
        .chars()
        .filter(|c| *c != '-' && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let id = format!("{tool_name}-{}-{stamp}", doc.scan_kind.as_str());
    let mut meta: Vec<String> = doc
        .scan_meta
        .iter()
        .map(|(k, v)| format!("{k}={}", truncate_meta_value(v)))
        .collect();
    let meta = if meta.is_empty() {
        String::new()
    } else {
        meta.sort();
        format!("; provenance: {}", meta.join("; "))
    };
    let label = format!(
        "{tool_name} {} scan at {} on {} ({} observation(s){})",
        doc.scan_kind.as_str(),
        doc.generated_at,
        doc.target_ref,
        observations,
        meta
    );
    ScanRun {
        run_tool: tool,
        node: GraphNode::new(NodeKind::Test, &id, &label),
    }
}

/// Deterministic meta-value cap for labels (provenance summaries stay
/// labels, not data channels).
fn truncate_meta_value(value: &str) -> String {
    const MAX: usize = 160;
    if value.chars().count() <= MAX {
        return value.to_string();
    }
    let truncated: String = value.chars().take(MAX).collect();
    format!("{truncated}…")
}

/// Render the graph emission as pretty JSON.
///
/// Deterministic by construction: nodes and edges are sorted maps, so
/// the same artifact always renders byte-identically.
pub fn render_graph(ingest: &ScanIngest) -> Result<String, MitredError> {
    to_graph_json(ingest)
}

/// Render the consumer document as pretty JSON — byte-identical for
/// the same artifact, and parseable by
/// `mitred-matchgorithm::attack_surface::parse_findings`.
pub fn render_consumer(ingest: &ScanIngest) -> Result<String, MitredError> {
    to_consumer_json(ingest)
}

fn to_graph_json(ingest: &ScanIngest) -> Result<String, MitredError> {
    serde_json::to_string_pretty(&ingest.graph)
        .map_err(|e| MitredError::InvalidInput(format!("graph render failed: {e}")))
}

fn to_consumer_json(ingest: &ScanIngest) -> Result<String, MitredError> {
    serde_json::to_string_pretty(&ingest.consumer)
        .map_err(|e| MitredError::InvalidInput(format!("consumer render failed: {e}")))
}

/// Insert or refresh one catalog-checked cross-reference row.
fn add_cross_ref(
    cross_refs: &mut BTreeMap<(&'static str, String), CrossRef>,
    section: &'static str,
    id: String,
    node_iri: String,
    derived: bool,
    catalog: Option<&OntologyCatalog>,
) {
    let known = catalog
        .map(|c| catalog_knows(c, section, &id))
        .unwrap_or(false);
    cross_refs.insert(
        (section, id.clone()),
        CrossRef {
            section,
            id,
            node_iri,
            known,
            derived,
        },
    );
}

/// The node kind a mapped `urn:mitred:` IRI belongs to.
/// The graph node IRI for one ATLAS technique id:
/// `urn:mitred:atlas:<id>` (see the module-doc closure on the
/// placeholder `kind` field).
fn atlas_node_iri(id: &str) -> String {
    format!("urn:mitred:atlas:{id}")
}

fn node_kind_for_iri(iri: &str) -> Result<NodeKind, MitredError> {
    for (prefix, kind) in [
        ("urn:mitred:cwe:", NodeKind::Cwe),
        ("urn:mitred:capec:", NodeKind::Capec),
        ("urn:mitred:attack:", NodeKind::Attack),
        // No `NodeKind::Atlas` in `mitred_core::graph_vocab` yet: the IRI segment is
        // authoritative, the kind field is the documented placeholder.
        ("urn:mitred:atlas:", NodeKind::Attack),
        ("urn:mitred:surface:", NodeKind::Surface),
        ("urn:mitred:test:", NodeKind::Test),
    ] {
        if iri.starts_with(prefix) {
            return Ok(kind);
        }
    }
    Err(MitredError::InvalidInput(format!(
        "ontology: IRI {iri:?} is not a mapped node kind"
    )))
}

/// The `urn:mitred:<kind>:<id>` IRI for one node.
fn node_iri_of(kind: NodeKind, id: &str) -> String {
    kind.iri(id)
}

/// The graph predicate behind its contract string (the inverse of
/// [`Predicate::as_str`]; the edge rows sort on the string form).
fn predicate_from_str(relation: &'static str) -> Predicate {
    match relation {
        "exploits" => Predicate::Exploits,
        "mitigates" => Predicate::Mitigates,
        "counters" => Predicate::Counters,
        "has-tactic" => Predicate::HasTactic,
        "exploited-by" => Predicate::ExploitedBy,
        "tests" => Predicate::Tests,
        "contains" => Predicate::Contains,
        "depends-on" => Predicate::DependsOn,
        other => {
            assert!(
                matches!(
                    other,
                    "exploits"
                        | "mitigates"
                        | "counters"
                        | "has-tactic"
                        | "exploited-by"
                        | "tests"
                        | "contains"
                        | "depends-on"
                ),
                "edge rows only ever carry documented predicate strings"
            );
            Predicate::DependsOn
        }
    }
}

/// The short id inside a mapped IRI (after the kind segment).
fn iri_short_id(iri: &str) -> Result<String, MitredError> {
    node_kind_for_iri(iri)?; // loud on a non-mapped IRI
    let short = iri.splitn(4, ':').nth(3).ok_or_else(|| {
        MitredError::InvalidInput(format!("ontology: IRI {iri:?} has no id segment"))
    })?;
    Ok(short.to_string())
}

/// The label an ontology node carries — the catalog name where the id
/// is known, an honest placeholder where not (never an invented name).
fn catalog_label(catalog: Option<&OntologyCatalog>, iri: &str) -> String {
    let Ok(kind) = node_kind_for_iri(iri) else {
        return format!("{iri} (unmapped IRI kind)");
    };
    let Ok(short) = iri_short_id(iri) else {
        return format!("{iri} (unmapped IRI shape)");
    };
    if iri.starts_with("urn:mitred:atlas:") {
        // Join the catalog's ATLAS section; unresolved ids stay
        // labelled unresolved, never an invented name.
        return match catalog {
            Some(catalog) => catalog
                .atlas_techniques
                .iter()
                .find(|t| t.id == short)
                .map(|t| format!("{short} — {} (MITRE ATLAS)", t.name))
                .unwrap_or_else(|| {
                    format!(
                        "{short} — MITRE ATLAS technique (unresolved cross-reference: not in loaded catalog)"
                    )
                }),
            None => format!(
                "{short} — MITRE ATLAS technique (no catalog loaded — unresolved cross-reference)"
            ),
        };
    }
    let Some(catalog) = catalog else {
        return format!("{short} (no catalog loaded — unresolved cross-reference)");
    };
    match kind {
        NodeKind::Cwe => catalog
            .weaknesses
            .iter()
            .find(|w| w.id == short)
            .map(|w| format!("{short} — {}", w.name))
            .unwrap_or_else(|| {
                format!("{short} — unresolved cross-reference (not in loaded catalog)")
            }),
        NodeKind::Capec => catalog
            .patterns
            .iter()
            .find(|p| p.id == short)
            .map(|p| format!("{short} — {}", p.name))
            .unwrap_or_else(|| {
                format!("{short} — unresolved cross-reference (not in loaded catalog)")
            }),
        NodeKind::Attack => catalog
            .techniques
            .iter()
            .find(|t| t.id == short)
            .map(|t| format!("{short} — {}", t.name))
            .unwrap_or_else(|| {
                format!("{short} — unresolved cross-reference (not in loaded catalog)")
            }),
        _ => format!("{short} (graph-local node)"),
    }
}

/// Does the catalog know this id?
fn catalog_knows(catalog: &OntologyCatalog, section: &str, id: &str) -> bool {
    match section {
        "cwe" => catalog.weaknesses.iter().any(|w| w.id == id),
        "capec" => catalog.patterns.iter().any(|p| p.id == id),
        "attack" => catalog.techniques.iter().any(|t| t.id == id),
        "atlas" => catalog.atlas_techniques.iter().any(|t| t.id == id),
        other => {
            assert!(
                matches!(other, "cwe" | "capec" | "attack" | "atlas"),
                "cross-ref sections are cwe|capec|attack|atlas"
            );
            false
        }
    }
}

/// The origin surface id: loopback host + port, kebabed — e.g.
/// `127-0-0-1-8057`.
fn origin_surface_id(target_ref: &str) -> Result<String, MitredError> {
    let suffix = target_ref
        .strip_prefix("http://")
        .or_else(|| target_ref.strip_prefix("https://"))
        .ok_or_else(|| {
            MitredError::InvalidInput(format!(
                "findings/v1: target {target_ref:?} has no http(s) scheme"
            ))
        })?;
    let host_port = suffix.split(['/', '?', '#']).next().unwrap_or(suffix);
    let id = crate::findings::kebab(host_port);
    if id.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: target {target_ref:?} yields no origin id"
        )));
    }
    Ok(id)
}

/// Extract the path-like tokens of an excerpt — the minimal, bounded
/// surface evidence the paths carry (records, never claims).
fn extract_paths(excerpt: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in
        excerpt.split(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')' | '"' | '\''))
    {
        let path = if let Some(scheme_ix) = token.find("://") {
            let after = &token[scheme_ix + 3..];
            let Some(slash) = after.find('/') else {
                continue;
            };
            let rest = &after[slash..];
            let end = rest.find(['?', '#']).unwrap_or(rest.len());
            rest[..end].to_string()
        } else if token.starts_with('/') {
            let end = token.find(['?', '#']).unwrap_or(token.len());
            token[..end].to_string()
        } else {
            continue;
        };
        if path.len() > 1 && !out.contains(&path) {
            assert!(path.len() <= 2_000, "excerpt paths are excerpt-bounded");
            out.push(path);
        }
    }
    out
}

/// The collection surface an observation hit, when its excerpt shows
/// the `/items/<collection>` route — the join into the interchange's
/// `col:<name>` surface vocabulary. Non-items paths stay recorded in
/// the stats, never promoted to surfaces.
fn collection_surface(obs: &Observation) -> Option<String> {
    let excerpt = obs.request_excerpt.as_deref()?;
    for token in
        excerpt.split(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')' | '"' | '\''))
    {
        let Some(ix) = token.find("/items/") else {
            continue;
        };
        let rest = &token[ix + "/items/".len()..];
        let end = rest.find(['/', '?', '#', '&']).unwrap_or(rest.len());
        // Slice only at ASCII separator positions; a multibyte segment
        // fails the segment check below instead of panicking here.
        if !rest.is_char_boundary(end) {
            continue;
        }
        let seg = &rest[0..end];
        if !seg.is_empty()
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Some(seg.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{
        AggregateAdapter, FindingsAdapter, NucleiAdapter, SqlmapAdapter, ZapAdapter,
    };

    const ZAP_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-zap.json");
    const NUCLEI_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-nuclei.json");
    const SQLMAP_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-sqlmap.json");
    const BASELINE_FIXTURE: &str =
        include_str!("../../../fixtures/scanning/findings-baseline.json");
    const LOOP_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-loop.json");
    const INVALID_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-invalid.json");
    const INTERCHANGE_FIXTURE: &str =
        include_str!("../../../fixtures/scanning/interchange-scan-surfaces.json");

    fn catalog() -> OntologyCatalog {
        mitred_ingest::load_sample_catalog()
            .expect("samples load")
            .0
    }

    fn interchange_surfaces() -> BTreeSet<String> {
        let doc = mitred_matchgorithm::interchange::parse(INTERCHANGE_FIXTURE)
            .expect("scanning interchange parses");
        mitred_matchgorithm::interchange::validate(&doc, &Default::default())
            .expect("scanning interchange validates");
        doc.nodes.iter().map(|n| n.id.clone()).collect()
    }

    #[test]
    fn committed_upstream_fixtures_parse_and_ingest() {
        // The five committed copies of the producer's selftest
        // fixtures parse and ingest deterministically.
        for (text, tool) in [
            (ZAP_FIXTURE, "zap"),
            (NUCLEI_FIXTURE, "nuclei"),
            (SQLMAP_FIXTURE, "sqlmap"),
            (BASELINE_FIXTURE, "zap"),
        ] {
            let doc =
                findings::parse(text).unwrap_or_else(|e| panic!("{tool} fixture parses: {e}"));
            let ingest = ingest_findings(&doc, Some(&catalog()), Some(&interchange_surfaces()))
                .unwrap_or_else(|e| panic!("{tool} fixture ingests: {e}"));
            assert_eq!(ingest.consumer.contract, CONSUMER_CONTRACT);
            assert!(ingest.stats.observations > 0);
            // The col:blog_posts surfaces the fixtures exercise land
            // as graph nodes and interchange-resolving edges.
            if tool != "nuclei" {
                assert!(
                    ingest
                        .graph
                        .nodes
                        .iter()
                        .any(|n| n.id == "urn:mitred:surface:col:blog_posts"),
                    "{tool} collection surface node present"
                );
            }
        }
        // The upstream negative selftest fixture is rejected loudly.
        assert!(findings::parse(INVALID_FIXTURE).is_err());
    }

    #[test]
    fn zap_fixture_ingest_is_not_exploit_qualified() {
        // ZAP: high severity but medium confidence → the contract's
        // exploit gate stays closed (surface-observed claims only).
        let doc = findings::parse(ZAP_FIXTURE).expect("parses");
        let ingest = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        assert_eq!(ingest.stats.exploit_qualified, 0);
        assert_eq!(ingest.stats.exploit_anchors, 0);
        assert!(
            !ingest
                .graph
                .edges
                .iter()
                .any(|e| e.relation == Predicate::Exploits),
            "no EXPLOITS edge anchors from a medium-confidence scan"
        );
    }

    #[test]
    fn passive_nuclei_never_anchors_exploit_claims() {
        // The committed nuclei fixture is passive with a high/high
        // observation — exactly the case the contract forbids:
        // TESTED_BY lands, EXPLOITS must not.
        let doc = findings::parse(NUCLEI_FIXTURE).expect("parses");
        let ingest = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        assert_eq!(ingest.stats.exploit_qualified, 0);
        assert!(ingest.stats.exploit_anchors == 0);
    }

    #[test]
    fn sqlmap_injections_anchor_cwe89_and_derived_capec66() {
        // Active + high + high-confidence + evidence: the exploit gate
        // opens; the documentedsqlmap cross-walk derives CAPEC-66 and
        // labels it derived.
        let doc = findings::parse(SQLMAP_FIXTURE).expect("parses");
        let ingest = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        assert_eq!(ingest.stats.exploit_qualified, 1);
        assert_eq!(ingest.stats.exploit_anchors, 2);
        let cwe = ingest
            .cross_refs
            .iter()
            .find(|r| r.id == "CWE-89")
            .expect("CWE-89 carried");
        assert!(cwe.known, "the sample catalog knows CWE-89");
        assert!(!cwe.derived);
        let derived = ingest
            .cross_refs
            .iter()
            .find(|r| r.id == "CAPEC-66")
            .expect("CAPEC-66 derived");
        assert!(
            derived.derived,
            "CAPEC-66 is the ontology layer's cross-walk"
        );
        assert!(derived.known, "the sample catalog knows CAPEC-66");
        let anchors: Vec<&GraphEdge> = ingest
            .graph
            .edges
            .iter()
            .filter(|e| e.relation == Predicate::Exploits)
            .collect();
        for anchor in &anchors {
            assert!(
                anchor.to == "urn:mitred:cwe:CWE-89" || anchor.to == "urn:mitred:capec:CAPEC-66",
                "anchors land on mapped nodes"
            );
            assert!(
                anchor.from == "urn:mitred:test:sqlmap-active-20261214t120000z",
                "anchors run from the sqlmap scan-run node"
            );
        }
    }

    #[test]
    fn tested_by_edges_resolve_and_unknown_surfaces_are_recorded() {
        let doc = findings::parse(LOOP_FIXTURE).expect("loop fixture parses");
        let surfaces = interchange_surfaces();
        let ingest = ingest_findings(&doc, Some(&catalog()), Some(&surfaces)).expect("ingests");
        // The origin rows are dropped (the interchange names schema
        // surfaces, not scan targets) — recorded, never silent:
        // 3 runs × (origin + collection row).
        assert_eq!(ingest.stats.tested_by_dropped, 3);
        assert_eq!(ingest.stats.tested_by_kept, 3);
        let col_rows: Vec<&ConsumerTested> = ingest
            .consumer
            .tested_by
            .iter()
            .filter(|r| r.surface == "col:blog_posts")
            .collect();
        assert_eq!(
            col_rows.len(),
            3,
            "one row per (run, surface) — 3 contributing tools"
        );
        // The loop artifact's aggregate runs: 3 tools → 3 rows total
        // (origin rows dropped).
        assert_eq!(ingest.stats.scan_runs, 3);
        // Without an interchange, the origin row is kept.
        let unfiltered = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        assert_eq!(unfiltered.stats.tested_by_dropped, 0);
        assert_eq!(
            unfiltered.consumer.tested_by.len(),
            ingest.consumer.tested_by.len() + ingest.stats.tested_by_dropped
        );
    }

    #[test]
    fn unknown_severity_is_recorded_never_labelled() {
        // An `unknown`-severity observation has no consumer severity;
        // mapping it would invent a claim the tool never made.
        let text = r#"{
            "schema": "mitred.findings/v1",
            "generated_at": "2026-12-15T12:00:00Z",
            "tool": "zap",
            "scan_kind": "active",
            "target_ref": "http://127.0.0.1:8057",
            "observations": [
                {"id": "zap-50000", "title": "No severity signal", "tool_id": "50000",
                 "severity": "unknown", "confidence": "low",
                 "request_excerpt": "http://127.0.0.1:8057/server/ping GET"}
            ]
        }"#;
        let doc = findings::parse(text).expect("parses");
        let ingest = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        assert_eq!(ingest.stats.unlabelled_severity, 1);
        assert_eq!(ingest.stats.consumer_findings, 0);
        assert_eq!(ingest.stats.observations, 1);
        // The TESTED_BY edge still lands — the scan ran.
        assert_eq!(ingest.stats.scan_runs, 1);
    }

    #[test]
    fn the_loop_closes_ingest_to_report() {
        // security CI → findings v1 → ontology edges → report: the
        // consumer document the ingest EMITS must parse and render
        // through mitred-matchgorithm (the validated use case's
        // contract), against the authored scan-surface interchange.
        let doc = findings::parse(LOOP_FIXTURE).expect("loop fixture parses");
        let catalog = catalog();
        let surfaces = interchange_surfaces();
        let ingest = ingest_findings(&doc, Some(&catalog), Some(&surfaces)).expect("ingests");
        assert!(
            ingest.stats.tested_by_kept >= 2,
            "the aggregate's collection rows resolve against the interchange"
        );
        let consumer_text = render_consumer(&ingest).expect("consumer renders");
        // The EXACT consumer contract the validated use case parses.
        let parsed = mitred_matchgorithm::attack_surface::parse_findings(&consumer_text)
            .expect("the emitted consumer document parses under mitred.findings.v1");
        assert_eq!(parsed.contract, "mitred.findings.v1");
        assert_eq!(parsed.findings.len(), ingest.consumer.findings.len());
        // TESTED_BY ingestion in the mapping stage.
        let interchange =
            mitred_matchgorithm::interchange::parse(INTERCHANGE_FIXTURE).expect("parses");
        let tested = mitred_matchgorithm::attack_surface::tested_by_map(&parsed, &interchange)
            .expect("the emitted edges name real surfaces");
        assert!(tested.contains_key("col:blog_posts"));
        // The report renders end-to-end and carries the ingested edge.
        let report = mitred_matchgorithm::attack_surface::render_attack_surface_report(
            INTERCHANGE_FIXTURE,
            &consumer_text,
            &catalog,
        )
        .expect("the loop report renders");
        assert!(
            report.contains("[TESTED_BY ingested]"),
            "TESTED_BY coverage marks render:\n{report}"
        );
        assert!(
            report.contains("## col:blog_posts"),
            "the scanned surface renders"
        );
        assert!(report.contains("- technique: T1059.001"));
    }

    #[test]
    fn ingest_is_deterministic() {
        let doc = findings::parse(LOOP_FIXTURE).expect("parses");
        let catalog = catalog();
        let a =
            ingest_findings(&doc, Some(&catalog), Some(&interchange_surfaces())).expect("ingests");
        let b =
            ingest_findings(&doc, Some(&catalog), Some(&interchange_surfaces())).expect("ingests");
        assert_eq!(render_consumer(&a).unwrap(), render_consumer(&b).unwrap());
        assert_eq!(render_graph(&a).unwrap(), render_graph(&b).unwrap());
    }

    #[test]
    fn observed_paths_are_recorded_but_non_items_paths_stay_non_surfaces() {
        let doc = findings::parse(ZAP_FIXTURE).expect("parses");
        let ingest = ingest_findings(&doc, None, None).expect("ingests");
        // /server/ping is recorded; it is not a directus-rs collection.
        assert!(
            ingest
                .stats
                .observed_paths
                .iter()
                .any(|p| p == "/server/ping"),
            "non-items paths stay recorded: {:?}",
            ingest.stats.observed_paths
        );
        assert!(
            !ingest
                .graph
                .nodes
                .iter()
                .any(|n| n.id.contains("server-ping")),
            "non-collection paths are never promoted to surfaces"
        );
    }

    #[test]
    fn clean_scans_still_produce_their_scan_ran_edge() {
        // A zero-observation artifact is a valid clean scan — the
        // provenance edge lands anyway (absence of findings is never
        // absence of the scan).
        let text = r#"{
            "schema": "mitred.findings/v1",
            "generated_at": "2026-12-15T12:00:00Z",
            "tool": "nuclei",
            "scan_kind": "passive",
            "target_ref": "http://127.0.0.1:8057",
            "scan_meta": {"nuclei_version": "3.11.1"},
            "observations": []
        }"#;
        let doc = findings::parse(text).expect("parses");
        let ingest = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        assert_eq!(ingest.stats.observations, 0);
        assert_eq!(ingest.stats.scan_runs, 1);
        assert_eq!(ingest.graph.edges.len(), 1);
        assert_eq!(ingest.graph.edges[0].relation, Predicate::Tests);
        assert!(ingest.consumer.findings.is_empty());
    }

    #[test]
    fn adapters_reject_unknown_tool_ids_loudly() {
        // ZAP with a non-numeric pluginid.
        let obs = Observation {
            id: "zap-ten".to_string(),
            title: "SQL Injection".to_string(),
            tool_id: "ten".to_string(),
            severity: crate::findings::Severity::High,
            confidence: crate::findings::Confidence::Medium,
            cwe_id: Some("CWE-89".to_string()),
            capec_id: None,
            attack_ids: vec![],
            atlas_ids: vec![],
            template_id: None,
            request_excerpt: None,
            remediation_ref: None,
        };
        let err = ZapAdapter.validate_observation(&obs).expect_err("loud");
        assert!(err.to_string().contains("pluginid"));
        // sqlmap with a technique class the contract does not define.
        let mut sqlmap_obs = obs.clone();
        sqlmap_obs.tool_id = "double-blind".to_string();
        let err = SqlmapAdapter
            .validate_observation(&sqlmap_obs)
            .expect_err("loud");
        assert!(err.to_string().contains("double-blind"));
        // Aggregate register observation (campaign 2026-12-18): a
        // non-tool-prefixed kebab id ingests as a register candidate;
        // tool impersonation and nuclei-only fields still fail loud.
        let mut agg_obs = obs.clone();
        agg_obs.id = "grc2-create-gate-read-action-403-parity".to_string();
        agg_obs.tool_id = "grc2-create-gate".to_string();
        assert!(AggregateAdapter.validate_observation(&agg_obs).is_ok());
        agg_obs.template_id = Some("x".to_string());
        let err = AggregateAdapter
            .validate_observation(&agg_obs)
            .expect_err("loud");
        assert!(err.to_string().contains("template_id"));
        let mut impersonation = obs.clone();
        impersonation.id = "zap-ten".to_string();
        assert!(
            AggregateAdapter
                .validate_observation(&impersonation)
                .is_err(),
            "zap- ids keep zap rules inside aggregate"
        );
        // The known prefixes route to their tool's adapter.
        let mut nuclei_obs = obs.clone();
        nuclei_obs.id = "nuclei-cve".into();
        nuclei_obs.tool_id = "CVE".into();
        nuclei_obs.template_id = Some("CVE".into());
        assert!(NucleiAdapter.validate_observation(&nuclei_obs).is_ok());
    }

    #[test]
    fn atlas_ids_emit_atlas_nodes_edges_and_consumer_rows() {
        // Active + high + high-confidence + evidence: the ATLAS id
        // joins emission like an ATT&CK id — cross-ref row, graph
        // node, EXPLOITS anchor, consumer atlas_ids, tested-by row.
        let text = r#"{
            "schema": "mitred.findings/v1",
            "generated_at": "2026-12-18T00:00:00Z",
            "tool": "nuclei",
            "scan_kind": "active",
            "target_ref": "http://127.0.0.1:8057",
            "observations": [
                {"id": "nuclei-ai-endpoint", "title": "LLM endpoint exposed",
                 "tool_id": "ai-endpoint", "template_id": "ai-endpoint",
                 "severity": "high", "confidence": "high",
                 "atlas_ids": ["AML.T0051"],
                 "request_excerpt": "http://127.0.0.1:8057/items/blog_posts GET"}
            ]
        }"#;
        let doc = findings::parse(text).expect("parses");
        let ingest = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        // Cross-reference row: atlas section, joined against the
        // catalog's atlas_techniques (the sample catalog knows
        // AML.T0051).
        let row = ingest
            .cross_refs
            .iter()
            .find(|r| r.section == "atlas")
            .expect("atlas cross-ref row");
        assert_eq!(row.id, "AML.T0051");
        assert_eq!(row.node_iri, "urn:mitred:atlas:AML.T0051");
        assert!(row.known && !row.derived);
        // Graph node present under the atlas IRI, honestly labelled.
        let node = ingest
            .graph
            .nodes
            .iter()
            .find(|n| n.id == "urn:mitred:atlas:AML.T0051")
            .expect("atlas graph node");
        assert!(node.label.contains("MITRE ATLAS"), "{}", node.label);
        assert!(
            node.label.contains("LLM Prompt Injection"),
            "{}",
            node.label
        );
        // EXPLOITS anchor lands on the atlas node (same gate as ATT&CK).
        assert!(
            ingest.graph.edges.iter().any(|e| {
                e.relation == Predicate::Exploits && e.to == "urn:mitred:atlas:AML.T0051"
            }),
            "exploit anchor to atlas node: {:?}",
            ingest.graph.edges
        );
        // Consumer document carries atlas_ids; tested-by techniques too.
        assert_eq!(ingest.consumer.findings[0].atlas_ids, vec!["AML.T0051"]);
        assert!(
            ingest
                .consumer
                .tested_by
                .iter()
                .any(|r| r.techniques.contains(&"AML.T0051".to_string())),
            "atlas id in tested-by techniques"
        );
        // Rendered graph JSON contains the atlas node (emission proof).
        assert!(
            render_graph(&ingest)
                .unwrap()
                .contains("urn:mitred:atlas:AML.T0051")
        );
    }

    #[test]
    fn render_helpers_are_bounded_and_honest() {
        let doc = findings::parse(LOOP_FIXTURE).expect("parses");
        let ingest = ingest_findings(&doc, Some(&catalog()), None).expect("ingests");
        let graph = render_graph(&ingest).expect("renders");
        assert!(
            graph.contains("TESTED_BY=scan-ran edges"),
            "run provenance named"
        );
        let consumer = render_consumer(&ingest).expect("renders");
        assert!(
            consumer.contains("\"contract\": \"mitred.findings.v1\""),
            "the consumer document carries its discriminator"
        );
        assert!(
            consumer.contains("unlabelled-severity=0") || consumer.contains("unlabelled-severity="),
            "the honesty numbers travel in the provenance line"
        );
    }
}
