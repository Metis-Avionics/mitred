//! Graph/code complexity features from a snapshot: N-Quads text (the live
//! knowledge graph's own format) or a plain edge list.
//!
//! Features: fan-in/fan-out per node, total-degree distribution, weakly
//! connected components and cluster sizes, edge/node ratio and a
//! cyclomatic-style number, and complexity banding by documented
//! thresholds.
//!
//! **The FN-risk hypothesis, stated plainly:** code/graph complexity
//! predicts where false negatives hide — candidates in high-complexity
//! neighbourhoods are more likely to be wrongly refuted (or never
//! proposed) than candidates in low-complexity ones. This is **unproven**.
//! The band thresholds and prior adjustments below are UNCALIBRATED
//! constants, and the calibration module's slice comparison exists so the
//! engine can *refute* the hypothesis with its own settled-candidate data
//! (high-band FNR interval entirely below low-band ⇒ refuted), not just
//! nod along with it.
//!
//! Parsing is fail-closed: a malformed line is a typed error naming the
//! line, and no partial graph is returned. Determinism: nodes and edges
//! live in `BTreeSet`/`BTreeMap`; duplicate edges collapse (counted as
//! `duplicate_edges`), self-loops are counted separately and excluded
//! from fan-in/fan-out and component structure (the node still exists).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{ComplexityError, Metric, MetricError};
use crate::types::ComplexityBand;

/// One directed edge, plain data. Node ids are opaque non-empty strings
/// without whitespace (IRIs, file paths, symbol names — caller's choice).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
}

impl Edge {
    pub fn new(from: impl Into<String>, to: impl Into<String>) -> Result<Self, ComplexityError> {
        let edge = Edge {
            from: from.into(),
            to: to.into(),
        };
        validate_node_id(&edge.from)?;
        validate_node_id(&edge.to)?;
        Ok(edge)
    }
}

fn validate_node_id(id: &str) -> Result<(), ComplexityError> {
    if id.is_empty() || id.chars().any(char::is_whitespace) {
        return Err(ComplexityError::InvalidGraphInput {
            reason: format!("node id {id:?} must be non-empty and whitespace-free"),
        });
    }
    Ok(())
}

/// A parsed snapshot: node set + unique directed edges, plus bookkeeping
/// for what the input contained beyond that.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphSnapshot {
    pub nodes: BTreeSet<String>,
    /// Unique directed edges, self-loops included (features separate them).
    pub edges: BTreeSet<Edge>,
    /// Edge lines that duplicated an already-seen edge.
    pub duplicate_edges: u64,
    /// N-Quads lines whose object was a literal: the subject node is
    /// recorded, the literal is not a node and forms no edge.
    pub literal_object_lines: u64,
}

impl GraphSnapshot {
    /// Build from plain edge data plus any isolated nodes.
    pub fn from_edges(
        edges: impl IntoIterator<Item = Edge>,
        isolated_nodes: impl IntoIterator<Item = String>,
    ) -> Result<Self, ComplexityError> {
        let mut snapshot = GraphSnapshot::default();
        for node in isolated_nodes {
            validate_node_id(&node)?;
            snapshot.nodes.insert(node);
        }
        for edge in edges {
            validate_node_id(&edge.from)?;
            validate_node_id(&edge.to)?;
            snapshot.nodes.insert(edge.from.clone());
            snapshot.nodes.insert(edge.to.clone());
            if !snapshot.edges.insert(edge) {
                snapshot.duplicate_edges += 1;
            }
        }
        Ok(snapshot)
    }

    /// Parse a plain edge list: one edge per line, `from to`,
    /// `from -> to`, or `from,to`. Blank lines and `#` comments are
    /// skipped; anything else malformed is a typed error with its line.
    pub fn from_edge_list(text: &str) -> Result<Self, ComplexityError> {
        let mut edges = Vec::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = if let Some((a, b)) = line.split_once("->") {
                vec![a.trim(), b.trim()]
            } else if line.contains(',') {
                line.split(',').map(str::trim).collect()
            } else {
                line.split_whitespace().collect()
            };
            if parts.len() != 2 {
                return Err(ComplexityError::Parse {
                    line: idx + 1,
                    reason: format!("expected exactly two node ids, got {line:?}"),
                });
            }
            let edge = Edge::new(parts[0], parts[1]).map_err(|e| ComplexityError::Parse {
                line: idx + 1,
                reason: e.to_string(),
            })?;
            edges.push(edge);
        }
        Self::from_edges(edges, [])
    }

    /// Parse an N-Quads snapshot. Each non-comment line must be
    /// `<s> <p> <o> <g> .` or `<s> <p> <o> .` (N-Triples lines accepted);
    /// blank-node labels (`_:x`) are valid subjects/objects. An IRI or
    /// blank-node object forms an edge subject→object; a literal object
    /// records the subject node only (counted in `literal_object_lines`).
    /// The predicate and graph terms are validated for shape, not used:
    /// complexity is about connectivity, not vocabulary. Malformed lines
    /// refuse the whole snapshot — a half-parsed graph would understate
    /// complexity exactly where it matters.
    pub fn from_n_quads(text: &str) -> Result<Self, ComplexityError> {
        let mut snapshot = GraphSnapshot::default();
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let terms = split_nquads_line(line).ok_or_else(|| ComplexityError::Parse {
                line: line_no,
                reason: format!("malformed N-Quads line: {line:?}"),
            })?;
            // terms: subject, predicate, object, [graph], "."
            if !(terms.len() == 4 || terms.len() == 5) || terms[terms.len() - 1] != "." {
                return Err(ComplexityError::Parse {
                    line: line_no,
                    reason: format!("expected 3-4 terms terminated by '.', got {line:?}"),
                });
            }
            let subject = node_term(&terms[0]).ok_or_else(|| ComplexityError::Parse {
                line: line_no,
                reason: format!("subject is not an IRI or blank node: {:?}", terms[0]),
            })?;
            if !terms[1].starts_with('<') || !terms[1].ends_with('>') {
                return Err(ComplexityError::Parse {
                    line: line_no,
                    reason: format!("predicate is not an IRI: {:?}", terms[1]),
                });
            }
            if terms.len() == 5 && node_term(&terms[3]).is_none() {
                return Err(ComplexityError::Parse {
                    line: line_no,
                    reason: format!("graph term is not an IRI or blank node: {:?}", terms[3]),
                });
            }
            snapshot.nodes.insert(subject.clone());
            match node_term(&terms[2]) {
                Some(object) => {
                    snapshot.nodes.insert(object.clone());
                    let edge = Edge {
                        from: subject,
                        to: object,
                    };
                    if !snapshot.edges.insert(edge) {
                        snapshot.duplicate_edges += 1;
                    }
                }
                None if terms[2].starts_with('"') => {
                    snapshot.literal_object_lines += 1;
                }
                None => {
                    return Err(ComplexityError::Parse {
                        line: line_no,
                        reason: format!(
                            "object is not an IRI, blank node, or literal: {:?}",
                            terms[2]
                        ),
                    });
                }
            }
        }
        Ok(snapshot)
    }

    /// Compute complexity features. Refuses an empty graph (typed).
    pub fn features(&self) -> Result<GraphFeatures, ComplexityError> {
        if self.nodes.is_empty() {
            return Err(ComplexityError::EmptyGraph);
        }
        let mut fan_in: BTreeMap<String, u64> = self.nodes.iter().map(|n| (n.clone(), 0)).collect();
        let mut fan_out: BTreeMap<String, u64> =
            self.nodes.iter().map(|n| (n.clone(), 0)).collect();
        // Weak connectivity adjacency (undirected), self-loops excluded.
        let mut adjacency: BTreeMap<String, BTreeSet<String>> = self
            .nodes
            .iter()
            .map(|n| (n.clone(), BTreeSet::new()))
            .collect();
        let mut self_loops = 0u64;
        let mut structural_edges = 0u64;
        for edge in &self.edges {
            if edge.from == edge.to {
                self_loops += 1;
                continue;
            }
            structural_edges += 1;
            *fan_out
                .get_mut(&edge.from)
                .expect("edge endpoint in node set") += 1;
            *fan_in.get_mut(&edge.to).expect("edge endpoint in node set") += 1;
            adjacency
                .get_mut(&edge.from)
                .expect("edge endpoint in node set")
                .insert(edge.to.clone());
            adjacency
                .get_mut(&edge.to)
                .expect("edge endpoint in node set")
                .insert(edge.from.clone());
        }
        let total_degree: BTreeMap<String, u64> = self
            .nodes
            .iter()
            .map(|n| (n.clone(), fan_in[n] + fan_out[n]))
            .collect();
        let mut degree_distribution: BTreeMap<u64, u64> = BTreeMap::new();
        for degree in total_degree.values() {
            *degree_distribution.entry(*degree).or_default() += 1;
        }
        // Weakly connected components via iterative DFS in sorted order.
        let mut unvisited: BTreeSet<String> = self.nodes.clone();
        let mut component_sizes: Vec<u64> = Vec::new();
        while let Some(start) = unvisited.iter().next().cloned() {
            let mut stack = vec![start];
            let mut size = 0u64;
            while let Some(node) = stack.pop() {
                if unvisited.remove(&node) {
                    size += 1;
                    for neighbour in &adjacency[&node] {
                        if unvisited.contains(neighbour) {
                            stack.push(neighbour.clone());
                        }
                    }
                }
            }
            component_sizes.push(size);
        }
        component_sizes.sort_unstable_by(|a, b| b.cmp(a));
        let node_count = self.nodes.len() as u64;
        let component_count = component_sizes.len() as u64;
        Ok(GraphFeatures {
            node_count,
            edge_count: structural_edges,
            self_loops,
            duplicate_edges: self.duplicate_edges,
            literal_object_lines: self.literal_object_lines,
            fan_in,
            fan_out,
            max_total_degree: total_degree.values().copied().max().unwrap_or(0),
            total_degree,
            degree_distribution,
            component_count,
            largest_component_size: component_sizes.first().copied().unwrap_or(0),
            component_sizes,
            edge_node_ratio: structural_edges as f64 / node_count as f64,
            // McCabe-style: M = E − N + 2P over structural edges.
            cyclomatic_number: structural_edges as i64 - node_count as i64
                + 2 * component_count as i64,
        })
    }
}

/// Split an N-Quads line into terms, respecting `<…>` IRIs and `"…"`
/// literals (with `\"` escapes and optional `@lang` / `^^<datatype>`
/// suffixes kept attached to the literal term).
fn split_nquads_line(line: &str) -> Option<Vec<String>> {
    let bytes = line.as_bytes();
    let mut terms = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' => i += 1,
            b'<' => {
                let end = line[i..].find('>')? + i;
                terms.push(line[i..=end].to_owned());
                i = end + 1;
            }
            b'"' => {
                let mut j = i + 1;
                loop {
                    if j >= bytes.len() {
                        return None;
                    }
                    match bytes[j] {
                        b'\\' => j += 2,
                        b'"' => break,
                        _ => j += 1,
                    }
                }
                // Optional @lang or ^^<datatype> suffix.
                let mut end = j + 1;
                if end < bytes.len() && bytes[end] == b'@' {
                    while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
                        end += 1;
                    }
                } else if line[end..].starts_with("^^") {
                    let gt = line[end..].find('>')? + end;
                    end = gt + 1;
                }
                terms.push(line[i..end].to_owned());
                i = end;
            }
            b'.' if i + 1 == bytes.len() => {
                terms.push(".".to_owned());
                i += 1;
            }
            _ => {
                // Bare token: blank node label or the terminating dot.
                let start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                terms.push(line[start..i].to_owned());
            }
        }
    }
    Some(terms)
}

/// Node id for an IRI (`<iri>` → `iri`) or blank node (`_:x` → `_:x`)
/// term; `None` for anything else (literals included).
fn node_term(term: &str) -> Option<String> {
    if term.len() > 2 && term.starts_with('<') && term.ends_with('>') {
        let inner = &term[1..term.len() - 1];
        if inner.chars().any(char::is_whitespace) {
            None
        } else {
            Some(inner.to_owned())
        }
    } else if term.len() > 2 && term.starts_with("_:") {
        Some(term.to_owned())
    } else {
        None
    }
}

/// Complexity features of one snapshot. Plain data, serializable,
/// deterministic (all maps sorted).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphFeatures {
    pub node_count: u64,
    /// Unique structural edges (self-loops excluded, counted separately).
    pub edge_count: u64,
    pub self_loops: u64,
    pub duplicate_edges: u64,
    pub literal_object_lines: u64,
    pub fan_in: BTreeMap<String, u64>,
    pub fan_out: BTreeMap<String, u64>,
    pub total_degree: BTreeMap<String, u64>,
    pub max_total_degree: u64,
    /// Total degree → number of nodes with that degree.
    pub degree_distribution: BTreeMap<u64, u64>,
    /// Weakly connected components.
    pub component_count: u64,
    /// Component (cluster) sizes, descending.
    pub component_sizes: Vec<u64>,
    pub largest_component_size: u64,
    /// Structural edges / nodes.
    pub edge_node_ratio: f64,
    /// McCabe-style cyclomatic number M = E − N + 2P (P = components).
    pub cyclomatic_number: i64,
}

impl GraphFeatures {
    /// Directed density E / (N·(N−1)). Refuses for N < 2 (typed, no fake 0).
    pub fn density(&self) -> Result<f64, MetricError> {
        if self.node_count < 2 {
            Err(MetricError::ZeroDenominator {
                metric: Metric::Density,
            })
        } else {
            let n = self.node_count as f64;
            Ok(self.edge_count as f64 / (n * (n - 1.0)))
        }
    }

    /// Mean total degree = 2E/N. Refuses only on an (unconstructable via
    /// `features()`) zero-node struct.
    pub fn mean_total_degree(&self) -> Result<f64, MetricError> {
        if self.node_count == 0 {
            Err(MetricError::ZeroDenominator {
                metric: Metric::MeanDegree,
            })
        } else {
            Ok(2.0 * self.edge_count as f64 / self.node_count as f64)
        }
    }

    /// Largest component as a fraction of all nodes.
    pub fn largest_component_fraction(&self) -> Result<f64, MetricError> {
        if self.node_count == 0 {
            Err(MetricError::ZeroDenominator {
                metric: Metric::MeanDegree,
            })
        } else {
            Ok(self.largest_component_size as f64 / self.node_count as f64)
        }
    }

    /// Whole-graph band under the given thresholds.
    pub fn band(&self, thresholds: &BandThresholds) -> ComplexityBand {
        thresholds.graph_band(self.edge_node_ratio, self.max_total_degree)
    }

    /// Per-node bands under the given thresholds (candidate banding:
    /// the band of the node a candidate attaches to).
    pub fn node_bands(&self, thresholds: &BandThresholds) -> BTreeMap<String, ComplexityBand> {
        self.total_degree
            .iter()
            .map(|(node, degree)| (node.clone(), thresholds.node_band(*degree)))
            .collect()
    }
}

/// Banding thresholds. **UNCALIBRATED constants**: chosen as documented
/// starting points, not fitted to any settled-candidate data. They earn
/// calibration only when band slices (see calibration module) show the
/// FN-risk hypothesis surviving contact with outcomes — or get revised
/// when it doesn't.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BandThresholds {
    /// Node total degree at/above which a node is Medium. Default 4.
    pub node_medium_degree: u64,
    /// Node total degree at/above which a node is High. Default 10.
    pub node_high_degree: u64,
    /// Graph edge/node ratio at/above which a graph is Medium. Default 1.0
    /// (at least as many edges as nodes: no longer a forest of chains).
    pub graph_medium_ratio: f64,
    /// Graph edge/node ratio at/above which a graph is High. Default 2.0.
    pub graph_high_ratio: f64,
    /// Graph max degree at/above which a graph is Medium. Default 8.
    pub graph_medium_max_degree: u64,
    /// Graph max degree at/above which a graph is High. Default 20
    /// (a hub node everything routes through).
    pub graph_high_max_degree: u64,
}

impl Default for BandThresholds {
    fn default() -> Self {
        BandThresholds {
            node_medium_degree: 4,
            node_high_degree: 10,
            graph_medium_ratio: 1.0,
            graph_high_ratio: 2.0,
            graph_medium_max_degree: 8,
            graph_high_max_degree: 20,
        }
    }
}

impl BandThresholds {
    pub fn validate(&self) -> Result<(), ComplexityError> {
        let bad = |field: &'static str, reason: &str| ComplexityError::InvalidConfig {
            field,
            reason: reason.to_owned(),
        };
        if self.node_medium_degree == 0 || self.node_medium_degree >= self.node_high_degree {
            return Err(bad("node_medium_degree", "need 0 < medium < high degree"));
        }
        if !self.graph_medium_ratio.is_finite()
            || !self.graph_high_ratio.is_finite()
            || self.graph_medium_ratio <= 0.0
            || self.graph_medium_ratio >= self.graph_high_ratio
        {
            return Err(bad(
                "graph_medium_ratio",
                "need finite 0 < medium < high ratio",
            ));
        }
        if self.graph_medium_max_degree == 0
            || self.graph_medium_max_degree >= self.graph_high_max_degree
        {
            return Err(bad(
                "graph_medium_max_degree",
                "need 0 < medium < high max degree",
            ));
        }
        Ok(())
    }

    /// Node band by total degree: Low < medium ≤ Medium < high ≤ High.
    pub fn node_band(&self, total_degree: u64) -> ComplexityBand {
        if total_degree >= self.node_high_degree {
            ComplexityBand::High
        } else if total_degree >= self.node_medium_degree {
            ComplexityBand::Medium
        } else {
            ComplexityBand::Low
        }
    }

    /// Graph band: High if ratio or hub degree crosses the high line,
    /// else Medium if either crosses the medium line, else Low.
    pub fn graph_band(&self, edge_node_ratio: f64, max_total_degree: u64) -> ComplexityBand {
        if edge_node_ratio >= self.graph_high_ratio
            || max_total_degree >= self.graph_high_max_degree
        {
            ComplexityBand::High
        } else if edge_node_ratio >= self.graph_medium_ratio
            || max_total_degree >= self.graph_medium_max_degree
        {
            ComplexityBand::Medium
        } else {
            ComplexityBand::Low
        }
    }
}

/// UNCALIBRATED FN-risk prior adjustments by band, in log-odds added to a
/// candidate's prior before evidence: complexity is hypothesised to hide
/// false negatives, so a candidate in a complex neighbourhood starts
/// slightly less dismissible. Low +0.0, Medium +0.25, High +0.5 — small,
/// bounded, and labelled unproven until band-slice FNR intervals support
/// (or refute) the hypothesis. See `calibration::assess_fn_risk`.
pub const FN_RISK_PRIOR_ADJUSTMENT_LOW: f64 = 0.0;
pub const FN_RISK_PRIOR_ADJUSTMENT_MEDIUM: f64 = 0.25;
pub const FN_RISK_PRIOR_ADJUSTMENT_HIGH: f64 = 0.5;

/// The FN-risk hypothesis, as a string that travels with every suggestion
/// so no consumer can mistake the constant for a measured effect.
pub const FN_RISK_HYPOTHESIS: &str = "UNCALIBRATED hypothesis: graph/code complexity predicts \
    where false negatives hide — settled candidates in high-complexity bands will show a higher \
    false-negative rate than low-complexity bands. Unproven until band-slice FNR Wilson \
    intervals separate in that direction; the engine reports Refuted if they separate the \
    other way.";

/// A prior-adjustment suggestion for one band: plain data with rationale.
/// The eval loop decides whether to apply it; this crate never applies
/// anything itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FnRiskPriorAdjustment {
    pub band: ComplexityBand,
    /// Log-odds to add to the candidate prior.
    pub delta_log_odds: f64,
    /// Always `UNCALIBRATED` for these constants.
    pub calibration_label: String,
    pub hypothesis: String,
    pub rationale: String,
}

pub fn fn_risk_prior_adjustment(band: ComplexityBand) -> FnRiskPriorAdjustment {
    let delta = match band {
        ComplexityBand::Low => FN_RISK_PRIOR_ADJUSTMENT_LOW,
        ComplexityBand::Medium => FN_RISK_PRIOR_ADJUSTMENT_MEDIUM,
        ComplexityBand::High => FN_RISK_PRIOR_ADJUSTMENT_HIGH,
    };
    FnRiskPriorAdjustment {
        band,
        delta_log_odds: delta,
        calibration_label: "UNCALIBRATED".to_owned(),
        hypothesis: FN_RISK_HYPOTHESIS.to_owned(),
        rationale: format!(
            "{} complexity band: {:+.2} log-odds prior adjustment (UNCALIBRATED constant). \
             Rationale: if complexity hides false negatives, candidates here deserve a \
             less dismissive prior; if band-slice FNR intervals refute that, this \
             adjustment must be withdrawn, not defended.",
            band.as_str(),
            delta
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-computed fixture: a→b, a→c, b→c, c→a, d→e.
    /// fan-out a2 b1 c1 d1 e0; fan-in a1 b1 c2 d0 e1;
    /// total degree a3 b2 c3 d1 e1; distribution {1:2, 2:1, 3:2};
    /// components {a,b,c} and {d,e} → sizes [3,2];
    /// E=5, N=5, ratio 1.0, cyclomatic 5−5+2·2=4, density 5/20=0.25.
    fn fixture() -> GraphFeatures {
        GraphSnapshot::from_edge_list("a -> b\na -> c\nb -> c\nc -> a\nd -> e\n")
            .unwrap()
            .features()
            .unwrap()
    }

    #[test]
    fn complexity_features_on_fixture_graph_hand_computed() {
        let f = fixture();
        assert_eq!(f.node_count, 5);
        assert_eq!(f.edge_count, 5);
        assert_eq!(f.fan_out["a"], 2);
        assert_eq!(f.fan_out["e"], 0);
        assert_eq!(f.fan_in["c"], 2);
        assert_eq!(f.fan_in["d"], 0);
        assert_eq!(f.total_degree["a"], 3);
        assert_eq!(f.total_degree["b"], 2);
        assert_eq!(f.max_total_degree, 3);
        assert_eq!(f.degree_distribution[&1], 2);
        assert_eq!(f.degree_distribution[&2], 1);
        assert_eq!(f.degree_distribution[&3], 2);
        assert_eq!(f.component_count, 2);
        assert_eq!(f.component_sizes, vec![3, 2]);
        assert_eq!(f.largest_component_size, 3);
        assert!((f.largest_component_fraction().unwrap() - 0.6).abs() < 1e-12);
        assert!((f.edge_node_ratio - 1.0).abs() < 1e-12);
        assert_eq!(f.cyclomatic_number, 4);
        assert!((f.density().unwrap() - 0.25).abs() < 1e-12);
        assert!((f.mean_total_degree().unwrap() - 2.0).abs() < 1e-12);
        // Ratio 1.0 crosses the medium line; max degree 3 does not.
        assert_eq!(f.band(&BandThresholds::default()), ComplexityBand::Medium);
        // Every node degree ≤ 3 → all Low node bands.
        assert!(
            f.node_bands(&BandThresholds::default())
                .values()
                .all(|b| *b == ComplexityBand::Low)
        );
    }

    #[test]
    fn n_quads_snapshot_parsing_literals_duplicates_self_loops() {
        let text = "\
# snapshot comment
<urn:mitred:code:a> <urn:mitred:code:calls> <urn:mitred:code:b> <urn:mitred:graph:code> .
<urn:mitred:code:a> <urn:mitred:code:calls> <urn:mitred:code:b> <urn:mitred:graph:code> .
<urn:mitred:code:b> <urn:mitred:code:name> \"bee \\\"the\\\" hub\" <urn:mitred:graph:code> .
<urn:mitred:code:b> <urn:mitred:code:calls> <urn:mitred:code:b> <urn:mitred:graph:code> .
_:blank1 <urn:mitred:code:calls> <urn:mitred:code:a> .
";
        let snapshot = GraphSnapshot::from_n_quads(text).unwrap();
        assert_eq!(snapshot.duplicate_edges, 1);
        assert_eq!(snapshot.literal_object_lines, 1);
        let f = snapshot.features().unwrap();
        // Nodes: a, b, _:blank1. Structural edges: a→b, _:blank1→a.
        assert_eq!(f.node_count, 3);
        assert_eq!(f.edge_count, 2);
        assert_eq!(f.self_loops, 1); // b→b counted, excluded from degrees
        assert_eq!(f.fan_in["urn:mitred:code:b"], 1);
        assert_eq!(f.fan_out["urn:mitred:code:b"], 0);
        assert_eq!(f.component_sizes, vec![3]);
        assert_eq!(f.cyclomatic_number, 2 - 3 + 2);
    }

    #[test]
    fn malformed_inputs_refuse_whole_snapshot_with_line_numbers() {
        assert_eq!(
            GraphSnapshot::from_edge_list("a b\nonly-one\n"),
            Err(ComplexityError::Parse {
                line: 2,
                reason: "expected exactly two node ids, got \"only-one\"".to_owned(),
            })
        );
        assert!(matches!(
            GraphSnapshot::from_n_quads("<a> <p> <b> <g> .\nnot a quad\n"),
            Err(ComplexityError::Parse { line: 2, .. })
        ));
        assert!(matches!(
            GraphSnapshot::from_n_quads("\"literal\" <p> <b> <g> .\n"),
            Err(ComplexityError::Parse { line: 1, .. })
        ));
        // Empty graph refuses features; single node refuses density only.
        assert_eq!(
            GraphSnapshot::default().features(),
            Err(ComplexityError::EmptyGraph)
        );
        let single = GraphSnapshot::from_edges([], ["solo".to_owned()])
            .unwrap()
            .features()
            .unwrap();
        assert_eq!(single.node_count, 1);
        assert!(single.density().is_err());
        assert_eq!(single.edge_node_ratio, 0.0);
        assert_eq!(single.cyclomatic_number, 1); // 0 − 1 + 2·1
    }

    #[test]
    fn band_thresholds_and_fn_risk_constants_are_labelled_uncalibrated() {
        let t = BandThresholds::default();
        t.validate().unwrap();
        assert_eq!(t.node_band(3), ComplexityBand::Low);
        assert_eq!(t.node_band(4), ComplexityBand::Medium);
        assert_eq!(t.node_band(9), ComplexityBand::Medium);
        assert_eq!(t.node_band(10), ComplexityBand::High);
        assert_eq!(t.graph_band(0.5, 3), ComplexityBand::Low);
        assert_eq!(t.graph_band(0.5, 8), ComplexityBand::Medium); // hub degree
        assert_eq!(t.graph_band(2.0, 3), ComplexityBand::High); // ratio
        assert_eq!(t.graph_band(0.5, 20), ComplexityBand::High); // hub
        let mut bad = t;
        bad.node_medium_degree = 10;
        assert!(bad.validate().is_err());

        let high = fn_risk_prior_adjustment(ComplexityBand::High);
        assert_eq!(high.delta_log_odds, 0.5);
        assert_eq!(high.calibration_label, "UNCALIBRATED");
        assert!(high.hypothesis.contains("Unproven"));
        assert_eq!(
            fn_risk_prior_adjustment(ComplexityBand::Low).delta_log_odds,
            0.0
        );
        assert_eq!(
            fn_risk_prior_adjustment(ComplexityBand::Medium).delta_log_odds,
            0.25
        );
    }
}
