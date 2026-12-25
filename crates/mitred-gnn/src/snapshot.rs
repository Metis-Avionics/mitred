//! Frozen codegraph snapshot input: N-Quads text (a frozen export of the
//! live quad graph; named graphs are provenance) parsed into typed
//! nodes/edges with deterministic ordering, a recorded snapshot hash,
//! typed rejection of malformed lines, and fail-closed memory caps.
//!
//! Literal object text is never retained: a literal node is identified
//! by the SHA-256 of its lexical form, so features and artifacts cannot
//! carry source text or secrets.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::GnnError;

/// Fail-closed caps. Exceeding any cap is a typed refusal, never a
/// silent truncation of the snapshot itself.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SnapshotCaps {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_line_bytes: usize,
}

impl Default for SnapshotCaps {
    fn default() -> Self {
        Self {
            max_nodes: 200_000,
            max_edges: 1_000_000,
            max_line_bytes: 65_536,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Iri,
    Blank,
    /// Literal identified only by hash of its lexical form.
    LiteralHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    /// IRI / blank label / `literal:sha256:<hex>`. Sorted order is the
    /// node's index; ordering is deterministic across runs and input
    /// line order.
    pub id: String,
    pub kind: NodeKind,
    /// Declared type from an rdf:type quad, if any (smallest if several).
    pub declared_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Edge {
    pub subject: usize,
    pub predicate: String,
    pub object: usize,
    /// Named graph = provenance. Empty string for the default graph.
    pub graph: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotStats {
    pub node_count: usize,
    pub edge_count: usize,
    pub named_graphs: Vec<String>,
    pub quad_lines: usize,
    pub duplicate_quads_dropped: usize,
}

/// A parsed, frozen snapshot. Training/inference read this, never a
/// moving live graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    /// SHA-256 (hex) of the canonical sorted quad serialisation.
    pub snapshot_hash: String,
    pub stats: SnapshotStats,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash helper shared with artifact provenance.
#[must_use]
pub fn hash_text(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Quad {
    subject: String,
    predicate: String,
    object: String,
    object_is_literal: bool,
    graph: String,
}

/// Split one N-Quads line into term tokens, respecting `<...>` IRIs and
/// `"..."` literals with escapes. Returns None on unbalanced input.
fn tokenise(line: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = line.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = i;
        match chars[i] {
            '<' => {
                while i < chars.len() && chars[i] != '>' {
                    i += 1;
                }
                if i >= chars.len() {
                    return None;
                }
                i += 1;
            }
            '"' => {
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '\\' => i += 2,
                        '"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                if !closed {
                    return None;
                }
                // Suffix: ^^<datatype> or @lang, part of the same term.
                if i + 1 < chars.len() && chars[i] == '^' && chars[i + 1] == '^' {
                    i += 2;
                    if i >= chars.len() || chars[i] != '<' {
                        return None;
                    }
                    while i < chars.len() && chars[i] != '>' {
                        i += 1;
                    }
                    if i >= chars.len() {
                        return None;
                    }
                    i += 1;
                } else if i < chars.len() && chars[i] == '@' {
                    while i < chars.len() && !chars[i].is_whitespace() {
                        i += 1;
                    }
                }
            }
            _ => {
                while i < chars.len() && !chars[i].is_whitespace() {
                    i += 1;
                }
            }
        }
        tokens.push(chars[start..i].iter().collect());
    }
    Some(tokens)
}

fn parse_term(token: &str, allow_literal: bool) -> Option<(String, NodeKind)> {
    if let Some(inner) = token.strip_prefix('<').and_then(|t| t.strip_suffix('>')) {
        if inner.is_empty() || inner.chars().any(char::is_whitespace) {
            return None;
        }
        Some((inner.to_string(), NodeKind::Iri))
    } else if let Some(label) = token.strip_prefix("_:") {
        if label.is_empty() {
            return None;
        }
        Some((format!("_:{label}"), NodeKind::Blank))
    } else if allow_literal && token.starts_with('"') {
        // Identity is the hash only; the text itself is dropped here.
        Some((
            format!("literal:sha256:{}", sha256_hex(token.as_bytes())),
            NodeKind::LiteralHash,
        ))
    } else {
        None
    }
}

fn is_type_predicate(predicate: &str) -> bool {
    predicate == "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
        || predicate.ends_with("#type")
        || predicate.ends_with("/type")
}

/// Parse N-Quads text into a frozen snapshot.
///
/// # Errors
/// [`GnnError::MalformedQuad`] with the 1-based line number on any
/// malformed line; [`GnnError::CapExceeded`] when a cap is exceeded;
/// [`GnnError::EmptySnapshot`] when no quads are present. Fail-closed:
/// a partially parsed snapshot is never returned.
pub fn parse_nquads(text: &str, caps: SnapshotCaps) -> Result<Snapshot, GnnError> {
    let mut quads: BTreeSet<Quad> = BTreeSet::new();
    let mut quad_lines = 0_usize;
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        if raw.len() > caps.max_line_bytes {
            return Err(GnnError::CapExceeded {
                cap: "max_line_bytes",
                limit: caps.max_line_bytes,
                observed: raw.len(),
            });
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let malformed = |reason: &str| GnnError::MalformedQuad {
            line: line_no,
            reason: reason.to_string(),
        };
        let tokens = tokenise(line).ok_or_else(|| malformed("unbalanced term"))?;
        // subject predicate object [graph] .
        if tokens.len() < 4 || tokens.len() > 5 || tokens[tokens.len() - 1] != "." {
            return Err(malformed("expected: subject predicate object [graph] ."));
        }
        let (subject, _) =
            parse_term(&tokens[0], false).ok_or_else(|| malformed("bad subject term"))?;
        let (predicate, pred_kind) =
            parse_term(&tokens[1], false).ok_or_else(|| malformed("bad predicate term"))?;
        if pred_kind != NodeKind::Iri {
            return Err(malformed("predicate must be an IRI"));
        }
        let (object, obj_kind) =
            parse_term(&tokens[2], true).ok_or_else(|| malformed("bad object term"))?;
        let graph = if tokens.len() == 5 {
            let (g, gk) =
                parse_term(&tokens[3], false).ok_or_else(|| malformed("bad graph term"))?;
            if gk == NodeKind::LiteralHash {
                return Err(malformed("graph must not be a literal"));
            }
            g
        } else {
            String::new()
        };
        quad_lines += 1;
        quads.insert(Quad {
            subject,
            predicate,
            object,
            object_is_literal: obj_kind == NodeKind::LiteralHash,
            graph,
        });
        if quads.len() > caps.max_edges {
            return Err(GnnError::CapExceeded {
                cap: "max_edges",
                limit: caps.max_edges,
                observed: quads.len(),
            });
        }
    }
    if quads.is_empty() {
        return Err(GnnError::EmptySnapshot);
    }

    // Canonical serialisation (sorted quads) -> snapshot hash. Stable
    // under input line reordering and duplicate lines.
    let mut canonical = String::new();
    for q in &quads {
        canonical.push_str(&q.subject);
        canonical.push('\t');
        canonical.push_str(&q.predicate);
        canonical.push('\t');
        canonical.push_str(&q.object);
        canonical.push('\t');
        canonical.push_str(&q.graph);
        canonical.push('\n');
    }
    let snapshot_hash = sha256_hex(canonical.as_bytes());

    // Nodes: deterministic sorted order.
    let mut kinds: BTreeMap<String, NodeKind> = BTreeMap::new();
    let mut declared: BTreeMap<String, String> = BTreeMap::new();
    for q in &quads {
        kinds.entry(q.subject.clone()).or_insert_with(|| {
            if q.subject.starts_with("_:") {
                NodeKind::Blank
            } else {
                NodeKind::Iri
            }
        });
        kinds.entry(q.object.clone()).or_insert_with(|| {
            if q.object_is_literal {
                NodeKind::LiteralHash
            } else if q.object.starts_with("_:") {
                NodeKind::Blank
            } else {
                NodeKind::Iri
            }
        });
        if is_type_predicate(&q.predicate) && !q.object_is_literal {
            let entry = declared
                .entry(q.subject.clone())
                .or_insert_with(|| q.object.clone());
            if q.object < *entry {
                *entry = q.object.clone();
            }
        }
    }
    if kinds.len() > caps.max_nodes {
        return Err(GnnError::CapExceeded {
            cap: "max_nodes",
            limit: caps.max_nodes,
            observed: kinds.len(),
        });
    }
    let index: BTreeMap<String, usize> = kinds
        .keys()
        .enumerate()
        .map(|(i, id)| (id.clone(), i))
        .collect();
    let nodes: Vec<Node> = kinds
        .into_iter()
        .map(|(id, kind)| Node {
            declared_type: declared.get(&id).cloned(),
            id,
            kind,
        })
        .collect();
    let mut named_graphs: BTreeSet<String> = BTreeSet::new();
    let edges: Vec<Edge> = quads
        .iter()
        .map(|q| {
            if !q.graph.is_empty() {
                named_graphs.insert(q.graph.clone());
            }
            Edge {
                subject: index[q.subject.as_str()],
                predicate: q.predicate.clone(),
                object: index[q.object.as_str()],
                graph: q.graph.clone(),
            }
        })
        .collect();

    Ok(Snapshot {
        stats: SnapshotStats {
            node_count: nodes.len(),
            edge_count: edges.len(),
            named_graphs: named_graphs.into_iter().collect(),
            quad_lines,
            duplicate_quads_dropped: quad_lines - edges.len(),
        },
        nodes,
        edges,
        snapshot_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
<https://ex/collection/users> <https://ex/guards> <https://ex/policy/admin> <https://ex/graph/codebase> .
<https://ex/collection/users> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://ex/Collection> <https://ex/graph/codebase> .
<https://ex/collection/users> <https://ex/maps_to> <https://ex/attack/T1068> <https://ex/graph/frameworks> .
";

    #[test]
    fn parse_typed_nodes_edges_and_provenance() {
        let snap = parse_nquads(SAMPLE, SnapshotCaps::default()).unwrap();
        assert_eq!(snap.stats.node_count, 4);
        assert_eq!(snap.stats.edge_count, 3);
        assert_eq!(
            snap.stats.named_graphs,
            vec![
                "https://ex/graph/codebase".to_string(),
                "https://ex/graph/frameworks".to_string()
            ]
        );
        let users = snap
            .nodes
            .iter()
            .find(|n| n.id.ends_with("collection/users"))
            .unwrap();
        assert_eq!(
            users.declared_type.as_deref(),
            Some("https://ex/Collection")
        );
    }

    #[test]
    fn snapshot_hash_stable_under_reorder_and_duplicates() {
        let a = parse_nquads(SAMPLE, SnapshotCaps::default()).unwrap();
        let mut lines: Vec<&str> = SAMPLE.lines().collect();
        lines.reverse();
        lines.push(lines[0]); // duplicate
        let b = parse_nquads(&lines.join("\n"), SnapshotCaps::default()).unwrap();
        assert_eq!(a.snapshot_hash, b.snapshot_hash);
        assert_eq!(b.stats.duplicate_quads_dropped, 1);
        // Node order identical too.
        assert_eq!(
            a.nodes.iter().map(|n| &n.id).collect::<Vec<_>>(),
            b.nodes.iter().map(|n| &n.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn malformed_lines_rejected_with_line_numbers() {
        let bad = "<https://ex/a> <https://ex/p> <https://ex/b> .\nnot a quad\n";
        match parse_nquads(bad, SnapshotCaps::default()) {
            Err(GnnError::MalformedQuad { line, .. }) => assert_eq!(line, 2),
            other => panic!("expected MalformedQuad at line 2, got {other:?}"),
        }
        let missing_dot = "<https://ex/a> <https://ex/p> <https://ex/b>\n";
        assert!(matches!(
            parse_nquads(missing_dot, SnapshotCaps::default()),
            Err(GnnError::MalformedQuad { line: 1, .. })
        ));
        let literal_subject = "\"secret\" <https://ex/p> <https://ex/b> .\n";
        assert!(matches!(
            parse_nquads(literal_subject, SnapshotCaps::default()),
            Err(GnnError::MalformedQuad { line: 1, .. })
        ));
    }

    #[test]
    fn caps_refuse_fail_closed() {
        let caps = SnapshotCaps {
            max_nodes: 2,
            ..SnapshotCaps::default()
        };
        assert!(matches!(
            parse_nquads(SAMPLE, caps),
            Err(GnnError::CapExceeded {
                cap: "max_nodes",
                ..
            })
        ));
        let caps = SnapshotCaps {
            max_edges: 1,
            ..SnapshotCaps::default()
        };
        assert!(matches!(
            parse_nquads(SAMPLE, caps),
            Err(GnnError::CapExceeded {
                cap: "max_edges",
                ..
            })
        ));
    }

    #[test]
    fn literal_text_never_retained() {
        let text = "<https://ex/a> <https://ex/name> \"hunter2-secret\" .\n";
        let snap = parse_nquads(text, SnapshotCaps::default()).unwrap();
        let serialised = serde_json::to_string(&snap).unwrap();
        assert!(!serialised.contains("hunter2"));
        assert!(snap.nodes.iter().any(|n| n.kind == NodeKind::LiteralHash));
    }

    #[test]
    fn empty_snapshot_refused() {
        assert!(matches!(
            parse_nquads("# only a comment\n", SnapshotCaps::default()),
            Err(GnnError::EmptySnapshot)
        ));
    }
}
