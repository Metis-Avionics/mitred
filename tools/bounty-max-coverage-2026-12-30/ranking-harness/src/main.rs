//! Programme ranking over a theLiGI knowledge graph.
//!
//! What is REAL theLiGI code:
//!   - Graph storage/types: `theligi_graph::{Graph, Node, Edge, NodeKind, EdgeKind}`
//!   - Traversal: `theligi_graph::traversal::bfs`, `Graph::neighbors`
//!   - Initial ranking: `theligi_topic::rank::rank` (sorts Topics by relevance_score desc)
//! What is a labelled SUBSTITUTE (theLiGI has no such component in this clone):
//!   - Feature scoring that fills Topic::relevance_score / Topic::saturation
//!   - The rerank itself: there is no rerank function anywhere in theLiGI crates
//!     (grep 'rerank' = 0 hits). The rerank below is harness code that only uses
//!     theLiGI graph primitives (neighbors / BFS) plus documented arithmetic.
//!   - theLiGI's SPARQL executor is a stub in this clone, so no SPARQL is used.

use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use theligi_graph::{Edge, EdgeKind, Graph, Node, NodeId};

#[derive(Debug, Deserialize, Clone)]
struct Candidate {
    handle: String,
    name: String,
    offers_bounties: bool,
    disclosed_reports: u32,
    disclosed_known: bool,
    competition: f64,
    response_efficiency_pct: Option<f64>,
    surface_assets: u32,
    initial_score: f64,
    saturation: f64,
    validation_poor: bool,
    last_scope_addition: Option<String>,
    asset_types: Vec<String>,
    github_assets: String,
    source_code_assets: String,
}

fn repo_org(c: &Candidate) -> Vec<String> {
    // Shared repo-org nodes: github.com/<org> roots from in-scope assets.
    let mut orgs = Vec::new();
    for a in c
        .github_assets
        .split(';')
        .chain(c.source_code_assets.split(';'))
    {
        let a = a.trim();
        if let Some(rest) = a.split("github.com/").nth(1) {
            if let Some(org) = rest.split('/').next() {
                if !org.is_empty() {
                    orgs.push(format!("org:{}", org.to_lowercase()));
                }
            }
        }
    }
    orgs.sort();
    orgs.dedup();
    orgs
}

#[tokio::main]
async fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: ligi-programme-ranking <candidates.json> <out.json>");
    let out_path = std::env::args().nth(2).expect("out path");
    let cands: Vec<Candidate> =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(!cands.is_empty());

    // ---------- Build the knowledge graph with theLiGI types ----------
    let mut g = Graph::new();
    let mut prog_node: HashMap<String, NodeId> = HashMap::new();
    let mut shared_node: HashMap<String, NodeId> = HashMap::new();
    let mut shared = |g: &mut Graph, key: &str, kind: &str| -> NodeId {
        if let Some(id) = shared_node.get(key) {
            return *id;
        }
        let mut n = Node::new("custom");
        n.kind = theligi_graph::NodeKind::Custom(kind.to_string());
        n.properties.insert(
            "key".into(),
            serde_json::Value::String(key.to_string()),
        );
        let id = g.add_node(n);
        shared_node.insert(key.to_string(), id);
        id
    };
    for c in &cands {
        let mut n = Node::new("custom");
        n.kind = theligi_graph::NodeKind::Custom("programme".into());
        n.properties.insert(
            "handle".into(),
            serde_json::Value::String(c.handle.clone()),
        );
        n.properties.insert(
            "saturation".into(),
            serde_json::json!(c.saturation),
        );
        let pid = g.add_node(n);
        prog_node.insert(c.handle.clone(), pid);
        for t in &c.asset_types {
            let s = shared(&mut g, &format!("asset_type:{t}"), "asset_type");
            g.add_edge(Edge::new(pid, s, EdgeKind::RelatedTo));
            g.add_edge(Edge::new(s, pid, EdgeKind::RelatedTo));
        }
        for org in repo_org(c) {
            let s = shared(&mut g, &org, "repo_org");
            g.add_edge(Edge::new(pid, s, EdgeKind::RelatedTo));
            g.add_edge(Edge::new(s, pid, EdgeKind::RelatedTo));
        }
        // Signal nodes (programme responsiveness / liveness / validation quality)
        let mut signals: Vec<&str> = Vec::new();
        if c.offers_bounties {
            signals.push("signal:pays_bounty");
        }
        if c.response_efficiency_pct.map(|r| r >= 75.0).unwrap_or(false) {
            signals.push("signal:responsive_75plus");
        }
        if c
            .last_scope_addition
            .as_deref()
            .map(|d| d >= "2025-01-01")
            .unwrap_or(false)
        {
            signals.push("signal:scope_active_2025plus");
        }
        if c.validation_poor {
            signals.push("signal:validation_poor");
        }
        if !c.disclosed_known {
            signals.push("signal:disclosed_unverified");
        }
        for skey in signals {
            let s = shared(&mut g, skey, "signal");
            g.add_edge(Edge::new(pid, s, EdgeKind::RelatedTo));
            g.add_edge(Edge::new(s, pid, EdgeKind::RelatedTo));
        }
    }
    let node_count = g.nodes.len();
    let edge_count = g.edges.len();

    // Sanity: theLiGI BFS runs over the built graph.
    let first = prog_node[cands[0].handle.as_str()];
    let bfs_reach = theligi_graph::traversal::bfs(&g, &first).unwrap().len();

    // ---------- Initial ranking: theLiGI topic::rank (real) ----------
    let mut topics: Vec<theligi_topic::Topic> = cands
        .iter()
        .map(|c| {
            let mut t = theligi_topic::Topic::new(c.handle.clone());
            t.relevance_score = c.initial_score;
            t.saturation = c.saturation;
            t
        })
        .collect();
    let ranked = theligi_topic::rank::rank(&topics).await.unwrap();
    let initial_rank: HashMap<String, usize> = ranked
        .iter()
        .enumerate()
        .map(|(i, t)| (t.label.clone(), i + 1))
        .collect();
    topics.clear();

    // ---------- Rerank (harness substitute, graph-structural) ----------
    // For each programme: 2-hop neighbourhood via Graph::neighbors.
    //   crowding(p)  = mean over shared nodes s of (mean saturation of OTHER programmes at s)
    //   liveness(p)  = 1 if p touches signal:scope_active_2025plus
    //   poor(p)      = 1 if p touches signal:validation_poor
    //   reranked     = initial * (1 - 0.35*crowding) * (1 + 0.05*liveness) * (1 - 0.10*poor)
    let sat_of: HashMap<NodeId, f64> = g
        .nodes
        .iter()
        .filter_map(|(id, n)| {
            n.properties
                .get("saturation")
                .and_then(|v| v.as_f64())
                .map(|s| (*id, s))
        })
        .collect();
    let key_of: HashMap<NodeId, String> = g
        .nodes
        .iter()
        .filter_map(|(id, n)| {
            n.properties
                .get("key")
                .and_then(|v| v.as_str())
                .map(|s| (*id, s.to_string()))
        })
        .collect();

    #[derive(serde::Serialize)]
    struct Row {
        handle: String,
        name: String,
        initial_score: f64,
        initial_rank: usize,
        crowding: f64,
        liveness: bool,
        validation_poor: bool,
        reranked_score: f64,
        reranked_rank: usize,
        rank_delta: i64,
        top_reason: String,
    }
    let mut rows: Vec<Row> = Vec::new();
    for c in &cands {
        let pid = prog_node[&c.handle];
        let shared_ns = g.neighbors(&pid);
        let mut crowd_terms: Vec<f64> = Vec::new();
        let mut worst_cluster = String::new();
        let mut worst_val = -1.0f64;
        let mut liveness = false;
        let mut poor = false;
        let mut seen_prog: HashSet<NodeId> = HashSet::new();
        for sn in shared_ns {
            if let Some(k) = key_of.get(&sn.id) {
                if k == "signal:scope_active_2025plus" {
                    liveness = true;
                }
                if k == "signal:validation_poor" {
                    poor = true;
                }
            }
            let others: Vec<f64> = g
                .neighbors(&sn.id)
                .iter()
                .filter(|pn| pn.id != pid && sat_of.contains_key(&pn.id))
                .map(|pn| {
                    seen_prog.insert(pn.id);
                    sat_of[&pn.id]
                })
                .collect();
            if !others.is_empty() {
                let m = others.iter().sum::<f64>() / others.len() as f64;
                crowd_terms.push(m);
                if m > worst_val {
                    worst_val = m;
                    worst_cluster = key_of.get(&sn.id).cloned().unwrap_or_default();
                }
            }
        }
        let crowding = if crowd_terms.is_empty() {
            0.0
        } else {
            crowd_terms.iter().sum::<f64>() / crowd_terms.len() as f64
        };
        let reranked = c.initial_score
            * (1.0 - 0.35 * crowding)
            * (1.0 + if liveness { 0.05 } else { 0.0 })
            * (1.0 - if poor { 0.10 } else { 0.0 });
        let reason = format!(
            "crowding={:.2} (worst cluster {} {:.2}); liveness={}; validation_poor={}",
            crowding, worst_cluster, worst_val, liveness, poor
        );
        rows.push(Row {
            handle: c.handle.clone(),
            name: c.name.clone(),
            initial_score: c.initial_score,
            initial_rank: initial_rank[&c.handle],
            crowding: (crowding * 10000.0).round() / 10000.0,
            liveness,
            validation_poor: poor,
            reranked_score: (reranked * 10000.0).round() / 10000.0,
            reranked_rank: 0,
            rank_delta: 0,
            top_reason: reason,
        });
        let _ = seen_prog;
    }
    rows.sort_by(|a, b| b.reranked_score.total_cmp(&a.reranked_score));
    for (i, r) in rows.iter_mut().enumerate() {
        r.reranked_rank = i + 1;
        r.rank_delta = r.initial_rank as i64 - r.reranked_rank as i64;
    }
    rows.sort_by_key(|r| r.reranked_rank);

    let out = serde_json::json!({
        "graph": {"nodes": node_count, "edges": edge_count, "bfs_reach_from_first_programme": bfs_reach},
        "rows": rows,
    });
    std::fs::write(&out_path, serde_json::to_string_pretty(&out).unwrap()).unwrap();
    println!(
        "graph nodes={} edges={} bfs_reach={} programmes={}",
        node_count,
        edge_count,
        bfs_reach,
        cands.len()
    );
}
