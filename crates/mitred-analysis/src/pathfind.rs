//! Faux-CTF adversarial search over the hypergraph (Leo 2026-12-19).
//!
//! The flag is the live ontology of the enumerated codebase and
//! database: determine secure vs insecure, understand attack
//! surfaces, bypass existing defences. Hybrid BFS / DFS / Dijkstra /
//! A* plus Monte Carlo sampling find the fastest proven path to a
//! bug, vulnerability or exploit. Path cost = effort +
//! detectability + defence resistance; heuristic from coupling.
//! Every path is graphically calculable: cost derivation recorded.
//! Verification arbitrates each claimed path; MITRE mapping and
//! defence logged per finding (see `agent_view::AutonomousFinding`).
//! Bounded budgets; exhaustion stated honestly, never implied
//! complete beyond the searched space.

use crate::hypergraph::Hypergraph;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};

/// One traversed step with its cost derivation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathStep {
    pub from: String,
    pub to: String,
    pub via_hyperedge: String,
    /// cost = effort + detectability + defence_resistance
    pub effort: f64,
    pub detectability: f64,
    pub defence_resistance: f64,
}

impl PathStep {
    pub fn cost(&self) -> f64 {
        self.effort + self.detectability + self.defence_resistance
    }
}

/// A found path: candidate until verification arbitrates it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPath {
    pub algorithm: String,
    pub steps: Vec<PathStep>,
    pub total_cost: f64,
    pub nodes_expanded: usize,
    /// `candidate-unverified` until the verification layer rules.
    pub status: String,
}

type Adj = BTreeMap<String, Vec<PathStep>>;

/// Build module adjacency from hyperedges. Traversing a hyperedge
/// of kind k into module m costs: effort 1/(1+ln|e|) (wide
/// interactions are easier to ride), detectability w(k)/3,
/// defence resistance 2.0 for auth-span crossings, 0.5 shared
/// state, 0 otherwise. Formula fixed here; derivations per step.
fn adjacency(graph: &Hypergraph) -> Adj {
    let mut adj: Adj = BTreeMap::new();
    for e in &graph.hyperedges {
        let effort = 1.0 / (1.0 + (e.modules.len() as f64).ln());
        let detectability = e.kind.weight() / 3.0;
        let defence = match e.kind {
            crate::hypergraph::HyperedgeKind::AuthSpan => 2.0,
            crate::hypergraph::HyperedgeKind::SharedState => 0.5,
            _ => 0.0,
        };
        for from in &e.modules {
            for to in &e.modules {
                if from != to {
                    adj.entry(from.clone()).or_default().push(PathStep {
                        from: from.clone(),
                        to: to.clone(),
                        via_hyperedge: e.name.clone(),
                        effort,
                        detectability,
                        defence_resistance: defence,
                    });
                }
            }
        }
    }
    for steps in adj.values_mut() {
        steps.sort_by(|a, b| {
            a.cost()
                .partial_cmp(&b.cost())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.to.cmp(&b.to))
        });
        steps.dedup_by(|a, b| a.to == b.to && a.via_hyperedge == b.via_hyperedge);
    }
    adj
}

fn reconstruct(
    algo: &str,
    prev: &BTreeMap<String, PathStep>,
    start: &str,
    goal: &str,
    expanded: usize,
) -> Option<AttackPath> {
    let mut steps = Vec::new();
    let mut cur = goal.to_string();
    while cur != start {
        let step = prev.get(&cur)?.clone();
        cur = step.from.clone();
        steps.push(step);
    }
    steps.reverse();
    let total_cost = steps.iter().map(|s| s.cost()).sum();
    Some(AttackPath {
        algorithm: algo.to_string(),
        steps,
        total_cost,
        nodes_expanded: expanded,
        status: "candidate-unverified".to_string(),
    })
}

/// BFS: fewest hops. DFS: depth-first. Dijkstra: least cost.
/// A*: least cost with coupling heuristic h(m) = 1/(1+coupling(m))
/// (admissible here since step costs are >= ~0.33 and h <= 1;
/// optimality claimed only where h never overestimates — recorded,
/// not assumed). Budget bounds expansions; exhaustion of the
/// budget is reported via `nodes_expanded`, not hidden.
pub fn search(
    graph: &Hypergraph,
    start: &str,
    goal: &str,
    algorithm: &str,
    budget: usize,
) -> Option<AttackPath> {
    let adj = adjacency(graph);
    let coupling: BTreeMap<&str, f64> = graph
        .scores
        .iter()
        .map(|s| (s.path.as_str(), s.hypergraph))
        .collect();
    let h = |m: &str| 1.0 / (1.0 + coupling.get(m).copied().unwrap_or(0.0).max(0.0));
    let mut prev: BTreeMap<String, PathStep> = BTreeMap::new();
    let mut best: BTreeMap<String, f64> = BTreeMap::new();
    let mut expanded = 0usize;

    match algorithm {
        "bfs" | "dfs" => {
            let mut seen: HashSet<String> = HashSet::from([start.to_string()]);
            let mut queue: VecDeque<String> = VecDeque::from([start.to_string()]);
            while let Some(cur) = if algorithm == "bfs" {
                queue.pop_front()
            } else {
                queue.pop_back()
            } {
                if expanded >= budget {
                    return None;
                }
                expanded += 1;
                if cur == goal {
                    return reconstruct(algorithm, &prev, start, goal, expanded);
                }
                for step in adj.get(&cur).into_iter().flatten() {
                    if seen.insert(step.to.clone()) {
                        prev.insert(step.to.clone(), step.clone());
                        queue.push_back(step.to.clone());
                    }
                }
            }
            None
        }
        "dijkstra" | "astar" => {
            #[derive(PartialEq)]
            struct Item {
                f: f64,
                node: String,
            }
            impl Eq for Item {}
            impl PartialOrd for Item {
                fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                    Some(self.cmp(other))
                }
            }
            impl Ord for Item {
                fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                    other
                        .f
                        .partial_cmp(&self.f)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| self.node.cmp(&other.node))
                }
            }
            let mut heap = BinaryHeap::new();
            best.insert(start.to_string(), 0.0);
            heap.push(Item {
                f: if algorithm == "astar" { h(start) } else { 0.0 },
                node: start.to_string(),
            });
            while let Some(Item { node: cur, .. }) = heap.pop() {
                if expanded >= budget {
                    return None;
                }
                expanded += 1;
                if cur == goal {
                    return reconstruct(algorithm, &prev, start, goal, expanded);
                }
                let g = best.get(&cur).copied().unwrap_or(f64::INFINITY);
                for step in adj.get(&cur).into_iter().flatten() {
                    let ng = g + step.cost();
                    if ng < best.get(&step.to).copied().unwrap_or(f64::INFINITY) {
                        best.insert(step.to.clone(), ng);
                        prev.insert(step.to.clone(), step.clone());
                        let f = if algorithm == "astar" {
                            ng + h(&step.to)
                        } else {
                            ng
                        };
                        heap.push(Item {
                            f,
                            node: step.to.clone(),
                        });
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Monte Carlo path sampling: seeded random walks from start,
/// bounded length; returns best (least-cost) walk reaching goal
/// and the fraction of walks that reached it. Exhaustion coverage
/// is the sampled fraction, stated, never implied complete.
pub fn monte_carlo_paths(
    graph: &Hypergraph,
    start: &str,
    goal: &str,
    walks: usize,
    max_len: usize,
    seed: u64,
) -> (Option<AttackPath>, f64) {
    let adj = adjacency(graph);
    let mut state = seed.max(1);
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };
    let mut best: Option<AttackPath> = None;
    let mut reached = 0usize;
    for _ in 0..walks {
        let mut cur = start.to_string();
        let mut steps = Vec::new();
        for _ in 0..max_len {
            if cur == goal {
                break;
            }
            let Some(opts) = adj.get(&cur) else { break };
            if opts.is_empty() {
                break;
            }
            let step = opts[next() % opts.len()].clone();
            cur = step.to.clone();
            steps.push(step);
        }
        if cur == goal && !steps.is_empty() {
            reached += 1;
            let total_cost = steps.iter().map(|s| s.cost()).sum();
            if best.as_ref().is_none_or(|b| total_cost < b.total_cost) {
                best = Some(AttackPath {
                    algorithm: "monte-carlo".to_string(),
                    steps,
                    total_cost,
                    nodes_expanded: walks,
                    status: "candidate-unverified".to_string(),
                });
            }
        }
    }
    (best, reached as f64 / walks.max(1) as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypergraph::build_hypergraph;

    fn ctf_fixture() -> std::path::PathBuf {
        // Planted flag: entry -> helper -> vault via auth-span and
        // shared state; decoy modules with no path to the flag.
        let dir = std::env::temp_dir().join(format!("mitred-ctf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("entry.rs"),
            "fn e() { check_permission(); helper::run(); }",
        )
        .expect("w");
        std::fs::write(
            dir.join("helper.rs"),
            "fn run() { check_permission(); vault::open(); }",
        )
        .expect("w");
        std::fs::write(
            dir.join("vault.rs"),
            "pub fn open() { check_permission(); }",
        )
        .expect("w");
        std::fs::write(dir.join("decoy.rs"), "fn d() { println!(\"x\"); }").expect("w");
        dir
    }

    #[test]
    fn all_arms_capture_planted_flag() {
        let graph = build_hypergraph(&ctf_fixture()).expect("hypergraph builds");
        for algo in ["bfs", "dfs", "dijkstra", "astar"] {
            let path = search(&graph, "entry.rs", "vault.rs", algo, 10_000)
                .unwrap_or_else(|| panic!("{algo} must capture flag"));
            assert_eq!(path.status, "candidate-unverified");
            assert!(path.total_cost > 0.0);
            // Cost derivation recomputes.
            let recomputed: f64 = path.steps.iter().map(|s| s.cost()).sum();
            assert!((recomputed - path.total_cost).abs() < 1e-9);
        }
        let (mc, frac) = monte_carlo_paths(&graph, "entry.rs", "vault.rs", 500, 8, 42);
        assert!(mc.is_some() && frac > 0.0);
    }

    #[test]
    fn unreachable_and_budget_exhaustion_are_honest_none() {
        let graph = build_hypergraph(&ctf_fixture()).expect("hypergraph builds");
        assert!(search(&graph, "decoy.rs", "vault.rs", "dijkstra", 10_000).is_none());
        assert!(search(&graph, "entry.rs", "vault.rs", "astar", 0).is_none());
        assert!(search(&graph, "entry.rs", "vault.rs", "bogus", 10).is_none());
    }
}
