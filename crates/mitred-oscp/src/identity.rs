//! Identity-graph attack paths in hypergraph terms.
//!
//! BloodHound-class analysis, proof-shaped: principals, groups and
//! roles are nodes; group membership is a hyperedge (one edge joining
//! the whole member set — the higher-order structure pairwise graphs
//! flatten away); permission edges carry calculable cost. Dijkstra
//! finds the cheapest path to a privileged node; every path carries
//! its arithmetic. Analysis only: no credential use, no traversal of
//! a live directory — the path is the finding, defence is breaking
//! its cheapest edge.

use crate::OscpError;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Principal,
    Group,
    Role,
    Resource,
}

/// Identity graph: nodes, hyperedges (group member sets), and
/// weighted permission edges.
#[derive(Debug, Default, Clone)]
pub struct IdentityGraph {
    pub nodes: BTreeMap<String, NodeKind>,
    /// Hyperedge: group name -> member principal names.
    pub memberships: BTreeMap<String, Vec<String>>,
    /// (from, to, cost): from can act as / reach to at this cost.
    pub edges: Vec<(String, String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackPath {
    pub nodes: Vec<String>,
    pub total_cost: u64,
    /// Per-hop costs, so the arithmetic is checkable.
    pub hop_costs: Vec<u64>,
}

impl IdentityGraph {
    pub fn add_node(&mut self, name: &str, kind: NodeKind) {
        self.nodes.insert(name.to_string(), kind);
    }

    /// Add a membership hyperedge. Members inherit the group's
    /// outgoing edges at +1 cost (membership is cheap, not free).
    pub fn add_membership(&mut self, group: &str, members: &[&str]) {
        self.memberships.insert(
            group.to_string(),
            members.iter().map(|m| m.to_string()).collect(),
        );
    }

    pub fn add_edge(&mut self, from: &str, to: &str, cost: u64) {
        self.edges.push((from.to_string(), to.to_string(), cost));
    }

    fn adjacency(&self) -> BTreeMap<String, Vec<(String, u64)>> {
        let mut adj: BTreeMap<String, Vec<(String, u64)>> = BTreeMap::new();
        for (from, to, cost) in &self.edges {
            adj.entry(from.clone())
                .or_default()
                .push((to.clone(), *cost));
        }
        // Hyperedge expansion: member -> group at cost 1.
        for (group, members) in &self.memberships {
            for m in members {
                adj.entry(m.clone()).or_default().push((group.clone(), 1));
            }
        }
        adj
    }

    /// Cheapest path from `start` to `goal` (Dijkstra). Refuses
    /// unknown nodes; unreachable is an error, never an empty path
    /// dressed as safety.
    pub fn cheapest_path(&self, start: &str, goal: &str) -> Result<AttackPath, OscpError> {
        if !self.nodes.contains_key(start) {
            return Err(OscpError::Invalid(format!("unknown start node {start:?}")));
        }
        if !self.nodes.contains_key(goal) {
            return Err(OscpError::Invalid(format!("unknown goal node {goal:?}")));
        }
        let adj = self.adjacency();
        let mut dist: BTreeMap<String, u64> = BTreeMap::new();
        let mut prev: BTreeMap<String, (String, u64)> = BTreeMap::new();
        let mut visited: Vec<String> = Vec::new();
        dist.insert(start.to_string(), 0);
        loop {
            // Deterministic selection: smallest (dist, name).
            let next = dist
                .iter()
                .filter(|(n, _)| !visited.contains(n))
                .min_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
                .map(|(n, d)| (n.clone(), *d));
            let Some((node, d)) = next else { break };
            if node == goal {
                break;
            }
            visited.push(node.clone());
            if let Some(neighbours) = adj.get(&node) {
                for (to, cost) in neighbours {
                    let nd = d.saturating_add(*cost);
                    if nd < *dist.get(to).unwrap_or(&u64::MAX) {
                        dist.insert(to.clone(), nd);
                        prev.insert(to.clone(), (node.clone(), *cost));
                    }
                }
            }
        }
        let total = dist.get(goal).copied().ok_or_else(|| {
            OscpError::Invalid(format!("no path {start:?} -> {goal:?} in identity graph"))
        })?;
        let mut nodes = vec![goal.to_string()];
        let mut hop_costs = Vec::new();
        let mut cur = goal.to_string();
        while cur != start {
            let (p, c) = prev
                .get(&cur)
                .ok_or_else(|| OscpError::Invalid("broken predecessor chain".into()))?;
            hop_costs.push(*c);
            nodes.push(p.clone());
            cur = p.clone();
        }
        nodes.reverse();
        hop_costs.reverse();
        debug_assert_eq!(hop_costs.iter().sum::<u64>(), total);
        Ok(AttackPath {
            nodes,
            total_cost: total,
            hop_costs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn fixture() -> IdentityGraph {
        let mut g = IdentityGraph::default();
        g.add_node("alice", NodeKind::Principal);
        g.add_node("helpdesk", NodeKind::Group);
        g.add_node("svc-backup", NodeKind::Principal);
        g.add_node("domain-admins", NodeKind::Group);
        g.add_membership("helpdesk", &["alice"]);
        g.add_edge("helpdesk", "svc-backup", 4); // reset password
        g.add_edge("svc-backup", "domain-admins", 2); // member via ACL
        g.add_edge("alice", "domain-admins", 50); // direct, expensive
        g
    }

    #[test]
    fn cheapest_path_uses_hyperedge_membership() {
        let path = fixture().cheapest_path("alice", "domain-admins").unwrap();
        assert_eq!(
            path.nodes,
            ["alice", "helpdesk", "svc-backup", "domain-admins"]
        );
        assert_eq!(path.total_cost, 1 + 4 + 2);
        assert_eq!(path.hop_costs.iter().sum::<u64>(), path.total_cost);
    }

    #[test]
    fn unreachable_and_unknown_refused() {
        let g = fixture();
        assert!(g.cheapest_path("domain-admins", "alice").is_err());
        assert!(g.cheapest_path("mallory", "domain-admins").is_err());
        assert!(g.cheapest_path("alice", "root").is_err());
    }

    proptest! {
        /// Path cost always equals sum of hop costs; never exceeds
        /// the direct edge when one exists.
        #[test]
        fn path_arithmetic_holds(direct in 1u64..100, mid in 1u64..100) {
            let mut g = IdentityGraph::default();
            g.add_node("a", NodeKind::Principal);
            g.add_node("b", NodeKind::Group);
            g.add_node("c", NodeKind::Role);
            g.add_edge("a", "b", mid);
            g.add_edge("b", "c", mid);
            g.add_edge("a", "c", direct);
            let p = g.cheapest_path("a", "c").unwrap();
            prop_assert_eq!(p.hop_costs.iter().sum::<u64>(), p.total_cost);
            prop_assert!(p.total_cost <= direct);
            prop_assert_eq!(p.total_cost, direct.min(mid * 2));
        }
    }
}
