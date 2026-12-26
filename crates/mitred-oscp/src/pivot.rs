//! Pivoting-as-proof: demonstrate reachability, do not traverse.
//!
//! OSCP tunneling/lateral movement, proof-shaped: given enumerated
//! segments and allowed flows, prove a path exists from the entry
//! segment to a target segment — the exposure is demonstrated, the
//! traversal never happens. `traversed` is `false` by construction;
//! there is no API here that moves traffic.

use crate::OscpError;
use std::collections::BTreeMap;

/// Network segments and the flows allowed between them (enumerated
/// from firewall rules / fixture topology, caller-supplied).
#[derive(Debug, Default, Clone)]
pub struct SegmentGraph {
    pub segments: Vec<String>,
    /// (from, to, via): traffic may flow from -> to via this control.
    pub flows: Vec<(String, String, String)>,
}

/// Reachability proof record. Evidence for the report; cleanup is
/// trivial because nothing was traversed or left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachabilityProof {
    pub path: Vec<String>,
    pub via: Vec<String>,
    /// Always false. The proof is the path's existence.
    pub traversed: bool,
    pub defence: String,
}

impl SegmentGraph {
    pub fn add_segment(&mut self, name: &str) {
        if !self.segments.iter().any(|s| s == name) {
            self.segments.push(name.to_string());
        }
    }

    pub fn add_flow(&mut self, from: &str, to: &str, via: &str) {
        self.flows
            .push((from.to_string(), to.to_string(), via.to_string()));
    }

    /// Prove reachability entry -> target by BFS over allowed flows.
    /// Unknown segments refused; unreachable is an error stating so
    /// (segmentation holding is evidence too, labelled as such).
    pub fn prove_reachable(
        &self,
        entry: &str,
        target: &str,
    ) -> Result<ReachabilityProof, OscpError> {
        for s in [entry, target] {
            if !self.segments.iter().any(|x| x == s) {
                return Err(OscpError::Invalid(format!("unknown segment {s:?}")));
            }
        }
        let mut prev: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut queue = vec![entry.to_string()];
        let mut seen = vec![entry.to_string()];
        while let Some(node) = queue.first().cloned() {
            queue.remove(0);
            if node == target {
                break;
            }
            for (from, to, via) in &self.flows {
                if *from == node && !seen.contains(to) {
                    seen.push(to.clone());
                    prev.insert(to.clone(), (node.clone(), via.clone()));
                    queue.push(to.clone());
                }
            }
        }
        if !seen.iter().any(|s| s == target) {
            return Err(OscpError::Invalid(format!(
                "no allowed-flow path {entry:?} -> {target:?}: segmentation holds on enumerated flows"
            )));
        }
        let mut path = vec![target.to_string()];
        let mut via = Vec::new();
        let mut cur = target.to_string();
        while cur != entry {
            let (p, v) = prev
                .get(&cur)
                .ok_or_else(|| OscpError::Invalid("broken predecessor chain".into()))?;
            via.push(v.clone());
            path.push(p.clone());
            cur = p.clone();
        }
        path.reverse();
        via.reverse();
        Ok(ReachabilityProof {
            path,
            via,
            traversed: false,
            defence: "remove or narrow the cheapest flow on this path; re-prove unreachable"
                .to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> SegmentGraph {
        let mut g = SegmentGraph::default();
        for s in ["internet", "dmz", "app", "db", "vault"] {
            g.add_segment(s);
        }
        g.add_flow("internet", "dmz", "https 443");
        g.add_flow("dmz", "app", "api 8443");
        g.add_flow("app", "db", "postgres 5432");
        g
    }

    #[test]
    fn reachability_proven_without_traversal() {
        let proof = fixture().prove_reachable("internet", "db").unwrap();
        assert_eq!(proof.path, ["internet", "dmz", "app", "db"]);
        assert_eq!(proof.via.len(), 3);
        assert!(!proof.traversed);
    }

    #[test]
    fn segmentation_holding_is_named_evidence() {
        let err = fixture().prove_reachable("internet", "vault").unwrap_err();
        assert!(err.to_string().contains("segmentation holds"));
    }

    #[test]
    fn unknown_segment_refused() {
        assert!(fixture().prove_reachable("internet", "prod").is_err());
        assert!(fixture().prove_reachable("moon", "db").is_err());
    }
}
