//! Architecture-change provenance: a hash-linked event chain plus quad
//! emission into `urn:mitred:graph:gnn` (spec §8). Every structural change
//! is an event naming its parent genome hash(es), operator, and the fitness
//! evidence it was judged on.

use crate::operators::Operator;
use crate::{GNN_GRAPH, sha256_hex};
use serde::{Deserialize, Serialize};

/// One architecture-change event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceEvent {
    pub seq: u64,
    pub generation: u32,
    pub operator: Operator,
    pub parent_hashes: Vec<String>,
    pub child_hash: String,
    pub dataset_snapshot_hash: String,
    pub settled_count: usize,
    /// Fitness evidence for the child, when evaluated at event time.
    pub fitness: Option<f64>,
    pub f1: Option<f64>,
    pub brier: Option<f64>,
    pub complexity: Option<u64>,
    pub previous_event_hash: String,
    pub event_hash: String,
}

impl ProvenanceEvent {
    fn recompute_hash(&self) -> String {
        let fmt_f = |v: Option<f64>| match v {
            Some(x) => format!("{x:.12}"),
            None => "none".to_string(),
        };
        let canonical = format!(
            "mitred-evolve/event/v1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.seq,
            self.generation,
            self.operator.as_str(),
            self.parent_hashes.join(","),
            self.child_hash,
            self.dataset_snapshot_hash,
            self.settled_count,
            fmt_f(self.fitness),
            fmt_f(self.f1),
            fmt_f(self.brier),
            self.complexity
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none".into()),
            self.previous_event_hash,
        );
        sha256_hex(canonical.as_bytes())
    }
}

/// Evidence attached to an event at append time.
#[derive(Debug, Clone, Copy, Default)]
pub struct EventEvidence {
    pub fitness: Option<f64>,
    pub f1: Option<f64>,
    pub brier: Option<f64>,
    pub complexity: Option<u64>,
}

/// The hash-linked chain. Tampering with any earlier event breaks every
/// later hash; [`EventChain::verify`] recomputes the whole chain.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventChain {
    pub events: Vec<ProvenanceEvent>,
}

impl EventChain {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn head_hash(&self) -> String {
        self.events
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| sha256_hex(b"mitred-evolve/event/v1|genesis"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        generation: u32,
        operator: Operator,
        parent_hashes: Vec<String>,
        child_hash: String,
        dataset_snapshot_hash: &str,
        settled_count: usize,
        evidence: EventEvidence,
    ) -> &ProvenanceEvent {
        let seq = self.events.len() as u64;
        let previous_event_hash = self.head_hash();
        let mut event = ProvenanceEvent {
            seq,
            generation,
            operator,
            parent_hashes,
            child_hash,
            dataset_snapshot_hash: dataset_snapshot_hash.to_string(),
            settled_count,
            fitness: evidence.fitness,
            f1: evidence.f1,
            brier: evidence.brier,
            complexity: evidence.complexity,
            previous_event_hash,
            event_hash: String::new(),
        };
        event.event_hash = event.recompute_hash();
        self.events.push(event);
        self.events.last().expect("just pushed")
    }

    /// Recompute sequence, linkage, and every hash. Fail-closed boolean:
    /// any mismatch means the chain is broken evidence.
    pub fn verify(&self) -> bool {
        let mut previous = sha256_hex(b"mitred-evolve/event/v1|genesis");
        for (i, event) in self.events.iter().enumerate() {
            if event.seq != i as u64
                || event.previous_event_hash != previous
                || event.event_hash != event.recompute_hash()
            {
                return false;
            }
            previous = event.event_hash.clone();
        }
        true
    }

    /// Deterministic N-Quads emission into `urn:mitred:graph:gnn`.
    pub fn to_quads(&self) -> String {
        let mut out = String::new();
        for e in &self.events {
            let subject = format!("<urn:mitred:gnn:genome:{}>", e.child_hash);
            let graph = format!("<{GNN_GRAPH}>");
            let mut line = |predicate: &str, object: String| {
                out.push_str(&format!(
                    "{subject} <urn:mitred:gnn:{predicate}> {object} {graph} .\n"
                ));
            };
            for parent in &e.parent_hashes {
                line("derivedFrom", format!("<urn:mitred:gnn:genome:{parent}>"));
            }
            line("viaOperator", literal(e.operator.as_str()));
            line("inGeneration", literal(&e.generation.to_string()));
            line("datasetSnapshot", literal(&e.dataset_snapshot_hash));
            line("settledCount", literal(&e.settled_count.to_string()));
            if let Some(v) = e.fitness {
                line("fitness", literal(&format!("{v:.12}")));
            }
            if let Some(v) = e.f1 {
                line("f1", literal(&format!("{v:.12}")));
            }
            if let Some(v) = e.brier {
                line("brier", literal(&format!("{v:.12}")));
            }
            if let Some(v) = e.complexity {
                line("complexity", literal(&v.to_string()));
            }
            line("eventHash", literal(&e.event_hash));
            line("previousEventHash", literal(&e.previous_event_hash));
        }
        out
    }
}

fn literal(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Genome, sha256_hex};

    fn make_chain() -> EventChain {
        let snapshot = sha256_hex(b"snapshot");
        let parent = Genome::default_genome();
        let child = Genome {
            layers: 3,
            ..parent
        };
        let mut chain = EventChain::new();
        chain.append(
            0,
            Operator::Initial,
            vec![],
            parent.hash(),
            &snapshot,
            120,
            EventEvidence {
                fitness: Some(0.5),
                f1: Some(0.4),
                brier: Some(0.2),
                complexity: Some(parent.complexity()),
            },
        );
        chain.append(
            1,
            Operator::Grow,
            vec![parent.hash()],
            child.hash(),
            &snapshot,
            120,
            EventEvidence {
                fitness: Some(0.55),
                f1: Some(0.45),
                brier: Some(0.18),
                complexity: Some(child.complexity()),
            },
        );
        chain
    }

    #[test]
    fn chain_verifies_and_links() {
        let chain = make_chain();
        assert!(chain.verify());
        assert_eq!(
            chain.events[1].previous_event_hash,
            chain.events[0].event_hash
        );
        assert_eq!(chain.head_hash(), chain.events[1].event_hash);
    }

    #[test]
    fn tampering_breaks_verification() {
        let mut chain = make_chain();
        chain.events[0].fitness = Some(0.99);
        assert!(!chain.verify());
        let mut chain = make_chain();
        chain.events[1].parent_hashes = vec![sha256_hex(b"forged")];
        assert!(!chain.verify());
    }

    #[test]
    fn quads_carry_graph_parent_operator_and_evidence() {
        let chain = make_chain();
        let quads = chain.to_quads();
        assert!(quads.contains("<urn:mitred:graph:gnn>"));
        assert!(quads.contains("<urn:mitred:gnn:derivedFrom>"));
        assert!(quads.contains("\"grow\""));
        assert!(quads.contains("<urn:mitred:gnn:datasetSnapshot>"));
        assert!(quads.contains("<urn:mitred:gnn:eventHash>"));
        // Every line is a quad in the gnn graph.
        for line in quads.lines() {
            assert!(line.ends_with("<urn:mitred:graph:gnn> ."), "{line}");
        }
        // Deterministic emission.
        assert_eq!(quads, chain.to_quads());
    }
}
