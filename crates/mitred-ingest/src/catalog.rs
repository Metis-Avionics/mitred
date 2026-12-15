//! The ontology catalogue — the loaders' normal form.
//!
//! All four dataset loaders (ATT&CK, D3FEND, CAPEC, CWE) normalise
//! into this structure: tactics, techniques, mitigations, patterns,
//! weaknesses and the defense graph. Downstream stages (the threat
//! graph, the matchgorithm mapping, the report) consume the catalog,
//! never the raw datasets — one shape, one determinism rule:
//! everything is deduplicated and sorted by id at load time, so the
//! same inputs always produce the same catalog.
//!
//! Sample provenance: `data/samples/*` are authored fixtures for the
//! MITRED-ONTOLOGY wave (see docs/MATCHGOITHM.md data-provenance);
//! full pinned bundles remain fetch-on-demand material for later
//! ingestion runs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// An ATT&CK tactic (kill-chain phase), e.g. `TA0002` Execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tactic {
    /// The MITRE id, e.g. `TA0002`.
    pub id: String,
    /// Name, e.g. `Execution`.
    pub name: String,
    /// The kill-chain phase name the techniques reference, e.g.
    /// `execution`.
    pub phase_name: String,
}

/// An ATT&CK technique or sub-technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Technique {
    /// The MITRE id, e.g. `T1059.001`.
    pub id: String,
    /// Name.
    pub name: String,
    /// The tactic id the object's kill-chain phase maps to, when
    /// known.
    pub tactic: Option<String>,
}

/// An ATT&CK mitigation (course-of-action).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigation {
    /// The MITRE id, e.g. `M1054`.
    pub id: String,
    /// Name.
    pub name: String,
    /// Technique ids this mitigation mitigates.
    pub mitigates: Vec<String>,
}

/// A CAPEC attack pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pattern {
    /// The CAPEC id, e.g. `CAPEC-66`.
    pub id: String,
    /// Name.
    pub name: String,
    /// Related CWE weakness ids, e.g. `["CWE-89"]`.
    pub related_weaknesses: Vec<String>,
}

/// A CWE weakness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Weakness {
    /// The CWE id, e.g. `CWE-89`.
    pub id: String,
    /// Name.
    pub name: String,
    /// Mitigation ids mapped by the source data, when present.
    pub mitigations: Vec<String>,
}

/// A D3FEND defensive technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Defense {
    /// The D3FEND identifier, e.g. `d3f:DiskEncryption` (the ontology
    /// class name form the OWL uses).
    pub id: String,
    /// Human label.
    pub label: String,
    /// ATT&CK technique ids this defense counters — the edges come
    /// from D3FEND's published inference output (the OWL itself
    /// asserts no direct ATT&CK links; see docs/sources.md).
    pub counters: Vec<String>,
}

/// The loaded ontology, ready for the graph/mapping stages.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OntologyCatalog {
    /// Tactics, sorted by id.
    pub tactics: Vec<Tactic>,
    /// Techniques, sorted by id.
    pub techniques: Vec<Technique>,
    /// ATT&CK mitigations, sorted by id.
    pub mitigations: Vec<Mitigation>,
    /// CAPEC patterns, sorted by id.
    pub patterns: Vec<Pattern>,
    /// CWE weaknesses, sorted by id.
    pub weaknesses: Vec<Weakness>,
    /// D3FEND defenses, sorted by id.
    pub defenses: Vec<Defense>,
}

impl OntologyCatalog {
    /// Merge another catalog into this one (several dataset samples
    /// load together); deduplicates by id (first occurrence wins) and
    /// keeps the sort order. Defense `counters` lists merge as sets.
    pub fn merge(&mut self, other: OntologyCatalog) {
        self.tactics = merge_items(&self.tactics, other.tactics, |t| t.id.as_str());
        self.techniques = merge_items(&self.techniques, other.techniques, |t| t.id.as_str());
        self.patterns = merge_items(&self.patterns, other.patterns, |p| p.id.as_str());
        self.weaknesses = merge_items(&self.weaknesses, other.weaknesses, |w| w.id.as_str());
        self.mitigations = merge_items(&self.mitigations, other.mitigations, |m| m.id.as_str());
        self.defenses = merge_defenses(&self.defenses, other.defenses);
        self.assert_shape();
    }

    /// Structural sanity: sorted, unique ids, non-empty id fields.
    /// Called after every load — a violation is a loader bug, so it
    /// panics loudly rather than propagating invented data.
    pub fn assert_shape(&self) {
        assert_sorted_unique(&self.tactics, |t| t.id.as_str(), "tactics");
        assert_sorted_unique(&self.techniques, |t| t.id.as_str(), "techniques");
        assert_sorted_unique(&self.mitigations, |m| m.id.as_str(), "mitigations");
        assert_sorted_unique(&self.patterns, |p| p.id.as_str(), "patterns");
        assert_sorted_unique(&self.weaknesses, |w| w.id.as_str(), "weaknesses");
        assert_sorted_unique(&self.defenses, |d| d.id.as_str(), "defenses");
        for t in &self.techniques {
            assert!(!t.id.is_empty(), "technique ids are never empty");
            assert!(!t.name.is_empty(), "technique names are never empty");
        }
        for d in &self.defenses {
            for c in &d.counters {
                assert!(!c.is_empty(), "defense counters target real ids");
            }
        }
    }
}

/// Per-dataset load counts, recorded in the ingest report — the
/// honesty numbers (what loaded, what was deliberately unmapped).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogLoadStats {
    /// Dataset name: `attack`, `d3fend`, `capec`, `cwe`.
    pub dataset: String,
    /// Raw objects / lines the loader read (the trust boundary count).
    pub objects: usize,
    /// Techniques emitted.
    pub techniques: usize,
    /// Tactics emitted.
    pub tactics: usize,
    /// Mitigations emitted.
    pub mitigations: usize,
    /// Patterns (CAPEC) emitted.
    pub patterns: usize,
    /// Weaknesses (CWE) emitted.
    pub weaknesses: usize,
    /// Defenses (D3FEND) emitted.
    pub defenses: usize,
    /// Objects recognised but routed elsewhere / not mapped by this
    /// loader — recorded, never silently skipped.
    pub unmapped_objects: usize,
    /// ATT&CK mitigation stubs carried under
    /// `x_mitre_deprecated: true` — recorded skip accounting, never
    /// admitted mitigations. The full 20.1 enterprise bundle proves
    /// the shape: its 268 courses-of-action are 44 M-id mitigation
    /// records plus 224 such stubs whose external references carry
    /// technique (T…) ids (see the `attack` loader's invariant).
    #[serde(default)]
    pub deprecated_stubs: usize,
    /// The provenance string the source document carries (source +
    /// licence when present) — recorded with every load.
    #[serde(default)]
    pub provenance: String,
}

impl CatalogLoadStats {
    /// Everything this loader emitted, in one number — the sanity
    /// figure the report prints beside the raw object count.
    #[must_use]
    pub fn emitted_total(&self) -> usize {
        assert!(
            self.objects >= self.unmapped_objects,
            "unmapped objects can never exceed what was read"
        );
        self.techniques
            + self.tactics
            + self.mitigations
            + self.patterns
            + self.weaknesses
            + self.defenses
    }
}

/// Look up one technique by id (second impl block — the struct sits
/// between the blocks because both define it).
impl OntologyCatalog {
    #[must_use]
    pub fn technique(&self, id: &str) -> Option<&Technique> {
        assert!(!id.is_empty(), "lookups use non-empty ids");
        self.techniques.iter().find(|t| t.id == id)
    }

    /// Look up one defense by id.
    #[must_use]
    pub fn defense(&self, id: &str) -> Option<&Defense> {
        assert!(!id.is_empty(), "lookups use non-empty ids");
        self.defenses.iter().find(|d| d.id == id)
    }

    /// The defenses countering a technique — the D3FEND side of the
    /// coverage-honesty line the report prints.
    #[must_use]
    pub fn defenses_for(&self, technique_id: &str) -> Vec<Defense> {
        assert!(!technique_id.is_empty(), "technique ids are never empty");
        self.defenses
            .iter()
            .filter(|d| d.counters.iter().any(|c| *c == technique_id))
            .cloned()
            .collect()
    }

    /// Counters a technique has, deduplicated across defenses.
    #[must_use]
    pub fn counter_techniques(&self) -> usize {
        self.defenses.iter().map(|d| d.counters.len()).sum()
    }
}

/// Merge id-keyed items: first occurrence wins, output sorted by id.
fn merge_items<T: Clone, F>(left: &[T], right: Vec<T>, id_of: F) -> Vec<T>
where
    F: Fn(&T) -> &str,
{
    let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
    let mut out: Vec<T> = Vec::with_capacity(left.len() + right.len());
    for item in left.iter().chain(right.iter()) {
        let id = id_of(item);
        if seen.insert(id, ()).is_none() {
            out.push(item.clone());
        }
    }
    out.sort_by(|a, b| id_of(a).cmp(id_of(b)));
    assert!(
        {
            let mut ok = true;
            for w in out.windows(2) {
                if id_of(&w[0]) >= id_of(&w[1]) {
                    ok = false;
                }
            }
            ok
        },
        "merged items are strictly sorted"
    );
    out
}

/// Defense merge additionally unions `counters` as a sorted set.
fn merge_defenses(left: &[Defense], right: Vec<Defense>) -> Vec<Defense> {
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut out: Vec<Defense> = Vec::with_capacity(left.len() + right.len());
    for mut item in left.iter().cloned().chain(right) {
        assert!(!item.id.is_empty(), "defense ids are never empty");
        match ids.get(&item.id).copied() {
            Some(ix) => {
                let mut seen: BTreeMap<String, ()> = BTreeMap::new();
                for c in &out[ix].counters {
                    seen.insert(c.clone(), ());
                }
                for c in item.counters.drain(..) {
                    assert!(!c.is_empty(), "counters target real ids");
                    if seen.insert(c.clone(), ()).is_none() {
                        out[ix].counters.push(c);
                    }
                }
                out[ix].counters.sort();
            }
            None => {
                item.counters.sort();
                item.counters.dedup();
                ids.insert(item.id.clone(), out.len());
                out.push(item);
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Sorted + unique assertion over each item's `id` field.
fn assert_sorted_unique<T, F>(items: &[T], id_of: F, label: &str)
where
    F: Fn(&T) -> &str,
{
    let mut prev: Option<&str> = None;
    for item in items {
        let id = id_of(item);
        assert!(!id.is_empty(), "{label} ids are never empty");
        if let Some(p) = prev {
            assert!(
                p < id,
                "{label} must be sorted with unique ids (saw {p} then {id})"
            );
        }
        prev = Some(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_techniques() -> Vec<Technique> {
        vec![
            Technique {
                id: "T1071.001".into(),
                name: "Web Protocols".into(),
                tactic: Some("TA0011".into()),
            },
            Technique {
                id: "T1110.001".into(),
                name: "Password Guessing".into(),
                tactic: Some("TA0006".into()),
            },
        ]
    }

    #[test]
    fn shape_assertions_hold_for_sorted_input() {
        let catalog = OntologyCatalog {
            techniques: sample_techniques(),
            ..OntologyCatalog::default()
        };
        catalog.assert_shape();
        assert_eq!(
            catalog.technique("T1110.001").map(|t| t.name.as_str()),
            Some("Password Guessing")
        );
        assert!(catalog.technique("T0000").is_none());
        assert!(catalog.defense("d3f:Nope").is_none());
    }

    #[test]
    fn merge_dedups_and_keeps_order() {
        let mut catalog = OntologyCatalog {
            techniques: sample_techniques(),
            ..Default::default()
        };
        let other = OntologyCatalog {
            techniques: vec![
                Technique {
                    id: "T1059.001".into(),
                    name: "PowerShell".into(),
                    tactic: None,
                },
                Technique {
                    id: "T1071.001".into(),
                    name: "duplicate".into(),
                    tactic: None,
                },
            ],
            defenses: vec![
                Defense {
                    id: "d3f:DiskEncryption".into(),
                    label: "Disk Encryption".into(),
                    counters: vec!["T1110.001".into()],
                },
                Defense {
                    id: "d3f:DiskEncryption".into(),
                    label: "dup".into(),
                    counters: vec!["T1071.001".into(), "T1110.001".into()],
                },
            ],
            ..Default::default()
        };
        catalog.merge(other);
        catalog.assert_shape();
        let ids: Vec<&str> = catalog.techniques.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["T1059.001", "T1071.001", "T1110.001"]);
        assert_eq!(
            catalog
                .technique("T1071.001")
                .as_ref()
                .map(|t| t.name.as_str()),
            Some("Web Protocols"),
            "first occurrence wins"
        );
        let disk = catalog.defense("d3f:DiskEncryption").expect("merged");
        assert_eq!(
            disk.counters,
            vec!["T1071.001", "T1110.001"],
            "counters union as a sorted set"
        );
        assert_eq!(catalog.defenses_for("T1110.001").len(), 1);
        assert!(catalog.defenses_for("T9999").is_empty());
        assert_eq!(catalog.counter_techniques(), 2);
    }

    #[test]
    fn empty_catalog_is_valid() {
        let catalog = OntologyCatalog::default();
        catalog.assert_shape();
        assert_eq!(catalog.counter_techniques(), 0);
        assert!(catalog.techniques.is_empty());
        assert!(catalog.defenses.is_empty());
    }
}
