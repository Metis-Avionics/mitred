//! D3FEND loader — published-inference JSONL → [`OntologyCatalog`].
//!
//! The D3FEND source is an OWL ontology; the ATT&CK-facing edges come
//! from its published inference output (see docs/sources.md: the OWL
//! itself asserts no direct ATT&CK links). Full OWL/RDF-XML parsing is
//! the documented follow-up; this loader consumes the normalised
//! JSONL form (one triple per line) that the PoC produced for
//! `graph/normalized/d3fend.json`:
//!
//! ```json
//! {"kind":"provenance","source":"...","license":"..."}
//! {"kind":"defense","id":"d3f:DiskEncryption","label":"Disk Encryption"}
//! {"kind":"counters","defense":"d3f:DiskEncryption","technique":"T1110.001"}
//! ```
//!
//! Every line parses defensively: unknown kinds and malformed lines
//! are typed rejections — the loader trusts nothing, including its
//! own fixtures (negative suite below).

use mitred_core::MitredError;

use crate::catalog::{CatalogLoadStats, Defense, OntologyCatalog};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One JSONL line of the D3FEND inference output.
#[derive(Debug, Clone, Deserialize)]
struct D3fendLine {
    /// Line kind: `provenance`, `defense` or `counters`.
    kind: String,
    /// Defense id (`defense` lines).
    #[serde(default)]
    id: String,
    /// Defense label (`defense` lines).
    #[serde(default)]
    label: String,
    /// Technique id the defense counters (`counters` lines).
    #[serde(default)]
    technique: String,
    /// Defense id the counters edge leaves from (`counters` lines).
    #[serde(default)]
    defense: String,
    /// Provenance string (header line) — recorded, not enforced.
    #[serde(default)]
    source: String,
    #[serde(default)]
    license: String,
}

/// Load a D3FEND JSONL document into the catalog.
pub fn load(text: &str) -> Result<(OntologyCatalog, CatalogLoadStats), MitredError> {
    let mut stats = CatalogLoadStats {
        dataset: "d3fend".to_string(),
        ..CatalogLoadStats::default()
    };
    let mut catalog = OntologyCatalog::default();
    let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut provenance_seen = false;
    for (line_no, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        assert!(line_no <= text.len(), "line index stays in the document");
        let item: D3fendLine = serde_json::from_str(trimmed).map_err(|e| {
            MitredError::InvalidInput(format!("d3fend: bad line {}: {e}", line_no + 1))
        })?;
        match item.kind.as_str() {
            "provenance" => {
                assert!(!item.source.is_empty(), "provenance names its source");
                provenance_seen = true;
                stats.provenance = format!(
                    "{} ({}){}",
                    item.source,
                    item.license,
                    if item.license.is_empty() {
                        "licence unset"
                    } else {
                        ""
                    }
                );
                stats.objects += 1;
            }
            "defense" => {
                if item.id.is_empty() {
                    return Err(MitredError::InvalidInput(format!(
                        "d3fend: defense line {} has no id",
                        line_no + 1
                    )));
                }
                assert!(!item.id.is_empty(), "validated id");
                if by_id
                    .insert(item.id.clone(), catalog.defenses.len())
                    .is_none()
                {
                    catalog.defenses.push(Defense {
                        id: item.id,
                        label: item.label,
                        counters: vec![],
                    });
                    stats.defenses += 1;
                }
                stats.objects += 1;
            }
            "counters" => {
                attach_counter(&mut catalog, &mut by_id, &item, line_no + 1)?;
                stats.objects += 1;
            }
            other => {
                return Err(MitredError::InvalidInput(format!(
                    "d3fend: unknown line kind {other:?} at line {}",
                    line_no + 1
                )));
            }
        }
    }
    catalog.defenses.iter_mut().for_each(|d| {
        d.counters.sort();
        d.counters.dedup();
    });
    catalog.defenses.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.assert_shape();
    if !catalog.defenses.is_empty() && !provenance_seen {
        // Honesty rule: a non-empty D3FEND load carries its
        // provenance line — enforced as a typed rejection.
        return Err(MitredError::InvalidInput(
            "d3fend: non-empty load is missing its provenance line".to_string(),
        ));
    }
    assert!(
        catalog.defenses.is_empty() || provenance_seen,
        "the typed error above keeps this invariant"
    );
    Ok((catalog, stats))
}

/// One SPARQL-JSON term — literals and IRIs both carry `value`.
#[derive(Debug, Clone, Deserialize)]
struct SparqlTerm {
    #[serde(default)]
    value: String,
}

/// The published counter-mapping document (`off_to_def` SPARQL 1.1
/// JSON — the `tools/build_d3fend_counters.py` merge shape).
#[derive(Debug, Deserialize)]
struct SparqlDoc {
    results: SparqlResults,
}

#[derive(Debug, Deserialize)]
struct SparqlResults {
    bindings: Vec<SparqlRow>,
}

/// One SPARQL result binding: var name → term.
type SparqlRow = std::collections::BTreeMap<String, SparqlTerm>;

/// The counter-mapping accounting: every SPARQL binding the document
/// carries is either RESOLVED into a counters edge or RECORDED in one
/// of the three skip classes — nothing invented, nothing silently
/// dropped; these numbers are the record.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CounterMappingStats {
    /// SPARQL result bindings the document carried.
    pub bindings: usize,
    /// Counters edges resolved (defense → technique, the technique
    /// present in the ATT&CK catalog the loader resolved against).
    pub resolved_edges: usize,
    /// Distinct D3FEND defense records emitted.
    pub defenses: usize,
    /// Skips recorded — the row named no defense side (offense-only).
    pub skipped_no_defense: usize,
    /// Skips recorded — the offensive id is a D3FEND-internal counter
    /// id (DE-…), not an ATT&CK technique.
    pub skipped_internal_counter: usize,
    /// Skips recorded — the T-id does not resolve in the ATT&CK
    /// catalog given (another framework's technique, e.g. ICS T08xx).
    pub skipped_technique_not_in_catalog: usize,
}

impl CounterMappingStats {
    /// Every binding, in one number: resolved + all skip classes.
    #[must_use]
    pub fn accounted(&self) -> usize {
        self.resolved_edges
            + self.skipped_no_defense
            + self.skipped_internal_counter
            + self.skipped_technique_not_in_catalog
    }
}

/// The D3FEND published counter mappings → `Defense` rows, resolved
/// against the loaded ATT&CK catalog.
///
/// The document is the merged `off_to_def` SPARQL-JSON the mapping
/// builder assembles (`tools/build_d3fend_counters.py`, the
/// d3fend-counters.json shape): one binding per published
/// inferred-relationship row. Every binding is resolved or recorded
/// (the skip classes in [`CounterMappingStats`]); the emitted rows
/// merge into the catalog snapshot via `OntologyCatalog::merge` —
/// the same normal form the sample loader path carries.
///
/// The full D3FEND OWL JSON-LD itself stays the documented follow-up;
/// the published mappings are the ATT&CK-facing edge material the
/// reports need.
pub fn load_counter_mappings(
    text: &str,
    attack: &OntologyCatalog,
) -> Result<(OntologyCatalog, CounterMappingStats), MitredError> {
    let doc: SparqlDoc = serde_json::from_str(text).map_err(|e| {
        MitredError::InvalidInput(format!("d3fend: counters doc is not SPARQL JSON: {e}"))
    })?;
    let mut stats = CounterMappingStats::default();
    let mut row_catalog = OntologyCatalog::default();
    let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
    for binding in &doc.results.bindings {
        stats.bindings += 1;
        // The offensive side: an ATT&CK technique id (T…) or a
        // D3FEND-internal counter id (DE-…) — the document merges both
        // classes of published row.
        let offense = binding
            .get("off_tech_id")
            .map_or_else(String::new, |t| t.value.clone());
        if !offense.starts_with('T') {
            stats.skipped_internal_counter += 1;
            continue;
        }
        let defense_iri = binding
            .get("def_tech")
            .map_or_else(String::new, |t| t.value.clone());
        if defense_iri.is_empty() {
            stats.skipped_no_defense += 1;
            continue;
        }
        let label = binding
            .get("def_tech_label")
            .map_or_else(String::new, |t| t.value.clone());
        let defense = d3fend_class_id(&defense_iri)?;
        if label.is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "d3fend: counter-mapping row for {defense} ({offense}) carries no def_tech_label"
            )));
        }
        if attack.technique(&offense).is_none() {
            stats.skipped_technique_not_in_catalog += 1;
            continue;
        }
        stats.resolved_edges += 1;
        let ix = match by_id.get(&defense) {
            Some(&ix) => ix,
            None => {
                row_catalog.defenses.push(Defense {
                    id: defense.clone(),
                    label,
                    counters: vec![],
                });
                let ix = row_catalog.defenses.len() - 1;
                by_id.insert(defense.clone(), ix);
                ix
            }
        };
        row_catalog.defenses[ix].counters.push(offense.clone());
        assert!(
            !row_catalog.defenses[ix].counters.is_empty(),
            "resolved edge attached"
        );
    }
    // Same normal form as every loader: dedup + sort + shape check.
    row_catalog.defenses.iter_mut().for_each(|d| {
        d.counters.sort();
        d.counters.dedup();
    });
    row_catalog.defenses.sort_by(|a, b| a.id.cmp(&b.id));
    row_catalog.assert_shape();
    stats.defenses = row_catalog.defenses.len();
    assert_eq!(
        stats.accounted(),
        stats.bindings,
        "every binding is resolved or recorded — the accounting closes"
    );
    Ok((row_catalog, stats))
}

/// The defense id from one D3FEND class IRI — the `d3f:` fragment
/// form the catalog carries (`…/ontologies/d3fend.owl#DiskEncryption`
/// → `d3f:DiskEncryption`). Out-of-namespace classes are typed
/// rejections: the document's contract is D3FEND-only.
fn d3fend_class_id(iri: &str) -> Result<String, MitredError> {
    const ONTOLOGY: &str = "http://d3fend.mitre.org/ontologies/d3fend.owl#";
    if !iri.starts_with(ONTOLOGY) {
        return Err(MitredError::InvalidInput(format!(
            "d3fend: counter-mapping defense IRI is outside the D3FEND ontology: {iri}"
        )));
    }
    let fragment = iri.strip_prefix(ONTOLOGY).expect("prefix checked above");
    if fragment.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "d3fend: counter-mapping defense IRI carries no class fragment: {iri}"
        )));
    }
    Ok(format!("d3f:{fragment}"))
}

/// Attach one counters edge, rejecting unknown defenses.
fn attach_counter(
    catalog: &mut OntologyCatalog,
    by_id: &mut BTreeMap<String, usize>,
    item: &D3fendLine,
    line_no: usize,
) -> Result<(), MitredError> {
    if item.defense.is_empty() || item.technique.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "d3fend: counters line {line_no} must name a defense and a technique"
        )));
    }
    let ix = *by_id.get(&item.defense).ok_or_else(|| {
        MitredError::InvalidInput(format!(
            "d3fend: counters line {line_no} names unknown defense {}",
            item.defense
        ))
    })?;
    assert!(ix < catalog.defenses.len(), "index map stays in range");
    catalog.defenses[ix].counters.push(item.technique.clone());
    assert!(!catalog.defenses[ix].counters.is_empty(), "edge attached");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../data/samples/d3fend-sample.jsonl");

    #[test]
    fn loads_the_sample_graph() {
        let (catalog, stats) = load(SAMPLE).expect("loads");
        catalog.assert_shape();
        assert!(stats.defenses >= 3, "sample has defenses");
        let disk = catalog
            .defense("d3f:DiskEncryption")
            .expect("sample defense");
        assert!(
            !disk.counters.is_empty(),
            "sample defense counters a technique"
        );
        assert!(!catalog.defenses_for("T1110.001").is_empty());
        // The provenance line must exist and carry a source.
        assert!(SAMPLE.contains("\"kind\":\"provenance\""));
    }

    #[test]
    fn negative_suite_rejects_malformed_lines() {
        // Bad JSON.
        assert!(load("{\"kind\": \"defense\" nonsense").is_err());
        // Unknown kind.
        let bad_kind = "{\"kind\":\"totally-unknown\",\"source\":\"x\"}";
        assert!(load(bad_kind).is_err());
        // Defense with no id.
        let no_id = "{\"kind\":\"defense\",\"id\":\"\",\"label\":\"x\"}";
        assert!(load(no_id).is_err());
        // Counters edge to an unknown defense.
        let unknown = "{\"kind\":\"defense\",\"id\":\"d3f:A\",\"label\":\"A\"}\n\
                       {\"kind\":\"counters\",\"defense\":\"d3f:B\",\"technique\":\"T1\"}";
        assert!(load(unknown).is_err());
        // Counters without a technique.
        let no_target = "{\"kind\":\"defense\",\"id\":\"d3f:A\",\"label\":\"A\"}\n\
                         {\"kind\":\"counters\",\"defense\":\"d3f:A\",\"technique\":\"\"}";
        assert!(load(no_target).is_err());
        // Defenses without a provenance line are refused (honesty).
        let bare = "{\"kind\":\"defense\",\"id\":\"d3f:A\",\"label\":\"A\"}";
        assert!(load(bare).is_err());
    }

    #[test]
    fn determinism_same_input_same_catalog() {
        let (a, sa) = load(SAMPLE).expect("loads");
        let (b, sb) = load(SAMPLE).expect("loads");
        assert_eq!(a, b);
        assert_eq!(sa.defenses, sb.defenses);
    }

    #[test]
    fn empty_input_is_an_empty_catalog() {
        let (catalog, stats) = load("").expect("empty loads");
        assert!(catalog.defenses.is_empty());
        assert_eq!(stats.objects, 0);
        assert_eq!(stats.emitted_total(), 0);
    }
}
