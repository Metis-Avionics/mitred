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
use serde::Deserialize;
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
