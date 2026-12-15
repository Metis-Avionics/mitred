//! CWE loader — weaknesses JSON → [`OntologyCatalog`].
//!
//! CWE's official distribution is XML (`cwec_v5.0.xml`, pinned
//! version `5.0` in `mitred.toml` — see `crate::CWE_VERSION`); the
//! full-XML path is the documented follow-up (no XML dependency in
//! this crate yet — recorded in docs/MATCHGOITHM.md). This loader
//! consumes the JSON weakness form the PoC normalised for
//! `graph/normalized/cwe.json`:
//!
//! ```json
//! {"provenance": {"source": "...", "license": "..."},
//!  "weaknesses": [{"id": "CWE-89", "name": "SQL Injection",
//!                  "mitigations": ["M1049"]}]}
//! ```
//!
//! Ids are validated against the `CWE-` prefix and the doc is a
//! trust boundary: malformed entries are typed rejections.

use mitred_core::MitredError;

use crate::catalog::{CatalogLoadStats, OntologyCatalog, Weakness};
use serde::Deserialize;

/// The parsed CWE weaknesses document (sample normal form).
#[derive(Debug, Clone, Deserialize)]
struct CweDocument {
    /// Provenance header — must exist and name its source.
    provenance: Provenance,
    /// The weakness list.
    #[serde(default)]
    weaknesses: Vec<CweEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct Provenance {
    /// Source identifier, e.g. `cwe.mitre.org` (sample: authored).
    source: String,
    /// Licence string — recorded, not enforced.
    #[serde(default)]
    license: String,
}

#[derive(Debug, Clone, Deserialize)]
struct CweEntry {
    /// Weakness id, `CWE-…`.
    id: String,
    /// Name.
    name: String,
    /// Mitigation ids mapped by the source data.
    #[serde(default)]
    mitigations: Vec<String>,
}

/// Load a CWE weaknesses document into the catalog.
pub fn load(text: &str) -> Result<(OntologyCatalog, CatalogLoadStats), MitredError> {
    let doc: CweDocument = serde_json::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("cwe: document is not valid JSON: {e}")))?;
    assert!(
        !doc.provenance.source.is_empty(),
        "provenance always names its source"
    );
    let mut stats = CatalogLoadStats {
        dataset: "cwe".to_string(),
        objects: doc.weaknesses.len(),
        provenance: format!(
            "{} ({}){}",
            doc.provenance.source,
            doc.provenance.license,
            if doc.provenance.license.is_empty() {
                "licence unset"
            } else {
                ""
            }
        ),
        ..CatalogLoadStats::default()
    };
    let mut catalog = OntologyCatalog::default();
    for entry in doc.weaknesses {
        assert_well_formed(&entry)?;
        let mut mitigations = entry.mitigations.clone();
        for m in &mitigations {
            assert!(!m.is_empty(), "mitigation ids are real ids");
        }
        mitigations.sort();
        mitigations.dedup();
        catalog.weaknesses.push(Weakness {
            id: entry.id,
            name: entry.name,
            mitigations,
        });
        stats.weaknesses += 1;
    }
    catalog.weaknesses.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.assert_shape();
    assert_eq!(stats.objects, stats.weaknesses, "every entry loaded");
    Ok((catalog, stats))
}

/// Validate one entry: `CWE-` prefix, non-empty name.
fn assert_well_formed(entry: &CweEntry) -> Result<(), MitredError> {
    if !entry.id.starts_with("CWE-") {
        return Err(MitredError::InvalidInput(format!(
            "cwe: weak id {:?} lacks the CWE- prefix",
            entry.id
        )));
    }
    if entry.name.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "cwe: weakness {} has no name",
            entry.id
        )));
    }
    assert!(entry.name.len() <= 4096, "name field stays bounded");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../data/samples/cwe-sample.json");

    #[test]
    fn loads_the_sample_weaknesses() {
        let (catalog, stats) = load(SAMPLE).expect("loads");
        catalog.assert_shape();
        assert!(stats.weaknesses >= 2, "sample has weaknesses");
        let w = catalog
            .weaknesses
            .iter()
            .find(|w| w.id == "CWE-89")
            .expect("sample weakness");
        assert_eq!(
            w.name,
            "Improper Neutralization of Special Elements used in an SQL Command"
        );
        assert!(
            SAMPLE.contains("\"provenance\""),
            "provenance rides with the document"
        );
    }

    #[test]
    fn negative_suite_rejects_malformed_documents() {
        assert!(load("not json").is_err());
        let no_provenance = r#"{"weaknesses":[{"id":"CWE-1","name":"x"}]}"#;
        assert!(load(no_provenance).is_err(), "provenance is required");
        let bad_prefix =
            r#"{"provenance":{"source":"s"},"weaknesses":[{"id":"XSS-1","name":"x"}]}"#;
        assert!(load(bad_prefix).is_err());
        let no_name = r#"{"provenance":{"source":"s"},"weaknesses":[{"id":"CWE-1","name":""}]}"#;
        assert!(load(no_name).is_err());
        let empty_doc = r#"{"provenance":{"source":"s"},"weaknesses":[]}"#;
        let (catalog, stats) = load(empty_doc).expect("empty list loads");
        assert!(catalog.weaknesses.is_empty());
        assert_eq!(stats.emitted_total(), 0);
    }

    #[test]
    fn determinism_same_input_same_catalog() {
        let (a, sa) = load(SAMPLE).expect("loads");
        let (b, sb) = load(SAMPLE).expect("loads");
        assert_eq!(a, b);
        assert_eq!(sa.weaknesses, sb.weaknesses);
    }
}
