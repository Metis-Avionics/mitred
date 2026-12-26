//! CAPEC loader — STIX bundle → [`OntologyCatalog`].
//!
//! CAPEC ships as a STIX 2.1 bundle of `attack-pattern` objects with
//! a `capec` external-reference source (mitre/cti, pinned content
//! version `3.9` in `mitred.toml` — see `crate::CAPEC_VERSION`). The
//! pattern's related CWE weaknesses arrive in the sample form as an
//! `x_capec_related_weaknesses` extension field (`["CWE-89", ...]`);
//! full-bundle ingestion keeps the same reader (this is the PoC's
//! `graph/normalized/capec.json` port).
//!
//! This loader is at the trust boundary: a CAPEC object without a
//! MITRE-recognisable id is rejected, never fabricated.

use mitred_core::MitredError;

use crate::catalog::{CatalogLoadStats, OntologyCatalog, Pattern};
use crate::stix::{StixType, parse_bundle};

/// The external-reference source CAPEC uses.
const CAPEC_SOURCE: &str = "capec";

/// Load a CAPEC STIX bundle into the catalog.
pub fn load(bundle_text: &str) -> Result<(OntologyCatalog, CatalogLoadStats), MitredError> {
    let bundle = parse_bundle(bundle_text)?;
    let mut stats = CatalogLoadStats {
        dataset: "capec".to_string(),
        objects: bundle.object_count,
        provenance: format!("STIX bundle {}", bundle.id),
        ..CatalogLoadStats::default()
    };
    let mut catalog = OntologyCatalog::default();
    for obj in &bundle.objects {
        if obj.kind.as_str() != StixType::AttackPattern.as_str() {
            stats.unmapped_objects += 1;
            continue;
        }
        let id = crate::stix::mitre_id(obj, CAPEC_SOURCE).ok_or_else(|| {
            MitredError::InvalidInput(format!(
                "capec: attack-pattern {} has no capec external id",
                obj.id
            ))
        })?;
        let mut related: Vec<String> = Vec::new();
        if let Some(raw) = obj.extra.get("x_capec_related_weaknesses") {
            let arr = raw.as_array().ok_or_else(|| {
                MitredError::InvalidInput(format!(
                    "capec: pattern {id} x_capec_related_weaknesses is not an array"
                ))
            })?;
            for entry in arr {
                let weakness = entry.as_str().ok_or_else(|| {
                    MitredError::InvalidInput(format!(
                        "capec: pattern {id} related weakness is not a string"
                    ))
                })?;
                if !weakness.starts_with("CWE-") {
                    return Err(MitredError::InvalidInput(format!(
                        "capec: pattern {id} related weakness {weakness:?} is not a CWE id"
                    )));
                }
                related.push(weakness.to_string());
            }
        }
        related.sort();
        related.dedup();
        catalog.patterns.push(Pattern {
            id,
            name: obj.name.clone(),
            related_weaknesses: related,
        });
        stats.patterns += 1;
    }
    catalog.patterns.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.assert_shape();
    assert!(
        stats.objects >= stats.patterns + stats.unmapped_objects,
        "pattern + unmapped counts stay inside the object count"
    );
    Ok((catalog, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../data/samples/capec-sample.json");

    #[test]
    fn loads_the_sample_patterns() {
        let (catalog, stats) = load(SAMPLE).expect("loads");
        catalog.assert_shape();
        assert!(stats.patterns >= 2, "sample has patterns");
        let sqli = catalog
            .patterns
            .iter()
            .find(|p| p.id == "CAPEC-66")
            .expect("sample");
        assert!(sqli.related_weaknesses.contains(&"CWE-89".to_string()));
    }

    #[test]
    fn negative_suite_rejects_broken_objects() {
        // Non-CAPEC envelope.
        assert!(load("{\"type\":\"bundle\",\"id\":\"bundle--x\",\"objects\":[]}\n").is_ok());
        let broken = r#"{"type":"bundle","id":"bundle--x","objects":[
            {"type":"attack-pattern","id":"attack-pattern--a","name":"no external id"}]}"#;
        assert!(load(broken).is_err());
        let non_json = "not json at all";
        assert!(load(non_json).is_err());
    }

    #[test]
    fn determinism_same_input_same_catalog() {
        let (a, sa) = load(SAMPLE).expect("loads");
        let (b, sb) = load(SAMPLE).expect("loads");
        assert_eq!(a, b);
        assert_eq!(sa.patterns, sb.patterns);
    }
}
