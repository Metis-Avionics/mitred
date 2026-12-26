//! ATLAS loader — MITRE ATLAS (Adversarial Threat Landscape for AI
//! Systems) → [`OntologyCatalog`].
//!
//! Published form (verified 2026-12-18 against the live source):
//! ATLAS data is authoritative YAML in the `mitre-atlas/atlas-data`
//! GitHub repository, `dist/v6/ATLAS-<version>.yaml`. Content
//! versions are monthly `YYYY.MM` (pinned here: `2026.11`, modified
//! 2026-11-27 — see `crate::ATLAS_VERSION`); the file also carries a
//! `format-version` (`6.2.0` for the pin). Top level: `collection`
//! (with `version`), `matrix`, and id-keyed maps `tactics`
//! (`AML.TA####`), `techniques` (`AML.T####`, sub-techniques
//! `AML.T####.###`), `mitigations` (`AML.M####`), `case-studies`
//! (`AML.CS####`), `entities`, `software`, plus `relationships`
//! keyed by source id — the links live only there (`achieves`
//! technique→tactic, `mitigates` mitigation→technique,
//! `specializes` sub-technique→parent, `employs`
//! case-study→technique, and the recorded-but-unmapped `uses`,
//! `attributed-to`, `reported-by`, `implements`, `sequences`).
//!
//! Closure, stated plainly: this crate has no YAML dependency (the
//! CWE loader's XML closure is the precedent), so the loader
//! consumes the JSON normal form of that YAML — same keys, same
//! nesting; YAML→JSON conversion belongs to the `ingest_all` fetch
//! half, which remains scaffold. `data/samples/atlas-sample.json`
//! is an AUTHORED SAMPLE subset in that form (ids/names/edges
//! checked against the 2026.11 release), never vendored ATLAS data
//! and never to be reported as the full corpus.
//!
//! Trust boundary, fail-closed wholesale: the collection version
//! must equal the pin and the format major must be 6, ids must match
//! their `AML.` shapes and their map keys, names must be non-empty,
//! mapped relationship endpoints must exist, and an unknown
//! relationship type is a typed rejection (new ATLAS semantics get
//! reviewed, never silently dropped). Known-but-unmapped content
//! (`entities`, `software`, the five relationship types above) is
//! counted in `unmapped_objects` — recorded, never silent.

use std::collections::BTreeMap;

use mitred_core::MitredError;
use serde::Deserialize;

use crate::ATLAS_VERSION;
use crate::catalog::{
    AtlasCaseStudy, AtlasMitigation, AtlasTactic, AtlasTechnique, CatalogLoadStats, OntologyCatalog,
};

/// ATLAS data-format major version this loader reads (`6.2.0` at
/// the pin). A different major is a typed rejection.
const ATLAS_FORMAT_MAJOR: &str = "6";

/// Relationship types mapped into the catalog.
const MAPPED_RELATIONSHIPS: [&str; 4] = ["achieves", "mitigates", "specializes", "employs"];
/// Relationship types recognised in the 2026.11 data but routed
/// elsewhere / not mapped by this loader — counted, never silent.
const UNMAPPED_RELATIONSHIPS: [&str; 5] = [
    "uses",
    "attributed-to",
    "reported-by",
    "implements",
    "sequences",
];
/// ATLAS technique maturity values in the 2026.11 data.
const MATURITIES: [&str; 3] = ["Feasible", "Demonstrated", "Realized"];

/// The parsed ATLAS document (JSON normal form of the YAML export).
#[derive(Debug, Clone, Deserialize)]
struct AtlasDocument {
    /// Provenance header of the normal form — must name its source
    /// (the authored sample labels itself SAMPLE here).
    provenance: Provenance,
    /// `format-version` of the ATLAS export, e.g. `6.2.0`.
    #[serde(rename = "format-version")]
    format_version: String,
    /// Collection header carrying the content `version` pin check.
    collection: Collection,
    #[serde(default)]
    tactics: BTreeMap<String, AtlasEntry>,
    #[serde(default)]
    techniques: BTreeMap<String, AtlasEntry>,
    #[serde(default)]
    mitigations: BTreeMap<String, AtlasEntry>,
    #[serde(default, rename = "case-studies")]
    case_studies: BTreeMap<String, AtlasEntry>,
    /// Recognised sections this loader does not map — counted.
    #[serde(default)]
    entities: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    software: BTreeMap<String, serde_json::Value>,
    /// Source id → relationship type → edges.
    #[serde(default)]
    relationships: BTreeMap<String, BTreeMap<String, Vec<Relationship>>>,
}

#[derive(Debug, Clone, Deserialize)]
struct Provenance {
    source: String,
    #[serde(default)]
    license: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Collection {
    /// Content version, `YYYY.MM` — must equal [`ATLAS_VERSION`].
    version: String,
    #[serde(default)]
    name: String,
}

/// One tactic / technique / mitigation / case-study entry.
#[derive(Debug, Clone, Deserialize)]
struct AtlasEntry {
    id: String,
    name: String,
    #[serde(default, rename = "object-type")]
    object_type: String,
    /// Techniques only: `Feasible` / `Demonstrated` / `Realized`.
    #[serde(default)]
    maturity: Option<String>,
    /// Case studies only: `Incident` / `Exercise` / `Research` …
    #[serde(default, rename = "type")]
    kind: Option<String>,
    /// Techniques only: ATLAS's ATT&CK cross-mapping, when present.
    #[serde(default, rename = "attack-reference")]
    attack_reference: Option<AttackReference>,
}

#[derive(Debug, Clone, Deserialize)]
struct AttackReference {
    id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Relationship {
    source: String,
    target: String,
    #[serde(rename = "relationship-type")]
    relationship_type: String,
}

/// Load an ATLAS document (JSON normal form) into the catalog.
pub fn load(text: &str) -> Result<(OntologyCatalog, CatalogLoadStats), MitredError> {
    let doc: AtlasDocument = serde_json::from_str(text).map_err(|e| {
        MitredError::InvalidInput(format!("atlas: document is not valid JSON: {e}"))
    })?;
    check_header(&doc)?;
    let mut stats = CatalogLoadStats {
        dataset: "atlas".to_string(),
        // Raw items read: section entries + relationship edges.
        objects: doc.tactics.len()
            + doc.techniques.len()
            + doc.mitigations.len()
            + doc.case_studies.len()
            + doc.entities.len()
            + doc.software.len()
            + doc
                .relationships
                .values()
                .flat_map(|by_type| by_type.values())
                .map(Vec::len)
                .sum::<usize>(),
        provenance: format!(
            "{} ({}) [ATLAS {} format {}]",
            doc.provenance.source,
            if doc.provenance.license.is_empty() {
                "licence unset"
            } else {
                &doc.provenance.license
            },
            doc.collection.version,
            doc.format_version
        ),
        ..CatalogLoadStats::default()
    };
    // Recognised-but-unmapped sections: recorded, never silent.
    stats.unmapped_objects += doc.entities.len() + doc.software.len();

    let mut catalog = OntologyCatalog::default();
    for (key, entry) in &doc.tactics {
        check_entry(key, entry, "tactic", is_tactic_id)?;
        catalog.atlas_tactics.push(AtlasTactic {
            id: entry.id.clone(),
            name: entry.name.clone(),
        });
        stats.atlas_tactics += 1;
    }
    for (key, entry) in &doc.techniques {
        check_entry(key, entry, "technique", is_technique_id)?;
        if let Some(maturity) = &entry.maturity
            && !MATURITIES.contains(&maturity.as_str())
        {
            return Err(MitredError::InvalidInput(format!(
                "atlas: technique {} has unknown maturity {maturity:?}",
                entry.id
            )));
        }
        let attack_reference = match &entry.attack_reference {
            Some(reference) if is_attack_id(&reference.id) => Some(reference.id.clone()),
            Some(reference) => {
                return Err(MitredError::InvalidInput(format!(
                    "atlas: technique {} attack-reference {:?} is not an ATT&CK T-id",
                    entry.id, reference.id
                )));
            }
            None => None,
        };
        catalog.atlas_techniques.push(AtlasTechnique {
            id: entry.id.clone(),
            name: entry.name.clone(),
            tactics: Vec::new(),
            parent: None,
            maturity: entry.maturity.clone(),
            attack_reference,
        });
        stats.atlas_techniques += 1;
    }
    for (key, entry) in &doc.mitigations {
        check_entry(key, entry, "mitigation", is_mitigation_id)?;
        catalog.atlas_mitigations.push(AtlasMitigation {
            id: entry.id.clone(),
            name: entry.name.clone(),
            mitigates: Vec::new(),
        });
        stats.atlas_mitigations += 1;
    }
    for (key, entry) in &doc.case_studies {
        check_entry(key, entry, "case-study", is_case_study_id)?;
        catalog.atlas_case_studies.push(AtlasCaseStudy {
            id: entry.id.clone(),
            name: entry.name.clone(),
            kind: entry.kind.clone(),
            employs: Vec::new(),
        });
        stats.atlas_case_studies += 1;
    }
    apply_relationships(&doc, &mut catalog, &mut stats)?;
    // BTreeMap iteration is already id-sorted; sort anyway so the
    // determinism rule does not rest on the input container.
    catalog.atlas_tactics.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.atlas_techniques.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.atlas_mitigations.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.atlas_case_studies.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.assert_shape();
    assert!(
        stats.objects >= stats.unmapped_objects,
        "unmapped count stays inside the object count"
    );
    Ok((catalog, stats))
}

/// Pin + provenance gate: version mismatch fails closed.
fn check_header(doc: &AtlasDocument) -> Result<(), MitredError> {
    if doc.provenance.source.is_empty() {
        return Err(MitredError::InvalidInput(
            "atlas: provenance must name its source".to_string(),
        ));
    }
    if doc.collection.version != ATLAS_VERSION {
        return Err(MitredError::InvalidInput(format!(
            "atlas: collection version {:?} does not match the pin {ATLAS_VERSION:?} — \
             refusing unpinned ATLAS data (update the pin deliberately)",
            doc.collection.version
        )));
    }
    let major = doc.format_version.split('.').next().unwrap_or_default();
    if major != ATLAS_FORMAT_MAJOR {
        return Err(MitredError::InvalidInput(format!(
            "atlas: format-version {:?} is not major {ATLAS_FORMAT_MAJOR} — \
             refusing a format this loader has not been reviewed against",
            doc.format_version
        )));
    }
    assert!(!doc.collection.name.is_empty() || doc.collection.version == ATLAS_VERSION);
    Ok(())
}

/// One entry: map key == id, id shape, object-type, non-empty name.
fn check_entry(
    key: &str,
    entry: &AtlasEntry,
    object_type: &str,
    id_shape: fn(&str) -> bool,
) -> Result<(), MitredError> {
    if key != entry.id {
        return Err(MitredError::InvalidInput(format!(
            "atlas: {object_type} map key {key:?} != entry id {:?}",
            entry.id
        )));
    }
    if !id_shape(&entry.id) {
        return Err(MitredError::InvalidInput(format!(
            "atlas: {object_type} id {:?} has the wrong AML shape",
            entry.id
        )));
    }
    if !entry.object_type.is_empty() && entry.object_type != object_type {
        return Err(MitredError::InvalidInput(format!(
            "atlas: {} object-type {:?} != section {object_type:?}",
            entry.id, entry.object_type
        )));
    }
    if entry.name.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "atlas: {object_type} {} has no name",
            entry.id
        )));
    }
    assert!(entry.name.len() <= 4096, "name field stays bounded");
    Ok(())
}

/// Wire the `relationships` block into edge lists. Mapped types must
/// resolve both endpoints; known-unmapped types are counted;
/// unknown types are typed rejections.
fn apply_relationships(
    doc: &AtlasDocument,
    catalog: &mut OntologyCatalog,
    stats: &mut CatalogLoadStats,
) -> Result<(), MitredError> {
    for (source_key, by_type) in &doc.relationships {
        for (rel_type, edges) in by_type {
            if UNMAPPED_RELATIONSHIPS.contains(&rel_type.as_str()) {
                stats.unmapped_objects += edges.len();
                continue;
            }
            if !MAPPED_RELATIONSHIPS.contains(&rel_type.as_str()) {
                return Err(MitredError::InvalidInput(format!(
                    "atlas: unknown relationship type {rel_type:?} from {source_key} — \
                     new ATLAS semantics are reviewed, never silently dropped"
                )));
            }
            for edge in edges {
                if edge.source != *source_key || edge.relationship_type != *rel_type {
                    return Err(MitredError::InvalidInput(format!(
                        "atlas: relationship {}/{} disagrees with its map keys {source_key}/{rel_type}",
                        edge.source, edge.relationship_type
                    )));
                }
                apply_edge(catalog, rel_type, &edge.source, &edge.target)?;
            }
        }
    }
    for technique in &mut catalog.atlas_techniques {
        technique.tactics.sort();
        technique.tactics.dedup();
    }
    for mitigation in &mut catalog.atlas_mitigations {
        mitigation.mitigates.sort();
        mitigation.mitigates.dedup();
    }
    for case_study in &mut catalog.atlas_case_studies {
        case_study.employs.sort();
        case_study.employs.dedup();
    }
    Ok(())
}

/// One mapped edge; both endpoints must already exist (fail-closed:
/// a dangling ATLAS edge is rejected, never fabricated or dropped).
fn apply_edge(
    catalog: &mut OntologyCatalog,
    rel_type: &str,
    source: &str,
    target: &str,
) -> Result<(), MitredError> {
    let dangling = |what: &str| {
        MitredError::InvalidInput(format!(
            "atlas: {rel_type} edge {source} -> {target} has no such {what} in the document"
        ))
    };
    match rel_type {
        "achieves" => {
            if !catalog.atlas_tactics.iter().any(|t| t.id == target) {
                return Err(dangling("tactic"));
            }
            let technique = catalog
                .atlas_techniques
                .iter_mut()
                .find(|t| t.id == source)
                .ok_or_else(|| dangling("technique"))?;
            technique.tactics.push(target.to_string());
        }
        "specializes" => {
            if !catalog.atlas_techniques.iter().any(|t| t.id == target) {
                return Err(dangling("parent technique"));
            }
            let technique = catalog
                .atlas_techniques
                .iter_mut()
                .find(|t| t.id == source)
                .ok_or_else(|| dangling("technique"))?;
            if let Some(existing) = &technique.parent {
                if existing != target {
                    return Err(MitredError::InvalidInput(format!(
                        "atlas: technique {source} specializes both {existing} and {target}"
                    )));
                }
            } else {
                technique.parent = Some(target.to_string());
            }
        }
        "mitigates" => {
            if !catalog.atlas_techniques.iter().any(|t| t.id == target) {
                return Err(dangling("technique"));
            }
            let mitigation = catalog
                .atlas_mitigations
                .iter_mut()
                .find(|m| m.id == source)
                .ok_or_else(|| dangling("mitigation"))?;
            mitigation.mitigates.push(target.to_string());
        }
        "employs" => {
            if !catalog.atlas_techniques.iter().any(|t| t.id == target) {
                return Err(dangling("technique"));
            }
            let case_study = catalog
                .atlas_case_studies
                .iter_mut()
                .find(|c| c.id == source)
                .ok_or_else(|| dangling("case study"))?;
            case_study.employs.push(target.to_string());
        }
        other => {
            return Err(MitredError::InvalidInput(format!(
                "atlas: unhandled mapped relationship {other:?}"
            )));
        }
    }
    Ok(())
}

/// `AML.TA` + 4 digits.
fn is_tactic_id(id: &str) -> bool {
    digits_after(id, "AML.TA", 4)
}

/// `AML.T` + 4 digits, optionally `.` + 3 digits (sub-technique).
/// Note `AML.TA…` tactics do not match: after `AML.T` a digit is
/// required, so the tactic prefix cannot leak into techniques.
fn is_technique_id(id: &str) -> bool {
    match id.split_once('.') {
        // "AML.T0051.001" splits at the first dot: "AML" | "T0051.001".
        Some(("AML", rest)) => match rest.split_once('.') {
            Some((base, sub)) => {
                digits_after(base, "T", 4)
                    && sub.len() == 3
                    && sub.bytes().all(|b| b.is_ascii_digit())
            }
            None => digits_after(rest, "T", 4),
        },
        _ => false,
    }
}

/// `AML.M` + 4 digits.
fn is_mitigation_id(id: &str) -> bool {
    digits_after(id, "AML.M", 4)
}

/// `AML.CS` + 4 digits.
fn is_case_study_id(id: &str) -> bool {
    digits_after(id, "AML.CS", 4)
}

/// ATT&CK `T` + 4 digits, optionally `.` + 3 digits.
fn is_attack_id(id: &str) -> bool {
    match id.split_once('.') {
        Some((base, sub)) => {
            digits_after(base, "T", 4) && sub.len() == 3 && sub.bytes().all(|b| b.is_ascii_digit())
        }
        None => digits_after(id, "T", 4),
    }
}

fn digits_after(id: &str, prefix: &str, digits: usize) -> bool {
    id.strip_prefix(prefix)
        .is_some_and(|rest| rest.len() == digits && rest.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../data/samples/atlas-sample.json");

    #[test]
    fn loads_the_authored_sample() {
        let (catalog, stats) = load(SAMPLE).expect("sample loads");
        catalog.assert_shape();
        assert_eq!(stats.dataset, "atlas");
        assert_eq!(stats.atlas_tactics, 4);
        assert_eq!(stats.atlas_techniques, 5);
        assert_eq!(stats.atlas_mitigations, 3);
        assert_eq!(stats.atlas_case_studies, 1);
        assert_eq!(stats.objects, 26, "13 entries + 13 relationship edges");
        assert_eq!(stats.unmapped_objects, 0);
        assert_eq!(stats.emitted_total(), 13);
        assert!(
            stats.provenance.contains("AUTHORED SAMPLE"),
            "the sample labels itself in provenance: {}",
            stats.provenance
        );
        let prompt_injection = catalog.atlas_technique("AML.T0051").expect("sample");
        assert_eq!(prompt_injection.name, "LLM Prompt Injection");
        assert_eq!(prompt_injection.tactics, vec!["AML.TA0005"]);
        assert_eq!(prompt_injection.maturity.as_deref(), Some("Realized"));
        let indirect = catalog.atlas_technique("AML.T0051.001").expect("sample");
        assert_eq!(indirect.parent.as_deref(), Some("AML.T0051"));
        let craft = catalog.atlas_technique("AML.T0043").expect("sample");
        assert_eq!(craft.name, "Craft Adversarial Data");
        assert_eq!(
            catalog.atlas_mitigations_for("AML.T0053").len(),
            2,
            "AML.M0029 + AML.M0030 mitigate AI Agent Tool Invocation"
        );
        assert_eq!(catalog.atlas_case_studies[0].employs, vec!["AML.T0051.001"]);
        // ATLAS never leaks into the ATT&CK fields.
        assert!(catalog.techniques.is_empty());
        assert!(catalog.tactics.is_empty());
        assert!(catalog.mitigations.is_empty());
    }

    #[test]
    fn version_mismatch_fails_closed() {
        let wrong_version = SAMPLE.replace("\"2026.11\"", "\"2026.09\"");
        assert_ne!(wrong_version, SAMPLE);
        let err = load(&wrong_version).expect_err("unpinned version refused");
        assert!(
            format!("{err:?}").contains("does not match the pin"),
            "{err:?}"
        );
        let wrong_format = SAMPLE.replace("\"6.2.0\"", "\"7.0.0\"");
        assert!(load(&wrong_format).is_err(), "format major 7 refused");
        let no_version = SAMPLE.replace("\"version\": \"2026.11\"", "\"version\": \"\"");
        assert!(load(&no_version).is_err(), "missing version refused");
    }

    #[test]
    fn malformed_documents_are_typed_rejections() {
        assert!(load("not json at all").is_err());
        // No provenance header.
        assert!(load(r#"{"format-version":"6.2.0","collection":{"version":"2026.11"}}"#).is_err());
        let head = r#"{"provenance":{"source":"s"},"format-version":"6.2.0",
            "collection":{"version":"2026.11","name":"ATLAS"},"#;
        // Bad AML id shape (ATT&CK id in the ATLAS matrix).
        let bad_id = format!(
            r#"{head}"techniques":{{"T1059":{{"id":"T1059","name":"x","object-type":"technique"}}}}}}"#
        );
        assert!(load(&bad_id).is_err(), "non-AML technique id refused");
        // Tactic id filed as a technique.
        let tactic_as_technique = format!(
            r#"{head}"techniques":{{"AML.TA0005":{{"id":"AML.TA0005","name":"Execution","object-type":"technique"}}}}}}"#
        );
        assert!(load(&tactic_as_technique).is_err());
        // Map key != entry id.
        let key_mismatch = format!(
            r#"{head}"tactics":{{"AML.TA0005":{{"id":"AML.TA0006","name":"x","object-type":"tactic"}}}}}}"#
        );
        assert!(load(&key_mismatch).is_err());
        // Empty name.
        let no_name = format!(
            r#"{head}"tactics":{{"AML.TA0005":{{"id":"AML.TA0005","name":"","object-type":"tactic"}}}}}}"#
        );
        assert!(load(&no_name).is_err());
        // Unknown maturity.
        let bad_maturity = format!(
            r#"{head}"techniques":{{"AML.T0051":{{"id":"AML.T0051","name":"x","maturity":"Certain","object-type":"technique"}}}}}}"#
        );
        assert!(load(&bad_maturity).is_err());
        // Dangling mitigates edge (target technique absent).
        let dangling = format!(
            r#"{head}"mitigations":{{"AML.M0030":{{"id":"AML.M0030","name":"x","object-type":"mitigation"}}}},
               "relationships":{{"AML.M0030":{{"mitigates":[{{"source":"AML.M0030","target":"AML.T9999","relationship-type":"mitigates"}}]}}}}}}"#
        );
        assert!(
            load(&dangling).is_err(),
            "dangling edge refused, not dropped"
        );
        // Unknown relationship type: reviewed, never silently dropped.
        let unknown_rel = format!(
            r#"{head}"relationships":{{"AML.T0051":{{"teleports":[{{"source":"AML.T0051","target":"AML.TA0005","relationship-type":"teleports"}}]}}}}}}"#
        );
        assert!(load(&unknown_rel).is_err());
    }

    #[test]
    fn known_unmapped_content_is_counted_not_silent() {
        let doc = r#"{"provenance":{"source":"s"},"format-version":"6.2.0",
            "collection":{"version":"2026.11","name":"ATLAS"},
            "entities":{"AML.E0005":{"id":"AML.E0005","name":"actor"}},
            "software":{"AML.S0000":{"id":"AML.S0000","name":"tool"}},
            "relationships":{"AML.CS0003":{"attributed-to":[
                {"source":"AML.CS0003","target":"AML.E0005","relationship-type":"attributed-to"}]}}}"#;
        let (catalog, stats) = load(doc).expect("loads with recorded unmapped");
        assert_eq!(stats.objects, 3, "2 entries + 1 edge");
        assert_eq!(
            stats.unmapped_objects, 3,
            "2 sections + 1 edge, all counted"
        );
        assert!(catalog.atlas_techniques.is_empty());
    }

    #[test]
    fn determinism_same_input_same_catalog() {
        let (a, sa) = load(SAMPLE).expect("loads");
        let (b, sb) = load(SAMPLE).expect("loads");
        assert_eq!(a, b);
        assert_eq!(sa, sb);
    }

    /// Heavy / external: load a real ATLAS export converted to the
    /// JSON normal form (YAML -> JSON is the fetch half's job).
    /// `MITRED_ATLAS_JSON=/path/ATLAS-2026.11.json cargo test -p
    /// mitred-ingest atlas -- --ignored`
    #[test]
    #[ignore = "needs a real ATLAS export via MITRED_ATLAS_JSON"]
    fn loads_a_real_atlas_export() {
        let path = std::env::var("MITRED_ATLAS_JSON").expect("MITRED_ATLAS_JSON set");
        let text = std::fs::read_to_string(&path).expect("readable");
        let (catalog, stats) = load(&text).expect("real export loads");
        catalog.assert_shape();
        assert!(stats.atlas_tactics >= 16, "{stats:?}");
        assert!(stats.atlas_techniques >= 200, "{stats:?}");
        assert!(stats.atlas_mitigations >= 40, "{stats:?}");
        assert!(stats.atlas_case_studies >= 80, "{stats:?}");
        assert!(
            catalog.atlas_technique("AML.T0051").is_some(),
            "LLM Prompt Injection in the real matrix"
        );
        eprintln!("real ATLAS load: {stats:?}");
    }

    #[test]
    fn id_shapes_are_exact() {
        assert!(is_tactic_id("AML.TA0005"));
        assert!(!is_tactic_id("AML.T0005"));
        assert!(is_technique_id("AML.T0051"));
        assert!(is_technique_id("AML.T0051.001"));
        assert!(!is_technique_id("AML.TA0005"));
        assert!(!is_technique_id("AML.T0051.01"));
        assert!(!is_technique_id("AML.T051"));
        assert!(is_mitigation_id("AML.M0030"));
        assert!(!is_mitigation_id("AML.M030"));
        assert!(is_case_study_id("AML.CS0020"));
        assert!(is_attack_id("T1596"));
        assert!(is_attack_id("T1059.001"));
        assert!(!is_attack_id("AML.T0051"));
    }
}
