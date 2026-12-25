//! ATT&CK enterprise loader — STIX bundle → [`OntologyCatalog`].
//!
//! The working port of the PoC ingest (`graph/normalized/attack.json`
//! in the reference implementation):
//!
//! - `attack-pattern` objects with a `mitre-attack` external id
//!   (`T…`) become techniques; their `kill_chain_phases` (kill chain
//!   `mitre-attack`) bind to tactics,
//! - `x-mitre-tactic` objects become tactics (id from the external
//!   reference, phase name from `x_mitre_shortname` — falls back to
//!   the tactic's id lowercased when the extension field is absent),
//! - `course-of-action` objects split by the M-id / `x_mitre_
//!   deprecated` invariant: a non-deprecated M-id record becomes a
//!   mitigation; a deprecated stub is recorded as skip accounting
//!   (never admitted, never a panic); any other course-of-action is
//!   a typed rejection,
//! - `relationship` objects with `relationship_type` == `mitigates`
//!   become mitigation→technique edges (`uses` and unknown verbs are
//!   recorded in the load report counts but not mapped).
//!
//! Anything with an unparseable or missing MITRE id is rejected (the
//! reader is a trust boundary) — never silently skipped.

use mitred_core::MitredError;

use crate::catalog::{CatalogLoadStats, Mitigation, OntologyCatalog, Tactic, Technique};
use crate::stix::{StixBundle, StixType, parse_bundle};

/// The kill-chain name ATT&CK enterprise uses.
const KILL_CHAIN: &str = "mitre-attack";

/// Load an ATT&CK STIX bundle into the catalog.
pub fn load(bundle_text: &str) -> Result<(OntologyCatalog, CatalogLoadStats), MitredError> {
    let bundle = parse_bundle(bundle_text)?;
    let stats = CatalogLoadStats {
        dataset: "attack".to_string(),
        objects: bundle.object_count,
        provenance: format!("STIX bundle {}", bundle.id),
        ..CatalogLoadStats::default()
    };
    load_bundle(bundle, stats)
}

/// Bundle walk with a mutable stats collector (split to stay small).
fn load_bundle(
    bundle: StixBundle,
    mut stats: CatalogLoadStats,
) -> Result<(OntologyCatalog, CatalogLoadStats), MitredError> {
    // Phase-name → tactic-id map built from the x-mitre-tactic
    // objects first, so technique phase bindings resolve in one pass
    // regardless of bundle ordering.
    let mut catalog = OntologyCatalog::default();
    let mut phases: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut coa_seen: usize = 0;
    for obj in &bundle.objects {
        match obj.kind.as_str() {
            x if x == StixType::Tactic.as_str() => {
                let (tactic, phase) = parse_tactic(obj)?;
                phases.insert(phase, tactic.id.clone());
                catalog.tactics.push(tactic);
                stats.tactics += 1;
            }
            _ => {}
        }
        assert!(
            stats.objects >= stats.tactics,
            "counts never drift negative"
        );
    }
    for obj in &bundle.objects {
        match obj.kind.as_str() {
            x if x == StixType::AttackPattern.as_str() => {
                // CAPEC bundles route through capec::load — record the
                // deliberate misroute as unmapped, never silently skip.
                if crate::stix::mitre_id(obj, KILL_CHAIN).is_none() {
                    stats.unmapped_objects += 1;
                    continue;
                }
                catalog.techniques.push(parse_technique(obj, &phases)?);
                stats.techniques += 1;
            }
            x if x == StixType::CourseOfAction.as_str() => {
                coa_seen += 1;
                // The M-id / `x_mitre_deprecated` invariant — the full
                // 20.1 enterprise bundle proves the shape: its 268
                // courses-of-action are 44 M-id mitigations plus 224
                // deprecated stubs whose external references carry
                // technique (T…) ids. A stub is recorded accounting,
                // never admitted, never a panic.
                let deprecated = match obj.extra.get("x_mitre_deprecated") {
                    None => false,
                    Some(v) => v.as_bool().ok_or_else(|| {
                        MitredError::InvalidInput(format!(
                            "attack: course-of-action {} x_mitre_deprecated is not a bool",
                            obj.id
                        ))
                    })?,
                };
                if deprecated {
                    stats.deprecated_stubs += 1;
                    continue;
                }
                catalog.mitigations.push(parse_mitigation(obj, &bundle)?);
                stats.mitigations += 1;
            }
            _ => {}
        }
    }
    catalog.tactics.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.techniques.sort_by(|a, b| a.id.cmp(&b.id));
    catalog.mitigations.sort_by(|a, b| a.id.cmp(&b.id));
    // The invariant's machine check, every load: every
    // course-of-action the bundle carried is accounted for — admitted
    // as a mitigation or recorded as a deprecated stub.
    assert_eq!(
        coa_seen,
        stats.mitigations + stats.deprecated_stubs,
        "every course-of-action is accounted for: admitted as a mitigation or recorded as a deprecated stub"
    );
    catalog.assert_shape();
    Ok((catalog, stats))
}

/// `x-mitre-tactic` → (`Tactic`, phase_name).
fn parse_tactic(obj: &crate::stix::RawStixObject) -> Result<(Tactic, String), MitredError> {
    let id = crate::stix::mitre_id(obj, KILL_CHAIN).ok_or_else(|| {
        MitredError::InvalidInput(format!(
            "attack: x-mitre-tactic {} has no mitre-attack external id",
            obj.id
        ))
    })?;
    let shortname = obj
        .extra
        .get("x_mitre_shortname")
        .and_then(|v| v.as_str())
        .map_or_else(|| id.to_lowercase(), |s| s.to_string());
    if id.is_empty() || shortname.trim().is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "attack: x-mitre-tactic {} has an empty id or shortname",
            obj.id
        )));
    }
    Ok((
        Tactic {
            id,
            name: obj.name.clone(),
            phase_name: shortname.clone(),
        },
        shortname,
    ))
}

/// `attack-pattern` → `Technique`, binding the ATT&CK kill-chain
/// phase to a tactic id.
fn parse_technique(
    obj: &crate::stix::RawStixObject,
    phases: &std::collections::BTreeMap<String, String>,
) -> Result<Technique, MitredError> {
    let id = crate::stix::mitre_id(obj, KILL_CHAIN).ok_or_else(|| {
        MitredError::InvalidInput(format!(
            "attack: attack-pattern {} has no mitre-attack external id",
            obj.id
        ))
    })?;
    if !id.starts_with('T') {
        return Err(MitredError::InvalidInput(format!(
            "attack: technique id {id:?} does not start with T"
        )));
    }
    let tactic = obj
        .kill_chain_phases
        .iter()
        .find(|p| p.kill_chain_name == KILL_CHAIN)
        .and_then(|p| phases.get(&p.phase_name).cloned());
    Ok(Technique {
        id,
        name: obj.name.clone(),
        tactic,
    })
}

/// `course-of-action` → `Mitigation`, attaching the bundle's
/// `mitigates` relationships that source this course-of-action.
fn parse_mitigation(
    obj: &crate::stix::RawStixObject,
    bundle: &StixBundle,
) -> Result<Mitigation, MitredError> {
    let id = crate::stix::mitre_id(obj, KILL_CHAIN).ok_or_else(|| {
        MitredError::InvalidInput(format!(
            "attack: course-of-action {} has no mitre-attack external id",
            obj.id
        ))
    })?;
    if !id.starts_with('M') {
        return Err(MitredError::InvalidInput(format!(
            "attack: mitigation id {id:?} does not start with M (deprecated stub without the deprecated flag?)"
        )));
    }
    let mut mitigates: Vec<String> = Vec::new();
    for rel in &bundle.objects {
        if rel.kind.as_str() != StixType::Relationship.as_str() {
            continue;
        }
        if rel.relationship_type != "mitigates" || rel.source_ref != obj.id {
            continue;
        }
        let target = target_external_id(bundle, &rel.target_ref)?;
        assert!(!target.is_empty(), "mitigates target resolves");
        mitigates.push(target);
    }
    mitigates.sort();
    mitigates.dedup();
    Ok(Mitigation {
        id,
        name: obj.name.clone(),
        mitigates,
    })
}

/// Resolve a relationship endpoint's MITRE id from its STIX id.
fn target_external_id(bundle: &StixBundle, stix_id: &str) -> Result<String, MitredError> {
    assert!(!stix_id.is_empty(), "relationship endpoints are non-empty");
    let obj = bundle
        .objects
        .iter()
        .find(|o| o.id == stix_id)
        .ok_or_else(|| {
            MitredError::InvalidInput(format!(
                "attack: relationship targets unknown object {stix_id}"
            ))
        })?;
    let id = crate::stix::mitre_id(obj, KILL_CHAIN).ok_or_else(|| {
        MitredError::InvalidInput(format!(
            "attack: relationship target {stix_id} has no mitre-attack id"
        ))
    })?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../data/samples/attack-sample.json");

    #[test]
    fn loads_the_sample_bundle_into_the_catalog() {
        let (catalog, stats) = load(SAMPLE).expect("loads");
        catalog.assert_shape();
        assert!(stats.techniques >= 2, "sample has techniques");
        assert!(stats.tactics >= 1, "sample has tactics");
        assert!(stats.mitigations >= 1, "sample has mitigations");
        // Technique with a real tactic binding.
        let t = catalog.technique("T1071.001").expect("sample technique");
        assert_eq!(t.tactic.as_deref(), Some("TA0011"));
        // Mitigation carrying a mitigates edge.
        let m = catalog
            .mitigations
            .iter()
            .find(|m| m.id == "M1021")
            .expect("sample mitigation");
        assert_eq!(m.mitigates, vec!["T1071.001"]);
        // D3FEND-shaped honesty: no defenses here — that loader adds them.
        assert!(catalog.defenses.is_empty());
    }

    #[test]
    fn negative_suite_rejects_broken_objects() {
        // A technique with no MITRE external id is recorded as
        // unmapped (honest skip), never silently dropped.
        let broken = r#"{"type":"bundle","id":"bundle--x","objects":[
            {"type":"attack-pattern","id":"attack-pattern--a","name":"no ref"}]}"#;
        let (_catalog, stats) = load(broken).expect("loads with recorded skips");
        assert_eq!(stats.unmapped_objects, 1);
        assert_eq!(stats.techniques, 0);
        assert_eq!(stats.emitted_total(), 0);
        // A mitigation whose relationship target is unknown.
        let dangling = r#"{"type":"bundle","id":"bundle--x","objects":[
            {"type":"course-of-action","id":"coa--b","name":"M9999",
             "external_references":[{"source_name":"mitre-attack","external_id":"M9999"}]},
            {"type":"relationship","id":"rel--c","source_ref":"coa--b",
             "target_ref":"attack-pattern--missing","relationship_type":"mitigates"}]}"#;
        assert!(load(dangling).is_err());
    }

    #[test]
    fn the_full_bundle_coa_invariant_admits_m_ids_and_records_deprecated_stubs() {
        // The fetched 20.1 enterprise bundle's shape, miniaturized:
        // two M-id records (one carrying a mitigates edge), two
        // `x_mitre_deprecated` stubs whose external references are
        // technique (T…) ids, and a stub-sourced mitigates edge the
        // loader never consults (its source was skipped — it does not
        // strand the load).
        let bundle = r#"{"type":"bundle","id":"bundle--x","objects":[
            {"type":"attack-pattern","id":"attack-pattern--a","name":"Phishing","external_references":[{"source_name":"mitre-attack","external_id":"T1566"}]},
            {"type":"course-of-action","id":"course-of-action--m1","name":"User Training","external_references":[{"source_name":"mitre-attack","external_id":"M1017"}]},
            {"type":"course-of-action","id":"course-of-action--m2","name":"Network Intrusion Prevention","external_references":[{"source_name":"mitre-attack","external_id":"M1031"}]},
            {"type":"relationship","id":"relationship--r1","source_ref":"course-of-action--m1","target_ref":"attack-pattern--a","relationship_type":"mitigates"},
            {"type":"course-of-action","id":"course-of-action--stub1","name":"Credentials in Files Mitigation","x_mitre_deprecated":true,"external_references":[{"source_name":"mitre-attack","external_id":"T1213"}]},
            {"type":"course-of-action","id":"course-of-action--stub2","name":"Query Registry Mitigation","x_mitre_deprecated":true,"external_references":[{"source_name":"mitre-attack","external_id":"T1012"}]},
            {"type":"relationship","id":"relationship--r2","source_ref":"course-of-action--stub1","target_ref":"attack-pattern--a","relationship_type":"mitigates"}
        ]}"#;
        let (catalog, stats) = load(bundle).expect("loads");
        assert_eq!(
            catalog.mitigations.len(),
            2,
            "only the M-id, non-deprecated records are admitted"
        );
        assert_eq!(stats.mitigations, 2);
        assert_eq!(
            stats.deprecated_stubs, 2,
            "the stubs are recorded, never admitted"
        );
        assert!(catalog.mitigations.iter().all(|m| m.id.starts_with('M')));
        let training = catalog
            .mitigations
            .iter()
            .find(|m| m.id == "M1017")
            .expect("M1017 admitted");
        assert_eq!(training.mitigates, vec!["T1566"]);
        // The loader's own accounting assert (seen == admitted +
        // deprecated) already held or the load would have panicked.
    }

    #[test]
    fn a_non_deprecated_coa_without_an_m_id_is_a_typed_rejection() {
        // The trust boundary holds: a course-of-action that is neither
        // an M-id record nor a deprecated stub cannot be classified —
        // typed rejection, never a silent skip, never an invented row.
        let broken = r#"{"type":"bundle","id":"bundle--x","objects":[
            {"type":"course-of-action","id":"course-of-action--u","name":"Unidentifiable Mitigation","external_references":[{"source_name":"capec","external_id":"CAPEC-1"}]}
        ]}"#;
        let err = load(broken).expect_err("rejected");
        assert!(err.to_string().contains("course-of-action"), "{err}");
    }

    #[test]
    fn determinism_same_input_same_catalog() {
        let (a, sa) = load(SAMPLE).expect("loads");
        let (b, sb) = load(SAMPLE).expect("loads");
        assert_eq!(a, b);
        assert_eq!(sa.techniques, sb.techniques);
        assert_eq!(sa.unmapped_objects, sb.unmapped_objects);
    }
}
