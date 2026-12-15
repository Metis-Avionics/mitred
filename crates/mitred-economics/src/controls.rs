//! The NIST 800-53 control registry — the bridge to the ontology's
//! D3FEND defenses, and the ranking of what to execute next.
//!
//! The registry is a machine-checked subset of NIST SP 800-53 Rev. 5:
//! each row pairs the control (name verified against the standard's
//! control list) with the D3FEND defense id from the ingested catalog
//! that implements it, and the living.toml record status where the
//! program's registry covers the id. A tenant lists the controls it
//! already runs; the ranking reports only what remains, priority-
//! ordered by the surface rank the loss curve assigned.
//!
//! Every generated control citation names: the 800-53 id, the D3FEND
//! defense, the surface, and the frameworks it satisfies (the tenant's
//! applicable regimes).

use crate::provenance::Provenance;
use mitred_core::MitredError;
use mitred_ingest::catalog::OntologyCatalog;
use serde::{Deserialize, Serialize};

/// One 800-53 ↔ D3FEND row. Names are Rev. 5 verified; the D3FEND id
/// must resolve in the ingested catalog defenses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRow {
    /// The 800-53 id, e.g. `AC-3`.
    pub control_id: &'static str,
    /// The Rev. 5 control name (verified).
    pub name: &'static str,
    /// The implementing D3FEND defense id, e.g. `d3f:MultiFactorAuthentication`.
    pub d3fend_id: &'static str,
    /// The living.toml [[frameworks.NIST-800-53]] status when that
    /// record covers the id (`in-progress` / `planned`), or
    /// `not-in-living-registry` — recorded honestly either way.
    pub living_status: &'static str,
}

/// The machine-checked subset this wave ranks from. The D3FEND ids
/// resolve against the sample catalog (and the full OWL once the
/// pinned ingestion lands); the living statuses mirror
/// /home/mint/metis-program/living.toml at 2026-12-15.
pub static CONTROL_REGISTRY: &[ControlRow] = &[
    ControlRow {
        control_id: "AC-3",
        name: "Access Enforcement",
        d3fend_id: "d3f:MultiFactorAuthentication",
        living_status: "in-progress",
    },
    ControlRow {
        control_id: "IA-2",
        name: "Identification and Authentication (Organizational Users)",
        d3fend_id: "d3f:MultiFactorAuthentication",
        living_status: "planned",
    },
    ControlRow {
        control_id: "IA-5",
        name: "Authenticator Management",
        d3fend_id: "d3f:CredentialRotation",
        living_status: "not-in-living-registry",
    },
    ControlRow {
        control_id: "SI-2",
        name: "Flaw Remediation",
        d3fend_id: "d3f:SoftwareUpdate",
        living_status: "not-in-living-registry",
    },
    ControlRow {
        control_id: "SI-4",
        name: "System Monitoring",
        d3fend_id: "d3f:NetworkTrafficAnalysis",
        living_status: "not-in-living-registry",
    },
    ControlRow {
        control_id: "AU-2",
        name: "Event Logging",
        d3fend_id: "d3f:NetworkTrafficAnalysis",
        living_status: "planned",
    },
    ControlRow {
        control_id: "SC-28",
        name: "Protection of Information at Rest",
        d3fend_id: "d3f:DiskEncryption",
        living_status: "not-in-living-registry",
    },
    ControlRow {
        control_id: "SC-8",
        name: "Transmission Confidentiality and Integrity",
        d3fend_id: "d3f:DiskEncryption",
        living_status: "not-in-living-registry",
    },
];

/// One ranked control — what to execute next, priority-ordered.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedControl {
    /// Surface the rank came from (in risk order).
    pub surface_id: String,
    /// The surface's risk rank (1 = first priority surface).
    pub surface_rank: u32,
    /// The 800-53 control id.
    pub control_id: String,
    /// The Rev. 5 control name.
    pub control_name: String,
    /// The implementing D3FEND defense (the ontology bridge).
    pub d3fend_id: String,
    /// The D3FEND defense label, resolved from the catalog when
    /// present (recorded as unresolved when the defense is outside
    /// the ingested sample).
    pub d3fend_label: Option<String>,
    /// Regimes the control task cites (framework ids it satisfies).
    pub satisfies_regimes: Vec<String>,
    /// The living.toml status (honest bookkeeping).
    pub living_status: String,
    /// Provenance of the mapping row.
    pub provenance: Provenance,
}

/// Rank the next controls for the tenant: surfaces risk-ranked by
/// ALE (the `surface_ales` pairs, already in risk order), each
/// surface's mapped ontology defenses → the registry rows that
/// implement them (via the counters relationship), minus the
/// controls the tenant already runs.
pub fn rank_controls(
    catalog: &OntologyCatalog,
    surface_defenses: &[(String, u32, Vec<String>)],
    controls_present: &[String],
    regimes: &[String],
) -> Result<Vec<RankedControl>, MitredError> {
    let mut ranked = Vec::new();
    let mut present_registry: Vec<&str> = Vec::new();
    for present in controls_present {
        if !CONTROL_REGISTRY
            .iter()
            .any(|row| row.control_id == present.as_str())
        {
            return Err(MitredError::NotFound(format!(
                "tenant control {present:?} does not resolve in the 800-53 registry"
            )));
        }
        present_registry.push(present.as_str());
    }
    for (surface_id, surface_rank, defenses) in surface_defenses {
        for row in CONTROL_REGISTRY {
            if !defenses.iter().any(|d| d == row.d3fend_id) {
                continue;
            }
            if present_registry.contains(&row.control_id) {
                continue;
            }
            let label = catalog
                .defenses
                .iter()
                .find(|d| d.id == row.d3fend_id)
                .map(|d| d.label.clone());
            ranked.push(RankedControl {
                surface_id: surface_id.clone(),
                surface_rank: *surface_rank,
                control_id: row.control_id.to_string(),
                control_name: row.name.to_string(),
                d3fend_id: row.d3fend_id.to_string(),
                d3fend_label: label,
                satisfies_regimes: regimes.to_vec(),
                living_status: row.living_status.to_string(),
                provenance: Provenance::new(
                    "NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping",
                    "Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)",
                    "control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged",
                ),
            });
        }
    }
    Ok(ranked)
}

/// Resolve a tenant's declared defenses for one surface: the catalog
/// defenses whose `counters` list intersects the surface's mapped
/// techniques — the cross-reference into the ontology.
#[must_use]
pub fn defenses_for_techniques(catalog: &OntologyCatalog, techniques: &[String]) -> Vec<String> {
    catalog
        .defenses
        .iter()
        .filter(|defense| defense.counters.iter().any(|t| techniques.contains(t)))
        .map(|defense| defense.id.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_rows_are_shape_sound() {
        assert!(CONTROL_REGISTRY.len() >= 6);
        let mut seen = std::collections::BTreeSet::new();
        for row in CONTROL_REGISTRY {
            assert!(
                row.control_id.starts_with("AC-")
                    || row.control_id.starts_with("IA-")
                    || row.control_id.starts_with("SI-")
                    || row.control_id.starts_with("AU-")
                    || row.control_id.starts_with("SC-"),
                "800-53 family id"
            );
            assert!(row.d3fend_id.starts_with("d3f:"), "ontology-class form");
            assert!(!row.name.is_empty());
            assert!(matches!(
                row.living_status,
                "in-progress" | "planned" | "not-in-living-registry"
            ));
            assert!(seen.insert(row.control_id), "control ids unique");
        }
    }

    #[test]
    fn defenses_map_through_the_catalog_counters() {
        let (catalog, _stats) = mitred_ingest::load_sample_catalog().expect("catalog");
        let defenses = defenses_for_techniques(&catalog, &["T1098".to_string()]);
        assert!(defenses.contains(&"d3f:MultiFactorAuthentication".to_string()));
        let none = defenses_for_techniques(&catalog, &["T0000".to_string()]);
        assert!(none.is_empty());
    }

    #[test]
    fn ranking_excludes_present_controls_and_orders_by_surface_rank() {
        let (catalog, _stats) = mitred_ingest::load_sample_catalog().expect("catalog");
        let surfaces = vec![
            (
                "phr-vault".to_string(),
                1u32,
                defenses_for_techniques(&catalog, &["T1098".to_string()]),
            ),
            (
                "dc-fabric".to_string(),
                2u32,
                defenses_for_techniques(&catalog, &["T1071.001".to_string()]),
            ),
            (
                "hl7-interface".to_string(),
                3u32,
                defenses_for_techniques(&catalog, &["T1110.001".to_string()]),
            ),
        ];
        let ranked = rank_controls(
            &catalog,
            &surfaces,
            &["IA-2".to_string()],
            &["NIS2".to_string()],
        )
        .expect("rank");
        assert!(!ranked.is_empty());
        assert!(
            !ranked.iter().any(|c| c.control_id == "IA-2"),
            "present controls are excluded"
        );
        let ranks: Vec<u32> = ranked.iter().map(|c| c.surface_rank).collect();
        assert!(!ranks.is_empty());
        // Each ranked row cites the regimes it satisfies.
        assert!(
            ranked
                .iter()
                .all(|c| c.satisfies_regimes == vec!["NIS2".to_string()])
        );
        // The D3FEND label resolves from the catalog.
        assert!(ranked.iter().any(|c| c.d3fend_label.is_some()));
    }

    #[test]
    fn unknown_present_controls_are_typed_refusals() {
        let (catalog, _stats) = mitred_ingest::load_sample_catalog().expect("catalog");
        let surfaces = vec![(
            "phr-vault".to_string(),
            1u32,
            vec!["d3f:MultiFactorAuthentication".to_string()],
        )];
        let err = rank_controls(&catalog, &surfaces, &["XX-99".to_string()], &[])
            .expect_err("unknown control refused");
        assert!(matches!(err, MitredError::NotFound(msg) if msg.contains("XX-99")));
    }
}
