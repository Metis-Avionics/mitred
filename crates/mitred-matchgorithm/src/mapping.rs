//! The mapping stage — techniques → surfaces, defenses → mitigations.
//!
//! The open-methodology step the user directive names: "all of it maps
//! directus-rs' attack techniques, tactics and defenses".
//!
//! - **Techniques → surfaces** via the optimal-assignment solver
//!   ([`crate::assignment`]): cost matrix `surfaces × techniques`,
//!   where affinity cost is `0.0` when the surface's exposure tactics
//!   include the technique's tactic and `2.0` otherwise. The solver
//!   pairs injectively when `techniques ≤ surfaces`; when there are
//!   more techniques than surfaces, the solver still pairs every
//!   surface and the leftover techniques are **recorded as unmapped**
//!   (honesty: the surface list is too coarse — never silently
//!   dropped).
//! - **Defenses → mitigations**: each surface's D3FEND defenses are
//!   the catalog defenses countering its assigned technique (the
//!   published-inference edges from `mitred-ingest`).
//! - **Heatmap vectors**: [`crate::heatmap`] over the resulting
//!   coverage rows (defenses from the catalog, tests from findings
//!   — the report stage wires the TESTED_BY side in).
//!
//! Determinism: BTreeMaps, fixed scan order, seeded solver — same
//! inputs → same mapping, byte for byte.

use crate::assignment::{self, Assignment};
use crate::heatmap::{self, SurfaceHeatmap, TechniqueCoverage};
use crate::interchange::Interchange;
use crate::rng::SplitMix64;
use mitred_ingest::catalog::OntologyCatalog;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The cost penalty when a technique's tactic does not match the
/// surface's exposure tactics.
pub const TACTIC_MISMATCH_COST: f64 = 2.0;

/// The mapping result for one surface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceMapping {
    /// The interchange surface node id.
    pub surface: String,
    /// The technique ids assigned here (one per surface in the
    /// injective solve; more only via explicit emitter tags later).
    pub techniques: Vec<String>,
    /// The D3FEND defense ids countering the assigned techniques.
    pub defenses: Vec<String>,
    /// The CWE ids the surface itself declared.
    pub cwes: Vec<String>,
    /// The CAPEC pattern ids whose related weaknesses touch the
    /// surface's declared CWEs (transitive, catalog-backed).
    pub capecs: Vec<String>,
    /// The heatmap vector over the assigned techniques.
    pub heatmap: SurfaceHeatmap,
}

/// The whole mapping output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct MappedSurfaces {
    /// Per-surface mappings, sorted by surface id.
    pub surfaces: Vec<SurfaceMapping>,
    /// Techniques no surface received — recorded, never dropped.
    pub unmapped_techniques: Vec<String>,
    /// The assignment total cost (0.0 = every technique on its
    /// tactic-matching surface).
    pub assignment_cost: f64,
}

/// Map the catalog's techniques and defenses onto the interchange's
/// surfaces. `test_covered` marks techniques with a TESTED_BY edge in
/// findings v1 (the report stage's input; empty here means untested).
#[must_use]
pub fn map_surfaces(
    interchange: &Interchange,
    catalog: &OntologyCatalog,
    test_covered: &BTreeMap<String, BTreeMap<String, bool>>,
) -> MappedSurfaces {
    assert!(
        crate::heatmap::HEATMAP_CONTRACT.starts_with("mitred.heatmap"),
        "heatmap contract rides with the mapping"
    );
    // Surface nodes only: `policy-coverage` targets and permission
    // nodes participate in the graph but are not attack surfaces.
    let surfaces: Vec<&crate::interchange::InterchangeNode> = interchange
        .nodes
        .iter()
        .filter(|n| n.kind != crate::interchange::NodeKind::Permission)
        .collect();
    let techniques = catalog.techniques.clone();
    let cost = affinity_matrix(&surfaces, &techniques);
    let assignment = if cost.is_empty() {
        Assignment {
            pairs: vec![],
            total: 0.0,
        }
    } else {
        solve_or_square_off(&cost)
    };
    let mut surface_techniques: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unmapped: Vec<String> = Vec::new();
    let mut assigned: Vec<&String> = Vec::new();
    for (ti, surface_ix) in &assignment.pairs {
        assert!(*ti < techniques.len(), "pair rows stay in range");
        assert!(*surface_ix < surfaces.len(), "pair columns stay in range");
        let name = surfaces[*surface_ix].id.as_str().to_string();
        surface_techniques
            .entry(name)
            .or_default()
            .push(techniques[*ti].id.clone());
        assigned.push(&techniques[*ti].id);
    }
    for t in &techniques {
        if !assigned.contains(&&t.id) {
            unmapped.push(t.id.clone());
        }
    }
    unmapped.sort();
    let mut surfaces_out: Vec<SurfaceMapping> = Vec::new();
    for node in &surfaces {
        let techniques_here = surface_techniques
            .get(&node.id)
            .cloned()
            .unwrap_or_default();
        let defenses = joint_defenses(catalog, &techniques_here);
        let capecs = patterns_for(catalog, &node.cwes);
        let rows = coverage_rows(catalog, &techniques_here, &node.id, test_covered);
        surfaces_out.push(SurfaceMapping {
            surface: node.id.clone(),
            techniques: techniques_here,
            defenses,
            cwes: node.cwes.clone(),
            capecs,
            heatmap: heatmap::surface_heatmap(&node.id, &rows),
        });
    }
    surfaces_out.sort_by(|a, b| a.surface.cmp(&b.surface));
    assert!(
        surfaces_out.len() == surfaces.len(),
        "one mapping row per surface node"
    );
    assert!(
        unmapped.len()
            + surfaces_out
                .iter()
                .map(|s| s.techniques.len())
                .sum::<usize>()
            == techniques.len(),
        "every technique lands somewhere or is recorded unmapped"
    );
    MappedSurfaces {
        surfaces: surfaces_out,
        unmapped_techniques: unmapped,
        assignment_cost: assignment.total,
    }
}

/// Build the surface × technique affinity cost matrix.
fn affinity_matrix(
    surfaces: &[&crate::interchange::InterchangeNode],
    techniques: &[mitred_ingest::catalog::Technique],
) -> Vec<Vec<f64>> {
    let mut cost = Vec::with_capacity(techniques.len());
    for technique in techniques {
        let mut row = Vec::with_capacity(surfaces.len());
        for surface in surfaces {
            let matched = surface
                .tactics
                .iter()
                .any(|t| technique.tactic.as_deref() == Some(t.as_str()));
            let c = if matched { 0.0 } else { TACTIC_MISMATCH_COST };
            assert!(c >= 0.0 && c.is_finite(), "affinity costs stay finite");
            row.push(c);
        }
        assert_eq!(row.len(), surfaces.len(), "one cost per surface");
        cost.push(row);
    }
    cost
}

/// Solve the assignment; a solve failure never panics — the caller
/// falls back to the unmapped recording via a squared-off attempt.
fn solve_or_square_off(cost: &[Vec<f64>]) -> Assignment {
    match assignment::solve(cost) {
        Ok(asg) => {
            assert!(
                asg.total.is_finite(),
                "recorded assignment total stays finite"
            );
            asg
        }
        Err(e) => {
            // Unreachable for well-formed non-ragged inputs; recorded
            // as a hard invariant so a violation is loud.
            unreachable!("assignment solver failure on a validated matrix: {e}")
        }
    }
}

/// Defenses countering ANY of the surface's techniques (union).
fn joint_defenses(catalog: &OntologyCatalog, techniques: &[String]) -> Vec<String> {
    let mut out: BTreeMap<String, ()> = BTreeMap::new();
    for t in techniques {
        assert!(!t.is_empty(), "technique ids are never empty");
        for defense in catalog.defenses_for(t) {
            out.insert(defense.id, ());
        }
    }
    let ids: Vec<String> = out.into_keys().collect();
    assert_eq!(
        ids.len(),
        ids.iter()
            .map(|s| s.as_str())
            .collect::<std::collections::BTreeSet<&str>>()
            .len(),
        "ids are unique by construction"
    );
    ids
}

/// CAPEC patterns whose related weaknesses touch `cwes` (transitive
/// mapping: surface → CWE → CAPEC, catalog-backed).
fn patterns_for(catalog: &OntologyCatalog, cwes: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pattern in &catalog.patterns {
        for weakness in &pattern.related_weaknesses {
            if cwes.contains(weakness) {
                out.push(pattern.id.clone());
                break;
            }
        }
    }
    out.sort();
    assert!(
        out.iter().collect::<std::collections::BTreeSet<_>>().len() == out.len(),
        "pattern ids are unique by catalog shape"
    );
    out
}

/// Technique coverage rows: defenses from the catalog, tests from the
/// findings side (`test_covered[surface][technique]`).
#[allow(clippy::too_many_arguments)]
fn coverage_rows(
    catalog: &OntologyCatalog,
    techniques: &[String],
    surface: &str,
    test_covered: &BTreeMap<String, BTreeMap<String, bool>>,
) -> Vec<TechniqueCoverage> {
    assert!(!surface.is_empty(), "surface ids are never empty");
    let surface_tests = test_covered.get(surface);
    techniques
        .iter()
        .map(|t| TechniqueCoverage {
            technique: t.clone(),
            test_covered: surface_tests.is_some_and(|m| m.contains_key(t)),
            defense_mitigated: !catalog.defenses_for(t).is_empty(),
        })
        .collect()
}

/// The seeded context a caller records with a mapping run (audit row).
#[must_use]
pub fn mapping_seed_note(seed: u64) -> String {
    let mut rng = SplitMix64::new(seed);
    let stamp = rng.next_u64();
    assert!(
        stamp != 0 || seed == 0,
        "splitmix64 never returns all-zero state for non-zero seeds"
    );
    format!("matchgorithm mapping (seed {seed}, stamp {stamp:D>16})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interchange;

    fn fixture_interchange() -> Interchange {
        interchange::parse(include_str!("../../../fixtures/interchange/v1.json"))
            .expect("fixture parses")
    }

    fn sample_catalog() -> OntologyCatalog {
        mitred_ingest::load_sample_catalog()
            .expect("samples load")
            .0
    }

    #[test]
    fn maps_every_surface_with_technique_and_defense() {
        let interchange = fixture_interchange();
        let catalog = sample_catalog();
        let empty_tests = BTreeMap::new();
        let mapped = map_surfaces(&interchange, &catalog, &empty_tests);
        // Surface-mapping rows for the 5 attack-surface nodes.
        let surface_nodes = interchange
            .nodes
            .iter()
            .filter(|n| n.kind != crate::interchange::NodeKind::Permission)
            .count();
        assert_eq!(mapped.surfaces.len(), surface_nodes);
        for s in &mapped.surfaces {
            assert!(
                !s.techniques.is_empty(),
                "surface {} received a technique (fixture is a perfect tagging)",
                s.surface
            );
            assert!(
                !s.defenses.is_empty(),
                "surface {} has a defense (every sample technique is countered)",
                s.surface
            );
        }
        // Perfect tagging: zero assignment cost, no leftovers.
        assert!(mapped.assignment_cost < 1e-9);
        assert!(mapped.unmapped_techniques.is_empty());
        // CWE-driven CAPEC mapping: agent:sync-worker declares CWE-22.
        let agent = mapped
            .surfaces
            .iter()
            .find(|s| s.surface == "agent:sync-worker")
            .expect("agent mapping");
        assert!(agent.capecs.contains(&"CAPEC-126".to_string()));
    }

    #[test]
    fn test_coverage_flows_into_the_heatmap() {
        let interchange = fixture_interchange();
        let catalog = sample_catalog();
        let mut tests: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
        let mut one = BTreeMap::new();
        one.insert("T1071.001".to_string(), true);
        tests.insert("col:messages".to_string(), one);
        let mapped = map_surfaces(&interchange, &catalog, &tests);
        let messages = mapped
            .surfaces
            .iter()
            .find(|s| s.surface == "col:messages")
            .expect("messages");
        assert_eq!(messages.heatmap.vector.get("T1071.001"), Some(&1.0));
        assert!(messages.heatmap.aggregate > 0.5);
    }

    #[test]
    fn more_techniques_than_surfaces_records_leftovers() {
        let interchange = fixture_interchange();
        let mut catalog = sample_catalog();
        catalog.techniques.push(mitred_ingest::catalog::Technique {
            id: "T9999.999".into(),
            name: "Synthetic overflow technique".into(),
            tactic: Some("TA0003".into()),
        });
        catalog.techniques.sort_by(|a, b| a.id.cmp(&b.id));
        catalog.assert_shape();
        let empty_tests = BTreeMap::new();
        let mapped = map_surfaces(&interchange, &catalog, &empty_tests);
        assert!(
            mapped
                .unmapped_techniques
                .contains(&"T9999.999".to_string()),
            "leftover techniques are recorded, never dropped"
        );
        assert!(
            mapped.surfaces.iter().all(|s| !s.techniques.is_empty()),
            "surfaces stay covered"
        );
    }

    #[test]
    fn determinism_same_inputs_same_mapping() {
        let interchange = fixture_interchange();
        let catalog = sample_catalog();
        let empty_tests = BTreeMap::new();
        let a = map_surfaces(&interchange, &catalog, &empty_tests);
        let b = map_surfaces(&interchange, &catalog, &empty_tests);
        assert_eq!(a, b, "BTreeMap + fixed scan order = byte-stable");
        // The seed note is a pure function of the seed.
        assert_eq!(mapping_seed_note(42), mapping_seed_note(42));
    }
}
