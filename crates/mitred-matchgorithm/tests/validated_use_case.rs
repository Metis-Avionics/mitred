//! The validated use case — executable acceptance for
//! `mitred report attack-surface`.
//!
//! Fixtures shipped with the repo (docs/interchange.md):
//! - `fixtures/interchange/v1.json` — the `mitred.interchange.v1`
//!   hypergraph example (the directus-rs schema emitter's later-wave
//!   contract),
//! - `fixtures/findings/v1.json` — the `mitred.findings.v1` example
//!   (findings + TESTED_BY scan-ran edges),
//! - `fixtures/golden/attack-surface-v1.md` — the golden report.
//!
//! Demo path these tests lock in: seed fixtures → scans → findings
//! v1 → interchange → report. When the directus-rs schema-emitter
//! wave lands, the interchange fixture is regenerated from real
//! engine surfaces and this same test becomes the live validated use
//! case (see docs/MATCHGOITHM.md § "Validated use case").
//!
//! Regenerating the golden (only when a contract intentionally
//! changes): run
//! `cargo test -p mitred-matchgorithm --test validated_use_case -- --nocapture golden`
//! and it prints the full expected report to copy into the golden
//! file — a golden change must land in the same commit as the
//! contract change that justifies it.

use proptest::prelude::*;

use mitred_ingest::load_sample_catalog;
use mitred_matchgorithm::attack_surface::{
    FINDINGS_CONTRACT, parse_findings, rank_gap_priority, render_attack_surface_report,
    tested_by_map,
};
use mitred_matchgorithm::heatmap;
use mitred_matchgorithm::interchange::{ContractLimits, parse, validate};
use mitred_matchgorithm::mapping::map_surfaces;

const INTERCHANGE: &str = include_str!("../../../fixtures/interchange/v1.json");
const FINDINGS: &str = include_str!("../../../fixtures/findings/v1.json");
const GOLDEN: &str = include_str!("../../../fixtures/golden/attack-surface-v1.md");

fn catalog() -> mitred_ingest::catalog::OntologyCatalog {
    load_sample_catalog()
        .expect("embedded sample datasets load")
        .0
}

fn surface_rows(report: &str) -> usize {
    report.matches("\n## ").count() + usize::from(report.contains("\n## "))
}

/// (a) The report runs green and is byte-stable across two runs, and
/// matches the committed golden byte for byte.
#[test]
fn report_runs_green_is_byte_stable_and_matches_golden() {
    let cat = catalog();
    let first = render_attack_surface_report(INTERCHANGE, FINDINGS, &cat).expect("report renders");
    let second = render_attack_surface_report(INTERCHANGE, FINDINGS, &cat).expect("re-renders");
    assert_eq!(first, second, "same inputs -> byte-identical report");
    assert_eq!(
        first, GOLDEN,
        "golden report is byte-identical to the render"
    );
    assert!(first.starts_with("# MITRE attack-surface report"));
    assert!(surface_rows(&first) >= 5, "one section per surface node");
}

/// (b) At least one technique AND one defense mapping exists for
/// every surface node in the fixture.
#[test]
fn every_surface_node_has_technique_and_defense_mapping() {
    let doc = parse(INTERCHANGE).expect("fixture parses");
    validate(&doc, &ContractLimits::default()).expect("fixture validates");
    let cat = catalog();
    let findings = parse_findings(FINDINGS).expect("fixture parses");
    let tested = tested_by_map(&findings, &doc).expect("edges resolve");
    let mapped = map_surfaces(&doc, &cat, &tested);
    let surface_ids: Vec<&str> = doc
        .nodes
        .iter()
        .filter(|n| n.kind != mitred_matchgorithm::interchange::NodeKind::Permission)
        .map(|n| n.id.as_str())
        .collect();
    assert_eq!(mapped.surfaces.len(), surface_ids.len());
    for id in surface_ids {
        let row = mapped
            .surfaces
            .iter()
            .find(|s| s.surface == id)
            .unwrap_or_else(|| panic!("surface {id} must map"));
        assert!(
            !row.techniques.is_empty(),
            "surface {id} needs at least one technique mapping"
        );
        assert!(
            !row.defenses.is_empty(),
            "surface {id} needs at least one D3FEND defense mapping"
        );
    }
}

/// (c) A TESTED_BY edge is ingested from the findings fixture and
/// appears in the rendered report.
#[test]
fn tested_by_edge_is_ingested_and_renders() {
    let doc = parse(INTERCHANGE).expect("fixture parses");
    let findings = parse_findings(FINDINGS).expect("fixture parses");
    assert_eq!(findings.contract, FINDINGS_CONTRACT);
    assert_eq!(
        findings.tested_by.len(),
        1,
        "the fixture ships one scan-ran edge"
    );
    let edge = &findings.tested_by[0];
    assert_eq!(edge.test, "poc:zap-scan:messages");
    let tested = tested_by_map(&findings, &doc).expect("edge ingests");
    assert!(
        tested
            .get("col:messages")
            .is_some_and(|m| m.contains_key("T1071.001")),
        "the edge lands on its surface and technique"
    );
    let cat = catalog();
    let report = render_attack_surface_report(INTERCHANGE, FINDINGS, &cat).expect("renders");
    assert!(
        report.contains("[TESTED_BY ingested]"),
        "the ingested scan-ran edge appears in the report"
    );
    let _ = rank_gap_priority(&doc, &map_surfaces(&doc, &cat, &tested), &findings).expect("ranks");
}

/// (e) The coverage-honesty line prints the D3FEND coverage % as a
/// COMPUTED figure (both the wording and the arithmetic), never a
/// claim.
#[test]
fn honesty_line_prints_computed_coverage_not_claimed() {
    let cat = catalog();
    let report = render_attack_surface_report(INTERCHANGE, FINDINGS, &cat).expect("renders");
    let line = report
        .lines()
        .find(|l| l.contains("D3FEND coverage:"))
        .expect("honesty line present");
    assert!(line.contains("computed"), "the line says computed: {line}");
    assert!(!line.contains("claimed"), "the line never claims: {line}");
    // The arithmetic is recomputed here from the same data the
    // renderer saw — 6 surface techniques, every one countered.
    let doc = parse(INTERCHANGE).expect("parses");
    let findings = parse_findings(FINDINGS).expect("parses");
    let tested = tested_by_map(&findings, &doc).expect("edges");
    let mapped = map_surfaces(&doc, &cat, &tested);
    let in_surface: usize = mapped.surfaces.iter().map(|s| s.techniques.len()).sum();
    let countered: usize = mapped
        .surfaces
        .iter()
        .flat_map(|s| s.techniques.iter())
        .filter(|t| !cat.defenses_for(t).is_empty())
        .count();
    assert_eq!(in_surface, 6, "fixture geometry: six surface techniques");
    assert_eq!(countered, 6, "every fixture technique has a defense");
    assert!(
        line.contains(&format!("{countered}/{in_surface}")),
        "the computed fraction appears in the line: {line}"
    );
}

/// (d) Heatmap-vector stability property: over arbitrary coverage
/// mixes, (1) the vector recomputation is order-independent and
/// reproducible, and (2) raising coverage never lowers a score, and
/// (3) the aggregate is always the exact mean of the vector.
#[test]
fn golden_report_headline_facts() {
    // Quick structural facts the demos rely on.
    let cat = catalog();
    let report = render_attack_surface_report(INTERCHANGE, FINDINGS, &cat).expect("renders");
    assert!(report.contains("## fld:users.password_hash"));
    assert!(report.contains("- capec: CAPEC-126"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Stability: for arbitrary coverage mixes of the fixture's six
    /// techniques, the heatmap vector is reproducible, coverage
    /// raising never lowers the score, and the aggregate is the mean.
    #[test]
    fn heatmap_vector_stability(
        mask in 0u32..64u32,
        order_seed in 0u64..1000u64,
    ) {
        let techniques = ["T1059.001", "T1071.001", "T1078", "T1098", "T1110.001", "T1595.002"];
        let mut rows_ordered: Vec<(usize, heatmap::TechniqueCoverage)> = vec![];
        for (i, t) in techniques.iter().enumerate() {
            let bit = (mask >> i) & 1;
            let tested = bit == 1;
            let mitigated = ((mask >> i) & 2) == 2; // some rows unmitigated
            rows_ordered.push((
                i,
                heatmap::TechniqueCoverage {
                    technique: t.to_string(),
                    test_covered: tested,
                    defense_mitigated: mitigated,
                },
            ));
        }
        // Deterministic permutation of the input order (xorshift over
        // a fixed state) — the vector must not care about order.
        let mut state = order_seed | 1;
        let mut shuffled = rows_ordered.clone();
        for i in (1..shuffled.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let j = (state as usize) % (i + 1);
            shuffled.swap(i, j);
        }
        let a = heatmap::surface_heatmap(
            "col:messages",
            &rows_ordered.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(),
        );
        let b = heatmap::surface_heatmap(
            "col:messages",
            &shuffled.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(),
        );
        prop_assert_eq!(&a, &b, "order independence: same vector regardless of input order");
        // Recompute from the SAME input: byte-stable.
        let c = heatmap::surface_heatmap(
            "col:messages",
            &rows_ordered.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(),
        );
        prop_assert_eq!(&a, &c, "recompute stability");
        // Aggregate is the exact mean of the per-technique scores.
        let sum: f64 = a.vector.values().sum();
        let mean = sum / a.vector.len() as f64;
        prop_assert!((a.aggregate - mean).abs() < 1e-9);
        // Coverage raising never lowers a score (contract monotonicity).
        for (_, row) in &rows_ordered {
            let raised = heatmap::TechniqueCoverage {
                test_covered: true,
                defense_mitigated: true,
                ..row.clone()
            };
            let delta = raised.score() - row.score();
            prop_assert!(delta >= 0.0, "raising coverage never lowers the score");
        }
        // Every score stays inside the contract range (rows in mitred.toml
        // [contracts.heatmap]: covered 1.0 / mitigated 0.5 / uncovered 0.0).
        for s in a.vector.values() {
            prop_assert!((0.0..=1.0).contains(s));
        }
        let _ = &a;
        let _ = order_seed; // used above via the xorshift state
    }
}
