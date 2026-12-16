//! The full-corpus mapping proof — opt-in, because the pinned
//! datasets are committed in `data/` (the graduation data commit, 2026-12-16)
//! (data/README.md):
//!
//!     cargo test -p mitred-matchgorithm --test full_corpus_mapping -- --ignored
//!
//! The 512-era assignment cap refused the real corpus (867
//! techniques × the interchange's surface columns pads to an 867²
//! solve); the conscious `MAX_SIZE` re-pin (→ 1024, bounded
//! loops/allocation kept) is what lets the graduated live report
//! solve at all. This proof runs the same `map_surfaces` the report
//! renders through, at that scale.
//!
//! The pinned numbers move with the version pin — a refreshed fetch
//! is a conscious pin update (see docs/sources.md).

#![forbid(unsafe_code)]

const ATTACK_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/enterprise-attack.json"
);

#[test]
#[ignore = "heavy: the committed pinned files in data/ (~49 MB parse) — run with -- --ignored where the battery does not"]
fn the_graduated_mapping_solves_at_full_corpus_scale() {
    let text = std::fs::read_to_string(ATTACK_PATH)
        .expect("the committed pinned bundle must exist in data/ (graduation data commit); re-run with -- --ignored");
    let (catalog, _stats) =
        mitred_ingest::attack::load(&text).expect("the pinned enterprise bundle loads");
    let interchange_text = include_str!("../../../fixtures/interchange/v1.json");
    let doc = mitred_matchgorithm::interchange::parse(interchange_text)
        .expect("the engagement interchange parses");
    mitred_matchgorithm::interchange::validate(
        &doc,
        &mitred_matchgorithm::interchange::ContractLimits::default(),
    )
    .expect("the interchange validates");
    let findings = mitred_matchgorithm::attack_surface::parse_findings(include_str!(
        "../../../fixtures/findings/v1.json"
    ))
    .expect("the findings fixture parses");
    let tested = mitred_matchgorithm::attack_surface::tested_by_map(&findings, &doc)
        .expect("the coverage map builds");
    let mapped = mitred_matchgorithm::mapping::map_surfaces(&doc, &catalog, &tested);
    eprintln!(
        "proven: the full-corpus mapping solves — {} surfaces, {} techniques assigned, {} recorded unmapped (assignment total {:.6})",
        mapped.surfaces.len(),
        catalog.techniques.len() - mapped.unmapped_techniques.len(),
        mapped.unmapped_techniques.len(),
        mapped.assignment_cost
    );
    // One row per surface node, at any corpus scale.
    assert!(
        !mapped.surfaces.is_empty() && mapped.surfaces.len() <= doc.nodes.len(),
        "the mapping covers the interchange's surfaces: {} rows",
        mapped.surfaces.len()
    );
    // The corpus is the full bundle, not a sample.
    catalog.assert_shape();
    assert!(
        catalog.techniques.len() >= 800,
        "the pinned corpus is the full bundle, not a sample"
    );
}
