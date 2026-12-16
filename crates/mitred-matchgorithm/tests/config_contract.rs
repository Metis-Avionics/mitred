//! The `[contracts.matchgorithm]` config-to-code machine check: the
//! config rows and the in-code contract constants cannot drift apart
//! silently (the same discipline the heatmap/interchange rows carry).
//!
//! Dev-dependency note: `mitred-config` is a test-only dependency
//! (the production matchgorithm crate stays leaf-thin).

#[test]
fn the_matchgorithm_contract_rows_agree_with_the_code_constants() {
    let path = format!("{}/../../mitred.toml", env!("CARGO_MANIFEST_DIR"));
    let config = mitred_config::load_config(&path).expect("repo mitred.toml loads");
    let rows = &config.contracts.matchgorithm;
    assert_eq!(
        rows.analysis_seed,
        mitred_matchgorithm::attack_surface::ANALYSIS_SEED,
        "the analysis seed row is the seed the analytics actually run with"
    );
    assert_eq!(
        rows.risk_tiers as usize,
        mitred_matchgorithm::attack_surface::RISK_TIERS,
        "the risk-tier row is the tier count the K-means actually uses"
    );
    let bounds = rows.blend_lambda_bounds;
    assert_eq!(
        bounds[0],
        mitred_matchgorithm::attack_surface::BLEND_BOUNDS.0
    );
    assert_eq!(
        bounds[1],
        mitred_matchgorithm::attack_surface::BLEND_BOUNDS.1
    );
    // The corpus distinction is recorded, never implied: both rows are
    // present and name their sources. Since the graduation data commit
    // (2026-12-16) the full-corpus inputs are committed in data/.
    assert!(
        rows.sample_corpus.contains("data/samples/"),
        "{}",
        rows.sample_corpus
    );
    assert!(
        rows.real_corpus.contains("data/") && rows.real_corpus.contains("committed"),
        "{}",
        rows.real_corpus
    );
}
