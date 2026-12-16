//! The full-bundle proofs — opt-in, because the pinned datasets are
//! large (the 20.1 enterprise bundle is ~49 MB) and the parse is not
//! battery-sized. Since the graduation data commit (2026-12-16,
//! production-run wave) the pinned files ARE committed in `data/`
//! (data/README.md), so the proof runs anywhere from the repo itself:
//!
//!     cargo test -p mitred-ingest --test full_bundle_data -- --ignored
//!
//! The pinned numbers asserted here are the 20.1 bundle's — the same
//! pin `mitred_ingest::ATTACK_VERSION` records. A refreshed bundle is
//! a conscious pin update: the pins and this proof move together, or
//! the test fails loudly rather than passing on drifted data.
//!
//! The headline proof is the loader's M-id / `x_mitre_deprecated`
//! invariant applied to the whole fetched bundle: every
//! course-of-action is accounted for — 44 M-id mitigations admitted,
//! 224 deprecated stubs recorded, 268 total (44 + 224).

#![forbid(unsafe_code)]

use mitred_ingest::catalog::OntologyCatalog;

/// The pinned files — committed at the graduation data commit (2026-12-16).
const ATTACK_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/enterprise-attack.json"
);
const COUNTERS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/d3fend-counters.json"
);

fn attack_text() -> String {
    std::fs::read_to_string(ATTACK_PATH)
        .expect("the pinned ATT&CK bundle must exist in data/ — committed at graduation; re-run with -- --ignored")
}

#[test]
#[ignore = "heavy: the committed pinned files in data/ (~49 MB parse) — run with -- --ignored where the battery does not"]
fn the_enterprise_bundle_carries_the_m_id_deprecated_invariant() {
    let text = attack_text();
    eprintln!("loading the pinned bundle ({} bytes)…", text.len());
    let (catalog, stats) = mitred_ingest::attack::load(&text)
        .expect("the pinned 20.1 enterprise bundle loads through the invariant");
    // THE invariant the data proved: 268 courses-of-action = 44 M-id
    // mitigations + 224 x_mitre_deprecated stubs.
    assert_eq!(stats.mitigations, 44, "M-id mitigations admitted");
    assert_eq!(stats.deprecated_stubs, 224, "deprecated stubs recorded");
    assert_eq!(
        stats.mitigations + stats.deprecated_stubs,
        268,
        "every course-of-action accounted: 44 + 224 = 268"
    );
    // The admitted set is exactly the M-id class; the stub class
    // never appears as a mitigation.
    assert!(catalog.mitigations.iter().all(|m| m.id.starts_with('M')));
    // The pinned bundle's shape (the version pin keeps these stable).
    assert_eq!(catalog.techniques.len(), 867, "pinned techniques");
    assert_eq!(catalog.tactics.len(), 15, "pinned tactics");
    // Every admitted mitigation→technique edge resolves in the
    // catalog — the loader never strands on its own skips (0 of the
    // 1477 mitigates relationships source a deprecated stub).
    let edges: usize = catalog.mitigations.iter().map(|m| m.mitigates.len()).sum();
    eprintln!(
        "proven: {} mitigations, {} deprecated stubs recorded, {} mitigates edges all resolving in-catalog",
        stats.mitigations, stats.deprecated_stubs, edges
    );
    for m in &catalog.mitigations {
        for t in &m.mitigates {
            assert!(
                catalog.technique(t).is_some(),
                "mitigation {} counters unknown technique {t}",
                m.id
            );
        }
    }
    catalog.assert_shape();
}

#[test]
#[ignore = "heavy: the committed pinned files in data/ (~49 MB parse) — run with -- --ignored where the battery does not"]
fn the_counter_mappings_resolve_or_record_across_the_whole_document() {
    let text = attack_text();
    let (attack, _stats) = mitred_ingest::attack::load(&text).expect("pinned ATT&CK loads");
    let counters_text = std::fs::read_to_string(COUNTERS_PATH)
        .expect("the D3FEND published counter mappings must exist in data/ — committed at graduation; re-run with -- --ignored");
    let (defense_catalog, stats) =
        mitred_ingest::d3fend::load_counter_mappings(&counters_text, &attack)
            .expect("the published counter mappings resolve-or-record cleanly");
    // The accounting closes over the whole document — the loader's
    // own assert re-checked here, every binding either resolved or
    // recorded in one of the three skip classes.
    assert_eq!(
        stats.accounted(),
        stats.bindings,
        "every binding accounted; record: {stats:?}"
    );
    eprintln!("proven: {stats:?}");
    // The resolved rows: d3f: class ids with labels, every edge a real
    // technique of the ATT&CK catalog it resolved against.
    for d in &defense_catalog.defenses {
        assert!(d.id.starts_with("d3f:"), "defense id namespace");
        assert!(!d.label.is_empty(), "defense {} carries its label", d.id);
        for t in &d.counters {
            assert!(
                attack.technique(t).is_some(),
                "resolved edge to unknown technique {t}"
            );
        }
    }
    assert!(
        !defense_catalog.defenses.is_empty(),
        "the enterprise-facing mappings are non-empty"
    );
    // The merge is exactly the snapshot `mitred ingest --catalog-out`
    // writes and `mitred report attack-surface --catalog` renders.
    let mut combined = OntologyCatalog::default();
    combined.merge(attack.clone());
    combined.merge(defense_catalog);
}
