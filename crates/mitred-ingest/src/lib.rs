//! Ingest — MITRE dataset ingest (pinned versions).
//!
//! Purpose: fetch and normalize the pinned MITRE datasets into
//! `data/` — ATT&CK (enterprise STIX 2.1), D3FEND (OWL + inference
//! output), CAPEC (STIX 2.1), CWE (XML) and ATLAS (YAML export,
//! JSON normal form) — and load them into the
//! `OntologyCatalog` the graph, mapping and report stages consume.
//!
//! Datasets are pinned by version and CAPEC/CWE are fetched on demand;
//! the full-corpus ATT&CK enterprise bundle, the D3FEND published
//! counter-mapping merge and the D3FEND graph are committed in `data/`
//! since the graduation data commit (2026-12-16 — the production-run
//! wave: the graduated run reproduces from committed inputs; sizes +
//! sha256s ride that commit and reports/graduated/README.md). Every
//! report records the versions it ran with (see docs/sources.md). The
//! samples in `data/samples/` are authored fixtures (see
//! docs/MATCHGOITHM.md data-provenance) that make the loaders runnable
//! today; the full-bundle *fetch* half is the remaining scaffold.
//!
//! Loaders (all trust boundaries — malformed inputs are typed
//! rejections, never silently skipped):
//!
//! - [`attack`] — ATT&CK enterprise STIX bundle.
//! - [`d3fend`] — D3FEND published-inference JSONL + the published
//!   counter mappings (resolved against the loaded ATT&CK catalog).
//! - [`capec`] — CAPEC STIX bundle (mitre/cti).
//! - [`cwe`] — CWE weaknesses document (JSON form; full XML later).
//! - [`atlas`] — ATLAS AI-attack matrix (JSON normal form of the
//!   YAML export; version-pinned, fail-closed on mismatch).
//! - [`quads`] — the catalogue in the PoC's `urn:mitred:` IRI scheme,
//!   ready for the Oxigraph tier (durable) and the HelixDB mirror.
//!
//! Status: LOADERS IMPLEMENTED for the embedded samples AND the
//! fetched full bundles (`mitred ingest --attack … --counters …
//! --catalog-out …`): the ATT&CK enterprise bundle carries the
//! M-id / `x_mitre_deprecated` invariant (20.1: 268 courses-of-action
//! = 44 M-id mitigations + 224 deprecated stubs, the data proved it)
//! and the D3FEND published counter mappings resolve-or-record.
//! `ingest_all`'s network fetch + pin verification remains the
//! scaffold half.

#![forbid(unsafe_code)]

pub mod atlas;
pub mod attack;
pub mod capec;
pub mod catalog;
pub mod cwe;
pub mod d3fend;
pub mod quads;
pub mod stix;

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Pinned MITRE ATT&CK enterprise version (x-mitre-collection,
/// modified 2026-11-05). Source: mitre-attack/attack-stix-data.
pub const ATTACK_VERSION: &str = "20.1";
/// Pinned D3FEND version (owl:versionIRI). Source: d3fend.mitre.org.
pub const D3FEND_VERSION: &str = "1.6.0";
/// Pinned CAPEC version. Source: mitre/cti (STIX 2.1 bundle;
/// content version 3.9, 615 patterns per the PoC).
pub const CAPEC_VERSION: &str = "3.9 (STIX 2.1, mitre/cti)";
/// Pinned CWE version. Source: cwe.mitre.org.
pub const CWE_VERSION: &str = "5.0";
/// Pinned MITRE ATLAS content version (monthly `YYYY.MM`;
/// collection modified 2026-11-27, format-version 6.2.0).
/// Source: mitre-atlas/atlas-data, `dist/v6/ATLAS-2026.11.yaml`
/// (verified live 2026-12-18). The ATLAS loader fails closed on
/// any other collection version — bump this pin deliberately.
pub const ATLAS_VERSION: &str = "2026.11";

/// The embedded sample fixtures — the loaders' runnable inputs.
pub mod samples {
    /// ATT&CK enterprise sample (STIX bundle).
    pub const ATTACK: &str = include_str!("../../../data/samples/attack-sample.json");
    /// D3FEND sample (published-inference JSONL form).
    pub const D3FEND: &str = include_str!("../../../data/samples/d3fend-sample.jsonl");
    /// CAPEC sample (STIX bundle).
    pub const CAPEC: &str = include_str!("../../../data/samples/capec-sample.json");
    /// CWE sample (weaknesses document).
    pub const CWE: &str = include_str!("../../../data/samples/cwe-sample.json");
    /// ATLAS sample — AUTHORED subset in the JSON normal form of
    /// the ATLAS YAML export, not vendored ATLAS data.
    pub const ATLAS: &str = include_str!("../../../data/samples/atlas-sample.json");
}

/// Whether one dataset was fetched, is missing, or is stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestStatus {
    Fetched,
    Missing,
    Stale,
}

/// The status of one dataset after ingest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetStatus {
    /// Dataset name: `attack`, `d3fend`, `capec`, `cwe`, `atlas`.
    pub name: String,
    /// Pinned version that was requested.
    pub version: String,
    /// Local file the dataset landed in.
    pub file: String,
    /// Fetch status.
    pub status: IngestStatus,
}

/// The ingest report: one status per dataset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestReport {
    pub datasets: Vec<DatasetStatus>,
}

/// Fetch + normalize all pinned datasets. Scaffold — the fetch half.
///
/// Downloads each dataset from its pinned source into `data/`,
/// checks the pin, and records the versions. A dataset that cannot
/// be fetched is `Missing`, never silently skipped — the graph
/// stage refuses to build from incomplete data. The loaders in this
/// crate are the normalization half and are implemented; this entry
/// point wires fetching, which needs the pinned-source downloaders.
pub fn ingest_all(_config: &mitred_config::Config) -> Result<IngestReport, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_ingest::ingest_all fetch half is scaffold: wire the pinned-source downloaders (incl. ATLAS YAML -> JSON normal form); the loaders (attack/d3fend/capec/cwe/atlas) are implemented",
    ))
}

/// Load the bundled sample datasets and merge them into one catalog
/// plus the per-dataset load stats — the "working from embedded
/// sample data" path the ontology wave ships, and the exact pipeline
/// the full-bundle path will follow later.
pub fn load_sample_catalog()
-> Result<(catalog::OntologyCatalog, Vec<catalog::CatalogLoadStats>), MitredError> {
    let mut catalog = catalog::OntologyCatalog::default();
    let mut stats: Vec<catalog::CatalogLoadStats> = Vec::new();
    for (dataset, text) in [
        ("attack", samples::ATTACK),
        ("d3fend", samples::D3FEND),
        ("capec", samples::CAPEC),
        ("cwe", samples::CWE),
        ("atlas", samples::ATLAS),
    ] {
        let text_len = text.len();
        assert!(text_len > 0, "each embedded sample is non-empty");
        let loaded = match dataset {
            "attack" => attack::load(text)?,
            "d3fend" => d3fend::load(text)?,
            "capec" => capec::load(text)?,
            "cwe" => cwe::load(text)?,
            "atlas" => atlas::load(text)?,
            other => {
                return Err(MitredError::InvalidInput(format!(
                    "ingest: unknown dataset {other:?}"
                )));
            }
        };
        stats.push(loaded.1);
        catalog.merge(loaded.0);
    }
    catalog.assert_shape();
    Ok((catalog, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_versions_are_recorded() {
        assert_eq!(ATTACK_VERSION, "20.1");
        assert_eq!(D3FEND_VERSION, "1.6.0");
        assert_eq!(CWE_VERSION, "5.0");
        assert!(CAPEC_VERSION.starts_with("3.9"));
        assert_eq!(ATLAS_VERSION, "2026.11");
    }

    #[test]
    fn ingest_fetch_half_is_still_scaffold() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(ingest_all(&config), Err(MitredError::Scaffold(_))));
    }

    #[test]
    fn samples_merge_into_one_catalog() {
        let (catalog, stats) = load_sample_catalog().expect("samples load");
        catalog.assert_shape();
        assert_eq!(stats.len(), 5, "one stats row per dataset");
        // The joined sample catalogue: techniques, tactics,
        // mitigations, patterns, weaknesses, defenses — non-empty.
        assert!(catalog.techniques.len() >= 3);
        assert!(catalog.tactics.len() >= 3);
        assert!(catalog.mitigations.len() >= 2);
        assert!(catalog.patterns.len() >= 2);
        assert!(catalog.weaknesses.len() >= 2);
        assert!(catalog.defenses.len() >= 3);
        assert!(catalog.atlas_tactics.len() >= 3);
        assert!(catalog.atlas_techniques.len() >= 3);
        assert!(catalog.atlas_mitigations.len() >= 2);
        assert!(!catalog.atlas_case_studies.is_empty());
        assert!(
            catalog.atlas_technique("AML.T0051").is_some(),
            "LLM Prompt Injection rides the sample catalog"
        );
        // Cross-dataset honesty: every counters edge targets a technique
        // that exists in the catalogue.
        for defense in &catalog.defenses {
            for c in &defense.counters {
                assert!(
                    catalog.technique(c).is_some(),
                    "defense {} counters unknown technique {c}",
                    defense.id
                );
            }
        }
        // Datasets recorded their names + counts.
        let names: Vec<&str> = stats.iter().map(|s| s.dataset.as_str()).collect();
        assert_eq!(names, vec!["attack", "d3fend", "capec", "cwe", "atlas"]);
    }

    #[test]
    fn sample_catalog_emits_valid_quads() {
        let (catalog, _stats) = load_sample_catalog().expect("samples load");
        let emission = quads::emit_catalog(&catalog);
        assert!(!emission.nquads.is_empty());
        // Every technique node has its IRI from the PoC scheme.
        let first = catalog.techniques.first().expect("technique");
        assert!(
            emission
                .nquads
                .contains(&quads::node_iri("attack", &first.id))
        );
    }

    #[test]
    fn determinism_same_samples_same_catalog() {
        let (a, sa) = load_sample_catalog().expect("loads");
        let (b, sb) = load_sample_catalog().expect("loads");
        assert_eq!(a, b);
        assert_eq!(sa, sb);
    }
}
