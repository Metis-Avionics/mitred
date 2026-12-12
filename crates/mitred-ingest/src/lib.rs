//! Ingest — MITRE dataset ingest (pinned versions).
//!
//! Purpose: fetch and normalize the pinned MITRE datasets into
//! `data/` — ATT&CK (enterprise STIX 2.1), D3FEND (OWL + inference
//! output), CAPEC (STIX 2.1) and CWE (XML). Ingest is a data
//! preparation step: it runs before the assess stage, so the threat
//! graph builds from pinned, versioned data — never from whatever
//! happens to be lying around.
//!
//! Datasets are pinned by version and fetched on demand; they are
//! never vendored and never committed. Every report records the
//! versions it ran with (see docs/sources.md).
//!
//! Status: SCAFFOLD — not implemented. The PoC's working ingest
//! (`~/workspace/metis/threat-graph/src/threatgraph/ingest.py`,
//! producing `graph/normalized/*.json`) is the reference
//! implementation to port; see docs/migration.md.

#![forbid(unsafe_code)]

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
    /// Dataset name: `attack`, `d3fend`, `capec`, `cwe`.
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

/// Fetch + normalize all pinned datasets. Scaffold — not implemented.
///
/// Downloads each dataset from its pinned source into `data/`,
/// normalizes it, and records the versions. A dataset that cannot
/// be fetched is `Missing`, never silently skipped — the graph
/// stage refuses to build from incomplete data.
pub fn ingest_all(_config: &mitred_config::Config) -> Result<IngestReport, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_ingest::ingest_all is scaffold-only: port the PoC ingest (threat-graph/src/threatgraph/ingest.py)",
    ))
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
    }

    #[test]
    fn ingest_is_scaffold() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            ingest_all(&config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
