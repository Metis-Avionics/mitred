//! Provenance — the record attached to every reported number.
//!
//! Rule of the module (adopted from the program doctrine): a number
//! without provenance is not a fact, it is furniture. Every economic
//! artifact — a CVSS score row, a loss-exceedance point, a BSM
//! premium, an AC schedule step, a control rank, a deadline — names
//! where it came from, which version, and on what basis.

use serde::{Deserialize, Serialize};

/// Where one reported number came from and why it may be trusted
/// (or flagged). `basis` is the verification note — "verified
/// against the standard text", "authored fixture", "calibration
/// placeholder" — carried into every report row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Source of record, e.g. `NVD CVE API 2.0 (authored sample)`.
    pub source: String,
    /// Version pin of the source data or specification.
    pub version: String,
    /// The verification basis — what stands behind the number.
    pub basis: String,
}

impl Provenance {
    /// A provenance row, constructed explicitly (never defaulted).
    #[must_use]
    pub fn new(source: &str, version: &str, basis: &str) -> Self {
        assert!(!source.is_empty(), "provenance source is never empty");
        assert!(!basis.is_empty(), "provenance basis is never empty");
        Self {
            source: source.to_string(),
            version: version.to_string(),
            basis: basis.to_string(),
        }
    }

    /// One-line form for report rows.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "provenance: {} ({}) — {}",
            self.source, self.version, self.basis
        )
    }
}

/// The embedded NVD sample fixture — the CVSS correlation's runnable
/// input, shaped like an NVD CVE API 2.0 response. The live-feed
/// retrieval half is the documented follow-up (docs/economics.md):
/// the sample is an authored fixture per the provenance row inside it.
pub const NVD_SAMPLE: &str = include_str!("../../../data/samples/nvd-sample.json");

/// The deadline registry fixture (ECONOMIC-GATES wave): rows sourced
/// from living.toml \[\[frameworks\]\] + docs/economics.md market tables.
pub const DEADLINE_REGISTRY: &str =
    include_str!("../../../fixtures/econ/regulation-deadlines.toml");

/// The validated-use-case GRC tenant fixture: a healthcare data-centre
/// operator, NIS2 health sector + CER critical entity.
pub const HEALTHCARE_DC_TENANT: &str = include_str!("../../../fixtures/econ/healthcare-dc.toml");

/// The findings-v1 fixture (MATCHGOITHM-AC wave): the severity
/// labels + TESTED_BY edges the matchgorithm↔economics coupling
/// reads — the same fixture the attack-surface report renders from.
pub const FINDINGS_V1: &str = include_str!("../../../fixtures/findings/v1.json");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_lines_are_complete() {
        let p = Provenance::new("NVD CVE API 2.0 (authored sample)", "API 2.0", "fixture");
        assert_eq!(
            p.line(),
            "provenance: NVD CVE API 2.0 (authored sample) (API 2.0) — fixture"
        );
    }

    #[test]
    fn empty_provenance_is_rejected_loudly() {
        assert!(std::panic::catch_unwind(|| Provenance::new("", "1", "basis")).is_err());
        assert!(std::panic::catch_unwind(|| Provenance::new("src", "1", "")).is_err());
    }

    #[test]
    fn embedded_fixtures_are_non_empty_and_declare_provenance() {
        assert!(NVD_SAMPLE.contains("\"provenance\""));
        assert!(NVD_SAMPLE.contains("vulnerabilities"));
        assert!(DEADLINE_REGISTRY.contains("mitred.econ.deadlines/v1"));
        assert!(HEALTHCARE_DC_TENANT.contains("mitred.econ.tenant/v1"));
        assert!(FINDINGS_V1.contains("mitred.findings.v1"));
        assert!(FINDINGS_V1.contains("tested_by"));
    }
}
