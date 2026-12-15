//! Scanner gates — sqlmap, OWASP ZAP, Nuclei, headers, IDOR checks —
//! plus the scanner FINDINGS ingest (`mitred.findings/v1`).
//!
//! Purpose: the pentest stage's scanner gates. Each scanner runs
//! against a TEST instance only (scope-checked, `test_only`
//! targets), with its output captured as evidence. Scans are
//! evidence, not proof of absence: a clean scan never proves a
//! target is secure, and any SQLMap injectable finding, ZAP
//! High/Medium, or Nuclei Critical/High blocks publish.
//!
//! ## Findings ingest (implemented)
//!
//! The directus-rs scanning pipeline normalizes every scanner into
//! `mitred.findings/v1` (the contract lives in the producer's
//! `.scanning/findings-schema.json`; see docs/interchange.md). This
//! crate is the consumer the schema's `x-mitred-ontology` statement
//! defers to:
//!
//! - [`findings`] — the contract model + [`findings::parse`] (trust
//!   boundary: typed rejections, version-pin check, loopback-only
//!   targets) + one real adapter per tool; unknown tool ids are loud
//!   errors.
//! - [`ontology`] — the mapping: TESTED_BY coverage edges (scan runs
//!   via `mitred-graph`'s documented predicates), EXPLOITS anchors
//!   behind the active/high/high-confidence/evidence gate, catalog
//!   cross-references, and the consumer `mitred.findings.v1` document
//!   the `mitred report attack-surface` validated use case renders —
//!   the loop security CI → findings v1 → ontology edges → report.
//!
//! Contract row: `mitred.toml [contracts.scanning]` (machine-checked
//! in the tests).
//!
//! ## Scanner runners (scaffold)
//!
//! Status: SCAFFOLD. The PoC's gate scripts
//! (`~/workspace/metis/security-gates/`, sqlmap / ZAP / nuclei
//! 3.11.1) are the reference implementation to port; see
//! docs/migration.md. The scanners themselves are external
//! binaries invoked as subprocesses — mitred never reimplements
//! them.

#![forbid(unsafe_code)]

pub mod findings;
pub mod ontology;

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Which scanner produced a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scanner {
    SqlMap,
    Zap,
    Nuclei,
    /// CSP / HSTS / security-header check.
    Headers,
    /// IDOR / BOLA authorization check.
    Idor,
}

/// Severity of one scanner finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ScannerSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// One finding from one scanner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerFinding {
    pub scanner: Scanner,
    pub severity: ScannerSeverity,
    /// Finding title, e.g. `SQL injection in /query/{id}`.
    pub title: String,
    /// Target that produced it.
    pub target: String,
    /// Raw scanner output / evidence reference.
    pub evidence: Option<String>,
}

/// The result of running one scanner against one target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerResult {
    pub scanner: Scanner,
    pub target: String,
    pub findings: Vec<ScannerFinding>,
    /// Blocking findings: SQLMap injectable, ZAP High/Medium,
    /// Nuclei Critical/High. Any blocking finding fails the gate.
    pub blocking: Vec<ScannerFinding>,
}

impl ScannerResult {
    /// True when no blocking finding was produced.
    pub fn gate_passes(&self) -> bool {
        self.blocking.is_empty()
    }
}

/// Run all configured scanner gates against a test instance.
/// Scaffold — not implemented.
///
/// Scope-checked: the target must be a `test_only` target in the
/// scope record. Invokes the external scanner binaries (sqlmap,
/// ZAP, nuclei) as subprocesses with bounded timeouts and captures
/// their output; never runs against a production-looking target.
pub fn run_scanners(
    _target_url: &str,
    _config: &mitred_config::Config,
) -> Result<Vec<ScannerResult>, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_scanners::run_scanners is scaffold-only: port the PoC gate scripts (security-gates/)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_passes_with_no_blocking_findings() {
        let result = ScannerResult {
            scanner: Scanner::Zap,
            target: "http://127.0.0.1:8080".to_string(),
            findings: vec![],
            blocking: vec![],
        };
        assert!(result.gate_passes());
    }

    #[test]
    fn run_scanners_is_scaffold() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"test-instance\"\nurl = \"http://127.0.0.1:8080\"\ntest_only = true\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            run_scanners("http://127.0.0.1:8080", &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
