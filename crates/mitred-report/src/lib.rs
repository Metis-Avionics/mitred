//! Report — Navigator heatmaps, REPORT.md, findings register.
//!
//! Purpose: the report stage's artefacts. The whitehat report is
//! quantified (every finding carries its FAIR risk case from
//! `mitred-quantify` and its economics from `mitred-economics`),
//! mapped (ATT&CK Navigator heatmaps from the threat graph), and
//! honest: unquantified findings are marked absent, never
//! fabricated; sharp BSM-vs-FAIR disagreements are reported as
//! input findings.
//!
//! Outputs (see `mitred.toml` `[outputs]`):
//! - `reports/REPORT.md` — the human report (template in
//!   docs/report-template.md).
//! - `reports/findings.json` — machine-readable findings, each
//!   with its risk case and (from §10) its executive summary.
//! - `heatmaps/` — ATT&CK Navigator layers.
//!
//! Status: the deterministic live-loop readout renderer
//! ([`readout`]: markdown + JSON, all five framework sections always
//! present, caller-supplied provenance, no wall clock) is
//! implemented. The full REPORT.md/heatmap renderer below remains
//! SCAFFOLD — the report template (docs/report-template.md) is its
//! design; that renderer is not.

#![forbid(unsafe_code)]

pub mod readout;

use mitred_core::MitredError;
use mitred_economics::ExecutiveSummary;
use mitred_quantify::RiskCase;
use serde::{Deserialize, Serialize};

// Findings-register types, relocated from the discarded
// `mitred-teams` scaffold (disposition 2026-12-19): the five-lens
// `synthesize` never implemented anything, but the register shape
// is this crate's report input, so it lives with its consumer.

/// Which team's lens produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TeamLens {
    WhiteBox,
    BlackBox,
    Red,
    Blue,
    Purple,
}

/// One team finding: a lens, a claim, and its status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamFinding {
    /// Finding id.
    pub id: String,
    /// Which lens found it.
    pub lens: TeamLens,
    /// What was found, in one line.
    pub summary: String,
    /// Status in the purple-team loop.
    pub status: FindingStatus,
}

/// Status of a finding in the purple-team loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingStatus {
    /// Found, fix not yet started.
    Open,
    /// Fix in progress.
    Fixing,
    /// Fixed, regression test written, awaiting re-test.
    FixedAwaitingRetest,
    /// Re-tested: the attack no longer works.
    VerifiedFixed,
    /// Accepted as a known limitation, recorded with a reason.
    AcceptedRisk,
}

/// The purple-team findings register: every finding, its fix, its
/// regression test, and its re-test result.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingsRegister {
    pub findings: Vec<TeamFinding>,
}

impl FindingsRegister {
    /// Findings still open (not verified fixed, not accepted risk).
    pub fn open_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| {
                !matches!(
                    f.status,
                    FindingStatus::VerifiedFixed | FindingStatus::AcceptedRisk
                )
            })
            .count()
    }
}

/// One finding as it appears in `findings.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportFinding {
    /// Finding id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Severity.
    pub severity: mitred_core::Severity,
    /// ATT&CK technique ids, if mapped.
    pub techniques: Vec<String>,
    /// CWE ids, if mapped.
    pub cwes: Vec<String>,
    /// Quantified risk case, if the finding was quantified.
    /// `None` means unquantified — marked absent, never fabricated.
    pub risk_case: Option<RiskCase>,
    /// Whether a PoC proved it (`mitred-proof`).
    pub proved: bool,
}

/// The whole report: findings + register + executive summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Engagement name.
    pub engagement: String,
    /// Findings, in severity order.
    pub findings: Vec<ReportFinding>,
    /// Purple-team register (fix / regression test / re-test).
    pub register: FindingsRegister,
    /// C-suite summary (§10 of REPORT.md).
    pub executive_summary: Option<ExecutiveSummary>,
}

/// Render the report (REPORT.md + findings.json + heatmaps).
/// Scaffold — not implemented.
pub fn render(_report: &Report, _config: &mitred_config::Config) -> Result<(), MitredError> {
    Err(MitredError::Scaffold(
        "mitred_report::render is scaffold-only: report rendering not implemented yet",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquantified_findings_carry_no_risk_case() {
        let finding = ReportFinding {
            id: "F-1".to_string(),
            title: "Unquantified".to_string(),
            severity: mitred_core::Severity::Medium,
            techniques: vec![],
            cwes: vec![],
            risk_case: None,
            proved: false,
        };
        assert!(finding.risk_case.is_none());
    }

    #[test]
    fn register_open_count_excludes_verified_and_accepted() {
        let register = FindingsRegister {
            findings: vec![
                TeamFinding {
                    id: "F-1".into(),
                    lens: TeamLens::Red,
                    summary: "open".into(),
                    status: FindingStatus::Open,
                },
                TeamFinding {
                    id: "F-2".into(),
                    lens: TeamLens::Blue,
                    summary: "fixed".into(),
                    status: FindingStatus::VerifiedFixed,
                },
                TeamFinding {
                    id: "F-3".into(),
                    lens: TeamLens::Purple,
                    summary: "accepted".into(),
                    status: FindingStatus::AcceptedRisk,
                },
            ],
        };
        assert_eq!(register.open_count(), 1);
    }

    #[test]
    fn render_is_scaffold() {
        let report = Report {
            engagement: "test".to_string(),
            findings: vec![],
            register: FindingsRegister::default(),
            executive_summary: None,
        };
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            render(&report, &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
