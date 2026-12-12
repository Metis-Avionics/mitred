//! Teams — white-box / black-box / red / blue / purple synthesis.
//!
//! Purpose: the five lenses that explain the whole posture, each
//! checking the others:
//!
//! - White-box: attack paths from the source and the threat graph.
//! - Black-box: findings from scanner outputs and unauthenticated
//!   probing (no source knowledge).
//! - Red team: scenarios (IDOR, auth bypass, injection, XSS,
//!   session replay, Rig abuse, TLS downgrade, DoS) against a TEST
//!   instance only, with test data. A red-team success is a bug
//!   to fix and re-test, not a trophy.
//! - Blue team: defences and detection gaps per scenario.
//! - Purple team: the findings register — each finding with its
//!   fix, its regression test, and its re-test loop.
//!
//! Status: SCAFFOLD — not implemented. The team-analysis PoC
//! (`~/workspace/metis/team-analysis/`, REPORT.md + findings
//! register) is the reference; see docs/migration.md.

#![forbid(unsafe_code)]

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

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

/// Run the five-lens synthesis for an engagement. Scaffold — not implemented.
///
/// Consumes the enumeration, the threat graph, the analysis and the
/// scanner/proof outputs; produces the team findings and the
/// register. Red-team scenarios run against a TEST instance only.
pub fn synthesize(
    _engagement: &str,
    _config: &mitred_config::Config,
) -> Result<FindingsRegister, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_teams::synthesize is scaffold-only: team analysis not implemented yet",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_count_excludes_verified_and_accepted() {
        let register = FindingsRegister {
            findings: vec![
                TeamFinding {
                    id: "F-1".to_string(),
                    lens: TeamLens::Red,
                    summary: "IDOR on /query/{id}".to_string(),
                    status: FindingStatus::Open,
                },
                TeamFinding {
                    id: "F-2".to_string(),
                    lens: TeamLens::Blue,
                    summary: "No detection for replayed sessions".to_string(),
                    status: FindingStatus::VerifiedFixed,
                },
                TeamFinding {
                    id: "F-3".to_string(),
                    lens: TeamLens::Purple,
                    summary: "Known limitation, recorded".to_string(),
                    status: FindingStatus::AcceptedRisk,
                },
            ],
        };
        assert_eq!(register.open_count(), 1);
    }

    #[test]
    fn synthesize_is_scaffold() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            synthesize("test", &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
