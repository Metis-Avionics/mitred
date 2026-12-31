//! Pipeline rules: automated verification + cross-check + fix (Leo,
//! 2026-12-19 14:01 GMT — "its yours to automate verification and cross
//! check, this should be built into the rules, along with the fix").
//!
//! Enforceable, fail-closed promotion rules. A [`CandidateRecord`] cannot
//! become a [`Finding`] except through [`promote`], which requires ALL of:
//!
//! 1. **Automated verification** — reproduction fixture executed, control
//!    run executed and clean, hash verdict (attack hash == observed hash,
//!    control hash differs), cleanup recorded.
//! 2. **Cross-check** — an independent second method (distinct from the
//!    primary method) agreeing; framework mapping complete (ATT&CK +
//!    CWE + CAPEC, D3FEND defence, ATLAS id or stated N/A reason);
//!    defence written; every quantity carries calibration state +
//!    interval + provenance; scope/RoE compliance recorded (authorised
//!    scope, local-only where required, rate limits, confidentiality).
//! 3. **Fix** — fix proposal generated; where the fix is in scope, a
//!    regression test recorded failing pre-fix and passing post-fix.
//!    Where the fix is out of scope (third-party code), that is stated
//!    with reason — never silently absent.
//!
//! The human approval gate sits ONLY at submission/merge
//! ([`authorize_submission`]); verification, cross-check and fix
//! generation are automated and cannot be waived by approval.
//! Every refusal is typed and named; all refusals are returned at once.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationEvidence {
    pub fixture_executed: bool,
    pub control_executed: bool,
    pub control_clean: bool,
    /// Hash of attacker-controlled / expected-bad output.
    pub attack_sha256: String,
    /// Hash actually observed on the legitimate path.
    pub observed_sha256: String,
    /// Hash observed on the control (legitimate-first) run.
    pub control_sha256: String,
    pub reproduced_runs: u32,
    pub cleanup_recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quantity {
    pub name: String,
    pub calibration_state: String, // evidence-calibrated|survey-sourced|argued
    pub interval: String,
    pub provenance: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossCheck {
    pub primary_method: String,
    pub second_method: String,
    pub second_method_agrees: bool,
    pub attack_ids: Vec<String>,
    pub cwe_ids: Vec<String>,
    pub capec_ids: Vec<String>,
    pub d3fend_ids: Vec<String>,
    /// ATLAS id, or explicit "N/A: <reason>".
    pub atlas: String,
    pub defence: String,
    pub quantities: Vec<Quantity>,
    pub scope_authorised: bool,
    pub roe_compliant: bool,
    pub confidentiality_recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixRecord {
    pub proposal: String,
    pub fix_in_scope: bool,
    /// Required when fix_in_scope is false.
    pub out_of_scope_reason: String,
    pub regression_fails_pre_fix: bool,
    pub regression_passes_post_fix: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateRecord {
    pub id: String,
    pub title: String,
    pub verification: Option<VerificationEvidence>,
    pub cross_check: Option<CrossCheck>,
    pub fix: Option<FixRecord>,
}

/// A promoted finding. Constructible only via [`promote`].
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    id: String,
    title: String,
}
impl Finding {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn title(&self) -> &str {
        &self.title
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleRefusal {
    MissingVerification,
    FixtureNotExecuted,
    ControlMissingOrDirty,
    HashVerdictMismatch,
    ControlHashEqualsAttack,
    NotReproduced,
    CleanupNotRecorded,
    MissingCrossCheck,
    SecondMethodNotIndependent,
    SecondMethodDisagrees,
    FrameworkIncomplete(&'static str),
    DefenceMissing,
    QuantityUncalibrated(String),
    ScopeOrRoeUnrecorded,
    MissingFix,
    FixProposalEmpty,
    RegressionProofMissing,
    OutOfScopeReasonMissing,
    HumanApprovalMissing,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Promote a candidate to a finding iff every rule passes. Fail-closed:
/// returns every refusal at once, never a partial promotion.
pub fn promote(c: &CandidateRecord) -> Result<Finding, Vec<RuleRefusal>> {
    let mut r: Vec<RuleRefusal> = Vec::new();
    match &c.verification {
        None => r.push(RuleRefusal::MissingVerification),
        Some(v) => {
            if !v.fixture_executed {
                r.push(RuleRefusal::FixtureNotExecuted);
            }
            if !v.control_executed || !v.control_clean {
                r.push(RuleRefusal::ControlMissingOrDirty);
            }
            if !is_sha256(&v.attack_sha256) || v.attack_sha256 != v.observed_sha256 {
                r.push(RuleRefusal::HashVerdictMismatch);
            }
            if v.control_sha256 == v.attack_sha256 {
                r.push(RuleRefusal::ControlHashEqualsAttack);
            }
            if v.reproduced_runs < 1 {
                r.push(RuleRefusal::NotReproduced);
            }
            if !v.cleanup_recorded {
                r.push(RuleRefusal::CleanupNotRecorded);
            }
        }
    }
    match &c.cross_check {
        None => r.push(RuleRefusal::MissingCrossCheck),
        Some(x) => {
            if x.primary_method.trim().is_empty()
                || x.second_method.trim().is_empty()
                || x.primary_method
                    .trim()
                    .eq_ignore_ascii_case(x.second_method.trim())
            {
                r.push(RuleRefusal::SecondMethodNotIndependent);
            }
            if !x.second_method_agrees {
                r.push(RuleRefusal::SecondMethodDisagrees);
            }
            if x.attack_ids.is_empty() {
                r.push(RuleRefusal::FrameworkIncomplete("ATT&CK"));
            }
            if x.cwe_ids.is_empty() {
                r.push(RuleRefusal::FrameworkIncomplete("CWE"));
            }
            if x.capec_ids.is_empty() {
                r.push(RuleRefusal::FrameworkIncomplete("CAPEC"));
            }
            if x.d3fend_ids.is_empty() {
                r.push(RuleRefusal::FrameworkIncomplete("D3FEND"));
            }
            if x.atlas.trim().is_empty() {
                r.push(RuleRefusal::FrameworkIncomplete("ATLAS-or-NA-reason"));
            }
            if x.defence.trim().is_empty() {
                r.push(RuleRefusal::DefenceMissing);
            }
            if x.quantities.is_empty() {
                r.push(RuleRefusal::QuantityUncalibrated("<none recorded>".into()));
            }
            for q in &x.quantities {
                let ok_state = matches!(
                    q.calibration_state.as_str(),
                    "evidence-calibrated" | "survey-sourced" | "argued"
                );
                if !ok_state || q.interval.trim().is_empty() || q.provenance.trim().is_empty() {
                    r.push(RuleRefusal::QuantityUncalibrated(q.name.clone()));
                }
            }
            if !x.scope_authorised || !x.roe_compliant || !x.confidentiality_recorded {
                r.push(RuleRefusal::ScopeOrRoeUnrecorded);
            }
        }
    }
    match &c.fix {
        None => r.push(RuleRefusal::MissingFix),
        Some(f) => {
            if f.proposal.trim().is_empty() {
                r.push(RuleRefusal::FixProposalEmpty);
            }
            if f.fix_in_scope {
                if !f.regression_fails_pre_fix || !f.regression_passes_post_fix {
                    r.push(RuleRefusal::RegressionProofMissing);
                }
            } else if f.out_of_scope_reason.trim().is_empty() {
                r.push(RuleRefusal::OutOfScopeReasonMissing);
            }
        }
    }
    if r.is_empty() {
        Ok(Finding {
            id: c.id.clone(),
            title: c.title.clone(),
        })
    } else {
        Err(r)
    }
}

/// Human gate: only at submission/merge. Approval cannot waive rules —
/// a Finding must already exist (i.e. `promote` already passed).
pub fn authorize_submission(
    finding: &Finding,
    human_approved_by: Option<&str>,
) -> Result<String, RuleRefusal> {
    match human_approved_by {
        Some(who) if !who.trim().is_empty() => Ok(format!(
            "{} approved for submission by {}",
            finding.id,
            who.trim()
        )),
        _ => Err(RuleRefusal::HumanApprovalMissing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> CandidateRecord {
        CandidateRecord {
            id: "X1".into(),
            title: "t".into(),
            verification: Some(VerificationEvidence {
                fixture_executed: true,
                control_executed: true,
                control_clean: true,
                attack_sha256: "a".repeat(64),
                observed_sha256: "a".repeat(64),
                control_sha256: "b".repeat(64),
                reproduced_runs: 2,
                cleanup_recorded: true,
            }),
            cross_check: Some(CrossCheck {
                primary_method: "e2e fixture".into(),
                second_method: "static code reading".into(),
                second_method_agrees: true,
                attack_ids: vec!["T1491.001".into()],
                cwe_ids: vec!["CWE-345".into()],
                capec_ids: vec!["CAPEC-141".into()],
                d3fend_ids: vec!["D3-ACH".into()],
                atlas: "N/A: no ML surface".into(),
                defence: "unambiguous key encoding".into(),
                quantities: vec![Quantity {
                    name: "cvss".into(),
                    calibration_state: "argued".into(),
                    interval: "6.3-7.0".into(),
                    provenance: "precondition-dependent".into(),
                }],
                scope_authorised: true,
                roe_compliant: true,
                confidentiality_recorded: true,
            }),
            fix: Some(FixRecord {
                proposal: "length-prefix fields, bump CACHE_VERSION".into(),
                fix_in_scope: false,
                out_of_scope_reason: "third-party code; fix via private fork if asked".into(),
                regression_fails_pre_fix: false,
                regression_passes_post_fix: false,
            }),
        }
    }

    #[test]
    fn complete_candidate_promotes() {
        assert!(promote(&good()).is_ok());
    }
    #[test]
    fn no_verification_no_finding() {
        let mut c = good();
        c.verification = None;
        assert_eq!(
            promote(&c).unwrap_err(),
            vec![RuleRefusal::MissingVerification]
        );
    }
    #[test]
    fn dirty_control_refused() {
        let mut c = good();
        c.verification.as_mut().unwrap().control_clean = false;
        assert!(
            promote(&c)
                .unwrap_err()
                .contains(&RuleRefusal::ControlMissingOrDirty)
        );
    }
    #[test]
    fn hash_mismatch_refused() {
        let mut c = good();
        c.verification.as_mut().unwrap().observed_sha256 = "c".repeat(64);
        assert!(
            promote(&c)
                .unwrap_err()
                .contains(&RuleRefusal::HashVerdictMismatch)
        );
    }
    #[test]
    fn same_method_is_not_cross_check() {
        let mut c = good();
        c.cross_check.as_mut().unwrap().second_method = "E2E Fixture".into();
        assert!(
            promote(&c)
                .unwrap_err()
                .contains(&RuleRefusal::SecondMethodNotIndependent)
        );
    }
    #[test]
    fn framework_gap_refused() {
        let mut c = good();
        c.cross_check.as_mut().unwrap().capec_ids.clear();
        assert!(
            promote(&c)
                .unwrap_err()
                .contains(&RuleRefusal::FrameworkIncomplete("CAPEC"))
        );
    }
    #[test]
    fn blanket_uncalibrated_refused() {
        let mut c = good();
        c.cross_check.as_mut().unwrap().quantities[0].calibration_state = "uncalibrated".into();
        assert!(matches!(
            promote(&c).unwrap_err()[0],
            RuleRefusal::QuantityUncalibrated(_)
        ));
    }
    #[test]
    fn in_scope_fix_needs_regression_proof() {
        let mut c = good();
        c.fix.as_mut().unwrap().fix_in_scope = true;
        assert!(
            promote(&c)
                .unwrap_err()
                .contains(&RuleRefusal::RegressionProofMissing)
        );
        let f = c.fix.as_mut().unwrap();
        f.regression_fails_pre_fix = true;
        f.regression_passes_post_fix = true;
        assert!(promote(&c).is_ok());
    }
    #[test]
    fn human_gate_only_at_submission() {
        let f = promote(&good()).unwrap();
        assert_eq!(
            authorize_submission(&f, None),
            Err(RuleRefusal::HumanApprovalMissing)
        );
        assert!(authorize_submission(&f, Some("Leo")).is_ok());
    }
    #[test]
    fn all_refusals_returned_at_once() {
        let c = CandidateRecord {
            id: "X".into(),
            title: "t".into(),
            verification: None,
            cross_check: None,
            fix: None,
        };
        assert_eq!(promote(&c).unwrap_err().len(), 3);
    }
}
