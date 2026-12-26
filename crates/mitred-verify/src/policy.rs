//! Hard policy gate: classification arbitrated by rules, never by a model.
//!
//! Merged 2026-12-25 from the Directus CVE policy-classifier pack
//! (`directus-cve-policy-classifier-2026-12-25`). The advisory learner in
//! that pack is **parked**: no prediction is wired into promotion here, and
//! none may be until a defensible negative corpus exists (see the pack's
//! NEGATIVE-CORPUS.md — provenance/missingness leakage, not skill).
//!
//! Invariants, fail-closed:
//! - Not reproduced => [`Label::Inconclusive`], never a false positive.
//! - Minimum privilege unproven or unknown => inconclusive, scoring blocked.
//!   "Authenticated" is not low privilege; privilege is proven by test.
//! - Performance claim without server-side completion/recovery proof =>
//!   inconclusive. A client timeout does not prove the server stopped.
//! - Admin-only with no boundary crossed =>
//!   [`Label::SecurityFalsePositive`], with
//!   [`Label::EngineeringObservation`] and
//!   [`Label::VersionSpecificBehaviour`] kept as separate labels with
//!   separate lifecycles — a valid engineering pressure point does not
//!   rescue an unsupported security claim, and vice versa.
//! - `suppression_allowed` is always `false`: a false positive is
//!   reviewable policy evidence scoped to its context, never automatic
//!   suppression or a silent permanent exemption. Records are versioned
//!   and reversible, due for revalidation when code, privilege,
//!   dependencies or policy change.
//!
//! Context is part of a candidate's identity (complexity matrix): a result
//! in one privilege/execution/resilience context establishes nothing
//! automatic about another.

use serde::{Deserialize, Serialize};

/// Minimum privilege proven able to reach the surface. `Unknown` blocks
/// scoring; it is never silently treated as low privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Privilege {
    Unauthenticated,
    NonAdmin,
    Admin,
    Unknown,
}

/// Execution context from the complexity matrix. Performance and
/// functional/security claims carry different proof obligations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Execution {
    Performance,
    Functional,
    Both,
}

impl Execution {
    /// Whether this context makes a performance claim that needs
    /// server-side completion/recovery proof.
    pub fn makes_performance_claim(self) -> bool {
        matches!(self, Execution::Performance | Execution::Both)
    }
}

/// Resilience behaviour when enforcement fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Resilience {
    FailOpen,
    FailClosed,
    Untested,
}

/// Classification labels. Security, engineering and version labels are
/// independent and may co-occur; none collapses into another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Label {
    SecurityTruePositive,
    SecurityFalsePositive,
    EngineeringObservation,
    VersionSpecificBehaviour,
    Inconclusive,
}

/// Complexity-matrix context: part of the candidate's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplexityContext {
    pub minimum_privilege: Privilege,
    pub execution: Execution,
    pub resilience: Resilience,
    /// Unhappy-path cases exercised (unexpected inputs/failures).
    pub unhappy_paths_exercised: bool,
    /// Randomised combinations exercised, seed recorded by the caller.
    pub randomised_exercised: bool,
}

/// A candidate presented to the hard gate. Every proof flag is evidence
/// the caller must have actually gathered; absent proof stays `false`
/// and the gate refuses rather than assumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCandidate {
    pub context: ComplexityContext,
    /// Minimum privilege established by test, not inferred.
    pub privilege_proven: bool,
    /// A distinct security boundary was crossed.
    pub boundary_crossed: bool,
    /// Behaviour reproduced beside a control.
    pub reproduced: bool,
    /// Control run executed and clean.
    pub clean_control: bool,
    /// Server-side completion/recovery measured (queue drain, recovery),
    /// separate from client-observed timeout.
    pub server_completion_proven: bool,
    /// Behaviour is specific to stated versions.
    pub version_specific: bool,
}

/// Versioned, reversible policy record. `suppression_allowed` is always
/// `false` from this gate; classification is kept separate from any
/// policy action a reviewer may later take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRecord {
    pub labels: Vec<Label>,
    pub context: ComplexityContext,
    pub scoring_allowed: bool,
    pub suppression_allowed: bool,
    pub reasons: Vec<String>,
    pub version: u32,
    pub reversible: bool,
    /// Events that make this record due for revalidation.
    pub revalidate_on: Vec<String>,
}

/// Current policy-record schema version emitted by [`classify`].
pub const POLICY_RECORD_VERSION: u32 = 1;

fn record(
    candidate: &PolicyCandidate,
    labels: Vec<Label>,
    scoring_allowed: bool,
    reasons: Vec<String>,
) -> PolicyRecord {
    PolicyRecord {
        labels,
        context: candidate.context,
        scoring_allowed,
        suppression_allowed: false,
        reasons,
        version: POLICY_RECORD_VERSION,
        reversible: true,
        revalidate_on: vec![
            "code change".into(),
            "privilege change".into(),
            "dependency change".into(),
            "policy change".into(),
        ],
    }
}

/// The hard gate. This, not any model, decides classification. A learner
/// may one day propose candidates for privilege testing; it may never
/// suppress, score or promote through this gate.
pub fn classify(candidate: &PolicyCandidate) -> PolicyRecord {
    let mut labels = Vec::new();
    let mut reasons = Vec::new();

    if !candidate.reproduced {
        labels.push(Label::Inconclusive);
        reasons.push("not reproduced: inconclusive, never false positive".into());
        return record(candidate, labels, false, reasons);
    }
    if !candidate.privilege_proven || candidate.context.minimum_privilege == Privilege::Unknown {
        labels.push(Label::Inconclusive);
        reasons.push("minimum privilege not proven: scoring blocked".into());
        return record(candidate, labels, false, reasons);
    }
    if candidate.context.execution.makes_performance_claim() && !candidate.server_completion_proven
    {
        labels.push(Label::Inconclusive);
        reasons.push(
            "performance claim without server-side completion/recovery proof: \
             client timeout is not server cancellation"
                .into(),
        );
        return record(candidate, labels, false, reasons);
    }
    if !candidate.clean_control {
        labels.push(Label::Inconclusive);
        reasons.push("no clean control".into());
        return record(candidate, labels, false, reasons);
    }
    if candidate.context.minimum_privilege == Privilege::Admin && !candidate.boundary_crossed {
        labels.push(Label::SecurityFalsePositive);
        reasons.push("admin-only, no boundary crossed".into());
        if candidate.context.execution != Execution::Functional {
            labels.push(Label::EngineeringObservation);
            reasons.push("performance/queueing observation retained separately".into());
        }
        if candidate.version_specific {
            labels.push(Label::VersionSpecificBehaviour);
            reasons.push("behaviour scoped to stated versions".into());
        }
        return record(candidate, labels, false, reasons);
    }
    if !candidate.boundary_crossed {
        labels.push(Label::Inconclusive);
        reasons.push("no distinct boundary crossed named".into());
        return record(candidate, labels, false, reasons);
    }
    labels.push(Label::SecurityTruePositive);
    if candidate.version_specific {
        labels.push(Label::VersionSpecificBehaviour);
    }
    record(candidate, labels, true, reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Leo's Directus collections-create case, vendor-settled 2026-12-21:
    /// admin-only schema mutation, SQLite single-writer queueing, queue
    /// drains server-side, 11.x lock replaced in 12.5.0.
    fn directus_case() -> PolicyCandidate {
        PolicyCandidate {
            context: ComplexityContext {
                minimum_privilege: Privilege::Admin,
                execution: Execution::Performance,
                resilience: Resilience::FailClosed,
                unhappy_paths_exercised: true,
                randomised_exercised: false,
            },
            privilege_proven: true,
            boundary_crossed: false,
            reproduced: true,
            clean_control: true,
            server_completion_proven: true,
            version_specific: true,
        }
    }

    #[test]
    fn directus_case_is_security_fp_plus_engineering_and_version() {
        let r = classify(&directus_case());
        assert!(r.labels.contains(&Label::SecurityFalsePositive));
        assert!(r.labels.contains(&Label::EngineeringObservation));
        assert!(r.labels.contains(&Label::VersionSpecificBehaviour));
        assert!(!r.scoring_allowed && !r.suppression_allowed);
        assert!(r.reversible && r.version == POLICY_RECORD_VERSION);
    }

    #[test]
    fn non_admin_boundary_crossed_is_true_positive() {
        let mut c = directus_case();
        c.context.minimum_privilege = Privilege::NonAdmin;
        c.context.execution = Execution::Functional;
        c.boundary_crossed = true;
        let r = classify(&c);
        assert_eq!(r.labels[0], Label::SecurityTruePositive);
        assert!(r.scoring_allowed && !r.suppression_allowed);
    }

    #[test]
    fn unauthenticated_boundary_crossed_is_true_positive() {
        let mut c = directus_case();
        c.context.minimum_privilege = Privilege::Unauthenticated;
        c.context.execution = Execution::Functional;
        c.boundary_crossed = true;
        assert_eq!(classify(&c).labels[0], Label::SecurityTruePositive);
    }

    #[test]
    fn admin_with_boundary_crossed_can_be_true_positive() {
        // Admin context alone does not settle false positive; the named
        // boundary crossed decides.
        let mut c = directus_case();
        c.context.execution = Execution::Functional;
        c.boundary_crossed = true;
        let r = classify(&c);
        assert_eq!(r.labels[0], Label::SecurityTruePositive);
        assert!(r.scoring_allowed);
    }

    #[test]
    fn not_reproduced_is_inconclusive_never_fp() {
        let mut c = directus_case();
        c.reproduced = false;
        let r = classify(&c);
        assert_eq!(r.labels, vec![Label::Inconclusive]);
        assert!(!r.scoring_allowed && !r.suppression_allowed);
    }

    #[test]
    fn unproven_privilege_blocks_scoring() {
        let mut c = directus_case();
        c.privilege_proven = false;
        let r = classify(&c);
        assert_eq!(r.labels, vec![Label::Inconclusive]);
        assert!(!r.scoring_allowed);
    }

    #[test]
    fn unknown_privilege_blocks_scoring_even_if_flagged_proven() {
        let mut c = directus_case();
        c.context.minimum_privilege = Privilege::Unknown;
        assert_eq!(classify(&c).labels, vec![Label::Inconclusive]);
    }

    #[test]
    fn performance_without_server_completion_is_inconclusive() {
        let mut c = directus_case();
        c.server_completion_proven = false;
        assert_eq!(classify(&c).labels, vec![Label::Inconclusive]);
    }

    #[test]
    fn both_execution_also_needs_server_completion() {
        let mut c = directus_case();
        c.context.execution = Execution::Both;
        c.server_completion_proven = false;
        assert_eq!(classify(&c).labels, vec![Label::Inconclusive]);
    }

    #[test]
    fn functional_claim_needs_no_server_completion_proof() {
        let mut c = directus_case();
        c.context.minimum_privilege = Privilege::NonAdmin;
        c.context.execution = Execution::Functional;
        c.boundary_crossed = true;
        c.server_completion_proven = false;
        assert_eq!(classify(&c).labels[0], Label::SecurityTruePositive);
    }

    #[test]
    fn no_clean_control_is_inconclusive() {
        let mut c = directus_case();
        c.context.minimum_privilege = Privilege::NonAdmin;
        c.context.execution = Execution::Functional;
        c.boundary_crossed = true;
        c.clean_control = false;
        assert_eq!(classify(&c).labels, vec![Label::Inconclusive]);
    }

    #[test]
    fn suppression_never_allowed_on_any_path() {
        for reproduced in [true, false] {
            for privilege in [
                Privilege::Unauthenticated,
                Privilege::NonAdmin,
                Privilege::Admin,
                Privilege::Unknown,
            ] {
                let mut c = directus_case();
                c.reproduced = reproduced;
                c.context.minimum_privilege = privilege;
                assert!(!classify(&c).suppression_allowed);
            }
        }
    }
}
