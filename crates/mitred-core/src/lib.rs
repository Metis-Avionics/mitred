//! Shared foundation types and errors for mitred.
//!
//! Purpose: the types every other `mitred-*` crate builds on — the
//! error type (whose `Scaffold` variant is the Rust equivalent of the
//! Python prototype's `NotImplementedError`), the finding register
//! shapes, input-quality ratings, and the verified actor identity.
//!
//! The actor is theDAF's verified [`Actor`] (`daf_core::generic::Subject`):
//! identity, tenant, roles and the administrator flag as data, so
//! adapters cannot reconstruct a caller from transport state. Mitred
//! treats a verified `Subject` as the actor for scope-checked runs;
//! the scope gate (`mitred-scope`) decides whether that actor may
//! touch a target, and the authorizer in daf-core still authorizes.
//!
//! Status: SCAFFOLD. The types are real design (ported from the Python
//! prototype `src/mitred/`); the crates that consume them are stubs.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The verified authorization subject crossing the DAF boundary.
///
/// Re-exported from `daf-core` (=0.3.1, crates.io — see
/// docs/dependencies.md): mitred does not define its own identity.
pub use daf_core::generic::Subject as Actor;

/// Errors for the whole workspace.
///
/// `Scaffold` is the honest stub: a function that raises it is not
/// implemented yet, and a test asserting it is a real passing test —
/// not a fake pass. No function in mitred pretends to work by
/// returning `Ok` with invented data.
#[derive(Debug, Error)]
pub enum MitredError {
    /// Scaffold-only: the function is designed, not implemented.
    #[error("mitred scaffold: {0}")]
    Scaffold(&'static str),
    /// The config file is missing, unparsable, or fails validation.
    #[error("config error: {0}")]
    Config(String),
    /// The scope gate refused the run; the message names the rule.
    #[error("scope refused: {0}")]
    Scope(String),
    /// One or more regression gates failed; the message lists them.
    #[error("regression gates failed: {0}")]
    GateFailed(String),
    /// The caller's input is invalid (bad target, bad parameter).
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Economics-domain failure: a numeric model error, an infeasible
    /// deadline, a convergence-gate divergence. The message names the
    /// quantity and the gate that caught it.
    #[error("economics error: {0}")]
    Economics(String),
    /// The named thing does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// An I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// How good an input estimate is — travels with every number.
///
/// A point estimate with no distribution is a defect, and a number
/// built on guesses must say so. `Unknown` is the default: an input
/// that does not state its quality is not "measured".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum InputQuality {
    /// Measured from real data.
    Measured,
    /// Estimated from elicitation or industry data, with a source.
    Estimated,
    /// A guess, labelled as one.
    Guessed,
    /// No quality stated.
    #[default]
    Unknown,
}

/// Severity of a finding. A label only — the quantified risk case
/// (`mitred-quantify`) is what a finding is worth in money.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

/// Lifecycle of a finding in the purple-team register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FindingStatus {
    /// Found, fix not yet landed.
    #[default]
    Open,
    /// Fix landed, re-test pending.
    Fixed,
    /// Fix re-tested and confirmed.
    Retested,
    /// Accepted as a known risk, explicitly recorded.
    Accepted,
    /// Transferred (e.g. to a vendor), tracked to closure.
    Transferred,
}

/// One piece of evidence for a finding.
///
/// Excerpts are redacted per the guardrails (docs/guardrails.md):
/// tokens, passwords, keys and PII never appear, except the minimal
/// PoC evidence handled under the proof-not-harm rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// Where the evidence came from (test name, scan report, graph query).
    pub source: String,
    /// The (redacted) excerpt.
    pub excerpt: String,
}

/// One finding in the findings register.
///
/// Identity comes from the threat graph and the scanners: `cwe` and
/// `attack_ids` are the mapping; `severity` is the label; the
/// quantified risk case lives in `mitred-quantify`, the PoC record in
/// `mitred-proof`, the executive summary in `mitred-economics`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable finding id, e.g. `MITRED-2026-001`.
    pub id: String,
    /// Short title.
    pub title: String,
    /// Severity label.
    pub severity: Severity,
    /// Lifecycle status in the purple-team register.
    pub status: FindingStatus,
    /// CWE weakness, if mapped.
    pub cwe: Option<String>,
    /// ATT&CK technique / CAPEC pattern ids, if mapped.
    pub attack_ids: Vec<String>,
    /// Evidence, redacted.
    pub evidence: Vec<Evidence>,
}

/// What kind of operation a run performs, for the scope gate.
///
/// Red-team and proof operations are the ones that touch a live
/// target with intent, so they are the ones that require a
/// `test_only` target (see `mitred-scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Read-only work (graph building, reporting, analysis).
    ReadOnly,
    /// Scanner gates (SQLMap, ZAP, Nuclei).
    Scan,
    /// Unauthenticated probing (black-box).
    Probe,
    /// Red-team scenarios.
    RedTeam,
    /// Proof-of-concept exploitation.
    Prove,
}

impl Operation {
    /// `true` when the operation may only run against a `test_only` target.
    #[must_use]
    pub const fn requires_test_only_target(self) -> bool {
        matches!(self, Self::RedTeam | Self::Prove)
    }

    /// Short name, used in scope-refusal messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Scan => "scan",
            Self::Probe => "probe",
            Self::RedTeam => "red-team",
            Self::Prove => "prove",
        }
    }
}

/// The context of one scope-checked run: who is acting, on what.
#[derive(Debug, Clone)]
pub struct RunContext {
    /// The verified actor, if the run is authenticated.
    pub actor: Option<Actor>,
    /// The target being operated on (repo path or instance URL).
    pub target: String,
    /// Whether the target is a test-only target.
    pub test_only: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_belongs_to_tenant() {
        let actor = Actor::new("alice", "tenant-a");
        assert!(actor.belongs_to_tenant("tenant-a"));
        assert!(!actor.belongs_to_tenant("tenant-b"));
        assert!(actor.with_global_admin(true).belongs_to_tenant("tenant-b"));
    }

    #[test]
    fn operation_test_only_rule() {
        assert!(Operation::Prove.requires_test_only_target());
        assert!(Operation::RedTeam.requires_test_only_target());
        assert!(!Operation::Scan.requires_test_only_target());
        assert!(!Operation::ReadOnly.requires_test_only_target());
    }

    #[test]
    fn economics_error_is_a_first_class_variant() {
        let err = MitredError::Economics("impossible deadline: 6h front-load".to_string());
        let msg = format!("{err}");
        assert_eq!(msg, "economics error: impossible deadline: 6h front-load");
    }
}
