//! Proof — proof-of-concept exploitation (proof, not harm).
//!
//! Purpose: the pentest stage's PoC proof. A PoC PROVES a
//! vulnerability so the whitehat report can be delivered and paid
//! for — RCE payloads, credential theft, C2 and zero-days are the
//! point of the tooling. The guardrail is "proof, not harm":
//!
//! - Authorized scope stays fail-closed (own repos, or a bounty
//!   program's published scope / rules of engagement).
//! - PoCs are non-destructive, minimal evidence only.
//! - No persistent backdoors, no lateral movement beyond the proof.
//! - Cleanup after every PoC.
//!
//! A PoC that cannot satisfy the checklist does not run. Every PoC
//! records its evidence and its cleanup, and the report carries
//! both — a claim without evidence is not a finding.
//!
//! Status: the Merkle evidence tree ([`evidence`]) is
//! implemented — RFC 6962 domain-separated hashing over
//! post-redaction artifact hashes, deterministic sorted-leaf
//! roots, inclusion proofs, fail-closed verification. The root
//! is UNSIGNED unless signed via `EvidenceTree::sign_root`
//! (ML-DSA-65, custodied signer presented by caller); no signing is faked (see `evidence::ROOT_SIGNING_STATUS`).
//! The PoC runners remain SCAFFOLD — not implemented. The
//! checklist shape below is real design (ported from the Python
//! prototype's proof module and docs/guardrails.md).

#![forbid(unsafe_code)]

pub mod evidence;

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

pub use evidence::{
    EvidenceTree, InclusionProof, ROOT_SIGNING_STATUS, RootSigner, SignedEvidenceRoot,
    hash_artifact, hash_hex, leaf_hash, signed_root_bytes, verify_inclusion, verify_signed_root,
};

/// The proof-not-harm checklist every PoC must satisfy before it runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofChecklist {
    /// Target is in scope (allowlisted) for this engagement.
    pub in_scope: bool,
    /// Target is a test-only instance (red-team / PoC runs require it).
    pub test_only: bool,
    /// PoC is non-destructive: no data loss, no service degradation.
    pub non_destructive: bool,
    /// Minimal evidence only: the smallest proof that shows the flaw.
    pub minimal_evidence: bool,
    /// No persistent backdoor will be left behind.
    pub no_persistence: bool,
    /// No lateral movement beyond the proof itself.
    pub no_lateral_movement: bool,
    /// Cleanup steps are defined and will run after the PoC.
    pub cleanup_defined: bool,
}

impl ProofChecklist {
    /// True only when every checklist item holds.
    pub fn all_clear(&self) -> bool {
        self.in_scope
            && self.test_only
            && self.non_destructive
            && self.minimal_evidence
            && self.no_persistence
            && self.no_lateral_movement
            && self.cleanup_defined
    }
}

/// A proof-of-concept record: what was proved, the evidence, and
/// the cleanup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PocRecord {
    /// Finding id this PoC proves.
    pub finding_id: String,
    /// PoC kind: `rce`, `idor`, `sqli`, `xss`, `auth-bypass`, ...
    pub kind: String,
    /// The checklist as it stood when the PoC ran.
    pub checklist: ProofChecklist,
    /// Minimal evidence captured (redacted — secrets never stored).
    pub evidence: Vec<String>,
    /// Cleanup steps taken after the PoC.
    pub cleanup: Vec<String>,
    /// True when the PoC demonstrated the vulnerability.
    pub proved: bool,
}

/// Run a PoC for a finding. Scaffold — not implemented.
///
/// Refuses unless the checklist is all clear and the target is a
/// test-only target in the scope record. The real runner is the
/// first piece of mitred that touches a live target, so it is also
/// the most guarded: fail-closed scope, bounded execution, cleanup
/// on every path including failure.
pub fn run_poc(
    _finding_id: &str,
    _checklist: &ProofChecklist,
    _config: &mitred_config::Config,
) -> Result<PocRecord, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_proof::run_poc is scaffold-only: PoC runners are designed, not implemented",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_checklist() -> ProofChecklist {
        ProofChecklist {
            in_scope: true,
            test_only: true,
            non_destructive: true,
            minimal_evidence: true,
            no_persistence: true,
            no_lateral_movement: true,
            cleanup_defined: true,
        }
    }

    #[test]
    fn checklist_is_all_clear_only_when_every_item_holds() {
        assert!(clear_checklist().all_clear());
        let mut partial = clear_checklist();
        partial.cleanup_defined = false;
        assert!(!partial.all_clear());
        let mut production = clear_checklist();
        production.test_only = false;
        assert!(!production.all_clear());
    }

    #[test]
    fn run_poc_is_scaffold() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"test-instance\"\nurl = \"http://127.0.0.1:8080\"\ntest_only = true\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            run_poc("F-1", &clear_checklist(), &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
