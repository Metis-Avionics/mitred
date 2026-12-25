//! Validation P0 (Leo, 2026-12-21/25): [`FindingPolicy`] wired through
//! the promotion path, on top of the hard gate in [`crate::policy`]
//! (merged 2026-12-25, learner parked) and the pipeline rules in
//! [`crate::pipeline_rules`]. This module does not duplicate either
//! gate; it binds them to a structured, provenance-forcing record.
//!
//! Invariants, fail-closed:
//! - Context is identity: the complexity matrix (privilege
//!   admin/non-admin/unauthenticated/unknown, execution
//!   performance/non-performance, detection TP/FP/FN/TN/inconclusive,
//!   resilience fail-open/fail-closed, unhappy-path and randomised
//!   flags) is part of a candidate's identity. Policy evidence from
//!   one context applies to no other context automatically.
//! - [`Label::SecurityFalsePositive`], [`Label::EngineeringObservation`]
//!   and [`Label::VersionSpecificBehaviour`] are independent labels
//!   with separate lifecycles: reversing or expiring one never touches
//!   the others.
//! - Minimum-privilege proof and server-side completion/recovery
//!   proof are enforced in the promotion path ([`promote_validated`]),
//!   not merely recorded: unproven privilege or a performance claim
//!   without measured server completion refuses promotion and scoring.
//!   Client timeout, queue depth and server progress are separate
//!   provenance fields; a client timeout is not server cancellation.
//! - A false positive is reviewable, versioned, reversible, expiring
//!   policy evidence. `suppression_allowed` is always `false`; no
//!   path here suppresses a future candidate.
//! - Provenance forces privilege, execution, server-completion,
//!   recovery and version-scope fields: absent or empty evidence
//!   refuses construction rather than defaulting.
//!
//! No clock is read: `recorded_at` / `now` are caller-supplied
//! ISO-8601 strings, compared lexicographically, matching the crate's
//! deterministic-evidence convention.
//!
//! Authentication (2026-12-25, closing the lane-A forged-but-consistent
//! closure): consistency is not authenticity. A record built by
//! [`FindingPolicy::build`] is *unsigned legacy/migration material* —
//! it cannot score, promote or submit. [`FindingPolicy::sign_with`]
//! attaches an ML-DSA-65 signature (daf-crypto =0.3.5, adopted, no
//! home-grown crypto) under the domain-separation string
//! [`POLICY_SIGNING_DOMAIN`], distinct from the agent tool-call and
//! approval domains, and every consumption seam
//! ([`FindingPolicy::applies_to`],
//! [`FindingPolicy::assert_scoring_allowed`], [`promote_validated`],
//! [`authorize_submission_validated`]) verifies it against a
//! host-pinned [`PolicyTrustStore`] — a separate registry from agent /
//! approver keys, so an agent or approver key is untrusted here unless
//! the host deliberately registers it as a policy signer (it must not:
//! policy signing is a distinct purpose and key). Expiry and
//! revocation (signer or record version) are checked at the same
//! seams. Unsigned, tampered, wrong-key, untrusted, expired and
//! revoked records all refuse by name. Key custody is the host's:
//! this crate never generates a production policy key implicitly and
//! the trust store's own verifier seed is never used to sign.

use crate::pipeline_rules::{CandidateRecord, Finding, RuleRefusal, authorize_submission, promote};
use crate::policy::{
    ComplexityContext, Execution, Label, PolicyCandidate, PolicyRecord, Privilege, Resilience,
    classify,
};
use std::collections::BTreeSet;

use daf_crypto::{Keyring, MlDsaSuite, MlKemSuite};
use serde::{Deserialize, Serialize};

/// Detection dimension of the complexity matrix, aligned with
/// `mitred-complexity`'s classification vocabulary (separate crate by
/// design; no cross-crate dependency is introduced here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Detection {
    TruePositive,
    FalsePositive,
    FalseNegative,
    TrueNegative,
    Inconclusive,
}

/// The full complexity matrix: candidate identity. Two candidates
/// differing in any dimension are different candidates for policy
/// purposes, however similar their titles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplexityMatrix {
    pub minimum_privilege: Privilege,
    pub execution: Execution,
    pub detection: Detection,
    pub resilience: Resilience,
    pub unhappy_paths_exercised: bool,
    pub randomised_exercised: bool,
}

impl ComplexityMatrix {
    /// The gate-facing context (detection is settled by the gate, so
    /// it is not an input to it).
    pub fn context(&self) -> ComplexityContext {
        ComplexityContext {
            minimum_privilege: self.minimum_privilege,
            execution: self.execution,
            resilience: self.resilience,
            unhappy_paths_exercised: self.unhappy_paths_exercised,
            randomised_exercised: self.randomised_exercised,
        }
    }

    /// Deterministic identity key for evidence binding.
    pub fn identity_key(&self) -> String {
        format!(
            "priv={:?}|exec={:?}|detect={:?}|resil={:?}|unhappy={}|rand={}",
            self.minimum_privilege,
            self.execution,
            self.detection,
            self.resilience,
            self.unhappy_paths_exercised,
            self.randomised_exercised
        )
    }
}

/// Server-side completion/recovery measurement, kept separate from
/// client observation. `None` means *not measured* and refuses a
/// performance claim; it never defaults to a convenient value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerCompletion {
    /// Client-observed timeout, if any. Evidence about the client
    /// only; never proof the server stopped.
    pub client_timeout_ms: Option<u64>,
    /// Whether outstanding server work was observed to complete.
    pub server_completed: Option<bool>,
    /// Whether the server queue was observed to drain.
    pub queue_drained: Option<bool>,
    /// Time for the surface to recover to baseline, if measured.
    pub recovery_ms: Option<u64>,
    /// How completion/recovery was measured (poll, metrics, logs).
    pub evidence: String,
}

impl ServerCompletion {
    /// Measured means completion and drain were both observed (either
    /// way) with named evidence. The *outcome* is judged by the gate;
    /// this only certifies the measurement exists.
    pub fn is_measured(&self) -> bool {
        self.server_completed.is_some()
            && self.queue_drained.is_some()
            && !self.evidence.trim().is_empty()
    }
}

/// Provenance that forces the fields the Directus case showed must
/// never be implicit. Empty strings refuse construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// How minimum privilege was proven by test (actors tried, codes).
    pub privilege_evidence: String,
    /// How execution context was established (load shape, controls).
    pub execution_evidence: String,
    pub server_completion: ServerCompletion,
    /// Version scope the behaviour was observed on (never "all").
    pub version_scope: String,
    /// Evidence references (hashes, paths, report ids). At least one.
    pub evidence_refs: Vec<String>,
    pub recorded_by: String,
    /// Caller-supplied ISO-8601 timestamp; no clock is read here.
    pub recorded_at: String,
}

/// Confidence with its calibration state. A bare number without
/// calibration provenance refuses construction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confidence {
    /// 0.0..=1.0.
    pub value: f64,
    /// e.g. `evidence-calibrated`, `survey-sourced`, `argued`,
    /// `uncalibrated-small-sample`. Must be stated, never implied.
    pub calibration_state: String,
}

/// Where validation stands. Inconclusive is a debt with a named
/// reason in the policy record, never a verdict that closes a lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    SettledTruePositive,
    SettledFalsePositive,
    Inconclusive,
}

/// Lifecycle state of one label. Labels move independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelState {
    Active,
    UnderReview,
    Reversed,
    Expired,
    Superseded,
}

/// One label and its own lifecycle. Reversing the security label
/// leaves engineering/version labels exactly as they were.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelLifecycle {
    pub label: Label,
    pub state: LabelState,
    /// Version of the FindingPolicy that set this state.
    pub since_version: u32,
    pub reason: String,
}

/// Typed validation refusals. Every refusal is named; construction
/// and promotion return all of them at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationRefusal {
    EmptyFindingId,
    MissingProvenance(&'static str),
    ConfidenceOutOfRange,
    ConfidenceUncalibrated,
    DetectionMismatch,
    IdMismatch,
    PolicyExpired,
    ContextMismatch,
    LabelNotActive(Label),
    LabelAbsent(Label),
    ScoringBlocked,
    SecurityFalsePositiveSettled,
    InconclusiveSettled,
    MinimumPrivilegeUnproven,
    ServerCompletionUnmeasured,
    SuppressionNeverAllowed,
    /// A deserialised or hand-assembled record whose fields disagree
    /// with each other or with the hard-gate record it claims to rest
    /// on. Construction through `build` cannot produce this; consuming
    /// call sites re-check because records cross serialisation seams.
    PolicyIntegrity(&'static str),
    /// No FindingPolicy was supplied at a call site that requires one.
    FindingPolicyMissing,
    /// Record carries no policy signature: unsigned legacy/migration
    /// material. It may be inspected, never scored/promoted/submitted.
    PolicyUnsigned,
    /// Signature envelope malformed, purpose/algorithm detached, or
    /// ML-DSA verification failed (tampered record or wrong key).
    PolicySignatureInvalid(&'static str),
    /// Signer id is not registered in the host's PolicyTrustStore.
    PolicySignerUntrusted,
    /// Signer or this record version has been revoked.
    PolicyRevoked,
    HumanApprovalMissing,
    Pipeline(Vec<RuleRefusal>),
}

/// Domain-separation string for policy signatures. Distinct from
/// `mitred-agent/tool-call/v1` and `mitred-agent/approval/v1`: a
/// signature minted for a tool call or approval can never verify as a
/// policy signature, and vice versa.
pub const POLICY_SIGNING_DOMAIN: &str = "mitred/finding-policy/v1";
/// Purpose a policy signer key exists for; carried inside the signed
/// bytes and required verbatim at verification.
pub const POLICY_SIGNING_PURPOSE: &str = "finding-policy-signing";
/// Only accepted signature algorithm.
pub const POLICY_SIGNATURE_ALGORITHM: &str = "ML-DSA-65";

/// ML-DSA-65 signature over a FindingPolicy's canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySignature {
    pub signer_id: String,
    pub purpose: String,
    pub algorithm: String,
    /// Caller-supplied ISO-8601 signing time; no clock is read here.
    pub signed_at: String,
    pub signature: Vec<u8>,
}

/// Host-pinned registry of trusted policy signers plus revocations.
/// Deliberately a separate type/registry from the agent gateway's
/// agent/approver verifier: registration here is the host asserting
/// "this key, for the finding-policy-signing purpose only".
pub struct PolicyTrustStore {
    verifier: Keyring,
    trusted: BTreeSet<String>,
    revoked_signers: BTreeSet<String>,
    revoked_records: BTreeSet<(String, u32)>,
}

impl std::fmt::Debug for PolicyTrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyTrustStore")
            .field("trusted", &self.trusted)
            .field("revoked_signers", &self.revoked_signers)
            .field("revoked_records", &self.revoked_records)
            .finish_non_exhaustive()
    }
}

impl PolicyTrustStore {
    /// Empty store: trusts nobody, so every signed record refuses as
    /// untrusted and every unsigned record refuses as unsigned.
    ///
    /// # Errors
    /// A reason string if verifier key generation fails.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            verifier: generate_policy_signer("mitred-policy-trust-store")?,
            trusted: BTreeSet::new(),
            revoked_signers: BTreeSet::new(),
            revoked_records: BTreeSet::new(),
        })
    }

    /// Register a policy signer's verifying key. Duplicate, empty and
    /// previously-revoked signer ids refuse — trust is never silently
    /// overwritten or resurrected.
    ///
    /// # Errors
    /// A reason string on empty/duplicate/revoked registration.
    pub fn register_policy_signer(
        &mut self,
        signer_id: &str,
        verifying_key: Vec<u8>,
    ) -> Result<(), String> {
        if signer_id.trim().is_empty() || verifying_key.is_empty() {
            return Err("policy signer registration requires non-empty id and key".into());
        }
        if self.revoked_signers.contains(signer_id) {
            return Err(format!(
                "policy signer {signer_id} is revoked; re-registration refused"
            ));
        }
        if !self.trusted.insert(signer_id.to_string()) {
            return Err(format!("policy signer {signer_id} already registered"));
        }
        self.verifier.trust_verifying_key(
            signer_id.to_string(),
            verifying_key,
            MlDsaSuite::MlDsa65,
        );
        Ok(())
    }

    /// Revoke a signer: every record it signed refuses from now on,
    /// at every seam, however valid the signature.
    pub fn revoke_signer(&mut self, signer_id: &str) {
        self.trusted.remove(signer_id);
        self.revoked_signers.insert(signer_id.to_string());
    }

    /// Revoke one record version (finding_id + version).
    pub fn revoke_record(&mut self, finding_id: &str, version: u32) {
        self.revoked_records
            .insert((finding_id.to_string(), version));
    }

    fn verify(&self, policy: &FindingPolicy, now: &str) -> Result<(), ValidationRefusal> {
        let sig = policy
            .signature
            .as_ref()
            .ok_or(ValidationRefusal::PolicyUnsigned)?;
        if sig.purpose != POLICY_SIGNING_PURPOSE {
            return Err(ValidationRefusal::PolicySignatureInvalid(
                "purpose_detached",
            ));
        }
        if sig.algorithm != POLICY_SIGNATURE_ALGORITHM {
            return Err(ValidationRefusal::PolicySignatureInvalid(
                "algorithm_detached",
            ));
        }
        if sig.signer_id.trim().is_empty() || sig.signature.is_empty() {
            return Err(ValidationRefusal::PolicySignatureInvalid("envelope_empty"));
        }
        if !is_rfc3339_utc_seconds(&sig.signed_at) {
            return Err(ValidationRefusal::PolicySignatureInvalid(
                "signed_at_malformed",
            ));
        }
        if is_rfc3339_utc_seconds(now) && sig.signed_at.as_str() > now {
            return Err(ValidationRefusal::PolicySignatureInvalid(
                "signed_in_future",
            ));
        }
        if self.revoked_signers.contains(&sig.signer_id)
            || self
                .revoked_records
                .contains(&(policy.finding_id.clone(), policy.version))
        {
            return Err(ValidationRefusal::PolicyRevoked);
        }
        if !self.trusted.contains(&sig.signer_id) {
            return Err(ValidationRefusal::PolicySignerUntrusted);
        }
        let bytes = policy
            .canonical_signing_bytes(sig)
            .map_err(ValidationRefusal::PolicySignatureInvalid)?;
        self.verifier
            .verify_trusted(&sig.signer_id, &bytes, &sig.signature)
            .map_err(|_| ValidationRefusal::PolicySignatureInvalid("verification_failed"))
    }
}

/// Generate an ML-DSA-65 policy-signing keyring (host side; custody is
/// the host's, the verifying key is what gets registered in a
/// [`PolicyTrustStore`]). Use a dedicated key for this purpose — never
/// an agent tool-call or approver key.
///
/// # Errors
/// A reason string if key generation fails.
pub fn generate_policy_signer(signer_id: &str) -> Result<Keyring, String> {
    if signer_id.trim().is_empty() {
        return Err("policy signer id must be non-empty".into());
    }
    Keyring::generate_with(signer_id, 1, MlDsaSuite::MlDsa65, MlKemSuite::MlKem1024)
        .map_err(|e| format!("policy signer key generation failed: {e}"))
}

/// Structured finding-policy record: classification, context,
/// provenance and lifecycles bound together, versioned and
/// reversible. Constructible only through [`FindingPolicy::build`]
/// (and its versioned successors), so provenance cannot be skipped.
/// `build` output is unsigned and cannot score/promote/submit until
/// [`FindingPolicy::sign_with`] attaches a trusted signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingPolicy {
    pub finding_id: String,
    pub matrix: ComplexityMatrix,
    pub labels: Vec<LabelLifecycle>,
    pub provenance: Provenance,
    pub confidence: Confidence,
    pub validation_status: ValidationStatus,
    /// The hard-gate record this policy rests on.
    pub policy_record: PolicyRecord,
    /// Always `false`. Serialised so consumers cannot miss it.
    pub suppression_allowed: bool,
    pub version: u32,
    pub supersedes: Option<u32>,
    /// ISO-8601 expiry; after it the record is due for revalidation
    /// and applies to nothing until revalidated.
    pub expires_at: Option<String>,
    pub revalidate_on: Vec<String>,
    /// ML-DSA-65 policy signature. `None` (including legacy JSON with
    /// no such field) is unsigned migration material and refuses at
    /// every consumption seam.
    #[serde(default)]
    pub signature: Option<PolicySignature>,
}

/// Strict `YYYY-MM-DDTHH:MM:SSZ` shape with field ranges. Expiry is
/// judged lexicographically, which is only sound for this exact shape;
/// anything else must refuse rather than compare as a string.
pub(crate) fn is_rfc3339_utc_seconds(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
        || ![0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
    {
        return false;
    }
    let num = |i: usize| -> u32 { u32::from(b[i] - b'0') * 10 + u32::from(b[i + 1] - b'0') };
    (1..=12).contains(&num(5))
        && (1..=31).contains(&num(8))
        && num(11) <= 23
        && num(14) <= 59
        && num(17) <= 60
}

fn detection_for(labels: &[Label]) -> Detection {
    if labels.contains(&Label::SecurityTruePositive) {
        Detection::TruePositive
    } else if labels.contains(&Label::SecurityFalsePositive) {
        Detection::FalsePositive
    } else {
        Detection::Inconclusive
    }
}

impl FindingPolicy {
    /// Build a FindingPolicy by running the hard gate over the
    /// candidate and binding its verdict to forced provenance.
    /// `detection` is the caller's matrix claim and must agree with
    /// the gate's settlement — disagreement refuses, never coerces.
    pub fn build(
        finding_id: &str,
        candidate: &PolicyCandidate,
        detection: Detection,
        provenance: Provenance,
        confidence: Confidence,
        expires_at: Option<String>,
    ) -> Result<Self, Vec<ValidationRefusal>> {
        let mut refusals = Vec::new();
        if finding_id.trim().is_empty() {
            refusals.push(ValidationRefusal::EmptyFindingId);
        }
        for (field, value) in [
            ("privilege_evidence", &provenance.privilege_evidence),
            ("execution_evidence", &provenance.execution_evidence),
            ("version_scope", &provenance.version_scope),
            ("recorded_by", &provenance.recorded_by),
            ("recorded_at", &provenance.recorded_at),
        ] {
            if value.trim().is_empty() {
                refusals.push(ValidationRefusal::MissingProvenance(field));
            }
        }
        if provenance.evidence_refs.is_empty()
            || provenance.evidence_refs.iter().any(|r| r.trim().is_empty())
        {
            refusals.push(ValidationRefusal::MissingProvenance("evidence_refs"));
        }
        if !provenance.recorded_at.trim().is_empty()
            && !is_rfc3339_utc_seconds(&provenance.recorded_at)
        {
            refusals.push(ValidationRefusal::PolicyIntegrity("recorded_at_malformed"));
        }
        if expires_at
            .as_deref()
            .is_some_and(|e| !is_rfc3339_utc_seconds(e))
        {
            refusals.push(ValidationRefusal::PolicyIntegrity("expires_at_malformed"));
        }
        if !(0.0..=1.0).contains(&confidence.value) {
            refusals.push(ValidationRefusal::ConfidenceOutOfRange);
        }
        if confidence.calibration_state.trim().is_empty() {
            refusals.push(ValidationRefusal::ConfidenceUncalibrated);
        }
        // Performance claims force measured server completion at
        // construction, before any promotion question arises.
        if candidate.context.execution.makes_performance_claim()
            && !provenance.server_completion.is_measured()
        {
            refusals.push(ValidationRefusal::ServerCompletionUnmeasured);
        }
        if !candidate.privilege_proven || candidate.context.minimum_privilege == Privilege::Unknown
        {
            // Not a construction refusal by itself: the gate settles
            // inconclusive and scoring stays blocked. Recorded via
            // the policy record; promotion enforces it.
        }

        let record = classify(candidate);
        let settled_detection = detection_for(&record.labels);
        // FN/TN are corpus-level settlements the gate does not emit;
        // a caller claiming them here disagrees with the gate.
        if detection != settled_detection {
            refusals.push(ValidationRefusal::DetectionMismatch);
        }
        if !refusals.is_empty() {
            return Err(refusals);
        }

        let validation_status = match settled_detection {
            Detection::TruePositive => ValidationStatus::SettledTruePositive,
            Detection::FalsePositive => ValidationStatus::SettledFalsePositive,
            _ => ValidationStatus::Inconclusive,
        };
        let labels = record
            .labels
            .iter()
            .map(|&label| LabelLifecycle {
                label,
                state: LabelState::Active,
                since_version: 1,
                reason: if record.reasons.is_empty() {
                    "hard gate settled".to_string()
                } else {
                    record.reasons.join("; ")
                },
            })
            .collect();
        Ok(Self {
            finding_id: finding_id.to_string(),
            matrix: ComplexityMatrix {
                minimum_privilege: candidate.context.minimum_privilege,
                execution: candidate.context.execution,
                detection,
                resilience: candidate.context.resilience,
                unhappy_paths_exercised: candidate.context.unhappy_paths_exercised,
                randomised_exercised: candidate.context.randomised_exercised,
            },
            labels,
            provenance,
            confidence,
            validation_status,
            suppression_allowed: false,
            version: 1,
            supersedes: None,
            expires_at,
            revalidate_on: record.revalidate_on.clone(),
            policy_record: record,
            signature: None,
        })
    }

    /// Canonical bytes the policy signer signs: domain, purpose,
    /// signer, signed_at and the full record (signature excluded),
    /// every field length-prefixed. Serialisation is the typed
    /// struct's deterministic serde_json form; any field tamper
    /// changes these bytes and fails verification.
    fn canonical_signing_bytes(&self, sig: &PolicySignature) -> Result<Vec<u8>, &'static str> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let record = serde_json::to_vec(&unsigned).map_err(|_| "record_serialisation_failed")?;
        let mut out = POLICY_SIGNING_DOMAIN.as_bytes().to_vec();
        for field in [
            sig.purpose.as_bytes(),
            sig.algorithm.as_bytes(),
            sig.signer_id.as_bytes(),
            sig.signed_at.as_bytes(),
            self.finding_id.as_bytes(),
            &self.version.to_be_bytes(),
            &record,
        ] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    /// Sign this record with a dedicated policy-signing keyring.
    /// Refuses to sign a record that fails integrity, so a signature
    /// never launders a detached/forged-consistent record the signer
    /// did not inspect. Re-signing replaces the envelope (the new
    /// signature covers the same unsigned record).
    ///
    /// # Errors
    /// Named refusals: integrity failures, malformed `signed_at`, or
    /// signing failure.
    pub fn sign_with(
        &mut self,
        signer: &Keyring,
        signed_at: &str,
    ) -> Result<(), Vec<ValidationRefusal>> {
        self.sign_with_signer(signer, signed_at)
    }

    /// Sign with any custodied [`crate::custody::PolicySigner`]
    /// (seed file/env today; OS-keyring/HSM seam later). Same
    /// integrity, domain and purpose rules as [`Self::sign_with`].
    ///
    /// # Errors
    /// Named refusals as [`Self::sign_with`].
    pub fn sign_with_signer(
        &mut self,
        signer: &dyn crate::custody::PolicySigner,
        signed_at: &str,
    ) -> Result<(), Vec<ValidationRefusal>> {
        self.validate_integrity()?;
        if !is_rfc3339_utc_seconds(signed_at) {
            return Err(vec![ValidationRefusal::PolicySignatureInvalid(
                "signed_at_malformed",
            )]);
        }
        let mut envelope = PolicySignature {
            signer_id: signer.signer_id().to_string(),
            purpose: POLICY_SIGNING_PURPOSE.to_string(),
            algorithm: POLICY_SIGNATURE_ALGORITHM.to_string(),
            signed_at: signed_at.to_string(),
            signature: Vec::new(),
        };
        let bytes = self
            .canonical_signing_bytes(&envelope)
            .map_err(|e| vec![ValidationRefusal::PolicySignatureInvalid(e)])?;
        envelope.signature = crate::custody::PolicySigner::sign(signer, &bytes)
            .map_err(|_| vec![ValidationRefusal::PolicySignatureInvalid("signing_failed")])?;
        self.signature = Some(envelope);
        Ok(())
    }

    /// Verify signature, trust and revocation against `trust` at
    /// `now`. Expiry is judged by the scoring/applies seams alongside
    /// this; both must pass.
    ///
    /// # Errors
    /// The named refusal that stopped verification.
    pub fn verify_signature(
        &self,
        trust: &PolicyTrustStore,
        now: &str,
    ) -> Result<(), ValidationRefusal> {
        trust.verify(self, now)
    }

    pub fn label_state(&self, label: Label) -> Option<LabelState> {
        self.labels
            .iter()
            .find(|l| l.label == label)
            .map(|l| l.state)
    }

    fn has_active(&self, label: Label) -> bool {
        self.label_state(label) == Some(LabelState::Active)
    }

    /// Expired records apply to nothing until revalidated. A malformed
    /// expiry or a malformed `now` is expired (fail-closed): lexicographic
    /// comparison of unvalidated strings let `expires_at="not-a-date"` or
    /// `now=""` read as never-expired (lane A, 2026-12-25).
    pub fn is_expired(&self, now: &str) -> bool {
        if !is_rfc3339_utc_seconds(now) {
            return true;
        }
        match self.expires_at.as_deref() {
            None => false,
            Some(e) => !is_rfc3339_utc_seconds(e) || now >= e,
        }
    }

    /// Does this policy evidence apply to a candidate in `matrix`
    /// at `now`? Exact context match only; expiry refuses.
    pub fn applies_to(
        &self,
        matrix: &ComplexityMatrix,
        now: &str,
        trust: &PolicyTrustStore,
    ) -> Result<(), Vec<ValidationRefusal>> {
        let mut refusals = Vec::new();
        if let Err(r) = self.verify_signature(trust, now) {
            refusals.push(r);
        }
        if self.is_expired(now) {
            refusals.push(ValidationRefusal::PolicyExpired);
        }
        if &self.matrix != matrix {
            refusals.push(ValidationRefusal::ContextMismatch);
        }
        if refusals.is_empty() {
            Ok(())
        } else {
            Err(refusals)
        }
    }

    /// Suppression is never available from policy evidence, however
    /// settled the false positive. Named refusal, not a boolean a
    /// caller can forget to check.
    pub fn suppression_decision(&self) -> Result<(), ValidationRefusal> {
        Err(ValidationRefusal::SuppressionNeverAllowed)
    }

    /// Re-check every invariant `build` enforced. Records cross
    /// serialisation seams into agent/campaign/submission call sites,
    /// where a hand-edited JSON record must not be able to flip
    /// `suppression_allowed`, empty the provenance, or detach the
    /// matrix/labels from the hard-gate record. Fail-closed: any
    /// disagreement refuses scoring, promotion and submission.
    pub fn validate_integrity(&self) -> Result<(), Vec<ValidationRefusal>> {
        let mut refusals = Vec::new();
        if self.finding_id.trim().is_empty() {
            refusals.push(ValidationRefusal::EmptyFindingId);
        }
        if self.suppression_allowed || self.policy_record.suppression_allowed {
            refusals.push(ValidationRefusal::SuppressionNeverAllowed);
        }
        if self.version == 0 || self.policy_record.version == 0 {
            refusals.push(ValidationRefusal::PolicyIntegrity("version_zero"));
        }
        for (field, value) in [
            ("privilege_evidence", &self.provenance.privilege_evidence),
            ("execution_evidence", &self.provenance.execution_evidence),
            ("version_scope", &self.provenance.version_scope),
            ("recorded_by", &self.provenance.recorded_by),
            ("recorded_at", &self.provenance.recorded_at),
        ] {
            if value.trim().is_empty() {
                refusals.push(ValidationRefusal::MissingProvenance(field));
            }
        }
        if self.provenance.evidence_refs.is_empty()
            || self
                .provenance
                .evidence_refs
                .iter()
                .any(|r| r.trim().is_empty())
        {
            refusals.push(ValidationRefusal::MissingProvenance("evidence_refs"));
        }
        if !(0.0..=1.0).contains(&self.confidence.value) {
            refusals.push(ValidationRefusal::ConfidenceOutOfRange);
        }
        if self.confidence.calibration_state.trim().is_empty() {
            refusals.push(ValidationRefusal::ConfidenceUncalibrated);
        }
        if self.matrix.context() != self.policy_record.context {
            refusals.push(ValidationRefusal::PolicyIntegrity(
                "matrix_detached_from_gate_context",
            ));
        }
        if self.matrix.detection != detection_for(&self.policy_record.labels) {
            refusals.push(ValidationRefusal::DetectionMismatch);
        }
        // Every gate label must be present with its own lifecycle;
        // labels stay separate, none may be silently dropped.
        for label in &self.policy_record.labels {
            if self.label_state(*label).is_none() {
                refusals.push(ValidationRefusal::LabelAbsent(*label));
            }
        }
        // Duplicate or extra label lifecycles, a scoring flag detached
        // from the gate labels, a non-reversible record, empty
        // revalidation triggers, or version fields that cannot have
        // come from build/transition all refuse (forged-record seam).
        {
            let mut seen: Vec<Label> = Vec::new();
            for entry in &self.labels {
                if seen.contains(&entry.label)
                    || !self.policy_record.labels.contains(&entry.label)
                    || entry.since_version == 0
                    || entry.since_version > self.version
                    || entry.reason.trim().is_empty()
                {
                    refusals.push(ValidationRefusal::PolicyIntegrity(
                        "label_lifecycle_detached",
                    ));
                    break;
                }
                seen.push(entry.label);
            }
            if self.policy_record.scoring_allowed
                != self
                    .policy_record
                    .labels
                    .contains(&Label::SecurityTruePositive)
            {
                refusals.push(ValidationRefusal::PolicyIntegrity(
                    "scoring_flag_detached_from_labels",
                ));
            }
            if !self.policy_record.reversible
                || self.policy_record.revalidate_on.is_empty()
                || self.revalidate_on.is_empty()
                || self.supersedes.is_some_and(|v| v == 0 || v >= self.version)
                || !is_rfc3339_utc_seconds(&self.provenance.recorded_at)
                || self
                    .expires_at
                    .as_deref()
                    .is_some_and(|e| !is_rfc3339_utc_seconds(e))
            {
                refusals.push(ValidationRefusal::PolicyIntegrity("record_fields_detached"));
            }
        }
        let expected_status = match self.matrix.detection {
            Detection::TruePositive => ValidationStatus::SettledTruePositive,
            Detection::FalsePositive => ValidationStatus::SettledFalsePositive,
            _ => ValidationStatus::Inconclusive,
        };
        if self.validation_status != expected_status {
            refusals.push(ValidationRefusal::PolicyIntegrity(
                "validation_status_detached_from_detection",
            ));
        }
        if refusals.is_empty() {
            Ok(())
        } else {
            Err(refusals)
        }
    }

    /// Scoring gate: only a settled, unexpired true positive with
    /// proven minimum privilege and (for performance claims)
    /// measured server completion may be scored.
    pub fn assert_scoring_allowed(
        &self,
        now: &str,
        trust: &PolicyTrustStore,
    ) -> Result<(), Vec<ValidationRefusal>> {
        let mut refusals = Vec::new();
        if let Err(mut integrity) = self.validate_integrity() {
            refusals.append(&mut integrity);
        }
        if let Err(r) = self.verify_signature(trust, now) {
            refusals.push(r);
        }
        if self.is_expired(now) {
            refusals.push(ValidationRefusal::PolicyExpired);
        }
        if self.has_active(Label::SecurityFalsePositive) {
            refusals.push(ValidationRefusal::SecurityFalsePositiveSettled);
        }
        if self.has_active(Label::Inconclusive)
            || self.validation_status == ValidationStatus::Inconclusive
        {
            refusals.push(ValidationRefusal::InconclusiveSettled);
        }
        if self.matrix.minimum_privilege == Privilege::Unknown {
            refusals.push(ValidationRefusal::MinimumPrivilegeUnproven);
        }
        if !self.has_active(Label::SecurityTruePositive) {
            // A reversed/expired/absent TP label settles nothing: the
            // gate record alone must not keep scoring alive.
            refusals.push(ValidationRefusal::LabelNotActive(
                Label::SecurityTruePositive,
            ));
        }
        if self.matrix.execution.makes_performance_claim()
            && !(self.provenance.server_completion.is_measured()
                && self.provenance.server_completion.server_completed == Some(true)
                && self.provenance.server_completion.queue_drained == Some(true))
        {
            // Measured-but-not-completed is not completion proof.
            refusals.push(ValidationRefusal::ServerCompletionUnmeasured);
        }
        if !self.policy_record.scoring_allowed {
            refusals.push(ValidationRefusal::ScoringBlocked);
        }
        if refusals.is_empty() {
            Ok(())
        } else {
            Err(refusals)
        }
    }

    fn transition(
        &self,
        label: Label,
        state: LabelState,
        reason: &str,
    ) -> Result<Self, Vec<ValidationRefusal>> {
        if reason.trim().is_empty() {
            return Err(vec![ValidationRefusal::MissingProvenance(
                "transition_reason",
            )]);
        }
        let current = self
            .label_state(label)
            .ok_or_else(|| vec![ValidationRefusal::LabelAbsent(label)])?;
        if !matches!(current, LabelState::Active | LabelState::UnderReview) {
            return Err(vec![ValidationRefusal::LabelNotActive(label)]);
        }
        let mut next = self.clone();
        // New version, new unsigned record: the old signature covers
        // the old version only and must not ride the transition.
        next.signature = None;
        next.supersedes = Some(self.version);
        next.version = self
            .version
            .checked_add(1)
            .ok_or_else(|| vec![ValidationRefusal::PolicyIntegrity("version_overflow")])?;
        for entry in &mut next.labels {
            if entry.label == label {
                entry.state = state;
                entry.since_version = next.version;
                entry.reason = reason.to_string();
            }
        }
        Ok(next)
    }

    /// Reverse one label in a new policy version. Other labels —
    /// engineering, version — keep their state untouched.
    pub fn reverse_label(
        &self,
        label: Label,
        reason: &str,
    ) -> Result<Self, Vec<ValidationRefusal>> {
        self.transition(label, LabelState::Reversed, reason)
    }

    /// Expire one label in a new policy version (revalidation due).
    pub fn expire_label(&self, label: Label, reason: &str) -> Result<Self, Vec<ValidationRefusal>> {
        self.transition(label, LabelState::Expired, reason)
    }

    /// Revalidate an expired record into a new version with a fresh
    /// expiry. Labels and provenance carry over explicitly; nothing
    /// silently extends.
    pub fn revalidate(
        &self,
        new_expires_at: Option<String>,
        reason: &str,
    ) -> Result<Self, Vec<ValidationRefusal>> {
        if reason.trim().is_empty() {
            return Err(vec![ValidationRefusal::MissingProvenance(
                "transition_reason",
            )]);
        }
        if new_expires_at
            .as_deref()
            .is_some_and(|e| !is_rfc3339_utc_seconds(e))
        {
            return Err(vec![ValidationRefusal::PolicyIntegrity(
                "expires_at_malformed",
            )]);
        }
        let mut next = self.clone();
        next.signature = None;
        next.supersedes = Some(self.version);
        next.version = self
            .version
            .checked_add(1)
            .ok_or_else(|| vec![ValidationRefusal::PolicyIntegrity("version_overflow")])?;
        next.expires_at = new_expires_at;
        Ok(next)
    }
}

/// A finding promoted through both gates, carrying the policy
/// version and matrix identity it was promoted under.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedFinding {
    pub finding: Finding,
    pub policy_version: u32,
    pub matrix: ComplexityMatrix,
}

/// Promotion path with validation enforced: the candidate must match
/// the policy's finding id, the policy must permit scoring (settled
/// true positive, proven privilege, measured server completion for
/// performance claims, unexpired), and the pipeline rules must pass.
/// All refusals return at once; approval cannot waive any of them.
pub fn promote_validated(
    candidate: &CandidateRecord,
    policy: &FindingPolicy,
    now: &str,
    trust: &PolicyTrustStore,
) -> Result<ValidatedFinding, Vec<ValidationRefusal>> {
    let mut refusals = Vec::new();
    if candidate.id != policy.finding_id {
        refusals.push(ValidationRefusal::IdMismatch);
    }
    if let Err(mut scoring) = policy.assert_scoring_allowed(now, trust) {
        refusals.append(&mut scoring);
    }
    match promote(candidate) {
        Ok(finding) if refusals.is_empty() => Ok(ValidatedFinding {
            finding,
            policy_version: policy.version,
            matrix: policy.matrix,
        }),
        Ok(_) => Err(refusals),
        Err(pipeline) => {
            refusals.push(ValidationRefusal::Pipeline(pipeline));
            Err(refusals)
        }
    }
}

/// Submission seam: a validated finding may be submitted only while
/// its FindingPolicy still permits scoring at `now` (unexpired,
/// integrity intact, gates still satisfied) AND a human approves.
/// Approval is checked last and waives nothing — an expired or
/// detached policy refuses however senior the approver.
pub fn authorize_submission_validated(
    validated: &ValidatedFinding,
    policy: &FindingPolicy,
    now: &str,
    human_approved_by: Option<&str>,
    trust: &PolicyTrustStore,
) -> Result<String, Vec<ValidationRefusal>> {
    let mut refusals = Vec::new();
    if validated.finding.id() != policy.finding_id {
        refusals.push(ValidationRefusal::IdMismatch);
    }
    if validated.policy_version != policy.version {
        refusals.push(ValidationRefusal::PolicyIntegrity(
            "promoted_under_other_policy_version",
        ));
    }
    if validated.matrix != policy.matrix {
        refusals.push(ValidationRefusal::ContextMismatch);
    }
    if let Err(mut scoring) = policy.assert_scoring_allowed(now, trust) {
        refusals.append(&mut scoring);
    }
    if !refusals.is_empty() {
        return Err(refusals);
    }
    authorize_submission(&validated.finding, human_approved_by)
        .map_err(|_| vec![ValidationRefusal::HumanApprovalMissing])
}

/// Shared unsigned-policy fixture for custody tests (test only).
#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    pub(crate) fn unsigned_policy() -> FindingPolicy {
        let candidate = PolicyCandidate {
            context: ComplexityContext {
                minimum_privilege: Privilege::NonAdmin,
                execution: Execution::Functional,
                resilience: Resilience::FailClosed,
                unhappy_paths_exercised: true,
                randomised_exercised: true,
            },
            privilege_proven: true,
            boundary_crossed: true,
            reproduced: true,
            clean_control: true,
            server_completion_proven: false,
            version_specific: false,
        };
        let provenance = Provenance {
            privilege_evidence: "non-admin proven by test".into(),
            execution_evidence: "fixture executed with clean control".into(),
            server_completion: ServerCompletion {
                client_timeout_ms: None,
                server_completed: None,
                queue_drained: None,
                recovery_ms: None,
                evidence: String::new(),
            },
            version_scope: "fixture 1.0".into(),
            evidence_refs: vec!["custody-test".into()],
            recorded_by: "mitred".into(),
            recorded_at: "2026-12-25T13:40:00Z".into(),
        };
        FindingPolicy::build(
            "X1",
            &candidate,
            Detection::TruePositive,
            provenance,
            Confidence {
                value: 0.95,
                calibration_state: "evidence-calibrated".into(),
            },
            None,
        )
        .expect("unsigned policy builds")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline_rules::{CrossCheck, FixRecord, Quantity, VerificationEvidence};

    fn provenance() -> Provenance {
        Provenance {
            privilege_evidence: "unauthenticated/non-admin variants 403, admin 200".into(),
            execution_evidence: "64 concurrent creates, monitor reads throughout".into(),
            server_completion: ServerCompletion {
                client_timeout_ms: Some(15_000),
                server_completed: Some(true),
                queue_drained: Some(true),
                recovery_ms: Some(13),
                evidence: "DB poll: 25/32 present at first poll; recovery read 13ms".into(),
            },
            version_scope: "Directus 11.17.4; lock replaced in 12.5.0".into(),
            evidence_refs: vec!["directus-rs-reinvestigation-2026-12-25".into()],
            recorded_by: "mitred".into(),
            recorded_at: "2026-12-25T08:18:43Z".into(),
        }
    }

    fn confidence() -> Confidence {
        Confidence {
            value: 0.95,
            calibration_state: "evidence-calibrated".into(),
        }
    }

    /// Leo's Directus case: admin-only, performance, queue drains.
    fn directus_policy() -> FindingPolicy {
        let candidate = PolicyCandidate {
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
        };
        FindingPolicy::build(
            "MITRED-DIRECTUS-COLLECTIONS-CREATE-2026-12-19",
            &candidate,
            Detection::FalsePositive,
            provenance(),
            confidence(),
            Some("2027-06-25T00:00:00Z".into()),
        )
        .expect("directus policy builds")
    }

    fn tp_policy() -> FindingPolicy {
        let candidate = PolicyCandidate {
            context: ComplexityContext {
                minimum_privilege: Privilege::NonAdmin,
                execution: Execution::Functional,
                resilience: Resilience::FailClosed,
                unhappy_paths_exercised: true,
                randomised_exercised: true,
            },
            privilege_proven: true,
            boundary_crossed: true,
            reproduced: true,
            clean_control: true,
            server_completion_proven: false,
            version_specific: false,
        };
        let mut prov = provenance();
        prov.server_completion = ServerCompletion {
            client_timeout_ms: None,
            server_completed: None,
            queue_drained: None,
            recovery_ms: None,
            evidence: String::new(),
        };
        FindingPolicy::build(
            "X1",
            &candidate,
            Detection::TruePositive,
            prov,
            confidence(),
            None,
        )
        .expect("tp policy builds")
    }

    fn sign_and_trust(policy: &mut FindingPolicy) -> PolicyTrustStore {
        let signer = generate_policy_signer("policy-signer-test").expect("signer");
        policy
            .sign_with(&signer, "2026-12-25T08:30:00Z")
            .expect("signs");
        let mut trust = PolicyTrustStore::new().expect("trust store");
        trust
            .register_policy_signer("policy-signer-test", signer.verifying_key_bytes().to_vec())
            .expect("registers");
        trust
    }
    fn signed_tp() -> (FindingPolicy, PolicyTrustStore) {
        let mut p = tp_policy();
        let trust = sign_and_trust(&mut p);
        (p, trust)
    }
    fn signed_directus() -> (FindingPolicy, PolicyTrustStore) {
        let mut p = directus_policy();
        let trust = sign_and_trust(&mut p);
        (p, trust)
    }

    fn pipeline_candidate() -> CandidateRecord {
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
                proposal: "length-prefix fields".into(),
                fix_in_scope: false,
                out_of_scope_reason: "third-party code".into(),
                regression_fails_pre_fix: false,
                regression_passes_post_fix: false,
            }),
        }
    }

    #[test]
    fn directus_case_three_labels_separate_lifecycles() {
        let (p, trust) = signed_directus();
        assert_eq!(p.validation_status, ValidationStatus::SettledFalsePositive);
        assert_eq!(p.matrix.detection, Detection::FalsePositive);
        assert_eq!(p.matrix.minimum_privilege, Privilege::Admin);
        assert_eq!(p.matrix.execution, Execution::Performance);
        for label in [
            Label::SecurityFalsePositive,
            Label::EngineeringObservation,
            Label::VersionSpecificBehaviour,
        ] {
            assert_eq!(p.label_state(label), Some(LabelState::Active));
        }
        assert!(!p.suppression_allowed);
        // Scoring and suppression both refused, by name.
        let refusals = p
            .assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::SecurityFalsePositiveSettled));
        assert!(refusals.contains(&ValidationRefusal::ScoringBlocked));
        assert_eq!(
            p.suppression_decision(),
            Err(ValidationRefusal::SuppressionNeverAllowed)
        );
    }

    #[test]
    fn reversing_security_label_leaves_engineering_and_version() {
        let p = directus_policy();
        let q = p
            .reverse_label(Label::SecurityFalsePositive, "new non-admin path proven")
            .unwrap();
        assert_eq!(q.version, 2);
        assert_eq!(q.supersedes, Some(1));
        assert_eq!(
            q.label_state(Label::SecurityFalsePositive),
            Some(LabelState::Reversed)
        );
        assert_eq!(
            q.label_state(Label::EngineeringObservation),
            Some(LabelState::Active)
        );
        assert_eq!(
            q.label_state(Label::VersionSpecificBehaviour),
            Some(LabelState::Active)
        );
        // Original untouched: versioned, reversible evidence.
        assert_eq!(
            p.label_state(Label::SecurityFalsePositive),
            Some(LabelState::Active)
        );
        // Double reversal refused.
        assert!(
            q.reverse_label(Label::SecurityFalsePositive, "again")
                .is_err()
        );
    }

    #[test]
    fn directus_policy_refuses_promotion() {
        let mut c = pipeline_candidate();
        c.id = "MITRED-DIRECTUS-COLLECTIONS-CREATE-2026-12-19".into();
        let (policy, trust) = signed_directus();
        let refusals = promote_validated(&c, &policy, "2026-12-25T09:00:00Z", &trust).unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::SecurityFalsePositiveSettled));
    }

    #[test]
    fn settled_tp_promotes_through_both_gates() {
        let (policy, trust) = signed_tp();
        let v = promote_validated(
            &pipeline_candidate(),
            &policy,
            "2026-12-25T09:00:00Z",
            &trust,
        )
        .expect("promotes");
        assert_eq!(v.finding.id(), "X1");
        assert_eq!(v.policy_version, 1);
        assert_eq!(v.matrix.detection, Detection::TruePositive);
    }

    #[test]
    fn pipeline_refusal_still_refuses_despite_tp_policy() {
        let mut c = pipeline_candidate();
        c.verification = None;
        let (policy, trust) = signed_tp();
        let refusals = promote_validated(&c, &policy, "2026-12-25T09:00:00Z", &trust).unwrap_err();
        assert!(matches!(refusals[0], ValidationRefusal::Pipeline(_)));
    }

    #[test]
    fn id_mismatch_refused() {
        let mut c = pipeline_candidate();
        c.id = "OTHER".into();
        let (policy, trust) = signed_tp();
        let refusals = promote_validated(&c, &policy, "2026-12-25T09:00:00Z", &trust).unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::IdMismatch));
    }

    #[test]
    fn unproven_privilege_settles_inconclusive_and_blocks_scoring() {
        let candidate = PolicyCandidate {
            context: ComplexityContext {
                minimum_privilege: Privilege::Unknown,
                execution: Execution::Functional,
                resilience: Resilience::Untested,
                unhappy_paths_exercised: false,
                randomised_exercised: false,
            },
            privilege_proven: false,
            boundary_crossed: true,
            reproduced: true,
            clean_control: true,
            server_completion_proven: false,
            version_specific: false,
        };
        let p = FindingPolicy::build(
            "U1",
            &candidate,
            Detection::Inconclusive,
            provenance(),
            confidence(),
            None,
        )
        .unwrap();
        assert_eq!(p.validation_status, ValidationStatus::Inconclusive);
        let mut p = p;
        let trust = sign_and_trust(&mut p);
        let refusals = p
            .assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::MinimumPrivilegeUnproven));
        assert!(refusals.contains(&ValidationRefusal::InconclusiveSettled));
    }

    #[test]
    fn performance_claim_forces_measured_server_completion() {
        let candidate = PolicyCandidate {
            context: ComplexityContext {
                minimum_privilege: Privilege::NonAdmin,
                execution: Execution::Performance,
                resilience: Resilience::FailOpen,
                unhappy_paths_exercised: true,
                randomised_exercised: false,
            },
            privilege_proven: true,
            boundary_crossed: true,
            reproduced: true,
            clean_control: true,
            server_completion_proven: false,
            version_specific: false,
        };
        let mut prov = provenance();
        // Client timeout alone: server fields unmeasured.
        prov.server_completion.server_completed = None;
        prov.server_completion.queue_drained = None;
        let refusals = FindingPolicy::build(
            "P1",
            &candidate,
            Detection::Inconclusive,
            prov,
            confidence(),
            None,
        )
        .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::ServerCompletionUnmeasured));
    }

    #[test]
    fn missing_provenance_refuses_construction() {
        let candidate = PolicyCandidate {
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
        };
        let mut prov = provenance();
        prov.privilege_evidence = "  ".into();
        prov.version_scope = String::new();
        prov.evidence_refs.clear();
        let refusals = FindingPolicy::build(
            "D1",
            &candidate,
            Detection::FalsePositive,
            prov,
            Confidence {
                value: 1.5,
                calibration_state: String::new(),
            },
            None,
        )
        .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::MissingProvenance("privilege_evidence")));
        assert!(refusals.contains(&ValidationRefusal::MissingProvenance("version_scope")));
        assert!(refusals.contains(&ValidationRefusal::MissingProvenance("evidence_refs")));
        assert!(refusals.contains(&ValidationRefusal::ConfidenceOutOfRange));
        assert!(refusals.contains(&ValidationRefusal::ConfidenceUncalibrated));
    }

    #[test]
    fn detection_claim_must_agree_with_gate() {
        // Claiming TP for the Directus settlement refuses, never coerces.
        let candidate = PolicyCandidate {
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
        };
        let refusals = FindingPolicy::build(
            "D2",
            &candidate,
            Detection::TruePositive,
            provenance(),
            confidence(),
            None,
        )
        .unwrap_err();
        assert_eq!(refusals, vec![ValidationRefusal::DetectionMismatch]);
    }

    #[test]
    fn context_is_identity_and_expiry_refuses() {
        let (p, trust) = signed_directus();
        assert!(
            p.applies_to(&p.matrix, "2026-12-25T09:00:00Z", &trust)
                .is_ok()
        );
        // Same finding, non-admin context: policy evidence does not travel.
        let mut other = p.matrix;
        other.minimum_privilege = Privilege::NonAdmin;
        assert_eq!(
            p.applies_to(&other, "2026-12-25T09:00:00Z", &trust)
                .unwrap_err(),
            vec![ValidationRefusal::ContextMismatch]
        );
        // Performance vs non-performance is likewise a different candidate.
        let mut functional = p.matrix;
        functional.execution = Execution::Functional;
        assert!(
            p.applies_to(&functional, "2026-12-25T09:00:00Z", &trust)
                .is_err()
        );
        // Expired: applies to nothing until revalidated.
        assert_eq!(
            p.applies_to(&p.matrix, "2027-07-01T00:00:00Z", &trust)
                .unwrap_err(),
            vec![ValidationRefusal::PolicyExpired]
        );
        let q = p
            .revalidate(
                Some("2028-01-01T00:00:00Z".into()),
                "re-ran privilege matrix",
            )
            .unwrap();
        assert_eq!(q.version, 2);
        // Revalidated version is unsigned until re-signed.
        assert!(
            q.applies_to(&q.matrix, "2027-07-01T00:00:00Z", &trust)
                .unwrap_err()
                .contains(&ValidationRefusal::PolicyUnsigned)
        );
        let mut q = q;
        let trust = sign_and_trust(&mut q);
        assert!(
            q.applies_to(&q.matrix, "2027-07-01T00:00:00Z", &trust)
                .is_ok()
        );
    }

    #[test]
    fn expired_tp_policy_blocks_promotion() {
        let mut p = tp_policy();
        p.expires_at = Some("2026-12-01T00:00:00Z".into());
        let trust = sign_and_trust(&mut p);
        let refusals = promote_validated(&pipeline_candidate(), &p, "2026-12-25T09:00:00Z", &trust)
            .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::PolicyExpired));
    }

    #[test]
    fn identity_key_distinguishes_matrix_dimensions() {
        let a = directus_policy().matrix;
        let mut b = a;
        b.detection = Detection::TruePositive;
        assert_ne!(a.identity_key(), b.identity_key());
        assert_eq!(a.identity_key(), a.identity_key());
    }

    #[test]
    fn serialisation_roundtrip_preserves_suppression_false() {
        let p = directus_policy();
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"suppression_allowed\":false"));
        assert!(json.contains("SECURITY_FALSE_POSITIVE"));
        let back: FindingPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn forged_suppression_or_emptied_provenance_refuses_at_consumption() {
        // Records cross serialisation seams into call sites: a
        // hand-edited record must not flip suppression or empty the
        // provenance that build forced.
        let (mut p, trust) = signed_tp();
        p.suppression_allowed = true;
        let refusals = p
            .assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::SuppressionNeverAllowed));

        let (mut p, trust) = signed_tp();
        p.provenance.privilege_evidence.clear();
        p.policy_record.suppression_allowed = true;
        let refusals = promote_validated(&pipeline_candidate(), &p, "2026-12-25T09:00:00Z", &trust)
            .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::MissingProvenance("privilege_evidence")));
        assert!(refusals.contains(&ValidationRefusal::SuppressionNeverAllowed));
    }

    #[test]
    fn detached_matrix_refuses_at_consumption() {
        let (mut p, trust) = signed_tp();
        p.matrix.minimum_privilege = Privilege::Unauthenticated;
        let refusals = p
            .assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
            .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::PolicyIntegrity(
            "matrix_detached_from_gate_context"
        )));
    }

    #[test]
    fn submission_approval_cannot_waive_expired_policy() {
        let (p, trust) = signed_tp();
        let validated =
            promote_validated(&pipeline_candidate(), &p, "2026-12-25T09:00:00Z", &trust).unwrap();
        // No human approval: refused at the human gate.
        assert_eq!(
            authorize_submission_validated(&validated, &p, "2026-12-25T09:00:00Z", None, &trust)
                .unwrap_err(),
            vec![ValidationRefusal::HumanApprovalMissing]
        );
        // Human approval present but policy since expired: approval
        // waives nothing.
        let mut expired = p.clone();
        expired.expires_at = Some("2026-12-01T00:00:00Z".into());
        let refusals = authorize_submission_validated(
            &validated,
            &expired,
            "2026-12-25T09:00:00Z",
            Some("Leo"),
            &trust,
        )
        .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::PolicyExpired));
        // Both gates satisfied: authorised.
        assert!(
            authorize_submission_validated(
                &validated,
                &p,
                "2026-12-25T09:00:00Z",
                Some("Leo"),
                &trust
            )
            .is_ok()
        );
    }

    #[test]
    fn unsigned_legacy_and_forged_consistent_refuse_promotion() {
        // Wholesale forged-but-consistent TP: build() output is
        // internally consistent, and that alone must not promote.
        let p = tp_policy();
        assert!(p.validate_integrity().is_ok());
        let trust = PolicyTrustStore::new().unwrap();
        let refusals = promote_validated(&pipeline_candidate(), &p, "2026-12-25T09:00:00Z", &trust)
            .unwrap_err();
        assert!(refusals.contains(&ValidationRefusal::PolicyUnsigned));
        assert!(
            p.assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
                .unwrap_err()
                .contains(&ValidationRefusal::PolicyUnsigned)
        );
        // Legacy JSON without a signature field deserialises unsigned.
        let mut v = serde_json::to_value(&p).unwrap();
        v.as_object_mut().unwrap().remove("signature");
        let legacy: FindingPolicy = serde_json::from_value(v).unwrap();
        assert!(legacy.signature.is_none());
        assert_eq!(
            legacy.verify_signature(&trust, "2026-12-25T09:00:00Z"),
            Err(ValidationRefusal::PolicyUnsigned)
        );
    }

    #[test]
    fn signed_tp_promotes_and_tamper_wrong_key_untrusted_refuse() {
        let (p, trust) = signed_tp();
        assert!(
            promote_validated(&pipeline_candidate(), &p, "2026-12-25T09:00:00Z", &trust).is_ok()
        );
        // Tamper after signing: consistent-looking provenance edit.
        let mut tampered = p.clone();
        tampered.provenance.evidence_refs = vec!["forged-evidence".into()];
        assert!(tampered.validate_integrity().is_ok());
        assert_eq!(
            tampered.verify_signature(&trust, "2026-12-25T09:00:00Z"),
            Err(ValidationRefusal::PolicySignatureInvalid(
                "verification_failed"
            ))
        );
        // Wrong key under the trusted signer id.
        let attacker = generate_policy_signer("policy-signer-test").unwrap();
        let mut forged = tp_policy();
        forged.sign_with(&attacker, "2026-12-25T08:30:00Z").unwrap();
        assert_eq!(
            forged.verify_signature(&trust, "2026-12-25T09:00:00Z"),
            Err(ValidationRefusal::PolicySignatureInvalid(
                "verification_failed"
            ))
        );
        // Self-signed under an unregistered id: untrusted, however valid.
        let stranger = generate_policy_signer("stranger").unwrap();
        let mut self_signed = tp_policy();
        self_signed
            .sign_with(&stranger, "2026-12-25T08:30:00Z")
            .unwrap();
        assert_eq!(
            self_signed.verify_signature(&trust, "2026-12-25T09:00:00Z"),
            Err(ValidationRefusal::PolicySignerUntrusted)
        );
        // Purpose detachment (domain separation): relabelling the
        // envelope purpose refuses before verification.
        let mut relabelled = p.clone();
        relabelled.signature.as_mut().unwrap().purpose = "agent-tool-call".into();
        assert_eq!(
            relabelled.verify_signature(&trust, "2026-12-25T09:00:00Z"),
            Err(ValidationRefusal::PolicySignatureInvalid(
                "purpose_detached"
            ))
        );
    }

    #[test]
    fn revoked_signer_and_record_refuse_at_promotion_and_submission() {
        let (p, mut trust) = signed_tp();
        let validated =
            promote_validated(&pipeline_candidate(), &p, "2026-12-25T09:00:00Z", &trust).unwrap();
        trust.revoke_record("X1", 1);
        assert!(
            promote_validated(&pipeline_candidate(), &p, "2026-12-25T09:00:00Z", &trust)
                .unwrap_err()
                .contains(&ValidationRefusal::PolicyRevoked)
        );
        assert!(
            authorize_submission_validated(
                &validated,
                &p,
                "2026-12-25T09:00:00Z",
                Some("Leo"),
                &trust
            )
            .unwrap_err()
            .contains(&ValidationRefusal::PolicyRevoked)
        );
        let (p2, mut trust2) = signed_tp();
        trust2.revoke_signer("policy-signer-test");
        assert_eq!(
            p2.verify_signature(&trust2, "2026-12-25T09:00:00Z"),
            Err(ValidationRefusal::PolicyRevoked)
        );
        // Revoked signer cannot be re-registered.
        let signer = generate_policy_signer("policy-signer-test").unwrap();
        assert!(
            trust2
                .register_policy_signer("policy-signer-test", signer.verifying_key_bytes().to_vec())
                .is_err()
        );
    }

    #[test]
    fn transition_clears_signature_until_resigned() {
        let (p, trust) = signed_tp();
        let reversed = p
            .reverse_label(Label::SecurityTruePositive, "vendor correction")
            .unwrap();
        assert!(reversed.signature.is_none());
        assert!(
            reversed
                .assert_scoring_allowed("2026-12-25T09:00:00Z", &trust)
                .unwrap_err()
                .contains(&ValidationRefusal::PolicyUnsigned)
        );
    }
}
