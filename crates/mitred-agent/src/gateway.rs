//! The signed tool-call gateway: the only path from an agent to a tool.
//!
//! Gate order (fail-closed, every refusal audited):
//! unknown agent → unsigned → ML-DSA signature → expiry/TTL → tool/args
//! match + shape → per-agent allowlist → replay (nonce) → human approval
//! (consequential calls) → execute. The nonce and the approval token are
//! burned when execution is attempted, so a failed executor cannot be
//! retried by replaying the same call.
//!
//! Signing is ML-DSA-65 via daf-crypto 0.3.5's re-exported `Keyring`
//! (`trust_verifying_key` / `verify_trusted`). Note the upstream shape:
//! `DafKeyring::generate` defaults to ML-DSA-87 and there is no
//! verifier-only keyring, so this crate generates with
//! `Keyring::generate_with(.., MlDsa65, ..)` explicitly and the gateway's
//! own signing seed is never used (recorded closure: upstream
//! verifier-only handle).

use std::collections::{BTreeMap, BTreeSet};

use daf_crypto::{Keyring, MlDsaSuite, MlKemSuite};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::{AuditLog, AuditOutcome};
use crate::tools::{ReportMode, SubmitMode, ToolArgs, ToolExecutor, ToolKind, ToolResult};
use mitred_verify::pipeline_rules::CandidateRecord;
use mitred_verify::validation::{
    FindingPolicy, PolicyTrustStore, ValidatedFinding, ValidationRefusal,
    authorize_submission_validated, promote_validated,
};

/// Maximum accepted call lifetime (expires_at − issued_at), seconds.
pub const MAX_CALL_TTL_SECS: u64 = 300;
/// Clock-skew allowance for `issued_at` in the future, seconds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

/// A human approval token: an approver's ML-DSA signature over exactly one
/// (agent, tool, args-digest, expiry) grant. Single-use at the gateway.
/// The agent cannot mint one — it holds no approver key — and cannot
/// retarget one, because the grant is inside the signed bytes and the
/// call's own signature covers the token's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalToken {
    /// Approver identity registered with the gateway.
    pub approver_id: String,
    /// Agent this approval is for.
    pub agent_id: String,
    /// Tool this approval is for.
    pub tool: ToolKind,
    /// Hex SHA-256 digest of the approved arguments ([`args_digest`]).
    pub args_digest: String,
    /// Approval expiry, unix seconds.
    pub expires_at: u64,
    /// Approver's ML-DSA signature over [`ApprovalToken::canonical_bytes`].
    pub signature: Vec<u8>,
}

impl ApprovalToken {
    /// Canonical bytes the approver signs.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = b"mitred-agent/approval/v1".to_vec();
        push_field(&mut out, self.approver_id.as_bytes());
        push_field(&mut out, self.agent_id.as_bytes());
        push_field(&mut out, self.tool.name().as_bytes());
        push_field(&mut out, self.args_digest.as_bytes());
        push_field(&mut out, &self.expires_at.to_be_bytes());
        out
    }

    fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.canonical_bytes());
        hasher.update(&self.signature);
        crate::hex(&hasher.finalize())
    }
}

/// Mint an approval token with the approver's keyring (host/human side —
/// never inside the agent). Binds agent + tool + exact arguments.
#[must_use]
pub fn mint_approval(
    approver: &Keyring,
    agent_id: &str,
    args: &ToolArgs,
    expires_at: u64,
) -> Option<ApprovalToken> {
    let mut token = ApprovalToken {
        approver_id: approver.key_id().to_string(),
        agent_id: agent_id.to_string(),
        tool: args.kind(),
        args_digest: args_digest(args),
        expires_at,
        signature: Vec::new(),
    };
    token.signature = approver.sign(&token.canonical_bytes()).ok()?;
    Some(token)
}

/// Hex SHA-256 over tool name + canonical JSON of the arguments. Struct
/// field order in serde_json output is declaration order, so this is
/// deterministic for a given typed value.
#[must_use]
pub fn args_digest(args: &ToolArgs) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mitred-agent/args/v1");
    hasher.update(args.kind().name().as_bytes());
    // Serialisation failure must not collapse distinct args onto
    // one digest (approval retargeting): fall back to the Debug
    // form, which is distinct per argument value.
    match serde_json::to_vec(args) {
        Ok(bytes) => hasher.update(bytes),
        Err(_) => {
            hasher.update(b"mitred-agent/args/debug-fallback");
            hasher.update(format!("{args:?}").as_bytes());
        }
    }
    crate::hex(&hasher.finalize())
}

/// One agent tool call as it arrives at the gateway. `signature` is the
/// agent identity's ML-DSA signature over [`SignedToolCall::canonical_bytes`];
/// `None` is unsigned and always refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedToolCall {
    /// Claimed agent identity (authenticated by the signature).
    pub agent_id: String,
    /// Tool being called; must match `args`.
    pub tool: ToolKind,
    /// Typed arguments.
    pub args: ToolArgs,
    /// Replay nonce, unique per agent. Burned on execution attempt.
    pub nonce: String,
    /// Issue time, unix seconds.
    pub issued_at: u64,
    /// Expiry, unix seconds; lifetime capped at [`MAX_CALL_TTL_SECS`].
    pub expires_at: u64,
    /// Human approval token, required for consequential calls.
    pub approval: Option<ApprovalToken>,
    /// ML-DSA signature, or `None` (refused).
    pub signature: Option<Vec<u8>>,
}

impl SignedToolCall {
    /// Canonical bytes the agent signs. Covers identity, tool, exact
    /// arguments, nonce, validity window and the approval token digest,
    /// so none of them can be swapped after signing.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = b"mitred-agent/tool-call/v1".to_vec();
        push_field(&mut out, self.agent_id.as_bytes());
        push_field(&mut out, self.tool.name().as_bytes());
        push_field(&mut out, args_digest(&self.args).as_bytes());
        push_field(&mut out, self.nonce.as_bytes());
        push_field(&mut out, &self.issued_at.to_be_bytes());
        push_field(&mut out, &self.expires_at.to_be_bytes());
        let approval_digest = self
            .approval
            .as_ref()
            .map_or_else(|| "none".to_string(), ApprovalToken::digest);
        push_field(&mut out, approval_digest.as_bytes());
        out
    }

    /// Sign in place with the agent identity keyring (host side).
    ///
    /// # Errors
    /// A reason string if the keyring cannot sign.
    pub fn sign_with(&mut self, signer: &Keyring) -> Result<(), String> {
        self.signature = Some(
            signer
                .sign(&self.canonical_bytes())
                .map_err(|e| format!("signing failed: {e}"))?,
        );
        Ok(())
    }
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u64).to_be_bytes());
    out.extend_from_slice(field);
}

/// Why a call was refused. Each variant is a named gate with a named
/// abuse test (see tests/agent_gateway.rs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Agent identity is not registered.
    UnknownAgent,
    /// Call carried no signature.
    Unsigned,
    /// ML-DSA signature did not verify for the claimed agent.
    BadSignature,
    /// Call expired, not yet valid, or TTL over the cap.
    Expired,
    /// Tool/args mismatch or argument shape invalid.
    InvalidArgs(&'static str),
    /// Tool is not on this agent's allowlist.
    NotAllowlisted,
    /// Nonce already burned for this agent.
    Replayed,
    /// Consequential call without a valid, bound, unused approval.
    ApprovalRequired(&'static str),
    /// Report-send without a registered validated finding, or whose
    /// FindingPolicy no longer permits scoring/submission. Human
    /// approval cannot waive this gate.
    ValidationRequired(String),
    /// Executor failed after every gate passed (nonce stays burned).
    ExecutorFailed(String),
}

impl Refusal {
    /// Stable audit reason label.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::UnknownAgent => "unknown_agent".into(),
            Self::Unsigned => "unsigned".into(),
            Self::BadSignature => "bad_signature".into(),
            Self::Expired => "expired".into(),
            Self::InvalidArgs(why) => format!("invalid_args:{why}"),
            Self::NotAllowlisted => "not_allowlisted".into(),
            Self::Replayed => "replayed".into(),
            Self::ApprovalRequired(why) => format!("approval_required:{why}"),
            Self::ValidationRequired(why) => format!("validation_required:{why}"),
            Self::ExecutorFailed(why) => format!("executor_failed:{why}"),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tool call refused: {}", self.reason())
    }
}

impl std::error::Error for Refusal {}

struct AgentPolicy {
    allowed: BTreeSet<ToolKind>,
}

/// Generate an ML-DSA-65 identity keyring for an agent or approver
/// (host side; the verifying key is what gets registered).
///
/// # Errors
/// A reason string if key generation fails.
pub fn generate_identity(identity_id: &str) -> Result<Keyring, String> {
    Keyring::generate_with(identity_id, 1, MlDsaSuite::MlDsa65, MlKemSuite::MlKem1024)
        .map_err(|e| format!("identity key generation failed: {e}"))
}

/// The gateway. Owns policies, replay state, spent approvals, the audit
/// log and the executor. No clock reads: `now_unix` is supplied per call.
pub struct AgentGateway<E: ToolExecutor> {
    verifier: Keyring,
    agents: BTreeMap<String, AgentPolicy>,
    approvers: BTreeSet<String>,
    seen_nonces: BTreeSet<(String, String)>,
    spent_approvals: BTreeSet<String>,
    /// Reports cleared for send: report_id -> validated finding +
    /// the FindingPolicy it was promoted under. Registration runs
    /// `promote_validated`; send re-checks the policy at send time.
    validated_reports: BTreeMap<String, (ValidatedFinding, FindingPolicy)>,
    /// Host-pinned FindingPolicy trust store, separate from agent /
    /// approver keys: policy signatures verify here or not at all.
    /// Revoking a signer/record here blocks registered reports at
    /// send/submit re-check.
    policy_trust: PolicyTrustStore,
    audit: AuditLog,
    executor: E,
}

impl<E: ToolExecutor> AgentGateway<E> {
    /// New gateway with no agents and no approvers (deny-all until
    /// registration). `gateway_id` names its verifier keyring.
    ///
    /// # Errors
    /// A reason string if verifier key generation fails.
    pub fn new(gateway_id: &str, executor: E) -> Result<Self, String> {
        Ok(Self {
            verifier: generate_identity(gateway_id)?,
            agents: BTreeMap::new(),
            approvers: BTreeSet::new(),
            seen_nonces: BTreeSet::new(),
            spent_approvals: BTreeSet::new(),
            validated_reports: BTreeMap::new(),
            policy_trust: PolicyTrustStore::new()?,
            audit: AuditLog::new(),
            executor,
        })
    }

    /// Register an agent identity with its tool allowlist. Duplicate
    /// registration is refused — policy is never silently overwritten.
    ///
    /// # Errors
    /// A reason string on duplicate identity.
    pub fn register_agent(
        &mut self,
        agent_id: &str,
        verifying_key: Vec<u8>,
        allowed: impl IntoIterator<Item = ToolKind>,
    ) -> Result<(), String> {
        if agent_id.trim().is_empty() || verifying_key.is_empty() {
            return Err("agent registration requires a non-empty id and verifying key".into());
        }
        if self.agents.contains_key(agent_id) || self.approvers.contains(agent_id) {
            return Err(format!(
                "identity {agent_id} already registered (agent/approver namespaces are one)"
            ));
        }
        self.verifier
            .trust_verifying_key(agent_id.to_string(), verifying_key, MlDsaSuite::MlDsa65);
        self.agents.insert(
            agent_id.to_string(),
            AgentPolicy {
                allowed: allowed.into_iter().collect(),
            },
        );
        Ok(())
    }

    /// Register a human approver identity. Duplicate refused.
    ///
    /// # Errors
    /// A reason string on duplicate identity.
    pub fn register_approver(
        &mut self,
        approver_id: &str,
        verifying_key: Vec<u8>,
    ) -> Result<(), String> {
        if approver_id.trim().is_empty() || verifying_key.is_empty() {
            return Err("approver registration requires a non-empty id and verifying key".into());
        }
        if self.agents.contains_key(approver_id) {
            return Err(format!(
                "identity {approver_id} already registered as an agent (namespaces are one)"
            ));
        }
        if !self.approvers.insert(approver_id.to_string()) {
            return Err(format!("approver {approver_id} already registered"));
        }
        self.verifier.trust_verifying_key(
            approver_id.to_string(),
            verifying_key,
            MlDsaSuite::MlDsa65,
        );
        Ok(())
    }

    /// Tools currently allowlisted for an agent (empty if unknown).
    /// Read-only: tool results have no path to mutate this.
    #[must_use]
    pub fn allowed_tools(&self, agent_id: &str) -> Vec<ToolKind> {
        self.agents
            .get(agent_id)
            .map_or_else(Vec::new, |p| p.allowed.iter().copied().collect())
    }

    /// The hash-chained audit log.
    #[must_use]
    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Register a dedicated FindingPolicy signer (host side). This
    /// registry is separate from agent/approver identities: an agent
    /// or approver key registered there is untrusted for policy
    /// signing, and policy signers gain no tool/approval rights.
    ///
    /// # Errors
    /// A reason string on empty/duplicate/revoked registration.
    pub fn register_policy_signer(
        &mut self,
        signer_id: &str,
        verifying_key: Vec<u8>,
    ) -> Result<(), String> {
        self.policy_trust
            .register_policy_signer(signer_id, verifying_key)
    }

    /// Revoke a policy signer; registered reports under it refuse at
    /// send/submit re-check from now on.
    pub fn revoke_policy_signer(&mut self, signer_id: &str) {
        self.policy_trust.revoke_signer(signer_id);
    }

    /// Revoke one FindingPolicy record version.
    pub fn revoke_policy_record(&mut self, finding_id: &str, version: u32) {
        self.policy_trust.revoke_record(finding_id, version);
    }

    /// Register a report as cleared for `mitred.report` send.
    /// Promotion runs through `promote_validated`: forced provenance,
    /// proven minimum privilege, measured server completion for
    /// performance claims, pipeline rules, suppression refused.
    /// Duplicate registration is refused — policy is never silently
    /// overwritten. Registration alone sends nothing; send still
    /// needs a bound human approval token and a policy that still
    /// permits scoring at send time.
    ///
    /// # Errors
    /// Every [`ValidationRefusal`] that stopped promotion.
    pub fn register_validated_report(
        &mut self,
        report_id: &str,
        candidate: &CandidateRecord,
        policy: FindingPolicy,
        now_iso: &str,
    ) -> Result<(), Vec<ValidationRefusal>> {
        if report_id.trim().is_empty() {
            return Err(vec![ValidationRefusal::EmptyFindingId]);
        }
        if self.validated_reports.contains_key(report_id) {
            return Err(vec![ValidationRefusal::PolicyIntegrity(
                "report_already_registered",
            )]);
        }
        let validated = promote_validated(candidate, &policy, now_iso, &self.policy_trust)?;
        self.validated_reports
            .insert(report_id.to_string(), (validated, policy));
        Ok(())
    }

    /// Execute one call through every gate, or refuse it. Either way the
    /// decision is appended to the audit log. Report-send through this
    /// entry point refuses fail-closed (no ISO timestamp to re-check
    /// policy expiry against); use [`Self::execute_at`] for sends.
    ///
    /// # Errors
    /// [`Refusal`] naming the gate that stopped the call.
    pub fn execute(&mut self, call: &SignedToolCall, now_unix: u64) -> Result<ToolResult, Refusal> {
        self.execute_at(call, now_unix, "")
    }

    /// [`Self::execute`] with the caller-supplied ISO-8601 timestamp
    /// the FindingPolicy expiry/scoring re-check is judged against.
    /// No clock is read here.
    ///
    /// # Errors
    /// [`Refusal`] naming the gate that stopped the call.
    pub fn execute_at(
        &mut self,
        call: &SignedToolCall,
        now_unix: u64,
        now_iso: &str,
    ) -> Result<ToolResult, Refusal> {
        match self.execute_gated(call, now_unix, now_iso) {
            Ok(result) => {
                self.audit.append(
                    &call.agent_id,
                    call.tool,
                    AuditOutcome::Executed,
                    "ok",
                    now_unix,
                );
                Ok(result)
            }
            Err(refusal) => {
                self.audit.append(
                    &call.agent_id,
                    call.tool,
                    AuditOutcome::Refused,
                    &refusal.reason(),
                    now_unix,
                );
                Err(refusal)
            }
        }
    }

    fn execute_gated(
        &mut self,
        call: &SignedToolCall,
        now_unix: u64,
        now_iso: &str,
    ) -> Result<ToolResult, Refusal> {
        let policy = self
            .agents
            .get(&call.agent_id)
            .ok_or(Refusal::UnknownAgent)?;
        let signature = call.signature.as_deref().ok_or(Refusal::Unsigned)?;
        if signature.is_empty() {
            return Err(Refusal::Unsigned);
        }
        self.verifier
            .verify_trusted(&call.agent_id, &call.canonical_bytes(), signature)
            .map_err(|_| Refusal::BadSignature)?;
        if call.expires_at < now_unix
            || call.issued_at > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS)
            || call.expires_at < call.issued_at
            || call.expires_at - call.issued_at > MAX_CALL_TTL_SECS
        {
            return Err(Refusal::Expired);
        }
        if call.args.kind() != call.tool {
            return Err(Refusal::InvalidArgs("tool/args mismatch"));
        }
        call.args.validate().map_err(Refusal::InvalidArgs)?;
        if !policy.allowed.contains(&call.tool) {
            return Err(Refusal::NotAllowlisted);
        }
        let nonce_key = (call.agent_id.clone(), call.nonce.clone());
        if call.nonce.trim().is_empty() || self.seen_nonces.contains(&nonce_key) {
            return Err(Refusal::Replayed);
        }
        let approval_digest = if call.args.requires_approval() {
            Some(self.check_approval(call, now_unix)?)
        } else {
            None
        };
        // Validation gate (validation P0 wiring): report-send is a
        // submission. It requires a registered validated finding
        // whose FindingPolicy still permits scoring at send time;
        // the approval token above cannot waive it. Checked before
        // burning nonce/approval so a refused send can be retried
        // once a valid policy is registered.
        // Report-send and platform submit are both submissions: each
        // requires a registered validated finding re-checked at send
        // time. Submit previously bypassed this gate entirely — an
        // approval token alone could submit an unvalidated finding
        // (lane A, 2026-12-25).
        let submission_id = match &call.args {
            ToolArgs::Report(args) if matches!(args.mode, ReportMode::Send) => {
                Some(args.report_id.as_str())
            }
            ToolArgs::Submit(args) if matches!(args.mode, SubmitMode::Submit) => {
                Some(args.finding_id.as_str())
            }
            _ => None,
        };
        if let Some(submission_id) = submission_id {
            if now_iso.trim().is_empty() {
                return Err(Refusal::ValidationRequired(
                    "now_iso required to re-check FindingPolicy at send".into(),
                ));
            }
            let (validated, policy) =
                self.validated_reports.get(submission_id).ok_or_else(|| {
                    Refusal::ValidationRequired(format!(
                        "no validated finding registered for report {submission_id}"
                    ))
                })?;
            let approver = call.approval.as_ref().map(|t| t.approver_id.as_str());
            authorize_submission_validated(
                validated,
                policy,
                now_iso,
                approver,
                &self.policy_trust,
            )
            .map_err(|refusals| Refusal::ValidationRequired(format!("{refusals:?}")))?;
        }
        // Burn nonce + approval before execution: no replay, even if the
        // executor fails.
        self.seen_nonces.insert(nonce_key);
        if let Some(digest) = approval_digest {
            self.spent_approvals.insert(digest);
        }
        self.executor
            .execute(&call.args)
            .map_err(Refusal::ExecutorFailed)
    }

    fn check_approval(&self, call: &SignedToolCall, now_unix: u64) -> Result<String, Refusal> {
        let token = call
            .approval
            .as_ref()
            .ok_or(Refusal::ApprovalRequired("missing"))?;
        if !self.approvers.contains(&token.approver_id) {
            return Err(Refusal::ApprovalRequired("unknown approver"));
        }
        if token.agent_id != call.agent_id
            || token.tool != call.tool
            || token.args_digest != args_digest(&call.args)
        {
            return Err(Refusal::ApprovalRequired("not bound to this call"));
        }
        if token.expires_at < now_unix {
            return Err(Refusal::ApprovalRequired("expired"));
        }
        self.verifier
            .verify_trusted(
                &token.approver_id,
                &token.canonical_bytes(),
                &token.signature,
            )
            .map_err(|_| Refusal::ApprovalRequired("bad approver signature"))?;
        let digest = token.digest();
        if self.spent_approvals.contains(&digest) {
            return Err(Refusal::ApprovalRequired("already spent"));
        }
        Ok(digest)
    }
}
