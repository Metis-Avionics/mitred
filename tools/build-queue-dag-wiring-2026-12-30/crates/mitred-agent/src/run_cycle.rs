//! `mitred.run_cycle` production wiring (January wiring spec steps
//! 1, 2 and 6, 2026-12-30).
//!
//! This module is where the unified DAG meets the signed gateway:
//!
//! * [`MlDsaReceiptSigner`] — the production [`ReceiptSigner`] for
//!   `mitred-dag-receipts`, implemented on daf-crypto 0.3.5's
//!   re-exported `Keyring` with explicit ML-DSA-65, exactly as the
//!   gateway already signs tool calls. Held host-side in the gateway
//!   host, never inside the agent. This replaces the HMAC prototype
//!   signer on the Rust path; HMAC survives only as the labelled
//!   legacy verifier for archived v1 receipts
//!   (`mitred_dag_receipts::legacy`).
//! * [`MlDsaApprovalGate`] — the production [`ApprovalGate`]: human
//!   gates mint/consume this crate's existing ML-DSA
//!   [`ApprovalToken`], bound to approver + agent +
//!   `ToolKind::RunCycle` + args-digest of the gate receipt hash +
//!   expiry, single-use, burned on attempt. The prototype's SHA-256
//!   nonce token is gone from the production path.
//! * [`DagCycleExecutor`] — the [`ToolExecutor`] behind
//!   `ToolKind::RunCycle`: a signed, allowlisted `mitred.run_cycle`
//!   call runs one bounded DAG cycle through
//!   `mitred_dag_receipts::Gateway`, pausing at human gates and
//!   resuming only with the bound approval token carried in the
//!   call's arguments. Stage calls are not agent-callable: the five
//!   stage kinds stay in the gateway as internal dispatch only (see
//!   [`crate::tools::AGENT_ALLOWLIST`]).
//!
//! Stage executors inside the DAG are the receipt-chain engine's
//! deterministic stage digests in this wiring step; mapping each
//! stage to its canonical stage crate (spec step 8) is separate
//! wiring and is not claimed here.

use std::collections::BTreeSet;

use daf_crypto::{Keyring, MlDsaSuite};
use mitred_dag_receipts::{
    ApprovalGate, Ctx, CycleOutcome, Gateway as DagGateway, Receipt, ReceiptSigner, Refused,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::gateway::{ApprovalToken, args_digest, mint_approval};
use crate::tools::{RunCycleArgs, ToolArgs, ToolExecutor, ToolKind, ToolResult};

/// Production receipt signer: ML-DSA-65 via daf-crypto `Keyring`
/// (wiring spec step 5). Signing uses the host's signer keyring;
/// verification goes through a verifier keyring that trusts the
/// signer's verifying key under the signer's key id — the same
/// trust pattern as [`crate::AgentGateway::register_agent`].
pub struct MlDsaReceiptSigner {
    signer: Keyring,
    verifier: Keyring,
}

impl MlDsaReceiptSigner {
    /// Build from a host-side signer keyring (ML-DSA-65; generate
    /// with [`crate::generate_identity`]).
    ///
    /// # Errors
    /// A reason string if the verifier keyring cannot be created.
    pub fn new(signer: Keyring) -> Result<Self, String> {
        let mut verifier = crate::generate_identity("mitred-receipt-verifier")?;
        verifier.trust_verifying_key(
            signer.key_id().to_string(),
            signer.verifying_key_bytes().to_vec(),
            MlDsaSuite::MlDsa65,
        );
        Ok(Self { signer, verifier })
    }

    /// The signer's key id (the identity receipts are verified
    /// against).
    #[must_use]
    pub fn signer_id(&self) -> &str {
        self.signer.key_id()
    }
}

impl ReceiptSigner for MlDsaReceiptSigner {
    fn sign(&self, receipt_hash: &[u8; 32]) -> Result<Vec<u8>, Refused> {
        self.signer
            .sign(receipt_hash)
            .map_err(|e| Refused::SignerRefused(format!("ml-dsa sign failed: {e}")))
    }

    fn verify(&self, receipt_hash: &[u8; 32], signature: &[u8]) -> Result<bool, Refused> {
        match self
            .verifier
            .verify_trusted(self.signer.key_id(), receipt_hash, signature)
        {
            Ok(()) => Ok(true),
            // A signature that does not verify is data (false),
            // never an error and never true.
            Err(_) => Ok(false),
        }
    }
}

/// Production approval gate for DAG human gates (wiring spec step
/// 6): tokens are this crate's ML-DSA [`ApprovalToken`]s, serialised
/// as JSON for transport back into `run_cycle`. Minting is host-side
/// (the approver keyring never enters the agent); consumption
/// verifies the approver signature, the (agent, RunCycle, gate
/// receipt digest) binding and the full receipt context, and burns
/// the token on every attempt.
pub struct MlDsaApprovalGate {
    approver: Keyring,
    verifier: Keyring,
    agent_id: String,
    /// Approval expiry the host stamps at mint time (unix seconds).
    /// The gateway crate reads no clocks; the host owns time.
    approval_expires_at: u64,
    spent: BTreeSet<String>,
    minted: std::collections::BTreeMap<String, Receipt>,
}

impl MlDsaApprovalGate {
    /// Build a gate for one agent from the approver's keyring.
    ///
    /// # Errors
    /// A reason string if the verifier keyring cannot be created.
    pub fn new(
        approver: Keyring,
        agent_id: &str,
        approval_expires_at: u64,
    ) -> Result<Self, String> {
        let mut verifier = crate::generate_identity("mitred-approval-verifier")?;
        verifier.trust_verifying_key(
            approver.key_id().to_string(),
            approver.verifying_key_bytes().to_vec(),
            MlDsaSuite::MlDsa65,
        );
        Ok(Self {
            approver,
            verifier,
            agent_id: agent_id.to_string(),
            approval_expires_at,
            spent: BTreeSet::new(),
            minted: std::collections::BTreeMap::new(),
        })
    }

    fn token_digest(token: &ApprovalToken) -> String {
        let mut h = Sha256::new();
        h.update(b"mitred-agent/approval-token-digest/v1");
        if let Ok(bytes) = serde_json::to_vec(token) {
            h.update(bytes);
        }
        crate::hex(&h.finalize())
    }
}

impl ApprovalGate for MlDsaApprovalGate {
    fn mint(&mut self, gate: &Receipt) -> Result<String, Refused> {
        let args = ToolArgs::RunCycle(RunCycleArgs {
            target: gate.target.clone(),
            cycle_hint: Some(gate.cycle),
            approval_token: None,
            resume_gate: Some(gate.stage.split(':').next().unwrap_or_default().to_string()),
        });
        let token = mint_approval(
            &self.approver,
            &self.agent_id,
            &args,
            self.approval_expires_at,
        )
        .ok_or_else(|| Refused::SignerRefused("approval mint failed".into()))?;
        // Bind the token to this exact gate receipt: the args digest
        // alone binds (agent, tool, target, cycle); the gate hash is
        // recorded host-side and checked at consume time.
        let digest = Self::token_digest(&token);
        self.minted.insert(digest, gate.clone());
        serde_json::to_string(&token)
            .map_err(|e| Refused::SignerRefused(format!("approval serialise failed: {e}")))
    }

    fn consume(&mut self, token: &str, gate: &Receipt, ctx: &Ctx) -> Result<(), Refused> {
        let token: ApprovalToken =
            serde_json::from_str(token).map_err(|_| Refused::ApprovalTokenUnknownOrReused)?;
        let digest = Self::token_digest(&token);
        // Burned on attempt, before any check can pass or fail.
        if !self.spent.insert(digest.clone()) {
            return Err(Refused::ApprovalTokenUnknownOrReused);
        }
        let minted_gate = self
            .minted
            .get(&digest)
            .ok_or(Refused::ApprovalTokenUnknownOrReused)?;
        if minted_gate.hash() != gate.hash()
            || (&gate.tenant, &gate.agent, &gate.target) != (&ctx.0, &ctx.1, &ctx.2)
        {
            return Err(Refused::ApprovalTokenContextMismatch);
        }
        let expected_args = ToolArgs::RunCycle(RunCycleArgs {
            target: gate.target.clone(),
            cycle_hint: Some(gate.cycle),
            approval_token: None,
            resume_gate: Some(gate.stage.split(':').next().unwrap_or_default().to_string()),
        });
        // Note: the token's `expires_at` is inside the signed bytes
        // and is checked for binding integrity here; wall-clock
        // expiry enforcement needs a `now` the ApprovalGate seam
        // deliberately does not read (the crate reads no clocks) —
        // hosts must supply short-lived expiries at mint time.
        if token.agent_id != self.agent_id
            || token.tool != ToolKind::RunCycle
            || token.args_digest != args_digest(&expected_args)
        {
            return Err(Refused::ApprovalTokenContextMismatch);
        }
        self.verifier
            .verify_trusted(
                &token.approver_id,
                &token.canonical_bytes(),
                &token.signature,
            )
            .map_err(|_| Refused::ApprovalTokenContextMismatch)?;
        Ok(())
    }
}

/// The executor behind `mitred.run_cycle`. Owns the DAG gateway
/// (ML-DSA signer + ML-DSA approval gate) and the tenant/agent
/// context cycles run under. Non-cycle tool kinds are refused here:
/// stage tools are internal dispatch, not agent surface.
pub struct DagCycleExecutor {
    dag: DagGateway<MlDsaReceiptSigner, MlDsaApprovalGate>,
    tenant: String,
    agent: String,
}

impl DagCycleExecutor {
    /// New executor over a fresh DAG gateway.
    pub fn new(
        tenant: &str,
        agent: &str,
        policy: &str,
        closed_lanes: &[&str],
        signer: MlDsaReceiptSigner,
        approval_gate: MlDsaApprovalGate,
    ) -> Self {
        Self {
            dag: DagGateway::new(policy, closed_lanes, signer, approval_gate),
            tenant: tenant.to_string(),
            agent: agent.to_string(),
        }
    }

    /// The DAG gateway (receipt inspection for hosts/tests).
    #[must_use]
    pub fn dag(&self) -> &DagGateway<MlDsaReceiptSigner, MlDsaApprovalGate> {
        &self.dag
    }

    /// Verify one receipt's ML-DSA signature through the DAG
    /// gateway's signer — the end-to-end check a host runs over a
    /// stored chain before trusting it.
    ///
    /// # Errors
    /// [`Refused::SignerRefused`] when the verifier cannot run.
    pub fn verify_receipt(&self, receipt: &Receipt) -> Result<bool, Refused> {
        self.dag
            .signer()
            .verify(&receipt.hash_bytes(), &receipt.signature)
    }
}

impl ToolExecutor for DagCycleExecutor {
    fn execute(&mut self, args: &ToolArgs) -> Result<ToolResult, String> {
        let ToolArgs::RunCycle(args) = args else {
            return Err("stage tools are not agent-callable: use mitred.run_cycle".to_string());
        };
        let outcome = self
            .dag
            .run_cycle(
                &self.tenant.clone(),
                &self.agent.clone(),
                &args.target.clone(),
                args.approval_token.as_deref(),
            )
            .map_err(|r| r.to_string())?;
        Ok(match outcome {
            CycleOutcome::PausedHumanGate {
                cycle,
                gate,
                approval_token,
            } => ToolResult::RunCycle {
                target: args.target.clone(),
                cycle,
                status: format!("paused_human_gate:{gate}"),
                terminal_receipt: None,
                approval_token: Some(approval_token),
            },
            CycleOutcome::Complete {
                cycle,
                terminal_receipt,
            } => ToolResult::RunCycle {
                target: args.target.clone(),
                cycle,
                status: "complete".to_string(),
                terminal_receipt: Some(terminal_receipt),
                approval_token: None,
            },
        })
    }
}

/// Fixture helper for hosts that need the run-cycle executor wired
/// with fresh identities in one call (tests, fixture cycles).
///
/// # Errors
/// A reason string if any identity/signer construction fails.
pub fn fixture_executor(
    tenant: &str,
    agent: &str,
    policy: &str,
) -> Result<DagCycleExecutor, String> {
    let signer_key = crate::generate_identity("mitred-receipt-signer")?;
    let signer = MlDsaReceiptSigner::new(signer_key)?;
    let approver = crate::generate_identity("human-approver")?;
    let gate = MlDsaApprovalGate::new(approver, agent, u64::MAX / 2)?;
    Ok(DagCycleExecutor::new(
        tenant,
        agent,
        policy,
        &[],
        signer,
        gate,
    ))
}

/// JSON description of one cycle's receipts for evidence packs:
/// stage, hash, predecessor hashes, signature length — the material
/// an end-to-end verification re-checks independently.
#[must_use]
pub fn receipt_chain_json(
    dag: &DagGateway<MlDsaReceiptSigner, MlDsaApprovalGate>,
    ctx: &Ctx,
    cycle: u64,
) -> serde_json::Value {
    let stages: Vec<Value> = mitred_dag_receipts::DAG
        .iter()
        .filter_map(|(stage, _)| dag.receipt(ctx, cycle, stage))
        .map(|r| {
            json!({
                "stage": r.stage,
                "version": r.version,
                "hash": r.hash(),
                "predecessors": r.predecessors,
                "previous_terminal_hash": r.previous_terminal_hash,
                "evidence_hash": r.evidence_hash,
                "signature_len": r.signature.len(),
            })
        })
        .collect();
    json!({ "cycle": cycle, "receipts": stages })
}
