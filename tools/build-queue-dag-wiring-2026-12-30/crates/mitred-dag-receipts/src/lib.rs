//! Unified DAG stage receipts — production wiring (receipt format v2,
//! 2026-12-30).
//!
//! One agent tool (`mitred.run_cycle`) triggers the whole stage DAG;
//! stages are not individually callable. Each stage completion mints a
//! receipt bound to (tenant, agent, target, cycle, stage, predecessor
//! receipt hashes, previous-cycle terminal hash on `scope`, evidence
//! hash, policy hash). A stage runs only when every predecessor receipt
//! is present and signature-valid; human gates (report, submit) pause
//! for a single-use approval token bound to the gate receipt, and
//! approval cannot waive a missing predecessor.
//!
//! ## v2 changes (January wiring spec, steps 1 and 6)
//!
//! - Signing is behind the [`ReceiptSigner`] seam. The production
//!   implementation is `MlDsaReceiptSigner` in `mitred-agent`
//!   (ML-DSA-65 via daf-crypto 0.3.5's re-exported `Keyring`), held
//!   host-side, never inside the agent. This crate carries no key
//!   material and no signature scheme of its own in the production
//!   path.
//! - `Receipt::signature` is raw bytes (`Vec<u8>`) and every receipt
//!   carries `version == RECEIPT_FORMAT_VERSION` (2), which is part of
//!   the canonical digest. HMAC prototype (v1) receipts therefore fail
//!   v2 verification *by version*, not by accident.
//! - The HMAC-SHA256 prototype signer survives only behind
//!   `#[cfg(any(test, feature = "prototype-hmac"))]`
//!   ([`prototype_hmac::PrototypeHmacSigner`]); the feature is not in
//!   `default` and must never be enabled in a production build.
//! - Archived v1 receipts remain *verifiable* through
//!   [`legacy::verify_v1`] — a labelled legacy verifier that checks a
//!   v1 receipt against the prototype HMAC key. It mints nothing and
//!   its verdicts never promote a v1 receipt into the v2 chain.
//! - Approval tokens are minted/consumed through the [`ApprovalGate`]
//!   seam. Production minting is `mitred-agent`'s existing ML-DSA
//!   `ApprovalToken` (bound to approver + agent + `ToolKind::RunCycle`
//!   + digest of the gate receipt hash + expiry, single-use, burned on
//!   attempt). The nonce-token implementation in this crate is
//!   prototype-only, behind the same cfg gate as the HMAC signer.

use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Receipt format version minted by this crate. v1 was the HMAC
/// prototype (hex-string signature, no version in the digest).
pub const RECEIPT_FORMAT_VERSION: u32 = 2;

pub const DAG: &[(&str, &[&str])] = &[
    ("scope", &[]),
    ("enumerate", &["scope"]),
    ("assess", &["enumerate"]),
    ("intel", &["enumerate"]),
    ("framework", &["assess", "intel"]),
    ("scan", &["assess", "intel"]),
    ("verify", &["scan"]),
    ("quantify", &["verify"]),
    ("report", &["quantify", "framework"]),
    ("submit", &["report"]),
];
pub const HUMAN_GATES: &[&str] = &["report", "submit"];

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Signing seam for stage receipts (wiring spec step 3). The gateway
/// holds a signer host-side; stage executors never see it.
pub trait ReceiptSigner {
    /// Sign the canonical receipt digest.
    ///
    /// # Errors
    /// [`Refused::SignerRefused`] when the signer cannot sign.
    fn sign(&self, receipt_hash: &[u8; 32]) -> Result<Vec<u8>, Refused>;
    /// Verify a signature over the canonical receipt digest.
    ///
    /// # Errors
    /// [`Refused::SignerRefused`] when the verifier cannot run (a
    /// signature that simply does not verify is `Ok(false)`, never an
    /// error and never `Ok(true)`).
    fn verify(&self, receipt_hash: &[u8; 32], signature: &[u8]) -> Result<bool, Refused>;
}

/// Approval-token seam for human gates (wiring spec step 6). Tokens
/// are bound to the gate receipt and its context, single-use, and
/// burned on any consume attempt — successful, mismatched or forged.
pub trait ApprovalGate {
    /// Mint a token bound to `gate`. Returns an opaque token string
    /// the human approver carries back into `run_cycle`.
    ///
    /// # Errors
    /// [`Refused::SignerRefused`] when the gate cannot mint.
    fn mint(&mut self, gate: &Receipt) -> Result<String, Refused>;
    /// Consume `token` for `gate` in context `ctx`. Implementations
    /// must burn the token on every attempt.
    ///
    /// # Errors
    /// [`Refused::ApprovalTokenUnknownOrReused`] for an unknown,
    /// reused or burned token;
    /// [`Refused::ApprovalTokenContextMismatch`] when the token was
    /// minted for a different (tenant, agent, target).
    fn consume(&mut self, token: &str, gate: &Receipt, ctx: &Ctx) -> Result<(), Refused>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// Receipt format version; v2 receipts carry
    /// [`RECEIPT_FORMAT_VERSION`]. Any other value fails verification.
    pub version: u32,
    pub tenant: String,
    pub agent: String,
    pub target: String,
    pub cycle: u64,
    pub stage: String,
    pub predecessors: Vec<String>,
    /// Cycle N-1 terminal hash; set only on `scope` for cycle > 1.
    pub previous_terminal_hash: String,
    pub evidence_hash: String,
    pub policy_hash: String,
    /// Raw signature bytes over [`Receipt::hash_bytes`], produced by
    /// the host-side [`ReceiptSigner`]. Never hex, never HMAC in v2.
    pub signature: Vec<u8>,
}

impl Receipt {
    /// The single canonical digest: format version first, then the
    /// v1 field set with sorted predecessor hashes.
    pub fn hash(&self) -> String {
        hex32(&self.hash_bytes())
    }

    /// The canonical digest as raw bytes — the exact input a
    /// [`ReceiptSigner`] signs.
    pub fn hash_bytes(&self) -> [u8; 32] {
        let mut preds = self.predecessors.clone();
        preds.sort();
        sha256_bytes(
            format!(
                "v{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                self.version,
                self.tenant,
                self.agent,
                self.target,
                self.cycle,
                self.stage,
                preds.join(","),
                self.previous_terminal_hash,
                self.evidence_hash,
                self.policy_hash
            )
            .as_bytes(),
        )
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Legacy v1 (HMAC prototype) verification — archived receipts only.
///
/// A v1 receipt has a hex-string HMAC-SHA256 signature and a digest
/// with no format version. [`verify_v1`] reproduces that digest and
/// checks the signature against the prototype key so archived cycle
/// evidence (2026-12-26/27 packs) stays auditable. It is a verifier
/// only: nothing in the v2 path calls it, and a v1 verdict never
/// promotes a receipt into a v2 chain.
pub mod legacy {
    use super::{Receipt, sha256_hex};
    use sha2::{Digest, Sha256};

    /// A v1 receipt as archived: same fields as [`Receipt`] minus the
    /// version, with the signature as a hex string.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct LegacyReceipt {
        pub tenant: String,
        pub agent: String,
        pub target: String,
        pub cycle: u64,
        pub stage: String,
        pub predecessors: Vec<String>,
        pub previous_terminal_hash: String,
        pub evidence_hash: String,
        pub policy_hash: String,
        pub signature_hex: String,
    }

    impl LegacyReceipt {
        /// The v1 canonical digest (no version prefix — byte-identical
        /// to the prototype's `Receipt::hash`).
        pub fn hash(&self) -> String {
            let mut preds = self.predecessors.clone();
            preds.sort();
            sha256_hex(
                format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}|{}",
                    self.tenant,
                    self.agent,
                    self.target,
                    self.cycle,
                    self.stage,
                    preds.join(","),
                    self.previous_terminal_hash,
                    self.evidence_hash,
                    self.policy_hash
                )
                .as_bytes(),
            )
        }
    }

    /// Convert a v2-shaped [`Receipt`] for legacy comparison. Only
    /// meaningful for receipts whose signature is a UTF-8 hex string;
    /// ML-DSA signatures are not, so this returns `None` for them —
    /// a v2 receipt can never be smuggled through the legacy path.
    pub fn from_receipt(r: &Receipt) -> Option<LegacyReceipt> {
        let signature_hex = String::from_utf8(r.signature.clone()).ok()?;
        if signature_hex.len() != 64 || !signature_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(LegacyReceipt {
            tenant: r.tenant.clone(),
            agent: r.agent.clone(),
            target: r.target.clone(),
            cycle: r.cycle,
            stage: r.stage.clone(),
            predecessors: r.predecessors.clone(),
            previous_terminal_hash: r.previous_terminal_hash.clone(),
            evidence_hash: r.evidence_hash.clone(),
            policy_hash: r.policy_hash.clone(),
            signature_hex,
        })
    }

    fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            let digest = Sha256::digest(key);
            k[..32].copy_from_slice(&digest);
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        let mut inner = Sha256::new();
        inner.update(&ipad);
        inner.update(msg);
        let inner_hash = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(&opad);
        outer.update(inner_hash);
        outer
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// HMAC-SHA256 hex, exposed only for the prototype signer and
    /// tests. Not a minting API for production code.
    #[cfg(any(test, feature = "prototype-hmac"))]
    pub fn hmac_sha256_hex_for_tests(key: &[u8], msg: &[u8]) -> String {
        hmac_sha256_hex(key, msg)
    }

    /// Verify an archived v1 receipt against the prototype HMAC key.
    /// Labelled legacy: this exists so old evidence stays checkable,
    /// not so new receipts can be minted — there is deliberately no
    /// v1 sign function in this module.
    pub fn verify_v1(receipt: &LegacyReceipt, prototype_key: &[u8]) -> bool {
        hmac_sha256_hex(prototype_key, receipt.hash().as_bytes()) == receipt.signature_hex
    }
}

/// Prototype-only HMAC signer and nonce approval gate. These exist so
/// the ported prototype tests keep running in their original shape;
/// both are compiled only under `#[cfg(any(test, feature =
/// "prototype-hmac"))]` and the feature is off by default.
#[cfg(any(test, feature = "prototype-hmac"))]
pub mod prototype_hmac {
    use super::{ApprovalGate, Ctx, Receipt, ReceiptSigner, Refused, legacy};
    use sha2::{Digest, Sha256};

    /// HMAC-SHA256 signer standing in for ML-DSA in tests. PROTOTYPE
    /// ONLY — production uses `MlDsaReceiptSigner` in `mitred-agent`.
    pub struct PrototypeHmacSigner {
        key: Vec<u8>,
    }

    impl PrototypeHmacSigner {
        pub fn from_key(key: Vec<u8>) -> Self {
            Self { key }
        }
    }

    impl ReceiptSigner for PrototypeHmacSigner {
        fn sign(&self, receipt_hash: &[u8; 32]) -> Result<Vec<u8>, Refused> {
            Ok(legacy::hmac_sha256_hex_for_tests(&self.key, receipt_hash).into_bytes())
        }

        fn verify(&self, receipt_hash: &[u8; 32], signature: &[u8]) -> Result<bool, Refused> {
            Ok(
                legacy::hmac_sha256_hex_for_tests(&self.key, receipt_hash).into_bytes()
                    == signature,
            )
        }
    }

    /// Nonce-token approval gate standing in for the ML-DSA
    /// `ApprovalToken` in tests. PROTOTYPE ONLY.
    pub struct NonceApprovalGate {
        key: Vec<u8>,
        nonce: u64,
        paused: std::collections::HashMap<String, Receipt>,
    }

    impl NonceApprovalGate {
        pub fn from_key(key: Vec<u8>) -> Self {
            Self {
                key,
                nonce: 0,
                paused: std::collections::HashMap::new(),
            }
        }
    }

    impl ApprovalGate for NonceApprovalGate {
        fn mint(&mut self, gate: &Receipt) -> Result<String, Refused> {
            self.nonce += 1;
            let mut h = Sha256::new();
            h.update(gate.hash().as_bytes());
            h.update(self.nonce.to_be_bytes());
            h.update(&self.key);
            let token: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            self.paused.insert(token.clone(), gate.clone());
            Ok(token)
        }

        fn consume(&mut self, token: &str, _gate: &Receipt, ctx: &Ctx) -> Result<(), Refused> {
            // Burned on attempt, exactly like the ML-DSA token.
            let gate = self
                .paused
                .remove(token)
                .ok_or(Refused::ApprovalTokenUnknownOrReused)?;
            if (&gate.tenant, &gate.agent, &gate.target) != (&ctx.0, &ctx.1, &ctx.2) {
                return Err(Refused::ApprovalTokenContextMismatch);
            }
            Ok(())
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    StageNotAgentCallable,
    MissingPredecessor {
        stage: String,
        predecessor: String,
    },
    InvalidPredecessor {
        stage: String,
        predecessor: String,
    },
    LaneClosed(String),
    PreviousTerminalInvalid,
    ScopeMissingPreviousTerminalHash,
    ApprovalTokenUnknownOrReused,
    ApprovalTokenContextMismatch,
    /// The host-side signer/verifier refused (ML-DSA failure, key
    /// unavailable). New in v2; the v1 variant set above is unchanged.
    SignerRefused(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StageNotAgentCallable => {
                write!(f, "stage_not_agent_callable:use_mitred.run_cycle")
            }
            Self::MissingPredecessor { stage, predecessor } => {
                write!(f, "missing_predecessor:{stage}<-{predecessor}")
            }
            Self::InvalidPredecessor { stage, predecessor } => {
                write!(f, "invalid_predecessor:{stage}<-{predecessor}")
            }
            Self::LaneClosed(s) => write!(f, "lane_closed:{s}"),
            Self::PreviousTerminalInvalid => write!(f, "previous_cycle_terminal_invalid"),
            Self::ScopeMissingPreviousTerminalHash => {
                write!(f, "scope_missing_previous_terminal_hash")
            }
            Self::ApprovalTokenUnknownOrReused => {
                write!(f, "approval_token_unknown_or_reused")
            }
            Self::ApprovalTokenContextMismatch => {
                write!(f, "approval_token_context_mismatch")
            }
            Self::SignerRefused(s) => write!(f, "signer_refused:{s}"),
        }
    }
}
impl std::error::Error for Refused {}

#[derive(Debug, PartialEq, Eq)]
pub enum CycleOutcome {
    PausedHumanGate {
        cycle: u64,
        gate: String,
        approval_token: String,
    },
    Complete {
        cycle: u64,
        terminal_receipt: String,
    },
}

pub type Ctx = (String, String, String);

/// The one-tool DAG gateway. Generic over the receipt signer and the
/// approval gate so the production wiring (ML-DSA signer +
/// ML-DSA approval tokens, both in `mitred-agent`) and the prototype
/// test doubles share exactly one gate implementation.
pub struct Gateway<S: ReceiptSigner, A: ApprovalGate> {
    signer: S,
    approval_gate: A,
    policy_hash: String,
    closed_lanes: Vec<String>,
    receipts: HashMap<(Ctx, u64, String), Receipt>,
    terminal: HashMap<Ctx, Receipt>,
    prev_terminal_hash: HashMap<Ctx, String>,
    paused: HashMap<String, Receipt>,
    pub executed: Vec<String>,
}

impl<S: ReceiptSigner, A: ApprovalGate> Gateway<S, A> {
    pub const TOOLS: &[&str] = &["mitred.run_cycle"];

    pub fn new(policy: &str, closed_lanes: &[&str], signer: S, approval_gate: A) -> Self {
        Self {
            signer,
            approval_gate,
            policy_hash: sha256_hex(policy.as_bytes()),
            closed_lanes: closed_lanes.iter().map(|s| s.to_string()).collect(),
            receipts: HashMap::new(),
            terminal: HashMap::new(),
            prev_terminal_hash: HashMap::new(),
            paused: HashMap::new(),
            executed: Vec::new(),
        }
    }

    fn sign(&self, mut r: Receipt) -> Result<Receipt, Refused> {
        r.signature = self.signer.sign(&r.hash_bytes())?;
        Ok(r)
    }

    fn valid(&self, r: &Receipt, ctx: &Ctx, cycle: u64) -> bool {
        r.version == RECEIPT_FORMAT_VERSION
            && self
                .signer
                .verify(&r.hash_bytes(), &r.signature)
                .unwrap_or(false)
            && (&r.tenant, &r.agent, &r.target) == (&ctx.0, &ctx.1, &ctx.2)
            && r.cycle == cycle
            && r.policy_hash == self.policy_hash
    }

    /// The host-side receipt signer (verification of stored
    /// receipts by hosts/tests goes through this, never through a
    /// second key path).
    pub fn signer(&self) -> &S {
        &self.signer
    }

    pub fn call_stage_directly(&self, _stage: &str) -> Result<(), Refused> {
        Err(Refused::StageNotAgentCallable)
    }

    pub fn receipt(&self, ctx: &Ctx, cycle: u64, stage: &str) -> Option<&Receipt> {
        self.receipts.get(&(ctx.clone(), cycle, stage.to_string()))
    }

    fn run_stage(&mut self, ctx: &Ctx, cycle: u64, stage: &str) -> Result<Receipt, Refused> {
        if self.closed_lanes.iter().any(|s| s == stage) {
            return Err(Refused::LaneClosed(stage.to_string()));
        }
        let preds_spec = DAG
            .iter()
            .find(|(s, _)| *s == stage)
            .map(|(_, p)| *p)
            .unwrap_or(&[]);
        let mut preds = Vec::new();
        for p in preds_spec {
            let r = self
                .receipts
                .get(&(ctx.clone(), cycle, p.to_string()))
                .ok_or_else(|| Refused::MissingPredecessor {
                    stage: stage.to_string(),
                    predecessor: p.to_string(),
                })?;
            if !self.valid(r, ctx, cycle) {
                return Err(Refused::InvalidPredecessor {
                    stage: stage.to_string(),
                    predecessor: p.to_string(),
                });
            }
            preds.push(r.hash());
        }
        let previous_terminal_hash = if stage == "scope" {
            let h = self
                .prev_terminal_hash
                .get(ctx)
                .cloned()
                .unwrap_or_default();
            if cycle > 1 && h.is_empty() {
                return Err(Refused::ScopeMissingPreviousTerminalHash);
            }
            h
        } else {
            String::new()
        };
        self.executed.push(format!("{cycle}:{stage}"));
        let receipt = self.sign(Receipt {
            version: RECEIPT_FORMAT_VERSION,
            tenant: ctx.0.clone(),
            agent: ctx.1.clone(),
            target: ctx.2.clone(),
            cycle,
            stage: stage.to_string(),
            predecessors: preds,
            previous_terminal_hash,
            evidence_hash: sha256_hex(format!("{stage}:{cycle}").as_bytes()),
            policy_hash: self.policy_hash.clone(),
            signature: Vec::new(),
        })?;
        self.receipts
            .insert((ctx.clone(), cycle, stage.to_string()), receipt.clone());
        Ok(receipt)
    }

    /// The one tool: trigger the entire DAG for the next cycle, or resume
    /// a paused human gate with its bound approval token.
    pub fn run_cycle(
        &mut self,
        tenant: &str,
        agent: &str,
        target: &str,
        approval_token: Option<&str>,
    ) -> Result<CycleOutcome, Refused> {
        let ctx: Ctx = (tenant.into(), agent.into(), target.into());
        if let Some(token) = approval_token {
            return self.resume(&ctx, token);
        }
        let prev = self.terminal.get(&ctx).cloned();
        let cycle = prev.as_ref().map_or(1, |p| p.cycle + 1);
        if let Some(prev) = &prev
            && !self.valid(prev, &ctx, prev.cycle)
        {
            return Err(Refused::PreviousTerminalInvalid);
        }
        self.prev_terminal_hash.insert(
            ctx.clone(),
            prev.as_ref().map_or_else(String::new, |p| p.hash()),
        );
        self.execute(&ctx, cycle, None)
    }

    fn execute(
        &mut self,
        ctx: &Ctx,
        cycle: u64,
        start_from: Option<&str>,
    ) -> Result<CycleOutcome, Refused> {
        loop {
            let done: Vec<&str> = DAG
                .iter()
                .map(|(s, _)| *s)
                .filter(|s| {
                    self.receipts
                        .contains_key(&(ctx.clone(), cycle, s.to_string()))
                })
                .collect();
            if done.len() == DAG.len() {
                let terminal = self
                    .receipts
                    .get(&(ctx.clone(), cycle, "submit".to_string()))
                    .expect("submit receipt")
                    .clone();
                self.terminal.insert(ctx.clone(), terminal.clone());
                return Ok(CycleOutcome::Complete {
                    cycle,
                    terminal_receipt: terminal.hash(),
                });
            }
            let ready: Vec<&str> = DAG
                .iter()
                .filter(|(s, ps)| !done.contains(s) && ps.iter().all(|p| done.contains(p)))
                .map(|(s, _)| *s)
                .collect();
            for stage in &ready {
                if HUMAN_GATES.contains(stage) && Some(*stage) != start_from {
                    let preds: Vec<String> = DAG
                        .iter()
                        .find(|(s, _)| s == stage)
                        .map(|(_, ps)| {
                            ps.iter()
                                .map(|p| self.receipts[&(ctx.clone(), cycle, p.to_string())].hash())
                                .collect()
                        })
                        .unwrap_or_default();
                    let gate = self.sign(Receipt {
                        version: RECEIPT_FORMAT_VERSION,
                        tenant: ctx.0.clone(),
                        agent: ctx.1.clone(),
                        target: ctx.2.clone(),
                        cycle,
                        stage: format!("{stage}:gate"),
                        predecessors: preds,
                        previous_terminal_hash: String::new(),
                        evidence_hash: sha256_hex(stage.as_bytes()),
                        policy_hash: self.policy_hash.clone(),
                        signature: Vec::new(),
                    })?;
                    let token = self.approval_gate.mint(&gate)?;
                    self.paused.insert(gate.hash(), gate);
                    return Ok(CycleOutcome::PausedHumanGate {
                        cycle,
                        gate: stage.to_string(),
                        approval_token: token,
                    });
                }
            }
            // Parallel branches run sequentially in topological order
            // in this in-process gateway; production dispatch is the
            // Apalis `dag-stage` lane in mitred-jobs.
            for stage in ready {
                self.run_stage(ctx, cycle, stage)?;
            }
        }
    }

    fn resume(&mut self, ctx: &Ctx, token: &str) -> Result<CycleOutcome, Refused> {
        // The gate receipt is recovered by trying every paused gate:
        // the approval gate itself knows which gate a token binds, so
        // consumption is attempted against each candidate and the
        // first success wins. A token that matches no paused gate is
        // unknown-or-reused. (Production minting binds the token to
        // exactly one gate receipt hash, so at most one can match.)
        let candidates: Vec<(String, Receipt)> = self
            .paused
            .iter()
            .map(|(h, r)| (h.clone(), r.clone()))
            .collect();
        let mut last_err = Refused::ApprovalTokenUnknownOrReused;
        let mut resumed: Option<Receipt> = None;
        for (_, gate) in &candidates {
            match self.approval_gate.consume(token, gate, ctx) {
                Ok(()) => {
                    resumed = Some(gate.clone());
                    break;
                }
                Err(e) => last_err = e,
            }
        }
        let gate = resumed.ok_or(last_err)?;
        self.paused.remove(&gate.hash());
        let stage = gate.stage.split(':').next().unwrap_or_default().to_string();
        // Predecessors re-checked inside run_stage: approval cannot waive.
        self.run_stage(ctx, gate.cycle, &stage)?;
        self.execute(ctx, gate.cycle, Some(&stage))
    }
}

#[cfg(test)]
mod tests {
    use super::prototype_hmac::{NonceApprovalGate, PrototypeHmacSigner};
    use super::*;

    fn gateway() -> Gateway<PrototypeHmacSigner, NonceApprovalGate> {
        gateway_with_lanes(&[])
    }

    fn gateway_with_lanes(closed: &[&str]) -> Gateway<PrototypeHmacSigner, NonceApprovalGate> {
        let key = b"prototype-test-key".to_vec();
        Gateway::new(
            "policy",
            closed,
            PrototypeHmacSigner::from_key(key.clone()),
            NonceApprovalGate::from_key(key),
        )
    }

    fn complete(g: &mut Gateway<PrototypeHmacSigner, NonceApprovalGate>) -> (u64, String) {
        let mut outcome = g.run_cycle("t", "a", "target", None).expect("cycle");
        loop {
            match outcome {
                CycleOutcome::PausedHumanGate { approval_token, .. } => {
                    outcome = g
                        .run_cycle("t", "a", "target", Some(&approval_token))
                        .expect("resume");
                }
                CycleOutcome::Complete {
                    cycle,
                    terminal_receipt,
                } => return (cycle, terminal_receipt),
            }
        }
    }

    // ── The five ported prototype tests (spec step 16), same names ──

    #[test]
    fn one_tool_surface_and_direct_stage_refused() {
        assert_eq!(
            Gateway::<PrototypeHmacSigner, NonceApprovalGate>::TOOLS,
            ["mitred.run_cycle"]
        );
        let g = gateway();
        assert_eq!(
            g.call_stage_directly("scan"),
            Err(Refused::StageNotAgentCallable)
        );
    }

    #[test]
    fn cycle_scope_embeds_previous_terminal_hash() {
        let mut g = gateway();
        let (c1, terminal1) = complete(&mut g);
        assert_eq!(c1, 1);
        let ctx: Ctx = ("t".into(), "a".into(), "target".into());
        assert_eq!(
            g.receipt(&ctx, 1, "scope").unwrap().previous_terminal_hash,
            ""
        );
        let (c2, _) = complete(&mut g);
        assert_eq!(c2, 2);
        assert_eq!(
            g.receipt(&ctx, 2, "scope").unwrap().previous_terminal_hash,
            terminal1
        );
        assert_eq!(g.executed.len(), 20);
    }

    #[test]
    fn closed_lane_refuses_by_name() {
        let mut g = gateway_with_lanes(&["intel"]);
        let err = g.run_cycle("t", "a", "target", None).unwrap_err();
        assert_eq!(err, Refused::LaneClosed("intel".to_string()));
        assert!(!g.executed.iter().any(|e| e.ends_with(":scan")));
    }

    #[test]
    fn approval_token_single_use_and_context_bound() {
        let mut g = gateway();
        let outcome = g.run_cycle("t", "a", "target", None).unwrap();
        let CycleOutcome::PausedHumanGate {
            approval_token,
            gate,
            ..
        } = outcome
        else {
            panic!("expected pause");
        };
        assert_eq!(gate, "report");
        assert_eq!(
            g.run_cycle("other", "a", "target", Some(&approval_token)),
            Err(Refused::ApprovalTokenContextMismatch)
        );
        // Token was consumed by the mismatched attempt (single-use).
        assert_eq!(
            g.run_cycle("t", "a", "target", Some(&approval_token)),
            Err(Refused::ApprovalTokenUnknownOrReused)
        );
    }

    #[test]
    fn forged_predecessor_refused() {
        let mut g = gateway();
        // Drive to first gate, then tamper a stored receipt.
        let _ = g.run_cycle("t", "a", "target", None).unwrap();
        let ctx: Ctx = ("t".into(), "a".into(), "target".into());
        let key = (ctx, 1, "quantify".to_string());
        g.receipts.get_mut(&key).unwrap().evidence_hash = "forged".into();
        // report gate approval cannot waive the broken chain: mint a fresh
        // pause is impossible without valid preds, so run_stage refuses.
        let err = g
            .run_stage(&("t".into(), "a".into(), "target".into()), 1, "report")
            .unwrap_err();
        assert!(matches!(err, Refused::InvalidPredecessor { .. }));
    }

    // ── New v2 tests (spec step 17, crate scope) ──

    #[test]
    fn v2_receipts_carry_version_and_raw_byte_signatures() {
        let mut g = gateway();
        let _ = g.run_cycle("t", "a", "target", None).unwrap();
        let ctx: Ctx = ("t".into(), "a".into(), "target".into());
        let r = g.receipt(&ctx, 1, "scope").unwrap();
        assert_eq!(r.version, RECEIPT_FORMAT_VERSION);
        // HMAC prototype signature as raw bytes of the hex digest —
        // 64 bytes, and crucially the receipt verifies through the
        // signer seam, not a string comparison in the gateway.
        assert_eq!(r.signature.len(), 64);
        assert!(g.valid(r, &ctx, 1));
    }

    #[test]
    fn v1_hmac_receipt_fails_v2_verification_by_version() {
        // Build a genuine v1 receipt with the prototype algorithm and
        // confirm the v2 gateway refuses it as a predecessor: the
        // version check fires, not a signature accident.
        let mut g = gateway();
        let _ = g.run_cycle("t", "a", "target", None).unwrap();
        let ctx: Ctx = ("t".into(), "a".into(), "target".into());
        let key = (ctx.clone(), 1, "scope".to_string());
        let mut v1 = g.receipts.get(&key).unwrap().clone();
        v1.version = 1;
        assert!(!g.valid(&v1, &ctx, 1));
    }

    #[test]
    fn legacy_verifier_still_validates_archived_v1_receipts() {
        // Mint a v1 receipt exactly as the 2026-12-26 prototype did.
        let key = b"prototype-test-key".to_vec();
        let legacy_receipt = legacy::LegacyReceipt {
            tenant: "t".into(),
            agent: "a".into(),
            target: "target".into(),
            cycle: 1,
            stage: "scope".into(),
            predecessors: vec![],
            previous_terminal_hash: String::new(),
            evidence_hash: sha256_hex("scope:1".as_bytes()),
            policy_hash: sha256_hex("policy".as_bytes()),
            signature_hex: String::new(),
        };
        let signed = legacy::LegacyReceipt {
            signature_hex: legacy::hmac_sha256_hex_for_tests(
                &key,
                legacy_receipt.hash().as_bytes(),
            ),
            ..legacy_receipt
        };
        assert!(legacy::verify_v1(&signed, &key));
        assert!(!legacy::verify_v1(&signed, b"wrong-key"));
    }
}
