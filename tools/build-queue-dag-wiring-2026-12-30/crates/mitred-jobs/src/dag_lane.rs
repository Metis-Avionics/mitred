//! `dag-stage` lane: unified-DAG stage jobs on the durable queue
//! (January wiring spec step 3, 2026-12-30).
//!
//! The payload is a *request*, not a receipt. The handler re-derives
//! everything the FindingPolicy way: it loads each predecessor
//! receipt from the evidence ledger, re-verifies every ML-DSA
//! signature and the (tenant, agent, target, cycle, policy_hash)
//! context, runs the stage executor, computes the evidence hash from
//! the stage's actual output, mints and signs the receipt, and the
//! caller commits receipt-insert + job-`done` in the one existing
//! atomic transaction in [`crate::durable::DurableQueue::complete`].
//! Any failure before that commit leaves no receipt; crash-mid-stage
//! redelivers and re-derives — at-least-once delivery,
//! dedupe-before-effect, exactly-once never claimed.
//!
//! Job idempotency key = `(tenant, "dag-stage", sha256(cycle ‖ stage
//! ‖ sorted predecessor hashes))`: a re-delivered stage job dedupes
//! exactly like the other lanes; a different predecessor set is a
//! different job, never a silent overwrite.
//!
//! Receipt addressing in the ledger: a stage receipt is the evidence
//! outcome of its stage job, and its JSON carries its own canonical
//! `hash`, so predecessors are loaded *by hash* — the handler never
//! trusts a payload-supplied storage key. The terminal (`submit`)
//! receipt's hash is what cycle N+1's scope job must name as
//! `previous_terminal_hash`; the handler re-derives the ledger's
//! latest terminal for the context and refuses a mismatch as
//! `PreviousTerminalInvalid` (spec step 15).
//!
//! Human-gate pause is an outcome, not a lease hold: the handler
//! returns [`DagStageOutcome::PausedHumanGate`] and the worker
//! releases the lease; resume is a new `dag-stage` job for the gated
//! stage carrying the approval-token digest, consumed at the gateway
//! before executing.

use mitred_dag_receipts::{Ctx, DAG, HUMAN_GATES, Receipt, ReceiptSigner, Refused};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Lane name on the durable queue for DAG stage jobs.
pub const DAG_STAGE_LANE: &str = "dag-stage";

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn bytes_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One DAG stage job payload (spec step 10 field set, plus the
/// resume-only approval digest from step 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagStageJob {
    pub tenant: String,
    pub agent: String,
    pub target: String,
    pub cycle: u64,
    pub stage: String,
    /// Sorted predecessor receipt hashes.
    pub predecessor_receipt_hashes: Vec<String>,
    /// Scope stage, cycle > 1 only; `""` otherwise. A payload value
    /// that does not match the ledger's terminal receipt is refused
    /// as `PreviousTerminalInvalid` by the handler (spec step 15).
    pub previous_terminal_hash: String,
    pub policy_hash: String,
    /// Approval-token digest when this job resumes a human gate;
    /// `None` for an ordinary stage job. The token itself is consumed
    /// at the gateway, never stored in the payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token_digest: Option<String>,
}

impl DagStageJob {
    /// The spec idempotency key: sha256 over cycle ‖ stage ‖ sorted
    /// predecessor hashes.
    #[must_use]
    pub fn idempotency_key(&self) -> String {
        let mut preds = self.predecessor_receipt_hashes.clone();
        preds.sort();
        let mut h = Sha256::new();
        h.update(self.cycle.to_be_bytes());
        h.update(self.stage.as_bytes());
        for p in &preds {
            h.update(p.as_bytes());
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Serialise for the durable queue payload column.
    ///
    /// # Errors
    /// A reason string if serialisation fails (surfaced, never
    /// swallowed).
    pub fn to_payload(&self) -> Result<Value, String> {
        serde_json::to_value(self).map_err(|e| format!("dag-stage payload serialise: {e}"))
    }

    /// Parse a claimed job's payload.
    ///
    /// # Errors
    /// A reason string naming the shape failure; malformed payloads
    /// dead-letter by name at the worker, never guess-execute.
    pub fn from_payload(payload: &Value) -> Result<Self, String> {
        serde_json::from_value(payload.clone()).map_err(|e| format!("dag-stage payload parse: {e}"))
    }
}

/// Receipt <-> evidence-ledger JSON. The in-memory form stays the
/// canonical [`Receipt`] (raw-byte signature); the stored form hexes
/// the signature and carries the receipt's own canonical `hash` for
/// hash-indexed loading — a storage encoding only, never a second
/// digest definition.
pub fn receipt_to_json(r: &Receipt) -> Value {
    json!({
        "version": r.version,
        "hash": r.hash(),
        "tenant": r.tenant,
        "agent": r.agent,
        "target": r.target,
        "cycle": r.cycle,
        "stage": r.stage,
        "predecessors": r.predecessors,
        "previous_terminal_hash": r.previous_terminal_hash,
        "evidence_hash": r.evidence_hash,
        "policy_hash": r.policy_hash,
        "signature_hex": bytes_hex(&r.signature),
    })
}

/// Parse a stored receipt.
///
/// # Errors
/// A reason string on any missing/ill-typed field, or when the
/// stored `hash` does not recompute — a receipt that cannot be
/// parsed exactly is not a receipt.
pub fn receipt_from_json(v: &Value) -> Result<Receipt, String> {
    let get = |k: &str| v.get(k).ok_or_else(|| format!("receipt missing field {k}"));
    let s = |k: &str| -> Result<String, String> {
        get(k)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("receipt field {k} not a string"))
    };
    let signature = hex_bytes(&s("signature_hex")?)
        .ok_or_else(|| "receipt signature_hex not hex".to_string())?;
    let r = Receipt {
        version: u32::try_from(get("version")?.as_u64().ok_or("version not a number")?)
            .map_err(|_| "version out of range".to_string())?,
        tenant: s("tenant")?,
        agent: s("agent")?,
        target: s("target")?,
        cycle: get("cycle")?.as_u64().ok_or("cycle not a number")?,
        stage: s("stage")?,
        predecessors: get("predecessors")?
            .as_array()
            .ok_or("predecessors not an array")?
            .iter()
            .map(|p| {
                p.as_str()
                    .map(str::to_string)
                    .ok_or("predecessor not a string")
            })
            .collect::<Result<_, _>>()?,
        previous_terminal_hash: s("previous_terminal_hash")?,
        evidence_hash: s("evidence_hash")?,
        policy_hash: s("policy_hash")?,
        signature,
    };
    if let Some(stored) = v.get("hash").and_then(Value::as_str)
        && stored != r.hash()
    {
        return Err("receipt stored hash does not recompute".into());
    }
    Ok(r)
}

/// Read side of the evidence ledger for the handler. The Postgres
/// implementation is in this module under the `postgres` feature
/// (queries over `mitred_evidence_ledger`); tests use an in-memory
/// store with identical semantics.
pub trait ReceiptStore {
    /// Load a stage receipt by its canonical hash.
    ///
    /// # Errors
    /// A reason string on backend failure (distinct from `Ok(None)`:
    /// absence is data, failure is refusal).
    fn load_by_hash(&self, tenant: &str, hash: &str) -> Result<Option<Receipt>, String>;
    /// The latest terminal (`submit`) receipt for a context, if any
    /// cycle has completed.
    ///
    /// # Errors
    /// A reason string on backend failure.
    fn latest_terminal(&self, ctx: &Ctx) -> Result<Option<Receipt>, String>;
}

/// What a handled stage job produced.
#[derive(Debug, PartialEq, Eq)]
pub enum DagStageOutcome {
    /// Receipt minted and signed; the worker commits it as the job's
    /// evidence in the atomic complete-transaction.
    ReceiptMinted { receipt: Receipt },
    /// Human gate reached without an approval digest: the worker
    /// records this outcome and releases the lease; no receipt is
    /// minted for the gated stage.
    PausedHumanGate {
        gate: String,
        gate_receipt_hash: String,
    },
}

/// Handle one stage job by re-derivation (spec step 11):
/// (a) load each predecessor receipt from the ledger by hash,
/// (b) re-verify every signature and the full context,
/// (c) run the stage executor, (d) compute the evidence hash from
/// the executor's actual output, (e) mint and sign the receipt.
/// Step (f) — the atomic commit — is the caller's, via
/// `DurableQueue::complete`.
///
/// `execute_stage` receives the job and the verified predecessor
/// receipts and returns the stage's output bytes, whose SHA-256
/// becomes the evidence hash.
///
/// # Errors
/// [`Refused`] naming the gate that stopped the stage:
/// `MissingPredecessor` (dead-letter by name at the worker, never a
/// retry loop), `InvalidPredecessor`, `LaneClosed`,
/// `PreviousTerminalInvalid`, `ScopeMissingPreviousTerminalHash`,
/// or `SignerRefused`.
pub fn handle_dag_stage<S: ReceiptStore, F>(
    store: &S,
    signer: &dyn ReceiptSigner,
    job: &DagStageJob,
    closed_lanes: &[&str],
    execute_stage: F,
) -> Result<DagStageOutcome, Refused>
where
    F: FnOnce(&DagStageJob, &[Receipt]) -> Result<Vec<u8>, Refused>,
{
    if closed_lanes.contains(&job.stage.as_str()) {
        return Err(Refused::LaneClosed(job.stage.clone()));
    }
    let ctx: Ctx = (job.tenant.clone(), job.agent.clone(), job.target.clone());
    let preds_spec = DAG
        .iter()
        .find(|(s, _)| *s == job.stage.as_str())
        .map(|(_, p)| *p)
        .unwrap_or(&[]);

    // (a)+(b): every spec predecessor must be declared, present in
    // the ledger under its declared hash, signature-valid, v2, and
    // an exact context/policy/cycle match for this job.
    let mut preds: Vec<Receipt> = Vec::new();
    for p in preds_spec {
        // The declared hash for this predecessor: the job's sorted
        // hash list must contain exactly the spec predecessors; the
        // receipt whose stage is `p` is identified by elimination —
        // load each declared hash and match on stage name.
        let mut found: Option<Receipt> = None;
        for h in &job.predecessor_receipt_hashes {
            let r = store
                .load_by_hash(&job.tenant, h)
                .map_err(Refused::SignerRefused)?;
            if let Some(r) = r
                && r.stage == *p
            {
                found = Some(r);
                break;
            }
        }
        let r = found.ok_or_else(|| Refused::MissingPredecessor {
            stage: job.stage.clone(),
            predecessor: (*p).to_string(),
        })?;
        let valid = r.version == mitred_dag_receipts::RECEIPT_FORMAT_VERSION
            && signer
                .verify(&r.hash_bytes(), &r.signature)
                .unwrap_or(false)
            && (&r.tenant, &r.agent, &r.target) == (&ctx.0, &ctx.1, &ctx.2)
            && r.cycle == job.cycle
            && r.policy_hash == job.policy_hash;
        if !valid {
            return Err(Refused::InvalidPredecessor {
                stage: job.stage.clone(),
                predecessor: (*p).to_string(),
            });
        }
        preds.push(r);
    }
    if preds.len() != job.predecessor_receipt_hashes.len() {
        return Err(Refused::InvalidPredecessor {
            stage: job.stage.clone(),
            predecessor: "predecessor_hash_set_mismatch".to_string(),
        });
    }

    // Scope/cycle chaining (spec step 4/15): the previous terminal is
    // re-derived from the ledger, never trusted from the payload.
    let previous_terminal_hash = if job.stage == "scope" {
        let terminal = store
            .latest_terminal(&ctx)
            .map_err(Refused::SignerRefused)?;
        match (job.cycle, terminal) {
            (1, _) => String::new(),
            (_, Some(t)) => {
                let h = t.hash();
                if !job.previous_terminal_hash.is_empty() && job.previous_terminal_hash != h {
                    return Err(Refused::PreviousTerminalInvalid);
                }
                h
            }
            (_, None) => return Err(Refused::ScopeMissingPreviousTerminalHash),
        }
    } else {
        String::new()
    };

    // Human gates pause unless this job is the resume (step 13).
    if HUMAN_GATES.contains(&job.stage.as_str()) && job.approval_token_digest.is_none() {
        // The gate receipt is the would-be receipt over the verified
        // predecessors, unsigned: its hash is what the approval token
        // binds. No stage execution happens before approval.
        let gate_receipt = Receipt {
            version: mitred_dag_receipts::RECEIPT_FORMAT_VERSION,
            tenant: job.tenant.clone(),
            agent: job.agent.clone(),
            target: job.target.clone(),
            cycle: job.cycle,
            stage: format!("{}:gate", job.stage),
            predecessors: preds.iter().map(Receipt::hash).collect(),
            previous_terminal_hash: String::new(),
            evidence_hash: sha256_hex(job.stage.as_bytes()),
            policy_hash: job.policy_hash.clone(),
            signature: Vec::new(),
        };
        return Ok(DagStageOutcome::PausedHumanGate {
            gate: job.stage.clone(),
            gate_receipt_hash: gate_receipt.hash(),
        });
    }

    // (c)+(d): execute, evidence from actual output.
    let output = execute_stage(job, &preds)?;
    let evidence_hash = sha256_hex(&output);

    // (e): mint + sign.
    let mut receipt = Receipt {
        version: mitred_dag_receipts::RECEIPT_FORMAT_VERSION,
        tenant: job.tenant.clone(),
        agent: job.agent.clone(),
        target: job.target.clone(),
        cycle: job.cycle,
        stage: job.stage.clone(),
        predecessors: preds.iter().map(Receipt::hash).collect(),
        previous_terminal_hash,
        evidence_hash,
        policy_hash: job.policy_hash.clone(),
        signature: Vec::new(),
    };
    receipt.signature = signer.sign(&receipt.hash_bytes())?;
    Ok(DagStageOutcome::ReceiptMinted { receipt })
}

/// In-memory [`ReceiptStore`]: the handler's store for tests and
/// for the Postgres worker, which loads a bounded per-tenant
/// snapshot of the ledger before handling (a cycle has ten stages;
/// the snapshot is the cycle's receipts, not the whole ledger —
/// see `load_snapshot` under the `postgres` feature).
#[derive(Default)]
pub struct MemoryReceiptStore {
    by_hash: std::sync::Mutex<std::collections::HashMap<(String, String), Receipt>>,
}

impl MemoryReceiptStore {
    /// Insert a receipt (keyed by tenant + its canonical hash).
    pub fn put(&self, r: Receipt) {
        self.by_hash
            .lock()
            .unwrap()
            .insert((r.tenant.clone(), r.hash()), r);
    }
}

impl ReceiptStore for MemoryReceiptStore {
    fn load_by_hash(&self, tenant: &str, hash: &str) -> Result<Option<Receipt>, String> {
        Ok(self
            .by_hash
            .lock()
            .unwrap()
            .get(&(tenant.to_string(), hash.to_string()))
            .cloned())
    }

    fn latest_terminal(&self, ctx: &Ctx) -> Result<Option<Receipt>, String> {
        let all = self.by_hash.lock().unwrap();
        let mut best: Option<&Receipt> = None;
        for r in all.values() {
            if r.stage == "submit"
                && (&r.tenant, &r.agent, &r.target) == (&ctx.0, &ctx.1, &ctx.2)
                && best.is_none_or(|b| r.cycle > b.cycle)
            {
                best = Some(r);
            }
        }
        Ok(best.cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitred_dag_receipts::legacy;
    use std::collections::HashMap;

    /// Test signer: HMAC-hex bytes via the legacy helper — test-only
    /// stand-in with the same seam shape as ML-DSA (which is proven
    /// in mitred-agent's tests, where the real signer lives).
    struct TestSigner;
    impl ReceiptSigner for TestSigner {
        fn sign(&self, receipt_hash: &[u8; 32]) -> Result<Vec<u8>, Refused> {
            Ok(legacy::hmac_sha256_hex_for_tests(b"dag-lane-test", receipt_hash).into_bytes())
        }
        fn verify(&self, receipt_hash: &[u8; 32], signature: &[u8]) -> Result<bool, Refused> {
            Ok(self.sign(receipt_hash)? == signature)
        }
    }

    type MemStore = super::MemoryReceiptStore;

    fn job(stage: &str, preds: Vec<String>) -> DagStageJob {
        DagStageJob {
            tenant: "t".into(),
            agent: "a".into(),
            target: "fixture".into(),
            cycle: 1,
            stage: stage.into(),
            predecessor_receipt_hashes: preds,
            previous_terminal_hash: String::new(),
            policy_hash: sha256_hex("policy".as_bytes()),
            approval_token_digest: None,
        }
    }

    fn run_stage(store: &MemStore, j: &DagStageJob) -> Receipt {
        match handle_dag_stage(store, &TestSigner, j, &[], |job, _| {
            Ok(format!("output:{}", job.stage).into_bytes())
        })
        .expect("stage")
        {
            DagStageOutcome::ReceiptMinted { receipt } => {
                store.put(receipt.clone());
                receipt
            }
            DagStageOutcome::PausedHumanGate { .. } => panic!("unexpected pause"),
        }
    }

    #[test]
    fn idempotency_key_binds_cycle_stage_and_predecessor_set() {
        let a = job("verify", vec!["h1".into()]);
        let b = job("verify", vec!["h2".into()]);
        assert_ne!(a.idempotency_key(), b.idempotency_key());
        assert_eq!(a.idempotency_key(), a.clone().idempotency_key());
    }

    #[test]
    fn handler_rederives_chain_and_mints_signed_receipts() {
        let store = MemStore::default();
        let scope = run_stage(&store, &job("scope", vec![]));
        let enumerate = run_stage(&store, &job("enumerate", vec![scope.hash()]));
        assert_eq!(enumerate.predecessors, vec![scope.hash()]);
        // Evidence hash comes from the executor output, not the stage name.
        assert_eq!(
            enumerate.evidence_hash,
            sha256_hex("output:enumerate".as_bytes())
        );
        assert!(
            TestSigner
                .verify(&enumerate.hash_bytes(), &enumerate.signature)
                .unwrap()
        );
    }

    #[test]
    fn missing_predecessor_refused_by_name() {
        let store = MemStore::default();
        let err = handle_dag_stage(
            &store,
            &TestSigner,
            &job("enumerate", vec![]),
            &[],
            |_, _| Ok(vec![]),
        )
        .unwrap_err();
        assert_eq!(
            err,
            Refused::MissingPredecessor {
                stage: "enumerate".into(),
                predecessor: "scope".into()
            }
        );
    }

    #[test]
    fn forged_predecessor_refused() {
        let store = MemStore::default();
        let mut scope = run_stage(&store, &job("scope", vec![]));
        // Tamper after signing: the stored receipt's fields no longer
        // match its signature, so re-verification at the handler
        // refuses it as a predecessor.
        scope.evidence_hash = "forged".into();
        store.put(scope.clone());
        let err = handle_dag_stage(
            &store,
            &TestSigner,
            &job("enumerate", vec![scope.hash()]),
            &[],
            |_, _| Ok(vec![]),
        )
        .unwrap_err();
        assert!(matches!(err, Refused::InvalidPredecessor { .. }));
    }

    #[test]
    fn human_gate_pauses_without_approval_and_resume_job_mints() {
        let store = MemStore::default();
        // Drive scope..quantify + framework quickly.
        let mut preds: HashMap<String, Receipt> = HashMap::new();
        for (stage, ps) in DAG {
            let hashes: Vec<String> = ps.iter().map(|p| preds[*p].hash()).collect();
            let mut j = job(stage, hashes);
            if HUMAN_GATES.contains(stage) {
                match handle_dag_stage(&store, &TestSigner, &j, &[], |_, _| Ok(vec![])).unwrap() {
                    DagStageOutcome::PausedHumanGate { gate, .. } => {
                        assert_eq!(gate, *stage);
                    }
                    DagStageOutcome::ReceiptMinted { .. } => panic!("gate must pause"),
                }
                j.approval_token_digest = Some("digest".into());
            }
            let r = run_stage(&store, &j);
            preds.insert(stage.to_string(), r);
        }
        assert!(preds.contains_key("submit"));
    }

    #[test]
    fn receipt_json_round_trip() {
        let store = MemStore::default();
        let r = run_stage(&store, &job("scope", vec![]));
        let back = receipt_from_json(&receipt_to_json(&r)).unwrap();
        assert_eq!(back, r);
    }
}

// ─── Postgres worker glue (feature `postgres`) ──────────────────────
//
// The handler is synchronous over the ReceiptStore trait; the
// durable worker bridges it: snapshot the tenant's dag-stage ledger
// rows into a MemoryReceiptStore, handle by re-derivation, then
// commit through DurableQueue::complete — the one existing atomic
// evidence-insert + job-done transaction (spec step 11f). Refusals
// dead-letter by name via fail(retryable=false): a missing or
// invalid predecessor is deterministic, never a retry loop.

#[cfg(feature = "postgres")]
pub use pg::load_snapshot;
#[cfg(feature = "postgres")]
pub use pg::run_claimed_dag_stage;

#[cfg(feature = "postgres")]
mod pg {
    use super::{
        DAG_STAGE_LANE, DagStageJob, DagStageOutcome, MemoryReceiptStore, handle_dag_stage,
        receipt_from_json, receipt_to_json,
    };
    use crate::durable::{ClaimedJob, DurableQueue, DurableResult};
    use mitred_dag_receipts::{Receipt, ReceiptSigner, Refused};
    use serde_json::json;

    /// Load one tenant's `dag-stage` evidence outcomes into a
    /// snapshot store. Parse failures are backend failures, not
    /// absent receipts: a corrupt ledger row refuses the run.
    ///
    /// # Errors
    /// [`crate::durable::DurableError`] on query failure or a
    /// malformed stored receipt.
    pub async fn load_snapshot(
        queue: &DurableQueue,
        tenant: &str,
    ) -> DurableResult<MemoryReceiptStore> {
        let rows: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT outcome FROM mitred_evidence_ledger \
             WHERE tenant=$1 AND lane=$2",
        )
        .bind(tenant)
        .bind(DAG_STAGE_LANE)
        .fetch_all(queue.pool())
        .await?;
        let store = MemoryReceiptStore::default();
        for row in &rows {
            // Paused-gate outcomes are not receipts; skip by shape.
            if row.get("stage").is_none() {
                continue;
            }
            let receipt =
                receipt_from_json(row).map_err(crate::durable::DurableError::Malformed)?;
            store.put(receipt);
        }
        Ok(store)
    }

    /// Run one claimed `dag-stage` job end to end.
    ///
    /// # Errors
    /// [`crate::durable::DurableError`] on backend failure or lease
    /// loss at commit (the outcome is dropped; redelivery owns the
    /// job). Handler refusals are not errors here: they are recorded
    /// by dead-lettering the job with the refusal as its error.
    pub async fn run_claimed_dag_stage<F>(
        queue: &DurableQueue,
        job: &ClaimedJob,
        signer: &dyn ReceiptSigner,
        closed_lanes: &[&str],
        execute_stage: F,
    ) -> DurableResult<()>
    where
        F: FnOnce(&DagStageJob, &[Receipt]) -> Result<Vec<u8>, Refused>,
    {
        let parsed = match DagStageJob::from_payload(&job.payload) {
            Ok(p) => p,
            Err(e) => {
                queue
                    .fail(job, &e, false, std::time::Duration::ZERO)
                    .await?;
                return Ok(());
            }
        };
        let store = load_snapshot(queue, &job.tenant).await?;
        match handle_dag_stage(&store, signer, &parsed, closed_lanes, execute_stage) {
            Ok(DagStageOutcome::ReceiptMinted { receipt }) => {
                let outcome = receipt_to_json(&receipt);
                queue
                    .complete(job, "receipt", &outcome, &receipt.evidence_hash)
                    .await?;
                Ok(())
            }
            Ok(DagStageOutcome::PausedHumanGate {
                gate,
                gate_receipt_hash,
            }) => {
                // Pause is a completion, not a lease hold (step 13):
                // record the outcome, job done, lease released.
                let outcome = json!({
                    "paused_human_gate": gate,
                    "gate_receipt_hash": gate_receipt_hash,
                });
                let evidence = super::sha256_hex(gate_receipt_hash.as_bytes());
                queue
                    .complete(job, "paused_human_gate", &outcome, &evidence)
                    .await?;
                Ok(())
            }
            Err(refusal) => {
                queue
                    .fail(job, &refusal.to_string(), false, std::time::Duration::ZERO)
                    .await?;
                Ok(())
            }
        }
    }
}
