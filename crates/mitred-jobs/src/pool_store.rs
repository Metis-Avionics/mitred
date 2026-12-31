//! Pool admission store — the authority for the Apalis job pool
//! (`pool.rs`). This is the ACID-CIA-SAGA-INBOX-OUTBOX leg of the
//! pool, and the split is deliberate:
//!
//! * **OUTBOX** — a job is admitted by *committing an admission
//!   record first*. Execution is only ever a claim on a committed
//!   record; nothing executes from an uncommitted admission, and
//!   the record's state transitions are the source of truth.
//! * **INBOX** — consumption is idempotent. [`AdmissionStore::claim`]
//!   is one atomic `Admitted → Running` transition per admission
//!   id; a redelivery claims nothing and is counted as deduped.
//!   The dedup state lives here, in the store — never only in a
//!   worker's memory.
//! * **CIA / confidentiality** — records carry references and
//!   hashes, never payloads (the Cachelito intent rule). An
//!   [`AdmissionRecord`] names a job kind, the SHA-256 of its
//!   canonical spec and its seed; the payload itself travels only
//!   in the queue message and is never persisted here.
//! * **CIA / integrity** — every terminal transition appends an
//!   outcome to a hash chain: `receipt = SHA-256(prev_receipt ‖
//!   canonical outcome)`. The chain is the pool's receipt ledger,
//!   consistent with the DAG receipt discipline in
//!   `mitred-dag-receipts` (hash-chained; ML-DSA signing applies at
//!   the DAG signer seam, not re-implemented here).
//! * **ACID, stated per tier (CAP per tier)** — the Postgres tier
//!   (`pool_pg.rs`, feature `postgres`) performs admission, claim
//!   and finish as single transactions: that tier is ACID. The
//!   in-memory tier below is process-local: atomic under its own
//!   locks, durable across nothing. It is the daemonless dev /
//!   prototype tier and is labelled durable-unproven wherever it
//!   is used; no ACID or durability claim attaches to it.
//!
//! Shared-state discipline (Leo's DashMap pattern, 2026-12-31):
//! the in-memory tier's maps are sharded ([`DashMap`]) so
//! read-heavy lookups (status, dedup checks) never queue behind a
//! single global lock. A shard guard is never held across an
//! `.await` or across a call that can re-enter the same map —
//! values are cloned out and the guard dropped first. The one
//! genuinely serial structure, the receipt-chain tail, sits behind
//! its own small mutex that no read path touches.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::future::Future;
use std::sync::Mutex;

use dashmap::DashMap;

/// Lifecycle of one admission. Transitions are store operations,
/// never direct field writes by callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdmissionState {
    /// Committed, not yet claimed by a worker (outbox: durable
    /// intent, execution still owed).
    Admitted,
    /// Claimed exactly once; execution in flight.
    Running,
    /// Terminal: completed. Outcome is on the receipt chain.
    Completed,
    /// Terminal: failed (saga compensations recorded on the
    /// outcome). Outcome is on the receipt chain.
    Failed,
}

impl AdmissionState {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    /// Parse a stored label; unknown labels are refused, never
    /// defaulted (a state we cannot name is not a state).
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "admitted" => Some(Self::Admitted),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    /// Open = admitted or running: counts against the queue bound.
    #[must_use]
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Admitted | Self::Running)
    }

    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }
}

/// The committed admission record (outbox row). Control-plane
/// data only: identity, kind, input hash, seed. **No payload** —
/// see the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionRecord {
    pub admission_id: String,
    pub tenant: String,
    pub idempotency_key: String,
    /// Job-kind label (the `kind` tag of the job spec).
    pub kind: String,
    /// SHA-256 (hex) of the canonical job spec. The spec itself is
    /// not stored.
    pub input_sha256: String,
    /// Seed for the job's randomness, where it has any — recorded
    /// so an execution is replayable from its record.
    pub seed: Option<u64>,
    pub state: AdmissionState,
}

/// Saga execution record carried on an outcome: which steps
/// completed, which step failed (if any), and which named
/// compensations ran, in the order they ran (reverse completion
/// order). No 2PC anywhere: a failed job compensates, and this
/// record is the proof of what was compensated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SagaRecord {
    pub completed_steps: Vec<String>,
    pub failed_step: Option<String>,
    pub compensations_run: Vec<String>,
}

/// An outcome before the store chains it: everything except the
/// receipt fields, which only the store may mint (it owns the
/// chain tail).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutcomeDraft {
    pub admission_id: String,
    pub tenant: String,
    /// `complete`, `failed-compensated`, `failed`, or a typed
    /// refusal status — a string because lanes name their own
    /// terminal states; the store maps it onto [`AdmissionState`]
    /// via `terminal_state`.
    pub status: String,
    /// SHA-256 (hex) of the canonical result. The result itself is
    /// returned to the submitter in memory, never persisted here.
    pub result_sha256: String,
    /// Execution provenance label (backend that produced it).
    pub backend: String,
    /// Small typed summary: counts, verdict labels, calibration
    /// state. Never the payload, never the full result.
    pub summary: serde_json::Value,
    pub saga: SagaRecord,
    /// Which terminal state `status` lands the admission in.
    pub terminal_state: AdmissionState,
}

/// A chained outcome: the pool's receipt for one job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolOutcome {
    pub admission_id: String,
    pub tenant: String,
    pub status: String,
    pub result_sha256: String,
    pub backend: String,
    pub summary: serde_json::Value,
    pub saga: SagaRecord,
    /// Position on the receipt chain (genesis outcome is 0).
    pub chain_seq: u64,
    pub prev_receipt_hash: String,
    pub receipt_hash: String,
}

/// Compute the receipt hash for `draft` chained on `prev`. The
/// one place receipt bytes are formed: both store tiers call
/// this, so a chain verifies identically whichever tier wrote it.
#[must_use]
pub fn receipt_hash_for(prev_receipt_hash: &str, draft: &OutcomeDraft) -> String {
    PoolOutcome::receipt_for(prev_receipt_hash, draft)
}

impl PoolOutcome {
    /// Canonical bytes the receipt hash commits to: the draft's
    /// fields in a fixed order. Field order is part of the format;
    /// changing it forks the chain.
    fn canonical(draft: &OutcomeDraft) -> Vec<u8> {
        let v = serde_json::json!({
            "admission_id": draft.admission_id,
            "tenant": draft.tenant,
            "status": draft.status,
            "result_sha256": draft.result_sha256,
            "backend": draft.backend,
            "summary": draft.summary,
            "saga": draft.saga,
            "terminal_state": draft.terminal_state.label(),
        });
        serde_json::to_vec(&v).unwrap_or_default()
    }

    fn receipt_for(prev_receipt_hash: &str, draft: &OutcomeDraft) -> String {
        let mut h = Sha256::new();
        h.update(prev_receipt_hash.as_bytes());
        h.update(Self::canonical(draft));
        crate::hex(&h.finalize())
    }
}

/// The chain's genesis predecessor: the hash of a fixed domain
/// string, so the first receipt is verifiable from nothing.
#[must_use]
pub fn genesis_receipt_hash() -> String {
    crate::hex(&Sha256::digest(b"mitred-pool/receipt-genesis/v1"))
}

/// Result of an admission attempt (outbox write).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitOutcome {
    /// New record committed.
    Admitted,
    /// Same `(tenant, idempotency_key)` already admitted: the
    /// existing record stands; submit is itself idempotent.
    Duplicate {
        admission_id: String,
        state: AdmissionState,
    },
    /// Queue bound reached: typed shed at the admission boundary.
    /// Nothing was recorded; nothing will execute.
    Shed { depth: usize, bound: usize },
}

/// Result of a claim attempt (inbox read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// This delivery owns the execution.
    Claimed,
    /// The admission was already claimed or is terminal: this
    /// delivery is a duplicate and must not execute.
    AlreadyHandled { state: AdmissionState },
    /// No such admission: a message without a committed record
    /// behind it. Execution from an uncommitted admission is
    /// refused by construction — this is that refusal.
    Unknown,
}

/// Store failures. A store error is never swallowed into a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Malformed(String),
    Backend(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "store record malformed: {m}"),
            Self::Backend(m) => write!(f, "store backend: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// The admission store contract. Every implementation — in-memory
/// or Postgres — must provide the same atomicity at the three
/// seams that carry the patterns:
///
/// * `admit` — duplicate check + bound check + insert are one
///   atomic step (outbox commit; the shed decision is made here,
///   nowhere else).
/// * `claim` — `Admitted → Running` is one atomic step; at most
///   one caller ever sees [`ClaimOutcome::Claimed`] per admission.
/// * `finish` — outcome insert + admission terminal transition +
///   receipt-chain append are one atomic step.
pub trait AdmissionStore: Send + Sync {
    /// Commit a new admission record, or report the duplicate /
    /// the shed. `queue_bound` caps open (admitted + running)
    /// records.
    fn admit(
        &self,
        record: AdmissionRecord,
        queue_bound: usize,
    ) -> impl Future<Output = Result<AdmitOutcome, StoreError>> + Send;

    /// Atomically claim an admission for execution (inbox).
    fn claim(
        &self,
        admission_id: &str,
    ) -> impl Future<Output = Result<ClaimOutcome, StoreError>> + Send;

    /// Append the terminal outcome to the receipt chain and move
    /// the admission to its terminal state, atomically.
    fn finish(
        &self,
        draft: OutcomeDraft,
    ) -> impl Future<Output = Result<PoolOutcome, StoreError>> + Send;

    /// Read one admission record (cloned out; no guard escapes).
    fn record(&self, admission_id: &str) -> impl Future<Output = Option<AdmissionRecord>> + Send;

    /// Read one chained outcome by admission id.
    fn outcome(&self, admission_id: &str) -> impl Future<Output = Option<PoolOutcome>> + Send;

    /// All chained outcomes, in chain order.
    fn outcomes(&self) -> impl Future<Output = Vec<PoolOutcome>> + Send;

    /// Current open (admitted + running) count.
    fn open_count(&self) -> impl Future<Output = usize> + Send;
}

// ---------------------------------------------------------------------
// In-memory tier (daemonless dev / prototype; durable-unproven).
// ---------------------------------------------------------------------

#[derive(Debug)]
struct ChainTail {
    last_receipt_hash: String,
    order: Vec<String>,
}

/// In-memory [`AdmissionStore`]: sharded maps for records and
/// outcomes, a small mutex only for the receipt-chain tail and
/// one for admission serialisation (the bound + duplicate checks
/// must be atomic against concurrent admits; reads never touch
/// either mutex). Process-local: **no durability, no ACID claim**
/// — see the module docs for the tier statement.
#[derive(Debug)]
pub struct InMemoryStore {
    records: DashMap<String, AdmissionRecord>,
    by_key: DashMap<(String, String), String>,
    outcomes: DashMap<String, PoolOutcome>,
    chain: Mutex<ChainTail>,
    admit_lock: Mutex<()>,
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            records: DashMap::new(),
            by_key: DashMap::new(),
            outcomes: DashMap::new(),
            chain: Mutex::new(ChainTail {
                last_receipt_hash: genesis_receipt_hash(),
                order: Vec::new(),
            }),
            admit_lock: Mutex::new(()),
        }
    }

    fn open_count_now(&self) -> usize {
        self.records
            .iter()
            .filter(|e| e.value().state.is_open())
            .count()
    }
}

impl AdmissionStore for InMemoryStore {
    async fn admit(
        &self,
        record: AdmissionRecord,
        queue_bound: usize,
    ) -> Result<AdmitOutcome, StoreError> {
        // Admission is the write seam: serialised so the duplicate
        // check, the bound check and the insert are one atomic
        // step. The lock is held only for in-memory map work —
        // no `.await` occurs in this body.
        let _serial = self.admit_lock.lock().expect("admit lock poisoned");
        let key = (record.tenant.clone(), record.idempotency_key.clone());
        if let Some(existing_id) = self.by_key.get(&key).map(|e| e.value().clone()) {
            let state = self
                .records
                .get(&existing_id)
                .map(|e| e.value().state)
                .unwrap_or(AdmissionState::Admitted);
            return Ok(AdmitOutcome::Duplicate {
                admission_id: existing_id,
                state,
            });
        }
        let depth = self.open_count_now();
        if depth >= queue_bound {
            return Ok(AdmitOutcome::Shed {
                depth,
                bound: queue_bound,
            });
        }
        self.by_key.insert(key, record.admission_id.clone());
        self.records.insert(record.admission_id.clone(), record);
        Ok(AdmitOutcome::Admitted)
    }

    async fn claim(&self, admission_id: &str) -> Result<ClaimOutcome, StoreError> {
        // One shard guard, one compare-and-set, guard dropped at
        // the end of the block. Nothing awaits while it is held.
        let Some(mut entry) = self.records.get_mut(admission_id) else {
            return Ok(ClaimOutcome::Unknown);
        };
        if entry.state == AdmissionState::Admitted {
            entry.state = AdmissionState::Running;
            Ok(ClaimOutcome::Claimed)
        } else {
            Ok(ClaimOutcome::AlreadyHandled { state: entry.state })
        }
    }

    async fn finish(&self, draft: OutcomeDraft) -> Result<PoolOutcome, StoreError> {
        if draft.terminal_state.is_open() {
            return Err(StoreError::Malformed(format!(
                "finish called with non-terminal state {}",
                draft.terminal_state.label()
            )));
        }
        // A finish is the second half of a claim: an admission
        // that is not Running (never claimed, or already terminal)
        // is refused, so a duplicated finish cannot append a
        // second receipt for one execution.
        match self.records.get(&draft.admission_id) {
            None => {
                return Err(StoreError::Malformed(format!(
                    "finish for unknown admission {}",
                    draft.admission_id
                )));
            }
            Some(entry) if entry.state != AdmissionState::Running => {
                return Err(StoreError::Malformed(format!(
                    "finish for {}: admission is {}, not running",
                    draft.admission_id,
                    entry.state.label()
                )));
            }
            _ => {}
        }
        // Chain tail is serial by nature (each receipt names its
        // predecessor); this mutex is the append point and is held
        // only for hashing + map inserts.
        let mut chain = self.chain.lock().expect("chain lock poisoned");
        let prev = chain.last_receipt_hash.clone();
        let receipt = PoolOutcome::receipt_for(&prev, &draft);
        let outcome = PoolOutcome {
            admission_id: draft.admission_id.clone(),
            tenant: draft.tenant.clone(),
            status: draft.status.clone(),
            result_sha256: draft.result_sha256.clone(),
            backend: draft.backend.clone(),
            summary: draft.summary.clone(),
            saga: draft.saga.clone(),
            chain_seq: chain.order.len() as u64,
            prev_receipt_hash: prev,
            receipt_hash: receipt.clone(),
        };
        chain.last_receipt_hash = receipt;
        chain.order.push(draft.admission_id.clone());
        self.outcomes
            .insert(draft.admission_id.clone(), outcome.clone());
        if let Some(mut entry) = self.records.get_mut(&draft.admission_id) {
            entry.state = draft.terminal_state;
        }
        Ok(outcome)
    }

    async fn record(&self, admission_id: &str) -> Option<AdmissionRecord> {
        self.records.get(admission_id).map(|e| e.value().clone())
    }

    async fn outcome(&self, admission_id: &str) -> Option<PoolOutcome> {
        self.outcomes.get(admission_id).map(|e| e.value().clone())
    }

    async fn outcomes(&self) -> Vec<PoolOutcome> {
        let order = {
            let chain = self.chain.lock().expect("chain lock poisoned");
            chain.order.clone()
        };
        order
            .iter()
            .filter_map(|id| self.outcomes.get(id).map(|e| e.value().clone()))
            .collect()
    }

    async fn open_count(&self) -> usize {
        self.open_count_now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, key: &str) -> AdmissionRecord {
        AdmissionRecord {
            admission_id: id.into(),
            tenant: "t1".into(),
            idempotency_key: key.into(),
            kind: "saga".into(),
            input_sha256: "ab".repeat(32),
            seed: Some(7),
            state: AdmissionState::Admitted,
        }
    }

    fn draft(id: &str, status: &str, terminal: AdmissionState) -> OutcomeDraft {
        OutcomeDraft {
            admission_id: id.into(),
            tenant: "t1".into(),
            status: status.into(),
            result_sha256: "cd".repeat(32),
            backend: "test".into(),
            summary: serde_json::json!({"n": 1}),
            saga: SagaRecord::default(),
            terminal_state: terminal,
        }
    }

    #[tokio::test]
    async fn admit_duplicate_and_shed_are_typed() {
        let store = InMemoryStore::new();
        assert_eq!(
            store.admit(record("a1", "k1"), 2).await.unwrap(),
            AdmitOutcome::Admitted
        );
        // Same identity, different id: duplicate, original stands.
        match store.admit(record("aX", "k1"), 2).await.unwrap() {
            AdmitOutcome::Duplicate { admission_id, .. } => assert_eq!(admission_id, "a1"),
            other => panic!("expected duplicate, got {other:?}"),
        }
        assert_eq!(
            store.admit(record("a2", "k2"), 2).await.unwrap(),
            AdmitOutcome::Admitted
        );
        // Bound reached (2 open): shed typed, nothing recorded.
        assert_eq!(
            store.admit(record("a3", "k3"), 2).await.unwrap(),
            AdmitOutcome::Shed { depth: 2, bound: 2 }
        );
        assert!(store.record("a3").await.is_none());
        assert_eq!(store.open_count().await, 2);
    }

    #[tokio::test]
    async fn claim_is_once_only_and_chain_verifies() {
        let store = InMemoryStore::new();
        store.admit(record("a1", "k1"), 8).await.unwrap();
        store.admit(record("a2", "k2"), 8).await.unwrap();
        assert_eq!(store.claim("a1").await.unwrap(), ClaimOutcome::Claimed);
        assert_eq!(
            store.claim("a1").await.unwrap(),
            ClaimOutcome::AlreadyHandled {
                state: AdmissionState::Running
            }
        );
        assert_eq!(store.claim("nope").await.unwrap(), ClaimOutcome::Unknown);
        assert_eq!(store.claim("a2").await.unwrap(), ClaimOutcome::Claimed);
        let o1 = store
            .finish(draft("a1", "complete", AdmissionState::Completed))
            .await
            .unwrap();
        let o2 = store
            .finish(draft("a2", "complete", AdmissionState::Completed))
            .await
            .unwrap();
        assert_eq!(o1.chain_seq, 0);
        assert_eq!(o1.prev_receipt_hash, genesis_receipt_hash());
        assert_eq!(o2.chain_seq, 1);
        assert_eq!(o2.prev_receipt_hash, o1.receipt_hash);
        // Terminal claim after finish reports the terminal state.
        assert_eq!(
            store.claim("a1").await.unwrap(),
            ClaimOutcome::AlreadyHandled {
                state: AdmissionState::Completed
            }
        );
        assert_eq!(store.open_count().await, 0);
        // Admission record carries no payload-shaped field: its
        // serialisation is exactly the control-plane fields.
        let rec = store.record("a1").await.unwrap();
        let v = serde_json::to_value(&rec).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 7, "record is control-plane only: {keys:?}");
    }
}
