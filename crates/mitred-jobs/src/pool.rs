//! The Apalis job pool: bounded, backpressured execution for
//! heavy estate work (gate runs, mitred cycles, Monte Carlo
//! batches), built on the estate's proven patterns.
//!
//! Design record: `~/workspace/metis/finish/apalis-pool-2026-12-31/DESIGN.md`.
//! The rules this module encodes, in one place:
//!
//! * **Backpressure is the availability leg.** Admission is
//!   bounded by the store's queue bound; the only shed in the
//!   system is a typed refusal *at admission*
//!   ([`PoolRefusal::QueueFull`]). An admitted job always runs to
//!   a terminal outcome — never shed mid-flight, never dropped
//!   silently.
//! * **The writer-gate invariant, as a pool rule.** A permit
//!   holder never waits on the pool's own gate. A running job
//!   cannot submit: [`Pool::submit`] from inside a job returns
//!   [`PoolRefusal::ReentrantAdmission`]. The sanctioned path is
//!   declarative — a step *returns* follow-up jobs, and the pool
//!   submits them after the job's outcome is committed and its
//!   permit released. (The directus-rs writer-gate defect of
//!   2026-12-31 was re-entrancy: permits held across a nested
//!   acquire of the same gate, with the timeout acting as a
//!   deadlock-breaker. This pool removes the shape, not the
//!   symptom.)
//! * **Bounded concurrency, quota-derived.** The global budget is
//!   `workers × rayon_threads ≤ parallelism_cap`, and the cap is
//!   derived from the host's *effective* CPU quota (cgroup first,
//!   affinity count as the labelled fallback) — never from core
//!   counts assumed dedicated. Oversubscription is the TFA/TOTP
//!   flake class: runnable threads far beyond quota queue against
//!   time-sensitive work. Rayon runs only inside CPU-bound stages,
//!   on one shared pool sized by the same budget, inside
//!   `spawn_blocking` — never on Tokio workers.
//! * **Outbox / inbox.** Admission is a committed record before
//!   execution (`pool_store`); consumption claims that record
//!   atomically, so a redelivery executes nothing twice.
//! * **Saga, not 2PC.** Multi-step jobs carry a named compensation
//!   per step; failure compensates completed steps in reverse
//!   order and records exactly what ran.
//! * **Determinism.** Same admission record + same inputs → same
//!   outcome record. Seeds are on the record; results are hashed
//!   from canonical bytes; no wall-clock field exists on an
//!   outcome.
//! * **GPU, by verdict only.** Monte Carlo dispatch goes through
//!   `mitred-compute`'s `GpuVerdict` machinery: the CUDA record is
//!   verified (hash + the record's own pass conditions) before it
//!   is cited, the wgpu lane stays detection-only with a labelled
//!   CPU fallback until its own proof exists, and every dispatch
//!   is checked bit-for-bit against the serial CPU oracle — a
//!   divergence fails the job closed rather than shipping a
//!   number whose provenance changed silently.

use crate::pool_store::{
    AdmissionRecord, AdmissionState, AdmissionStore, AdmitOutcome, ClaimOutcome, OutcomeDraft,
    PoolOutcome, SagaRecord, StoreError,
};
use apalis::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dashmap::DashMap;
use futures_util::{SinkExt as _, StreamExt as _};

// ---------------------------------------------------------------------
// CPU quota: the budget is derived from the host as it is, not as
// a dedicated box would be.
// ---------------------------------------------------------------------

/// What the host actually grants, as far as it can be seen from
/// inside: a cgroup CPU quota when one is visible, else the
/// affinity count — labelled, because the two are not the same
/// fact and the fallback is an upper bound on a shared host.
#[derive(Debug, Clone, PartialEq)]
pub struct QuotaReport {
    /// Effective CPUs available to this process (fractional:
    /// a 1.5-CPU quota reports 1.5).
    pub effective_cpus: f64,
    /// Where the number came from, in words.
    pub source: String,
}

/// Detect the effective CPU quota: cgroup v2 `cpu.max`, then
/// cgroup v1 `cpu.cfs_quota_us`, then
/// [`std::thread::available_parallelism`] (affinity-based; on a
/// shared host with no visible quota it overstates, and the
/// report says so).
#[must_use]
pub fn detect_cpu_quota() -> QuotaReport {
    let affinity = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") {
        let mut parts = raw.split_whitespace();
        if let (Some(quota), Some(period)) = (parts.next(), parts.next()) {
            if quota != "max"
                && let (Ok(q), Ok(p)) = (quota.parse::<f64>(), period.parse::<f64>())
                && q > 0.0
                && p > 0.0
            {
                let eff = (q / p).min(affinity);
                return QuotaReport {
                    effective_cpus: eff,
                    source: format!(
                        "cgroup v2 cpu.max ({q}/{p} = {:.2} CPUs, affinity {affinity:.0})",
                        q / p
                    ),
                };
            }
            return QuotaReport {
                effective_cpus: affinity,
                source: "cgroup v2 cpu.max = max (unbounded); affinity count".into(),
            };
        }
    }
    if let (Ok(q_raw), Ok(p_raw)) = (
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
    ) && let (Ok(q), Ok(p)) = (q_raw.trim().parse::<f64>(), p_raw.trim().parse::<f64>())
        && q > 0.0
        && p > 0.0
    {
        let eff = (q / p).min(affinity);
        return QuotaReport {
            effective_cpus: eff,
            source: format!(
                "cgroup v1 cfs quota ({q}/{p} = {:.2} CPUs, affinity {affinity:.0})",
                q / p
            ),
        };
    }
    QuotaReport {
        effective_cpus: affinity,
        source: "available_parallelism (no cgroup quota visible; affinity count — \
                 an upper bound on a shared host)"
            .into(),
    }
}

// ---------------------------------------------------------------------
// Configuration: one global budget, everything derived from it.
// ---------------------------------------------------------------------

/// Pool sizing. The invariant is
/// `workers × rayon_threads ≤ parallelism_cap`, by construction:
/// both factors are *derived* from the cap, never set
/// independently.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Apalis worker concurrency: jobs in flight at once.
    pub workers: usize,
    /// Admission bound: max open (admitted + running) records.
    pub queue_bound: usize,
    /// Global parallelism budget (threads), quota-derived.
    pub parallelism_cap: usize,
    /// Threads in the shared Rayon pool: `cap / workers`.
    pub rayon_threads: usize,
    /// Wall-clock cap per job attempt.
    pub job_wall_clock: Duration,
    /// Where the cap came from (quota report or explicit).
    pub quota_source: String,
}

impl PoolConfig {
    /// Derive sizing from a quota report. The cap is the *floor*
    /// of the effective quota — a 1.5-CPU quota budgets 1 thread,
    /// because budgeting 2 against 1.5 is the oversubscription
    /// this design exists to remove. Workers clamp to the cap;
    /// Rayon takes what remains per worker.
    #[must_use]
    pub fn derive(quota: &QuotaReport, requested_workers: usize, queue_bound: usize) -> Self {
        let cap = (quota.effective_cpus.floor() as usize).clamp(1, 256);
        let workers = requested_workers.clamp(1, cap);
        let rayon_threads = (cap / workers).max(1);
        Self {
            workers,
            queue_bound,
            parallelism_cap: cap,
            rayon_threads,
            job_wall_clock: crate::MAX_JOB_WALL_CLOCK,
            quota_source: quota.source.clone(),
        }
    }

    /// Quota-aware default: detect the host, ask for 2 workers.
    #[must_use]
    pub fn auto(queue_bound: usize) -> Self {
        Self::derive(&detect_cpu_quota(), 2, queue_bound)
    }

    /// Explicit sizing (tests, dedicated hosts, operator
    /// override). Refuses a combination that cannot honour the
    /// budget — a cap smaller than the worker count would leave
    /// zero Rayon threads per job, so it is a typed refusal, not
    /// a silent clamp.
    pub fn explicit(
        workers: usize,
        queue_bound: usize,
        parallelism_cap: usize,
    ) -> Result<Self, PoolRefusal> {
        if workers == 0 || parallelism_cap == 0 {
            return Err(PoolRefusal::InvalidConfig(
                "workers and parallelism_cap must be >= 1".into(),
            ));
        }
        let rayon_threads = parallelism_cap / workers;
        if rayon_threads == 0 {
            return Err(PoolRefusal::InvalidConfig(format!(
                "parallelism_cap {parallelism_cap} < workers {workers}: \
                 each job needs at least one rayon thread"
            )));
        }
        Ok(Self {
            workers,
            queue_bound,
            parallelism_cap,
            rayon_threads,
            job_wall_clock: crate::MAX_JOB_WALL_CLOCK,
            quota_source: "explicit".into(),
        })
    }

    /// The budget invariant, checkable by any caller.
    #[must_use]
    pub fn budget_holds(&self) -> bool {
        self.workers * self.rayon_threads <= self.parallelism_cap
    }

    /// One-line startup record: detected quota and derived budget.
    /// Logged at worker start; also asserted in tests.
    #[must_use]
    pub fn startup_line(&self) -> String {
        format!(
            "mitred-pool: quota[{}] -> cap {} threads; workers {}, rayon {} \
             (product {} <= cap {}); queue bound {}",
            self.quota_source,
            self.parallelism_cap,
            self.workers,
            self.rayon_threads,
            self.workers * self.rayon_threads,
            self.parallelism_cap,
            self.queue_bound,
        )
    }
}

// ---------------------------------------------------------------------
// Refusals: every way the pool says no is typed.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolRefusal {
    /// Admission bound reached. The only shed in the system, and
    /// it happens here — at the boundary, before any record.
    QueueFull { depth: usize, bound: usize },
    /// `submit` was called from inside a running job. A permit
    /// holder never waits on the pool's own gate; return follow-up
    /// jobs from the step outcome instead.
    ReentrantAdmission,
    /// Sizing that cannot honour the budget.
    InvalidConfig(String),
    /// The admission store failed.
    Store(String),
    /// The queue sink failed after admission was committed; the
    /// record stands (outbox) and the job remains recoverable.
    QueuePush(String),
}

impl fmt::Display for PoolRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull { depth, bound } => {
                write!(f, "queue full: {depth} open admissions at bound {bound}")
            }
            Self::ReentrantAdmission => write!(
                f,
                "re-entrant admission refused: a running job may not submit; \
                 return follow-up jobs from the step outcome instead"
            ),
            Self::InvalidConfig(m) => write!(f, "invalid pool config: {m}"),
            Self::Store(m) => write!(f, "admission store: {m}"),
            Self::QueuePush(m) => write!(f, "queue push after admission: {m}"),
        }
    }
}

impl std::error::Error for PoolRefusal {}

impl From<StoreError> for PoolRefusal {
    fn from(e: StoreError) -> Self {
        Self::Store(e.to_string())
    }
}

// ---------------------------------------------------------------------
// Jobs: typed, serialisable, seeded. A job spec is data; the
// admission record stores only its hash (see pool_store).
// ---------------------------------------------------------------------

/// One saga step. `compensation` is the *name* of the undo for
/// this step — a saga compensates by named operations, recorded
/// on the outcome, never by distributed transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SagaStep {
    pub name: String,
    pub compensation: String,
    pub action: StepAction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "action")]
pub enum StepAction {
    /// Apply the step's effect to the job's scratch state.
    Apply,
    /// The step fails: the saga compensates everything completed
    /// so far, in reverse order. (Fixture action for exercising
    /// the saga machinery; real lanes map their typed failures
    /// onto the same path.)
    Fail,
    /// Attempt to submit a new job from inside this job. The pool
    /// refuses it typed ([`PoolRefusal::ReentrantAdmission`]); the
    /// step records the refusal and completes. This action exists
    /// so the invariant is exercised, not just asserted.
    AttemptReentrantSubmit,
    /// Declare a follow-up job. The pool submits it after this
    /// job's outcome is committed — the sanctioned sub-work path.
    RequestFollowUp { job: Box<PoolJob> },
}

/// What a pool job is. Heavy estate work, typed per lane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum PoolJobKind {
    /// Monte Carlo batch-means kernel (`mitred-compute`): the
    /// fixture is *derived from the seed* at execution, so the
    /// admission record needs no payload — seed + shape is the
    /// whole spec, and the run is replayable from its record.
    McBatchMeans {
        seed: u64,
        values_len: usize,
        batches: usize,
    },
    /// Antithetic BSM price estimate (`mitred-mc`): seeded,
    /// path-capped by that crate, convergence verdict on the
    /// outcome summary.
    McBsmPrice {
        inputs: mitred_mc::BsmInputs,
        seed: u64,
        pairs_per_batch: u64,
        batches: u64,
        relative_tolerance: f64,
    },
    /// Ordered saga of named steps with named compensations.
    Saga { steps: Vec<SagaStep> },
    /// Concurrency probe: nested Rayon fan-out on the shared pool,
    /// measuring the runnable-concurrency high-water mark into the
    /// pool's probe. The oversubscription evidence job.
    ParallelProbe {
        outer: usize,
        inner: usize,
        spin_iters: usize,
    },
}

impl PoolJobKind {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::McBatchMeans { .. } => "mc-batch-means",
            Self::McBsmPrice { .. } => "mc-bsm-price",
            Self::Saga { .. } => "saga",
            Self::ParallelProbe { .. } => "parallel-probe",
        }
    }

    #[must_use]
    pub fn seed(&self) -> Option<u64> {
        match self {
            Self::McBatchMeans { seed, .. } | Self::McBsmPrice { seed, .. } => Some(*seed),
            _ => None,
        }
    }
}

/// A job submission: identity + spec. Identity is
/// `(tenant, idempotency_key)` everywhere in this crate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolJob {
    pub tenant: String,
    pub idempotency_key: String,
    #[serde(flatten)]
    pub kind: PoolJobKind,
}

/// The queue message: admission id + the job. The message is the
/// only place the payload exists; the store never sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolMessage {
    pub admission_id: String,
    pub job: PoolJob,
}

/// What `submit` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitReceipt {
    pub admission_id: String,
    pub disposition: SubmitDisposition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitDisposition {
    /// New admission committed and queued.
    Admitted,
    /// Same identity already admitted; the existing record stands.
    Duplicate { state: AdmissionState },
}

// ---------------------------------------------------------------------
// Concurrency probe: measured runnable concurrency, not assumed.
// ---------------------------------------------------------------------

/// High-water counter for concurrently executing Rayon leaves on
/// the shared pool. The flood/probe tests read the *measured*
/// value against the budget — the cap is evidence, not config.
#[derive(Debug, Default)]
pub struct ConcurrencyProbe {
    current: AtomicUsize,
    high_water: AtomicUsize,
}

impl ConcurrencyProbe {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark one leaf runnable; the guard unmarks on drop.
    pub fn enter(&self) -> ProbeGuard<'_> {
        let now = self.current.fetch_add(1, Ordering::SeqCst) + 1;
        self.high_water.fetch_max(now, Ordering::SeqCst);
        ProbeGuard(self)
    }

    #[must_use]
    pub fn high_water(&self) -> usize {
        self.high_water.load(Ordering::SeqCst)
    }
}

pub struct ProbeGuard<'a>(&'a ConcurrencyProbe);

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        self.0.current.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Pool execution statistics, for tests and operators. Execution
/// counts live here (not on outcomes) so a duplicate delivery's
/// dedup is observable even though it produces no outcome.
#[derive(Debug, Default)]
pub struct PoolStats {
    /// Executions actually started, per admission id.
    pub executed: DashMap<String, usize>,
    /// Deliveries deduped by the inbox claim.
    pub deduped: AtomicUsize,
    /// Deliveries whose admission id had no committed record.
    pub unknown: AtomicUsize,
    /// Admissions shed at the boundary.
    pub shed: AtomicUsize,
    /// Re-entrant submissions refused.
    pub reentrant_refusals: AtomicUsize,
}

// ---------------------------------------------------------------------
// The in-job marker: how `submit` knows a permit holder is calling.
// ---------------------------------------------------------------------

thread_local! {
    static IN_JOB: Cell<bool> = const { Cell::new(false) };
}

fn in_job() -> bool {
    IN_JOB.with(|f| f.get())
}

/// Sets the in-job marker for the executing thread; clears it on
/// drop, including on panic unwind. Execution always happens
/// inside one of these (on a blocking thread); Rayon stage
/// closures receive no pool handle at all, which is stronger than
/// a marker — there is nothing for them to call.
struct JobScope;

impl JobScope {
    fn enter() -> Self {
        IN_JOB.with(|f| f.set(true));
        Self
    }
}

impl Drop for JobScope {
    fn drop(&mut self) {
        IN_JOB.with(|f| f.set(false));
    }
}

// ---------------------------------------------------------------------
// The pool.
// ---------------------------------------------------------------------

/// Hot-read cache capacity (records). Data plane only — see
/// [`Pool::status`].
const READ_CACHE_CAP: usize = 1024;

/// An Apalis job pool over an [`AdmissionStore`].
pub struct Pool<S: AdmissionStore> {
    store: Arc<S>,
    config: PoolConfig,
    rayon_pool: Arc<rayon::ThreadPool>,
    probe: Arc<ConcurrencyProbe>,
    stats: Arc<PoolStats>,
    sink: MemorySink<PoolMessage>,
    /// LRU data-plane cache for hot record reads (Leo's LRU
    /// ruling, 2026-12-31: LRU is the data plane; the store's
    /// control records are the authority). True-LRU eviction;
    /// an evicted or stale entry costs a store read, never a
    /// correctness fact — dedup and admission state are decided
    /// by the store alone. The mutex is held only for a get/put
    /// of a cloned value: never across an `.await`, never across
    /// a store call.
    read_cache: Mutex<lru::LruCache<String, AdmissionRecord>>,
}

impl<S: AdmissionStore + 'static> Pool<S> {
    /// Build a pool and its Apalis memory backend. The backend is
    /// returned separately because the worker builder consumes
    /// it; the pool keeps the channel's sink half, so `submit`
    /// works before, during and after the worker runs. (For the
    /// Postgres Apalis backend, use [`Pool::run_postgres_worker`].)
    pub fn new(
        store: S,
        config: PoolConfig,
    ) -> Result<(Self, MemoryStorage<PoolMessage>), PoolRefusal> {
        let rayon_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(config.rayon_threads)
            .thread_name(|i| format!("mitred-pool-rayon-{i}"))
            .build()
            .map_err(|e| PoolRefusal::InvalidConfig(format!("rayon pool: {e}")))?;
        // One channel, two halves: the sink half stays with the
        // pool (admission pushes), the receiver half becomes the
        // worker's backend — the outbox relay between the
        // committed record and the queue.
        let (tx, rx) = futures_channel::mpsc::unbounded::<Task<PoolMessage>>();
        let boxed: Box<
            dyn futures_sink::Sink<Task<PoolMessage>, Error = MemoryStorageError>
                + Send
                + Sync
                + Unpin,
        > = Box::new(tx.sink_map_err(|e| e.into()));
        let sink = MemorySink::new(Arc::new(futures_util::lock::Mutex::new(boxed)));
        let storage = MemoryStorage::new_with(sink.clone(), rx.boxed());
        Ok((
            Self {
                store: Arc::new(store),
                config,
                rayon_pool: Arc::new(rayon_pool),
                probe: Arc::new(ConcurrencyProbe::new()),
                stats: Arc::new(PoolStats::default()),
                sink,
                read_cache: Mutex::new(lru::LruCache::new(
                    std::num::NonZeroUsize::new(READ_CACHE_CAP).expect("cache cap is non-zero"),
                )),
            },
            storage,
        ))
    }

    #[must_use]
    pub fn config(&self) -> &PoolConfig {
        &self.config
    }

    #[must_use]
    pub fn stats(&self) -> &PoolStats {
        &self.stats
    }

    #[must_use]
    pub fn probe(&self) -> &ConcurrencyProbe {
        &self.probe
    }

    /// The re-entrancy guard, factored out synchronous: it is the
    /// first thing [`Pool::submit`] does, and job code paths that
    /// need to *demonstrate* the refusal (the saga fixture) call
    /// it directly. Synchronous on purpose — the refusal must not
    /// depend on reaching an await point.
    pub fn guard_submit(&self) -> Result<(), PoolRefusal> {
        if in_job() {
            self.stats.reentrant_refusals.fetch_add(1, Ordering::SeqCst);
            Err(PoolRefusal::ReentrantAdmission)
        } else {
            Ok(())
        }
    }

    /// Admit a job: commit the admission record (outbox), then
    /// relay it to the queue. Sheds typed at the bound; duplicates
    /// return the standing record. From inside a running job this
    /// is refused — see the module docs.
    pub async fn submit(&self, job: PoolJob) -> Result<SubmitReceipt, PoolRefusal> {
        self.guard_submit()?;
        let canonical = serde_json::to_vec(&job)
            .map_err(|e| PoolRefusal::InvalidConfig(format!("job spec: {e}")))?;
        let input_sha256 = crate::hex(&Sha256::digest(&canonical));
        // Admission id derives from identity alone: a resubmission
        // names the same record before the store is even asked.
        let id_material = format!("{}|{}", job.tenant, job.idempotency_key);
        let id_hash = crate::hex(&Sha256::digest(id_material.as_bytes()));
        let admission_id = format!("pool-{}", &id_hash[..24]);
        let record = AdmissionRecord {
            admission_id: admission_id.clone(),
            tenant: job.tenant.clone(),
            idempotency_key: job.idempotency_key.clone(),
            kind: job.kind.label().into(),
            input_sha256,
            seed: job.kind.seed(),
            state: AdmissionState::Admitted,
        };
        match self.store.admit(record, self.config.queue_bound).await? {
            AdmitOutcome::Admitted => {
                let mut sink = self.sink.clone();
                let message = PoolMessage {
                    admission_id: admission_id.clone(),
                    job,
                };
                sink.send(TaskBuilder::new(message).build())
                    .await
                    .map_err(|e| PoolRefusal::QueuePush(e.to_string()))?;
                Ok(SubmitReceipt {
                    admission_id,
                    disposition: SubmitDisposition::Admitted,
                })
            }
            AdmitOutcome::Duplicate {
                admission_id,
                state,
            } => Ok(SubmitReceipt {
                admission_id,
                disposition: SubmitDisposition::Duplicate { state },
            }),
            AdmitOutcome::Shed { depth, bound } => {
                self.stats.shed.fetch_add(1, Ordering::SeqCst);
                Err(PoolRefusal::QueueFull { depth, bound })
            }
        }
    }

    /// Simulate a broker redelivery of an admitted message (the
    /// inbox seam, exposed for tests and operator drills): the
    /// duplicate is deduped by the claim, never re-executed.
    pub async fn redeliver(&self, message: PoolMessage) -> Result<(), PoolRefusal> {
        let mut sink = self.sink.clone();
        sink.send(TaskBuilder::new(message).build())
            .await
            .map_err(|e| PoolRefusal::QueuePush(e.to_string()))?;
        Ok(())
    }

    /// Hot read of an admission record: LRU first (data plane),
    /// store on miss (authority). May lag a transition by one
    /// read; [`AdmissionStore::record`] is the authoritative
    /// read, and nothing about execution correctness depends on
    /// this cache.
    pub async fn status(&self, admission_id: &str) -> Option<AdmissionRecord> {
        {
            let mut cache = self.read_cache.lock().expect("read cache poisoned");
            if let Some(rec) = cache.get(admission_id) {
                return Some(rec.clone());
            }
        }
        let rec = self.store.record(admission_id).await?;
        {
            let mut cache = self.read_cache.lock().expect("read cache poisoned");
            cache.put(admission_id.to_string(), rec.clone());
        }
        Some(rec)
    }

    /// Authoritative outcome read (store, never the cache).
    pub async fn outcome(&self, admission_id: &str) -> Option<PoolOutcome> {
        self.store.outcome(admission_id).await
    }

    /// Run the worker over the memory backend until `shutdown`
    /// resolves. Logs the quota/budget startup line first.
    pub async fn run_memory_worker<F>(
        self: Arc<Self>,
        backend: MemoryStorage<PoolMessage>,
        shutdown: F,
    ) where
        F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
    {
        eprintln!("{}", self.config.startup_line());
        let worker = WorkerBuilder::new("mitred-pool")
            .backend(backend)
            .concurrency(self.config.workers)
            .parallelize(tokio::spawn)
            .data(self)
            .build(handle_pool_job::<S>);
        let _ = worker.run_until(shutdown).await;
    }

    /// Run the worker over the Postgres Apalis backend (durable
    /// queue tier). Pair with [`crate::pool_pg::PgAdmissionStore`]
    /// so queue and admission authority are the same tier.
    #[cfg(feature = "postgres")]
    pub async fn run_postgres_worker<F>(
        self: Arc<Self>,
        backend: apalis_postgres::PostgresStorage<PoolMessage>,
        shutdown: F,
    ) where
        F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
    {
        eprintln!("{}", self.config.startup_line());
        let worker = WorkerBuilder::new("mitred-pool")
            .backend(backend)
            .concurrency(self.config.workers)
            .parallelize(tokio::spawn)
            .data(self)
            .build(handle_pool_job::<S>);
        let _ = worker.run_until(shutdown).await;
    }
}

// ---------------------------------------------------------------------
// Execution.
// ---------------------------------------------------------------------

/// The result of executing one job: the outcome draft to chain,
/// plus any follow-up jobs to submit *after* the chain append
/// (permit released by construction — submission happens in the
/// handler, not here).
struct ExecOutcome {
    draft: OutcomeDraft,
    follow_ups: Vec<PoolJob>,
}

impl ExecOutcome {
    fn failed(
        job: &PoolJob,
        admission_id: &str,
        status: &str,
        reason: String,
        saga: SagaRecord,
    ) -> Self {
        Self {
            draft: OutcomeDraft {
                admission_id: admission_id.into(),
                tenant: job.tenant.clone(),
                status: status.into(),
                result_sha256: crate::hex(&Sha256::digest(reason.as_bytes())),
                backend: "pool".into(),
                summary: serde_json::json!({ "reason": reason }),
                saga,
                terminal_state: AdmissionState::Failed,
            },
            follow_ups: Vec::new(),
        }
    }
}

/// Apalis handler: claim (inbox) → execute on a blocking thread
/// under the wall clock → chain the outcome → submit follow-ups.
/// At-least-once delivery in, at-most-once execution out: the
/// claim is the difference.
async fn handle_pool_job<S: AdmissionStore + 'static>(msg: PoolMessage, pool: Data<Arc<Pool<S>>>) {
    let pool: Arc<Pool<S>> = (*pool).clone();
    match pool.store.claim(&msg.admission_id).await {
        Ok(ClaimOutcome::Claimed) => {}
        Ok(ClaimOutcome::AlreadyHandled { .. }) => {
            pool.stats.deduped.fetch_add(1, Ordering::SeqCst);
            return;
        }
        Ok(ClaimOutcome::Unknown) => {
            // A message with no committed admission behind it is
            // refused execution — the outbox rule, enforced at the
            // inbox.
            pool.stats.unknown.fetch_add(1, Ordering::SeqCst);
            return;
        }
        Err(e) => {
            eprintln!("mitred-pool: claim failed for {}: {e}", msg.admission_id);
            return;
        }
    }
    {
        let mut n = pool
            .stats
            .executed
            .entry(msg.admission_id.clone())
            .or_insert(0);
        *n += 1;
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_flag = cancel.clone();
    let exec_pool = pool.clone();
    let job = msg.job.clone();
    let admission_id = msg.admission_id.clone();
    let mut run = tokio::task::spawn_blocking(move || {
        execute_job(&exec_pool, &admission_id, &job, &cancel_flag)
    });
    let exec = tokio::select! {
        joined = &mut run => match joined {
            Ok(x) => x,
            Err(e) => ExecOutcome::failed(
                &msg.job, &msg.admission_id, "failed",
                format!("worker panic: {e}"), SagaRecord::default(),
            ),
        },
        () = tokio::time::sleep(pool.config.job_wall_clock) => {
            // Wall clock hit: set the cancel flag and *join* the
            // blocking work before recording the outcome, so no
            // execution continues past its own outcome (the
            // durable lane's zombie rule). Steps check the flag
            // between steps; kernels are finite by construction.
            cancel.store(true, Ordering::SeqCst);
            match run.await {
                Ok(x) => x,
                Err(e) => ExecOutcome::failed(
                    &msg.job, &msg.admission_id, "failed",
                    format!("worker panic after wall-clock: {e}"), SagaRecord::default(),
                ),
            }
        }
    };
    let follow_ups = exec.follow_ups.clone();
    match pool.store.finish(exec.draft).await {
        Ok(_) => {
            // The record just changed state; drop any cached read.
            pool.read_cache
                .lock()
                .expect("read cache poisoned")
                .pop(&msg.admission_id);
        }
        Err(e) => {
            eprintln!("mitred-pool: finish failed for {}: {e}", msg.admission_id);
            return;
        }
    }
    // Follow-ups are submitted here — after the outcome is
    // committed and this job's permit is released — never from
    // inside the job. A full queue sheds a follow-up typed, and
    // the shed is logged with the parent admission for the record.
    for fu in follow_ups {
        if let Err(e) = pool.submit(fu).await {
            eprintln!(
                "mitred-pool: follow-up from {} not admitted: {e}",
                msg.admission_id
            );
        }
    }
}

/// Execute one claimed job synchronously. Always called inside
/// `spawn_blocking`; sets the in-job marker for the thread.
fn execute_job<S: AdmissionStore + 'static>(
    pool: &Pool<S>,
    admission_id: &str,
    job: &PoolJob,
    cancel: &AtomicBool,
) -> ExecOutcome {
    let _scope = JobScope::enter();
    match &job.kind {
        PoolJobKind::McBatchMeans {
            seed,
            values_len,
            batches,
        } => execute_mc_batch_means(pool, admission_id, job, *seed, *values_len, *batches),
        PoolJobKind::McBsmPrice { .. } => execute_mc_bsm(pool, admission_id, job),
        PoolJobKind::Saga { steps } => execute_saga(pool, admission_id, job, steps, cancel),
        PoolJobKind::ParallelProbe {
            outer,
            inner,
            spin_iters,
        } => execute_probe(pool, admission_id, job, *outer, *inner, *spin_iters),
    }
}

/// Deterministic fixture for the batch-means kernel: the same
/// SplitMix64 stream shape `mitred-compute`'s oracle uses, keyed
/// on the job's seed — the values are a function of the record,
/// so a replay regenerates them exactly and no payload is stored.
fn fixture_values(seed: u64, n: usize) -> Vec<f64> {
    let mut rng = mitred_mc::SplitMix64::new(seed);
    (0..n)
        .map(|_| ((rng.next_u64() >> 11) % 200_001) as f64 / 1000.0 - 100.0)
        .collect()
}

/// GPU dispatch through the `mitred-compute` verdict machinery.
/// Returns the dispatched means and the provenance labels. The
/// dispatched path is whatever `resolve(PreferGpu)` selects —
/// on any host today that is the labelled CPU fallback, because
/// the wgpu lane is unproven and the proven record is CUDA's,
/// which this seam does not dispatch on. The Colab leg exercises
/// the real CUDA kernel against this same fixture (see the pack's
/// DESIGN.md).
pub struct DispatchOutcome {
    pub means: Vec<f64>,
    pub backend: mitred_compute::Backend,
    pub detect_label: String,
    /// Whether the recorded CUDA proof verified (hash + the
    /// record's own pass conditions), and its key numbers.
    pub cuda_proven: Option<mitred_compute::ProvenEvidence>,
}

pub fn dispatch_batch_means(values: &[f64], batches: usize) -> Result<DispatchOutcome, String> {
    let detect_label = mitred_compute::detect_gpu().to_string();
    let cuda_proven = match mitred_compute::GpuVerdict::proven_cuda() {
        Ok(mitred_compute::GpuVerdict::Proven { evidence }) => Some(evidence),
        _ => None,
    };
    let (means, backend) =
        mitred_compute::batch_means(values, batches, mitred_compute::Preference::PreferGpu)?;
    Ok(DispatchOutcome {
        means,
        backend,
        detect_label,
        cuda_proven,
    })
}

fn execute_mc_batch_means<S: AdmissionStore + 'static>(
    pool: &Pool<S>,
    admission_id: &str,
    job: &PoolJob,
    seed: u64,
    values_len: usize,
    batches: usize,
) -> ExecOutcome {
    let values = fixture_values(seed, values_len);
    // Serial CPU oracle first: the number every other path must
    // match, computed the plain way.
    let oracle = mitred_compute::batch_means(&values, batches, mitred_compute::Preference::Serial);
    let (oracle_means, _) = match oracle {
        Ok(x) => x,
        Err(e) => {
            return ExecOutcome::failed(
                job,
                admission_id,
                "failed",
                format!("oracle refused: {e}"),
                SagaRecord::default(),
            );
        }
    };
    // Dispatched path, inside the budgeted Rayon pool.
    let dispatched = pool
        .rayon_pool
        .install(|| dispatch_batch_means(&values, batches));
    let dispatched = match dispatched {
        Ok(d) => d,
        Err(e) => {
            return ExecOutcome::failed(
                job,
                admission_id,
                "failed",
                format!("dispatch refused: {e}"),
                SagaRecord::default(),
            );
        }
    };
    // Verdicts identical across paths — bit-identical, because
    // both are the CPU oracle's arithmetic today; a future GPU
    // path that cannot meet this must arrive with its own proven
    // tolerance record, not a quiet relaxation here.
    let bit_identical = oracle_means.len() == dispatched.means.len()
        && oracle_means
            .iter()
            .zip(&dispatched.means)
            .all(|(a, b)| a.to_bits() == b.to_bits());
    if !bit_identical {
        return ExecOutcome::failed(
            job,
            admission_id,
            "failed",
            "dispatched path diverged from the serial CPU oracle".into(),
            SagaRecord::default(),
        );
    }
    let canonical: Vec<u64> = dispatched.means.iter().map(|m| m.to_bits()).collect();
    let result_sha256 = crate::hex(&Sha256::digest(
        serde_json::to_vec(&canonical).unwrap_or_default(),
    ));
    let backend_label = dispatched.backend.to_string();
    ExecOutcome {
        draft: OutcomeDraft {
            admission_id: admission_id.into(),
            tenant: job.tenant.clone(),
            status: "complete".into(),
            result_sha256,
            backend: backend_label,
            summary: serde_json::json!({
                "seed": seed,
                "values": values_len,
                "batches": batches,
                "bit_identical_to_serial_oracle": true,
                "gpu_detect": dispatched.detect_label,
                "cuda_proven_record": dispatched.cuda_proven.as_ref().map(|e| serde_json::json!({
                    "backend": e.backend.to_string(),
                    "device": e.device,
                    "mc_rel_err": e.mc_rel_err,
                    "tolerance_rel": e.tolerance_rel,
                    "closure_exact": [e.closure_cpu, e.closure_gpu],
                    "record_sha256": e.record_sha256,
                })),
                "calibration_state": "UNCALIBRATED",
            }),
            saga: SagaRecord::default(),
            terminal_state: AdmissionState::Completed,
        },
        follow_ups: Vec::new(),
    }
}

fn execute_mc_bsm<S: AdmissionStore + 'static>(
    pool: &Pool<S>,
    admission_id: &str,
    job: &PoolJob,
) -> ExecOutcome {
    let PoolJobKind::McBsmPrice {
        inputs,
        seed,
        pairs_per_batch,
        batches,
        relative_tolerance,
    } = &job.kind
    else {
        unreachable!("dispatched on kind");
    };
    let (seed, pairs_per_batch, batches, relative_tolerance) = (
        *seed,
        *pairs_per_batch,
        *batches,
        *relative_tolerance,
    );
    let config = mitred_mc::McConfig {
        seed,
        pairs_per_batch,
        batches,
        relative_tolerance,
        parallel: true,
    };
    let inputs = *inputs;
    // Rayon fan-out happens inside mitred-mc's batch engine; the
    // install puts it on this pool's budgeted threads, so the
    // global cap governs nested parallelism too.
    let run = pool
        .rayon_pool
        .install(|| mitred_mc::estimate_bsm_price_mc(&inputs, &config));
    match run {
        Ok(summary) => {
            let diag = serde_json::to_value(&summary.diagnostics).unwrap_or_default();
            let result_sha256 = crate::hex(&Sha256::digest(
                serde_json::to_vec(&diag).unwrap_or_default(),
            ));
            ExecOutcome {
                draft: OutcomeDraft {
                    admission_id: admission_id.into(),
                    tenant: job.tenant.clone(),
                    status: "complete".into(),
                    result_sha256,
                    backend: format!("rayon({} threads)", pool.config.rayon_threads),
                    summary: serde_json::json!({
                        "seed": seed,
                        "mean": summary.mean,
                        "paths_run": summary.diagnostics.paths_run,
                        "verdict": format!("{:?}", summary.diagnostics.verdict),
                        "calibration_state": summary.calibration_state.label(),
                    }),
                    saga: SagaRecord::default(),
                    terminal_state: AdmissionState::Completed,
                },
                follow_ups: Vec::new(),
            }
        }
        Err(e) => ExecOutcome::failed(
            job,
            admission_id,
            "failed",
            format!("mc refused: {e}"),
            SagaRecord::default(),
        ),
    }
}

fn execute_saga<S: AdmissionStore + 'static>(
    pool: &Pool<S>,
    admission_id: &str,
    job: &PoolJob,
    steps: &[SagaStep],
    cancel: &AtomicBool,
) -> ExecOutcome {
    let mut saga = SagaRecord::default();
    let mut applied: Vec<String> = Vec::new();
    let mut completed: Vec<(String, String)> = Vec::new(); // (step, compensation)
    let mut follow_ups: Vec<PoolJob> = Vec::new();
    let mut notes = serde_json::Map::new();
    let mut failure: Option<String> = None;

    for step in steps {
        if cancel.load(Ordering::SeqCst) {
            saga.failed_step = Some(step.name.clone());
            failure = Some(format!("cancelled before step {}", step.name));
            break;
        }
        match &step.action {
            StepAction::Apply => {
                applied.push(step.name.clone());
                completed.push((step.name.clone(), step.compensation.clone()));
                saga.completed_steps.push(step.name.clone());
            }
            StepAction::Fail => {
                saga.failed_step = Some(step.name.clone());
                failure = Some(format!("step {} failed", step.name));
                break;
            }
            StepAction::AttemptReentrantSubmit => {
                // The invariant, exercised: the guard refuses
                // synchronously, before any await — so this sync
                // execution path can call it directly, and the job
                // carries on.
                let refused = matches!(pool.guard_submit(), Err(PoolRefusal::ReentrantAdmission));
                notes.insert("reentrant_refusal".into(), serde_json::json!(refused));
                if !refused {
                    saga.failed_step = Some(step.name.clone());
                    failure = Some(
                        "re-entrant submission was NOT refused: the pool invariant is broken"
                            .into(),
                    );
                    break;
                }
                completed.push((step.name.clone(), step.compensation.clone()));
                saga.completed_steps.push(step.name.clone());
            }
            StepAction::RequestFollowUp { job: fu } => {
                follow_ups.push((**fu).clone());
                completed.push((step.name.clone(), step.compensation.clone()));
                saga.completed_steps.push(step.name.clone());
            }
        }
    }

    if let Some(reason) = failure {
        // Compensate completed steps in reverse order, by name.
        for (_, compensation) in completed.iter().rev() {
            saga.compensations_run.push(compensation.clone());
        }
        let reason_text = reason.clone();
        let mut out = ExecOutcome::failed(
            job,
            admission_id,
            if saga.compensations_run.is_empty() {
                "failed"
            } else {
                "failed-compensated"
            },
            reason,
            saga,
        );
        out.draft.summary = serde_json::json!({
            "reason": reason_text,
            "applied_before_failure": applied,
            "notes": notes,
        });
        return out;
    }

    let result_sha256 = crate::hex(&Sha256::digest(
        serde_json::to_vec(&applied).unwrap_or_default(),
    ));
    ExecOutcome {
        draft: OutcomeDraft {
            admission_id: admission_id.into(),
            tenant: job.tenant.clone(),
            status: "complete".into(),
            result_sha256,
            backend: "pool".into(),
            summary: serde_json::json!({
                "applied": applied,
                "notes": notes,
                "follow_ups_declared": follow_ups.len(),
            }),
            saga,
            terminal_state: AdmissionState::Completed,
        },
        follow_ups,
    }
}

fn execute_probe<S: AdmissionStore + 'static>(
    pool: &Pool<S>,
    admission_id: &str,
    job: &PoolJob,
    outer: usize,
    inner: usize,
    spin_iters: usize,
) -> ExecOutcome {
    use rayon::prelude::*;
    let probe = pool.probe.clone();
    // Nested fan-out: the inner parallel iterator runs inside the
    // outer one's closure. Rayon flattens both onto the installed
    // pool — that flattening is what the budget relies on, and
    // the probe measures whether it held.
    pool.rayon_pool.install(|| {
        (0..outer).into_par_iter().for_each(|_| {
            (0..inner).into_par_iter().for_each(|_| {
                let _guard = probe.enter();
                let mut acc: u64 = 0;
                for i in 0..spin_iters {
                    acc = acc.wrapping_add((i as u64).wrapping_mul(0x9E37_79B9));
                }
                std::hint::black_box(acc);
            });
        });
    });
    let high = pool.probe.high_water();
    ExecOutcome {
        draft: OutcomeDraft {
            admission_id: admission_id.into(),
            tenant: job.tenant.clone(),
            status: "complete".into(),
            // The result is the workload shape, not the timing
            // measurement: replaying this job reproduces this
            // hash; the high-water mark is a measurement and
            // lives in the summary only.
            result_sha256: crate::hex(&Sha256::digest(
                format!("probe|{outer}|{inner}|{spin_iters}").as_bytes(),
            )),
            backend: format!("rayon({} threads)", pool.config.rayon_threads),
            summary: serde_json::json!({
                "outer": outer,
                "inner": inner,
                "rayon_threads": pool.config.rayon_threads,
                "parallelism_cap": pool.config.parallelism_cap,
                "observed_high_water": high,
                "cap_held": high <= pool.config.rayon_threads,
            }),
            saga: SagaRecord::default(),
            terminal_state: AdmissionState::Completed,
        },
        follow_ups: Vec::new(),
    }
}

// ---------------------------------------------------------------------
// Tests. Scopes are labelled per test: these are `mitred-jobs`
// crate-scope unit/integration tests over the in-memory store
// tier (AP-labelled, durable-unproven) unless a test says
// otherwise. The Postgres tier is compile-verified only in this
// sandbox (no Postgres present); its behavioural proof is owed
// to a host with Postgres.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool_store::InMemoryStore;

    fn mc_job(key: &str) -> PoolJob {
        PoolJob {
            tenant: "t".into(),
            idempotency_key: key.into(),
            kind: PoolJobKind::McBatchMeans {
                seed: 11,
                values_len: 20_000,
                batches: 16,
            },
        }
    }

    fn admission_id_for(tenant: &str, key: &str) -> String {
        let h = crate::hex(&Sha256::digest(format!("{tenant}|{key}").as_bytes()));
        format!("pool-{}", &h[..24])
    }

    async fn wait_outcomes(
        pool: &Pool<InMemoryStore>,
        ids: &[String],
        want: usize,
        secs: u64,
    ) -> Vec<PoolOutcome> {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let mut found = Vec::new();
            for id in ids {
                if let Some(o) = pool.outcome(id).await {
                    found.push(o);
                }
            }
            if found.len() >= want || std::time::Instant::now() > deadline {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn shutdown_when(
        pool: Arc<Pool<InMemoryStore>>,
        ids: Vec<String>,
        want: usize,
    ) -> Result<(), std::io::Error> {
        let _ = wait_outcomes(&pool, &ids, want, 55).await;
        Ok(())
    }

    /// (a) Flood: admission sheds typed at the boundary only, and
    /// every admitted job completes — zero admitted-job loss.
    /// Probe jobs ride along so the runnable-concurrency
    /// high-water mark is *measured during the flood*, not just
    /// configured.
    #[tokio::test]
    async fn flood_sheds_only_at_boundary_and_loses_nothing_admitted() {
        let config = PoolConfig::explicit(1, 8, 2).expect("config");
        assert_eq!(config.rayon_threads, 2);
        let (pool, backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
        let pool = Arc::new(pool);

        let mut ids = Vec::new();
        let mut admitted = 0usize;
        let mut shed = 0usize;
        for i in 0..24 {
            let job = if i == 2 || i == 5 {
                PoolJob {
                    tenant: "t".into(),
                    idempotency_key: format!("flood-{i}"),
                    kind: PoolJobKind::ParallelProbe {
                        outer: 32,
                        inner: 32,
                        spin_iters: 3_000,
                    },
                }
            } else {
                mc_job(&format!("flood-{i}"))
            };
            match pool.submit(job).await {
                Ok(r) => {
                    admitted += 1;
                    ids.push(r.admission_id);
                }
                Err(PoolRefusal::QueueFull { depth, bound }) => {
                    assert_eq!(bound, 8);
                    assert!(depth >= 8);
                    shed += 1;
                }
                Err(e) => panic!("unexpected refusal: {e}"),
            }
        }
        assert_eq!(admitted, 8, "exactly the bound is admitted");
        assert_eq!(shed, 16, "the rest shed typed at the boundary");
        assert_eq!(pool.stats().shed.load(Ordering::SeqCst), 16);

        let sd_pool = pool.clone();
        tokio::time::timeout(
            Duration::from_secs(60),
            pool.clone()
                .run_memory_worker(backend, Box::pin(shutdown_when(sd_pool, ids.clone(), 8))),
        )
        .await
        .expect("worker shutdown timed out — deadlock would surface here");
        let outcomes = wait_outcomes(&pool, &ids, 8, 5).await;

        assert_eq!(outcomes.len(), 8, "zero admitted-job loss");
        assert!(outcomes.iter().all(|o| o.status == "complete"));
        for id in &ids {
            assert_eq!(
                pool.stats().executed.get(id).map(|v| *v),
                Some(1),
                "each admitted job executed exactly once"
            );
            let rec = pool.status(id).await.expect("record");
            assert!(rec.state.is_terminal());
        }
        // Measured, not configured: nested Rayon fan-out on the
        // shared pool never exceeded the per-job thread budget.
        let high = pool.probe().high_water();
        assert!(high >= 1, "probe jobs ran");
        assert!(
            high <= 2,
            "observed runnable concurrency {high} exceeded rayon budget 2"
        );
        let probe_outcome = outcomes
            .iter()
            .find(|o| o.summary["cap_held"] == serde_json::json!(true))
            .expect("a probe outcome recorded cap_held");
        assert_eq!(probe_outcome.summary["rayon_threads"], serde_json::json!(2));
    }

    /// Inbox: the same admission delivered twice executes once.
    #[tokio::test]
    async fn duplicate_delivery_executes_once() {
        let config = PoolConfig::explicit(2, 16, 4).expect("config");
        let (pool, backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
        let pool = Arc::new(pool);
        let job = PoolJob {
            tenant: "t".into(),
            idempotency_key: "dup-1".into(),
            kind: PoolJobKind::Saga {
                steps: vec![SagaStep {
                    name: "only".into(),
                    compensation: "undo-only".into(),
                    action: StepAction::Apply,
                }],
            },
        };
        let receipt = pool.submit(job.clone()).await.expect("admit");
        pool.redeliver(PoolMessage {
            admission_id: receipt.admission_id.clone(),
            job,
        })
        .await
        .expect("redeliver");

        let ids = vec![receipt.admission_id.clone()];
        let sd_pool = pool.clone();
        tokio::time::timeout(
            Duration::from_secs(35),
            pool.clone()
                .run_memory_worker(backend, Box::pin(shutdown_when(sd_pool, ids.clone(), 1))),
        )
        .await
        .expect("worker shutdown timed out — deadlock would surface here");
        let outcomes = wait_outcomes(&pool, &ids, 1, 5).await;

        assert_eq!(outcomes.len(), 1);
        assert_eq!(
            pool.stats().executed.get(&receipt.admission_id).map(|v| *v),
            Some(1),
            "duplicate delivery must not re-execute"
        );
        assert_eq!(pool.stats().deduped.load(Ordering::SeqCst), 1);
    }

    /// (b) Re-entrancy: a job that tries to submit from inside
    /// itself is refused typed and completes; the follow-up it
    /// *declares* is submitted by the pool after its outcome and
    /// completes. Timeout-guarded end to end — a deadlock fails
    /// this test by expiry, not by hanging the suite.
    #[tokio::test]
    async fn reentrant_submit_refused_and_followup_completes() {
        let config = PoolConfig::explicit(2, 16, 4).expect("config");
        let (pool, backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
        let pool = Arc::new(pool);
        let follow = mc_job("fu-1");
        let job = PoolJob {
            tenant: "t".into(),
            idempotency_key: "saga-reentrant".into(),
            kind: PoolJobKind::Saga {
                steps: vec![
                    SagaStep {
                        name: "a".into(),
                        compensation: "undo-a".into(),
                        action: StepAction::Apply,
                    },
                    SagaStep {
                        name: "b".into(),
                        compensation: "undo-b".into(),
                        action: StepAction::AttemptReentrantSubmit,
                    },
                    SagaStep {
                        name: "c".into(),
                        compensation: "undo-c".into(),
                        action: StepAction::RequestFollowUp {
                            job: Box::new(follow),
                        },
                    },
                ],
            },
        };
        let receipt = pool.submit(job).await.expect("admit");
        let follow_id = admission_id_for("t", "fu-1");
        let ids = vec![receipt.admission_id.clone(), follow_id.clone()];
        let sd_pool = pool.clone();
        tokio::time::timeout(
            Duration::from_secs(35),
            pool.clone()
                .run_memory_worker(backend, Box::pin(shutdown_when(sd_pool, ids.clone(), 2))),
        )
        .await
        .expect("worker shutdown timed out — deadlock would surface here");
        let outcomes = wait_outcomes(&pool, &ids, 2, 5).await;

        assert_eq!(outcomes.len(), 2, "parent and follow-up both complete");
        let parent = outcomes
            .iter()
            .find(|o| o.admission_id == receipt.admission_id)
            .expect("parent outcome");
        assert_eq!(parent.status, "complete");
        assert_eq!(
            parent.summary["notes"]["reentrant_refusal"],
            serde_json::json!(true),
            "the in-job submission attempt was refused typed"
        );
        assert!(pool.stats().reentrant_refusals.load(Ordering::SeqCst) >= 1);
        let fu = outcomes
            .iter()
            .find(|o| o.admission_id == follow_id)
            .expect("follow-up outcome");
        assert_eq!(fu.status, "complete");
    }

    /// Saga: a mid-job failure compensates completed steps in
    /// reverse order, by name; the failing step's own compensation
    /// does not run.
    #[test]
    fn saga_compensation_reverse_order() {
        let config = PoolConfig::explicit(1, 8, 2).expect("config");
        let (pool, _backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
        let job = PoolJob {
            tenant: "t".into(),
            idempotency_key: "saga-fail".into(),
            kind: PoolJobKind::Saga {
                steps: vec![
                    SagaStep {
                        name: "a".into(),
                        compensation: "undo-a".into(),
                        action: StepAction::Apply,
                    },
                    SagaStep {
                        name: "b".into(),
                        compensation: "undo-b".into(),
                        action: StepAction::Apply,
                    },
                    SagaStep {
                        name: "c".into(),
                        compensation: "undo-c".into(),
                        action: StepAction::Fail,
                    },
                ],
            },
        };
        let cancel = AtomicBool::new(false);
        let out = execute_job(&pool, "pool-test", &job, &cancel);
        assert_eq!(out.draft.status, "failed-compensated");
        assert_eq!(out.draft.saga.completed_steps, vec!["a", "b"]);
        assert_eq!(out.draft.saga.failed_step.as_deref(), Some("c"));
        assert_eq!(
            out.draft.saga.compensations_run,
            vec!["undo-b", "undo-a"],
            "reverse order, failing step not compensated"
        );
        assert_eq!(out.draft.terminal_state, AdmissionState::Failed);
    }

    /// (c) The global cap holds under nested Rayon use, and a
    /// configuration that cannot honour the budget is refused.
    #[test]
    fn nested_rayon_cap_holds_and_over_budget_config_refused() {
        assert!(PoolConfig::explicit(8, 8, 4).is_err());
        let config = PoolConfig::explicit(2, 8, 4).expect("config");
        assert!(config.budget_holds());
        assert_eq!(config.rayon_threads, 2);
        let (pool, _backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
        let job = PoolJob {
            tenant: "t".into(),
            idempotency_key: "probe-1".into(),
            kind: PoolJobKind::ParallelProbe {
                outer: 48,
                inner: 48,
                spin_iters: 4_000,
            },
        };
        let cancel = AtomicBool::new(false);
        let out = execute_job(&pool, "pool-test", &job, &cancel);
        assert_eq!(out.draft.status, "complete");
        let high = pool.probe().high_water();
        assert!(high >= 1);
        assert!(
            high <= 2,
            "nested fan-out oversubscribed: high-water {high} > rayon budget 2"
        );
        assert_eq!(out.draft.summary["cap_held"], serde_json::json!(true));
    }

    /// Quota-aware sizing: a fractional quota floors the cap —
    /// budgeting 2 threads against 1.5 CPUs is the
    /// oversubscription this design removes.
    #[test]
    fn quota_derivation_floors_fractional_quota() {
        let q = QuotaReport {
            effective_cpus: 1.5,
            source: "test".into(),
        };
        let c = PoolConfig::derive(&q, 2, 16);
        assert_eq!(c.parallelism_cap, 1);
        assert_eq!(c.workers, 1);
        assert_eq!(c.rayon_threads, 1);
        assert!(c.budget_holds());

        let q8 = QuotaReport {
            effective_cpus: 8.0,
            source: "test".into(),
        };
        let c8 = PoolConfig::derive(&q8, 2, 16);
        assert_eq!(c8.parallelism_cap, 8);
        assert_eq!(c8.workers, 2);
        assert_eq!(c8.rayon_threads, 4);
        assert!(c8.budget_holds());

        let detected = detect_cpu_quota();
        assert!(detected.effective_cpus > 0.0);
        assert!(!detected.source.is_empty());
        assert!(PoolConfig::auto(16).startup_line().contains("mitred-pool:"));
    }

    /// GPU differential (this host): the dispatched path is
    /// bit-identical to the serial CPU oracle, the backend label
    /// says CPU fallback, and the recorded CUDA proof verifies
    /// through the verdict machinery — while live detection never
    /// claims Proven.
    #[test]
    fn gpu_dispatch_differential_and_provenance() {
        let config = PoolConfig::explicit(1, 8, 2).expect("config");
        let (pool, _backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
        let job = PoolJob {
            tenant: "t".into(),
            idempotency_key: "mc-gpu".into(),
            kind: PoolJobKind::McBatchMeans {
                seed: 0x2026_1225,
                values_len: 50_000,
                batches: 32,
            },
        };
        let cancel = AtomicBool::new(false);
        let out = execute_job(&pool, "pool-test", &job, &cancel);
        assert_eq!(out.draft.status, "complete");
        assert_eq!(
            out.draft.summary["bit_identical_to_serial_oracle"],
            serde_json::json!(true)
        );
        assert!(
            out.draft.backend.starts_with("cpu-fallback"),
            "backend label: {}",
            out.draft.backend
        );
        let proven = &out.draft.summary["cuda_proven_record"];
        assert_eq!(proven["closure_exact"], serde_json::json!([2888, 2888]));
        let rel = proven["mc_rel_err"].as_f64().expect("rel err");
        let tol = proven["tolerance_rel"].as_f64().expect("tolerance");
        assert!(rel <= tol, "recorded proof within its own tolerance");

        assert!(matches!(
            mitred_compute::GpuVerdict::proven_cuda(),
            Ok(mitred_compute::GpuVerdict::Proven { .. })
        ));
        assert!(
            !matches!(
                mitred_compute::detect_gpu(),
                mitred_compute::GpuVerdict::Proven { .. }
            ),
            "live detection must never self-certify"
        );
    }

    /// Determinism: the same job executed against two fresh
    /// stores produces the same result hash and — same genesis,
    /// same draft — the same receipt hash.
    #[tokio::test]
    async fn replay_is_deterministic() {
        let mut receipts = Vec::new();
        for _ in 0..2 {
            let config = PoolConfig::explicit(1, 8, 2).expect("config");
            let (pool, _backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
            let job = PoolJob {
                tenant: "t".into(),
                idempotency_key: "bsm-1".into(),
                kind: PoolJobKind::McBsmPrice {
                    inputs: mitred_mc::BsmInputs {
                        spot: 100.0,
                        strike: 100.0,
                        time_years: 1.0,
                        risk_free: 0.05,
                        volatility: 0.2,
                        vol_log_sd: 0.0,
                        hazard_log_sd: 0.0,
                        correlation: 0.0,
                        calibration_state: mitred_mc::CalibrationState::Uncalibrated,
                    },
                    seed: 42,
                    pairs_per_batch: 2_000,
                    batches: 8,
                    relative_tolerance: 1e-9,
                },
            };
            let receipt = pool.submit(job.clone()).await.expect("admit");
            assert!(matches!(
                pool.store.claim(&receipt.admission_id).await,
                Ok(ClaimOutcome::Claimed)
            ));
            let cancel = AtomicBool::new(false);
            let out = execute_job(&pool, &receipt.admission_id, &job, &cancel);
            assert_eq!(out.draft.status, "complete");
            let outcome = pool.store.finish(out.draft).await.expect("finish");
            receipts.push((outcome.result_sha256, outcome.receipt_hash));
        }
        assert_eq!(receipts[0], receipts[1], "replay must be bit-stable");
    }

    /// CIA/confidentiality at the record layer: the admission
    /// record carries identity + hashes only — no payload fields
    /// exist to leak.
    #[tokio::test]
    async fn admission_record_carries_no_payload() {
        let config = PoolConfig::explicit(1, 8, 2).expect("config");
        let (pool, _backend) = Pool::new(InMemoryStore::default(), config).expect("pool");
        let receipt = pool.submit(mc_job("cia-1")).await.expect("admit");
        let rec = pool.status(&receipt.admission_id).await.expect("record");
        let v = serde_json::to_value(&rec).expect("serialise");
        let obj = v.as_object().expect("object");
        assert_eq!(obj.len(), 7, "exactly the control-plane fields");
        assert!(!obj.contains_key("values"), "no payload field");
        assert_eq!(rec.input_sha256.len(), 64);
        assert_eq!(rec.kind, "mc-batch-means");
    }
}
