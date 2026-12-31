//! PROVENANCE (2026-12-30): lifted by copy (source not moved) from
//! `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/mitred-jobs`
//! into canonical mitred `~/workspace/metis/mitred/crates/mitred-jobs`.
//! Deviations from the source copy, if any, are recorded in
//! `~/workspace/metis/finish/build-queue-dag-wiring-2026-12-30/LIFT-LOG.md`.
//!
//! mitred-jobs — daemonless Apalis lanes (Leo's Tokio + Apalis plan).
//!
//! Native scan migrated first (2026-12-25): connect-scan and native
//! template jobs on Tokio workers, Rayon CPU fan-out inside
//! `spawn_blocking` (never blocking Tokio workers), optional wgpu
//! detection with CPU fallback and identical verdicts. Verify and
//! quantify lanes followed the same day: [`verify_lane`] re-derives
//! reproduction/control/cross-check and `promote_validated` gates in
//! the handler; [`quantify_lane`] runs seeded antithetic FAIR ALE
//! rounds with an inconclusive-debt escalation job chain.
//!
//! Invariants: scope/policy gates in payload AND re-derived in the
//! handler immediately before any probe; at-least-once delivery with
//! `(tenant, idempotency_key)` dedupe; retries only for idempotent
//! probes; write templates (PATCH/PUT/DELETE/POST) held back, never
//! executed; typed shedding at queue-depth bound; wall-clock timeout
//! per job; raw evidence hashed at the job boundary; external claims
//! lead-only (`scoring_allowed=false` until verification gates pass).
//! Backend: Postgres primary (`postgres` feature, CP), HelixDB
//! fallback is design-only (no upstream Apalis backend; custom
//! Backend over theSix L5, AP-labelled). SQLite refused. In-memory
//! backend is prototype/dev only and labelled durable-unproven.

use apalis::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub mod dag_lane;
#[cfg(feature = "postgres")]
pub mod durable;
pub mod pool;
pub mod pool_store;
pub mod quantify_lane;
pub mod verify_lane;

#[cfg(feature = "postgres")]
pub mod pool_pg;
pub use pool::{
    ConcurrencyProbe, DispatchOutcome, Pool, PoolConfig, PoolJob, PoolJobKind, PoolMessage,
    PoolRefusal, PoolStats, QuotaReport, SagaStep, StepAction, SubmitDisposition, SubmitReceipt,
    detect_cpu_quota, dispatch_batch_means,
};
#[cfg(feature = "postgres")]
pub use pool_pg::PgAdmissionStore;
pub use pool_store::{
    AdmissionRecord, AdmissionState, AdmissionStore, AdmitOutcome, ClaimOutcome, InMemoryStore,
    OutcomeDraft, PoolOutcome, SagaRecord, StoreError, genesis_receipt_hash, receipt_hash_for,
};

#[cfg(feature = "postgres")]
pub use quantify_lane::run_quantify_postgres_worker;
pub use quantify_lane::{
    EscalationBudget, HypergraphStratum, QuantifyChainSink, QuantifyJob, QuantifyLedger,
    QuantifyOutcome, QuantityCalibration, SharedQuantifyLedger, check_quantify_enqueue,
    execute_quantify, guidance_hash, handle_quantify, quantify_memory_backend,
    run_quantify_memory_worker,
};
#[cfg(feature = "postgres")]
pub use verify_lane::run_verify_postgres_worker;
pub use verify_lane::{
    LaneTransientError, SharedVerifyLedger, VerifyJob, VerifyLedger, VerifyOutcome, VerifyStep,
    VerifyStepKind, check_verify_enqueue, execute_verify, external_fingerprint, handle_verify,
    run_verify_memory_worker,
};

/// Queue-depth bound per lane; beyond it enqueue sheds typed.
pub const MAX_QUEUE_DEPTH: usize = 256;
/// Wall-clock cap per job attempt.
pub const MAX_JOB_WALL_CLOCK: Duration = Duration::from_secs(60);

/// Typed refusal / shedding reasons. Never a silent drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    ScopeHashMismatch,
    EmptyPolicyVersion,
    SuppressionNotAllowed,
    NonLoopbackTarget(String),
    QueueDepthShed { depth: usize, bound: usize },
    WriteTemplateHeld { method: String },
    Malformed(String),
}

/// Job kind: native connect-scan or native template execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum NativeScanKind {
    ConnectScan {
        /// Loopback `ip:port` literals only.
        targets: Vec<String>,
        timeout_ms: u64,
        threads: usize,
    },
    Template {
        /// Template YAML (native subset).
        yaml: String,
        /// Loopback origin, e.g. `http://127.0.0.1:8080`.
        target: String,
        timeout_ms: u64,
    },
}

/// Typed Apalis job. Payload is a claim, not proof: the handler
/// re-derives scope hash and policy before any probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeScanJob {
    pub tenant: String,
    pub idempotency_key: String,
    /// sha256 of canonical scope (see [`scope_hash`]).
    pub scope_hash: String,
    pub policy_version: String,
    /// Must be false; true refuses by name.
    pub suppression_allowed: bool,
    #[serde(flatten)]
    pub kind: NativeScanKind,
}

/// Canonical scope hash the handler re-derives.
#[must_use]
pub fn scope_hash(tenant: &str, kind: &NativeScanKind) -> String {
    let canonical = match kind {
        NativeScanKind::ConnectScan { targets, .. } => {
            let mut t = targets.clone();
            t.sort();
            t.dedup();
            format!("connect-scan|{tenant}|{}", t.join(","))
        }
        NativeScanKind::Template { yaml, target, .. } => {
            format!(
                "template|{tenant}|{target}|{}",
                hex(&Sha256::digest(yaml.as_bytes()))
            )
        }
    };
    hex(&Sha256::digest(canonical.as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Write methods held back (CAP finding: native PATCH template had
/// no hold-back). Held means zero requests, recorded, never clean.
#[must_use]
pub fn is_write_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "PATCH" | "PUT" | "DELETE" | "POST"
    )
}

/// Outcome recorded at the job boundary, evidence hashed raw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobOutcome {
    pub tenant: String,
    pub idempotency_key: String,
    pub status: String,
    pub refusal: Option<Refusal>,
    /// sha256 of raw evidence JSON, pre-normalisation.
    pub evidence_sha256: String,
    pub evidence: serde_json::Value,
    /// Lead-only until verification gates pass.
    pub scoring_allowed: bool,
    pub gpu: GpuLane,
}

/// GPU lane state: detection optional, verdicts CPU-identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuLane {
    /// No GPU feature / no adapter: CPU path, identical verdicts.
    CpuFallback,
    /// wgpu adapter detected; used only for embarrassingly-parallel
    /// scoring assist, never to change a verdict.
    WgpuDetected { adapter: String },
}

/// Detect wgpu adapter if the `gpu` feature is compiled in.
/// Absence is normal standalone operation, never an error.
#[must_use]
pub fn detect_gpu() -> GpuLane {
    #[cfg(feature = "gpu")]
    {
        let instance = wgpu::Instance::default();
        if let Ok(adapter) =
            pollster_block_on(instance.request_adapter(&wgpu::RequestAdapterOptions::default()))
        {
            return GpuLane::WgpuDetected {
                adapter: adapter.get_info().name,
            };
        }
        GpuLane::CpuFallback
    }
    #[cfg(not(feature = "gpu"))]
    {
        GpuLane::CpuFallback
    }
}

#[cfg(feature = "gpu")]
fn pollster_block_on<F: std::future::Future>(fut: F) -> F::Output {
    // Minimal block_on: wgpu request_adapter is the only await point;
    // avoid a pollster dependency for one call.
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake};
    struct Nop;
    impl Wake for Nop {
        fn wake(self: Arc<Self>) {}
    }
    let waker = Arc::new(Nop).into();
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

/// Shared ledger: dedupe set + outcomes. In production this is the
/// evidence store; the dedupe key is `(tenant, idempotency_key)`.
#[derive(Debug, Default)]
pub struct Ledger {
    seen: HashSet<(String, String)>,
    pub outcomes: Vec<JobOutcome>,
    pub deduped: usize,
    pub queue_depth: usize,
}

pub type SharedLedger = Arc<Mutex<Ledger>>;

/// Typed shedding check before enqueue.
pub fn check_enqueue(ledger: &SharedLedger) -> Result<(), Refusal> {
    let l = ledger.lock().expect("ledger poisoned");
    if l.queue_depth >= MAX_QUEUE_DEPTH {
        return Err(Refusal::QueueDepthShed {
            depth: l.queue_depth,
            bound: MAX_QUEUE_DEPTH,
        });
    }
    Ok(())
}

fn outcome(
    job: &NativeScanJob,
    status: &str,
    refusal: Option<Refusal>,
    evidence: serde_json::Value,
) -> JobOutcome {
    let raw = serde_json::to_vec(&evidence).unwrap_or_default();
    JobOutcome {
        tenant: job.tenant.clone(),
        idempotency_key: job.idempotency_key.clone(),
        status: status.into(),
        refusal,
        evidence_sha256: hex(&Sha256::digest(&raw)),
        evidence,
        scoring_allowed: false,
        gpu: detect_gpu(),
    }
}

/// Gate re-derivation. Returns refusal before any probe exists.
fn gate(job: &NativeScanJob) -> Result<(), Refusal> {
    if job.suppression_allowed {
        return Err(Refusal::SuppressionNotAllowed);
    }
    if job.policy_version.trim().is_empty() {
        return Err(Refusal::EmptyPolicyVersion);
    }
    if job.scope_hash != scope_hash(&job.tenant, &job.kind) {
        return Err(Refusal::ScopeHashMismatch);
    }
    Ok(())
}

/// Execute one job synchronously (called inside `spawn_blocking`).
/// Rayon fan-out lives in `scan_rayon`; templates run serially with
/// write hold-back. Cancellation flag honoured between probes.
pub fn execute(job: &NativeScanJob, cancel: &AtomicBool) -> JobOutcome {
    if let Err(r) = gate(job) {
        return outcome(job, "refused", Some(r), serde_json::json!({}));
    }
    match &job.kind {
        NativeScanKind::ConnectScan {
            targets,
            timeout_ms,
            threads,
        } => {
            let mut addrs: Vec<SocketAddr> = Vec::new();
            for t in targets {
                match t.parse::<SocketAddr>() {
                    Ok(a) if a.ip().is_loopback() => addrs.push(a),
                    Ok(a) => {
                        return outcome(
                            job,
                            "refused",
                            Some(Refusal::NonLoopbackTarget(a.ip().to_string())),
                            serde_json::json!({}),
                        );
                    }
                    Err(e) => {
                        return outcome(
                            job,
                            "refused",
                            Some(Refusal::Malformed(format!("target {t}: {e}"))),
                            serde_json::json!({}),
                        );
                    }
                }
            }
            match mitred_native::connect_scan::scan_rayon(
                &addrs,
                Duration::from_millis(*timeout_ms),
                *threads,
                cancel,
            ) {
                Ok(scan) => outcome(
                    job,
                    if scan.cancelled {
                        "cancelled-partial"
                    } else {
                        "complete"
                    },
                    None,
                    serde_json::to_value(&scan).unwrap_or_default(),
                ),
                Err(e) => outcome(
                    job,
                    "refused",
                    Some(Refusal::Malformed(e.to_string())),
                    serde_json::json!({}),
                ),
            }
        }
        NativeScanKind::Template {
            yaml,
            target,
            timeout_ms,
        } => {
            let template = match mitred_native::nuclei::parse_template(yaml) {
                Ok(t) => t,
                Err(e) => {
                    return outcome(
                        job,
                        "refused",
                        Some(Refusal::Malformed(e.to_string())),
                        serde_json::json!({}),
                    );
                }
            };
            if let Ok(plan) = &template.plan {
                for req in plan {
                    if is_write_method(&req.method) {
                        return outcome(
                            job,
                            "held-write-template",
                            Some(Refusal::WriteTemplateHeld {
                                method: req.method.clone(),
                            }),
                            serde_json::json!({"template_id": template.id, "requests_sent": 0}),
                        );
                    }
                }
            }
            let target = match mitred_native::http::LoopbackTarget::parse(target) {
                Ok(t) => t,
                Err(e) => {
                    return outcome(
                        job,
                        "refused",
                        Some(Refusal::NonLoopbackTarget(e.to_string())),
                        serde_json::json!({}),
                    );
                }
            };
            if cancel.load(Ordering::SeqCst) {
                return outcome(job, "cancelled-partial", None, serde_json::json!({}));
            }
            let result = mitred_native::nuclei::execute(
                &template,
                &target,
                Duration::from_millis(*timeout_ms),
            );
            outcome(
                job,
                "complete",
                None,
                serde_json::json!({"template_outcome": format!("{result:?}")}),
            )
        }
    }
}

/// Apalis handler: dedupe, wall-clock timeout, spawn_blocking so
/// Rayon/native work never blocks Tokio workers. At-least-once:
/// duplicate delivery dedupes, never re-probes.
pub async fn handle(job: NativeScanJob, ledger: Data<SharedLedger>) {
    {
        let mut l = ledger.lock().expect("ledger poisoned");
        if !l
            .seen
            .insert((job.tenant.clone(), job.idempotency_key.clone()))
        {
            l.deduped += 1;
            return;
        }
        l.queue_depth = l.queue_depth.saturating_sub(1);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_flag = cancel.clone();
    let job_for_blocking = job.clone();
    let run = tokio::task::spawn_blocking(move || execute(&job_for_blocking, &cancel_flag));
    let result = tokio::time::timeout(MAX_JOB_WALL_CLOCK, run).await;
    let out = match result {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => outcome(
            &job,
            "error",
            Some(Refusal::Malformed(format!("worker panic: {e}"))),
            serde_json::json!({}),
        ),
        Err(_) => {
            cancel.store(true, Ordering::SeqCst);
            outcome(
                &job,
                "wall-clock-timeout",
                Some(Refusal::Malformed("job wall-clock exceeded".into())),
                serde_json::json!({}),
            )
        }
    };
    ledger.lock().expect("ledger poisoned").outcomes.push(out);
}

/// Run native-scan worker over in-memory backend (prototype/dev,
/// durable-unproven) until shutdown resolves.
pub async fn run_memory_worker<F>(
    backend: MemoryStorage<NativeScanJob>,
    ledger: SharedLedger,
    concurrency: usize,
    shutdown: F,
) where
    F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
{
    let worker = WorkerBuilder::new("native-scan")
        .backend(backend)
        .concurrency(concurrency.clamp(1, 64))
        .parallelize(tokio::spawn)
        .data(ledger)
        .build(handle);
    let _ = worker.run_until(shutdown).await;
}

/// Run native-scan worker over Postgres backend (durable CP queue).
#[cfg(feature = "postgres")]
pub async fn run_postgres_worker<F>(
    backend: apalis_postgres::PostgresStorage<NativeScanJob>,
    ledger: SharedLedger,
    concurrency: usize,
    shutdown: F,
) where
    F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
{
    let worker = WorkerBuilder::new("native-scan")
        .backend(backend)
        .concurrency(concurrency.clamp(1, 64))
        .parallelize(tokio::spawn)
        .data(ledger)
        .build(handle);
    let _ = worker.run_until(shutdown).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn connect_job(targets: Vec<String>, key: &str) -> NativeScanJob {
        let kind = NativeScanKind::ConnectScan {
            targets,
            timeout_ms: 400,
            threads: 4,
        };
        NativeScanJob {
            tenant: "t1".into(),
            idempotency_key: key.into(),
            scope_hash: scope_hash("t1", &kind),
            policy_version: "policy-2026-12-25".into(),
            suppression_allowed: false,
            kind,
        }
    }

    fn listener(banner: Option<&'static [u8]>) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                if let Ok(mut c) = conn
                    && let Some(b) = banner
                {
                    let _ = c.write_all(b);
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn apalis_lane_dedupes_refuses_and_completes() {
        let open = listener(Some(b"SSH-2.0-FixtureSSH_9.9\r\n"));
        let ledger: SharedLedger = Arc::new(Mutex::new(Ledger::default()));
        let mut storage = MemoryStorage::new();
        let good = connect_job(vec![open.to_string()], "a");
        let mut forged = connect_job(vec![open.to_string()], "b");
        forged.scope_hash = "deadbeef".into();
        let public = connect_job(vec!["192.0.2.1:80".into()], "c");
        for job in [good.clone(), good, forged, public] {
            ledger.lock().unwrap().queue_depth += 1;
            storage.push(job).await.expect("push");
        }
        run_memory_worker(storage, ledger.clone(), 2, async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            Ok::<(), std::io::Error>(())
        })
        .await;
        let l = ledger.lock().unwrap();
        assert_eq!(l.deduped, 1, "duplicate delivery deduped");
        assert_eq!(l.outcomes.len(), 3);
        let complete = l.outcomes.iter().find(|o| o.status == "complete").unwrap();
        assert!(!complete.scoring_allowed);
        assert_eq!(complete.evidence_sha256.len(), 64);
        assert!(
            l.outcomes
                .iter()
                .any(|o| o.refusal == Some(Refusal::ScopeHashMismatch))
        );
        assert!(
            l.outcomes
                .iter()
                .any(|o| matches!(o.refusal, Some(Refusal::NonLoopbackTarget(_))))
        );
    }

    #[test]
    fn write_template_held_zero_requests() {
        let yaml = "id: mass-assign\ninfo: {name: x, severity: high}\nhttp:\n  - method: PATCH\n    path: ['{{BaseURL}}/items']\n    matchers:\n      - type: status\n        status: [200]\n";
        let kind = NativeScanKind::Template {
            yaml: yaml.into(),
            target: "http://127.0.0.1:9".into(),
            timeout_ms: 200,
        };
        let job = NativeScanJob {
            tenant: "t1".into(),
            idempotency_key: "w".into(),
            scope_hash: scope_hash("t1", &kind),
            policy_version: "policy-2026-12-25".into(),
            suppression_allowed: false,
            kind,
        };
        let out = execute(&job, &AtomicBool::new(false));
        assert_eq!(out.status, "held-write-template");
        assert_eq!(
            out.refusal,
            Some(Refusal::WriteTemplateHeld {
                method: "PATCH".into()
            })
        );
        assert_eq!(out.evidence["requests_sent"], 0);
    }

    #[test]
    fn suppression_and_shedding_refuse_typed() {
        let mut job = connect_job(vec!["127.0.0.1:9".into()], "s");
        job.suppression_allowed = true;
        let out = execute(&job, &AtomicBool::new(false));
        assert_eq!(out.refusal, Some(Refusal::SuppressionNotAllowed));
        let ledger: SharedLedger = Arc::new(Mutex::new(Ledger {
            queue_depth: MAX_QUEUE_DEPTH,
            ..Default::default()
        }));
        assert!(matches!(
            check_enqueue(&ledger),
            Err(Refusal::QueueDepthShed { .. })
        ));
    }

    #[test]
    fn gpu_absent_cpu_fallback() {
        // No GPU requirement standalone; feature-off always fallback.
        #[cfg(not(feature = "gpu"))]
        assert_eq!(detect_gpu(), GpuLane::CpuFallback);
    }
}
