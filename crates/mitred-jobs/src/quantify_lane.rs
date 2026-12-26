//! Quantify lane as daemonless Apalis jobs (Leo, 2026-12-25).
//!
//! One job is one escalation round of FAIR ALE estimation: seeded
//! antithetic Monte Carlo (`mitred-mc`) over hypergraph-guided
//! coupling strata, Rayon batch fan-out inside `spawn_blocking` with
//! ordered deterministic reduction (serial and parallel bit-
//! identical), optional wgpu detection with CPU fallback — verdicts
//! are CPU-identical; a detected adapter is never dispatched to
//! change a number, and any future GPU lane must state its tolerance
//! against the CPU oracle before it may report.
//!
//! Inconclusive is a debt, not a verdict: an inconclusive round
//! emits the next escalation job (pairs multiplied by the growth
//! factor, capped at the million-path fallback ceiling
//! [`mitred_mc::MAX_PATHS`]) and the worker enqueues it on the same
//! backend. Budget exhaustion returns the best-effort estimate with
//! interval, provenance and calibration state per quantity — never
//! a bare inconclusive, never a convergence claim not earned.
//! Calibration is worst-of-inputs; more paths never raise it.
//!
//! Backend: Postgres primary (CP, `postgres` feature), HelixDB
//! fallback design-only AP-labelled, SQLite refused. In-memory
//! backend prototype/dev, durable-unproven. At-least-once with
//! `(tenant, idempotency_key)` terminal dedupe; seeded computation
//! is idempotent, so transient failures may retry.

use apalis::prelude::*;
use mitred_mc::{CalibrationState, ConvergenceVerdict, McConfig, normal_cdf, run_antithetic};
use mitred_quantify::{Distribution, FindingQuantification};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::verify_lane::LaneTransientError;
use crate::{GpuLane, MAX_QUEUE_DEPTH, Refusal, detect_gpu, hex};

/// Wall-clock cap per quantify attempt (million-path round budget).
pub const MAX_QUANTIFY_WALL_CLOCK: Duration = Duration::from_secs(600);
/// Hard attempt bound; payload may ask for fewer, never more.
pub const MAX_QUANTIFY_ATTEMPTS: u32 = 5;

/// Calibration provenance for one named quantity. Every quantity in
/// the estimate carries its own state; the estimate carries the
/// worst of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuantityCalibration {
    /// `lef`, `lm_primary`, `lm_secondary`, or a control id.
    pub name: String,
    pub state: CalibrationState,
    pub provenance: String,
}

/// One hypergraph coupling stratum: a scenario class (e.g. hub
/// blast-radius band) with mixture weight and loss multiplier.
/// Weights are probabilities and must sum to 1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HypergraphStratum {
    pub name: String,
    pub weight: f64,
    pub loss_multiplier: f64,
}

/// Canonical hash of the guidance strata, re-derived in the handler.
#[must_use]
pub fn guidance_hash(strata: &[HypergraphStratum]) -> String {
    let mut sorted: Vec<&HypergraphStratum> = strata.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let canonical = sorted
        .iter()
        .map(|s| format!("{}|{:.17}|{:.17}", s.name, s.weight, s.loss_multiplier))
        .collect::<Vec<_>>()
        .join(";");
    hex(&Sha256::digest(canonical.as_bytes()))
}

/// Escalation budget for the inconclusive-debt job chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationBudget {
    pub round: u32,
    pub max_rounds: u32,
    pub growth_factor: u64,
    /// Hard cap on paths in any round; never above the million-path
    /// fallback ceiling.
    pub max_paths_per_round: u64,
    pub require_converged: bool,
}

impl Default for EscalationBudget {
    fn default() -> Self {
        Self {
            round: 0,
            max_rounds: 6,
            growth_factor: 4,
            max_paths_per_round: mitred_mc::MAX_PATHS,
            require_converged: false,
        }
    }
}

/// Typed Apalis quantify job: one escalation round.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuantifyJob {
    pub tenant: String,
    /// Chain identity; round keys derive as `{chain_id}:r{round}`.
    pub chain_id: String,
    pub idempotency_key: String,
    pub policy_version: String,
    /// Must be false; true refuses by name.
    pub suppression_allowed: bool,
    pub finding: FindingQuantification,
    pub currency: String,
    pub seed: u64,
    pub pairs_per_batch: u64,
    pub batches: u64,
    pub relative_tolerance: f64,
    /// Rayon batch fan-out; ordered reduction, bit-identical either way.
    pub parallel: bool,
    pub calibration: Vec<QuantityCalibration>,
    pub strata: Vec<HypergraphStratum>,
    /// Re-derived in the handler; forged guidance refuses.
    pub guidance_hash: String,
    pub escalation: EscalationBudget,
    /// What empirical evidence would settle this estimate.
    pub settles_with: String,
    /// Stated tolerance a future GPU lane must meet vs CPU oracle.
    /// Recorded now; GPU dispatch does not exist yet.
    pub gpu_tolerance: Option<f64>,
    pub max_attempts: u32,
}

impl QuantifyJob {
    fn mc_config(&self) -> McConfig {
        McConfig {
            seed: self.seed,
            pairs_per_batch: self.pairs_per_batch,
            batches: self.batches,
            relative_tolerance: self.relative_tolerance,
            parallel: self.parallel,
        }
    }

    /// Next escalation round, if budget remains. Pairs grow; the
    /// million-path ceiling binds before any larger claim.
    #[must_use]
    pub fn next_round(&self) -> Option<QuantifyJob> {
        let esc = self.escalation;
        if esc.round >= esc.max_rounds {
            return None;
        }
        let next_pairs = self.pairs_per_batch.checked_mul(esc.growth_factor)?;
        let next_paths = next_pairs.checked_mul(self.batches)?.checked_mul(2)?;
        if next_paths > esc.max_paths_per_round.min(mitred_mc::MAX_PATHS) {
            return None;
        }
        let mut next = self.clone();
        next.escalation.round += 1;
        next.pairs_per_batch = next_pairs;
        next.idempotency_key = format!("{}:r{}", self.chain_id, next.escalation.round);
        Some(next)
    }
}

/// Terminal quantify outcome for one round, evidence hashed raw.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantifyOutcome {
    pub tenant: String,
    pub idempotency_key: String,
    pub chain_id: String,
    pub finding_id: String,
    pub round: u32,
    /// complete-converged | inconclusive-debt-escalated |
    /// inconclusive-debt-exhausted | refused
    pub status: String,
    pub refusal: Option<Refusal>,
    pub refusals: Vec<String>,
    pub attempts: u32,
    /// FAIR ALE mean (currency/year); `None` only on refusal.
    pub ale_mean: Option<f64>,
    pub ci95_low: Option<f64>,
    pub ci95_high: Option<f64>,
    pub quantiles: Vec<(f64, f64)>,
    pub var95: Option<f64>,
    pub cvar95: Option<f64>,
    pub residual_ale_mean: Option<f64>,
    pub paths_run: u64,
    pub pairs: u64,
    pub seed: u64,
    pub currency: String,
    /// CONVERGED | BEST_EFFORT_INCONCLUSIVE | REFUSED
    pub confidence_label: String,
    /// Worst-of-inputs calibration; paths never raise it.
    pub calibration_state: String,
    pub per_quantity_calibration: Vec<QuantityCalibration>,
    pub guidance_hash: String,
    pub gpu: GpuLane,
    /// cpu-fallback-identical | detected-not-dispatched-cpu-identical
    pub gpu_verdict: String,
    pub gpu_tolerance: Option<f64>,
    pub settles_with: String,
    /// Next escalation job when inconclusive debt remains.
    pub next_job: Option<Box<QuantifyJob>>,
    pub evidence_sha256: String,
    pub evidence: serde_json::Value,
}

/// Ledger: terminal dedupe, attempt counts, chain enqueue record.
#[derive(Debug, Default)]
pub struct QuantifyLedger {
    terminal: HashSet<(String, String)>,
    claimed: HashSet<(String, String)>,
    attempts: HashMap<(String, String), u32>,
    pub outcomes: Vec<QuantifyOutcome>,
    pub deduped: usize,
    pub executions: usize,
    pub chained: usize,
    pub queue_depth: usize,
}

pub type SharedQuantifyLedger = Arc<Mutex<QuantifyLedger>>;

/// Typed shedding check before enqueue.
pub fn check_quantify_enqueue(ledger: &SharedQuantifyLedger) -> Result<(), Refusal> {
    let l = ledger.lock().expect("quantify ledger poisoned");
    if l.queue_depth >= MAX_QUEUE_DEPTH {
        return Err(Refusal::QueueDepthShed {
            depth: l.queue_depth,
            bound: MAX_QUEUE_DEPTH,
        });
    }
    Ok(())
}

/// Where escalation next-round jobs go. Same backend as the worker:
/// memory (shared handle) or Postgres (cloneable storage).
/// Construct a paired in-memory quantify backend + cloneable push
/// sink. The sink is what the handler enqueues escalation rounds
/// through; caller clones it to push initial jobs.
#[must_use]
pub fn quantify_memory_backend() -> (MemoryStorage<QuantifyJob>, MemorySink<QuantifyJob>) {
    use futures_util::SinkExt;
    let (sender, receiver) = futures_channel::mpsc::unbounded::<Task<QuantifyJob>>();
    let boxed = Box::new(sender.sink_map_err(MemoryStorageError::from))
        as Box<
            dyn futures_sink::Sink<Task<QuantifyJob>, Error = MemoryStorageError>
                + Send
                + Sync
                + Unpin,
        >;
    let sink = MemorySink::new(Arc::new(futures_util::lock::Mutex::new(boxed)));
    let storage = MemoryStorage::new_with(sink.clone(), Box::pin(receiver));
    (storage, sink)
}

#[derive(Clone)]
pub enum QuantifyChainSink {
    None,
    Memory(MemorySink<QuantifyJob>),
    #[cfg(feature = "postgres")]
    Postgres(apalis_postgres::PostgresStorage<QuantifyJob>),
}

impl QuantifyChainSink {
    async fn enqueue(&self, job: QuantifyJob) -> Result<(), String> {
        match self {
            QuantifyChainSink::None => Err("no chain sink configured".into()),
            QuantifyChainSink::Memory(memory_sink) => {
                use futures_util::SinkExt;
                let mut sink = memory_sink.clone();
                sink.send(TaskBuilder::new(job).build())
                    .await
                    .map_err(|e| e.to_string())
            }
            #[cfg(feature = "postgres")]
            QuantifyChainSink::Postgres(storage) => {
                let mut sink = storage.clone();
                sink.push(job).await.map_err(|e| e.to_string())
            }
        }
    }
}

fn validate_distribution(name: &str, d: &Distribution, refusals: &mut Vec<String>) {
    let bad = |refusals: &mut Vec<String>, why: &str| {
        refusals.push(format!("InvalidDistribution({name}: {why})"));
    };
    match *d {
        Distribution::Lognormal { median, sigma } => {
            if !median.is_finite() || median <= 0.0 {
                bad(refusals, "median must be positive finite");
            }
            if !sigma.is_finite() || sigma < 0.0 {
                bad(refusals, "sigma must be non-negative finite");
            }
        }
        Distribution::Triangular { min, mode, max } => {
            if ![min, mode, max].iter().all(|v| v.is_finite()) {
                bad(refusals, "bounds must be finite");
            } else if min < 0.0 || mode < min || max < mode {
                bad(refusals, "require 0 <= min <= mode <= max");
            }
        }
        Distribution::Normal { mean, std_dev } => {
            if !mean.is_finite() || !std_dev.is_finite() || std_dev < 0.0 {
                bad(refusals, "mean finite, std_dev non-negative finite");
            }
        }
        Distribution::Point(value) => {
            if !value.is_finite() || value < 0.0 {
                bad(refusals, "point must be non-negative finite");
            }
        }
    }
}

/// Envelope/input gates re-derived in the handler.
fn gate_refusals(job: &QuantifyJob) -> Vec<String> {
    let mut refusals = Vec::new();
    if job.suppression_allowed {
        refusals.push("SuppressionNeverAllowed".into());
    }
    if job.policy_version.trim().is_empty() {
        refusals.push("EmptyPolicyVersion".into());
    }
    if job.chain_id.trim().is_empty() || job.currency.trim().is_empty() {
        refusals.push("EmptyChainOrCurrency".into());
    }
    if job.settles_with.trim().is_empty() {
        refusals.push("MissingSettlesWith".into());
    }
    if job.max_attempts == 0 || job.max_attempts > MAX_QUANTIFY_ATTEMPTS {
        refusals.push("MaxAttemptsOutOfRange".into());
    }
    if job.idempotency_key != format!("{}:r{}", job.chain_id, job.escalation.round) {
        refusals.push("IdempotencyKeyNotChainDerived".into());
    }
    validate_distribution("lef", &job.finding.lef, &mut refusals);
    validate_distribution("lm_primary", &job.finding.lm.primary, &mut refusals);
    validate_distribution("lm_secondary", &job.finding.lm.secondary, &mut refusals);
    for control in &job.finding.controls {
        for (label, mult) in [
            ("lef_multiplier", control.lef_multiplier),
            ("lm_multiplier", control.lm_multiplier),
        ] {
            if !mult.is_finite() || mult <= 0.0 || mult > 1.0 {
                refusals.push(format!(
                    "InvalidControlMultiplier({}:{label})",
                    control.control_id
                ));
            }
        }
    }
    // Per-quantity calibration: required names, stated provenance.
    let mut required = vec!["lef", "lm_primary", "lm_secondary"];
    required.extend(job.finding.controls.iter().map(|c| c.control_id.as_str()));
    for name in required {
        match job.calibration.iter().find(|q| q.name == name) {
            None => refusals.push(format!("MissingCalibration({name})")),
            Some(q) if q.provenance.trim().is_empty() => {
                refusals.push(format!("MissingCalibrationProvenance({name})"));
            }
            Some(_) => {}
        }
    }
    // Hypergraph guidance: strata are a probability mixture.
    if job.strata.is_empty() {
        refusals.push("EmptyHypergraphStrata".into());
    }
    let mut names = HashSet::new();
    let mut weight_sum = 0.0;
    for s in &job.strata {
        if s.name.trim().is_empty() || !names.insert(s.name.clone()) {
            refusals.push(format!("InvalidStratumName({})", s.name));
        }
        if !s.weight.is_finite() || s.weight <= 0.0 {
            refusals.push(format!("InvalidStratumWeight({})", s.name));
        }
        if !s.loss_multiplier.is_finite() || s.loss_multiplier < 0.0 {
            refusals.push(format!("InvalidStratumMultiplier({})", s.name));
        }
        weight_sum += s.weight;
    }
    if !job.strata.is_empty() && (weight_sum - 1.0).abs() > 1e-9 {
        refusals.push(format!("StratumWeightsDoNotSumToOne({weight_sum})"));
    }
    if job.guidance_hash != guidance_hash(&job.strata) {
        refusals.push("GuidanceHashMismatch".into());
    }
    // Escalation budget + million-path ceiling.
    let esc = job.escalation;
    if esc.growth_factor < 2 {
        refusals.push("EscalationGrowthTooSmall".into());
    }
    if esc.max_paths_per_round == 0 || esc.max_paths_per_round > mitred_mc::MAX_PATHS {
        refusals.push("MaxPathsAboveMillionPathCeiling".into());
    }
    let config = job.mc_config();
    if let Err(e) = config.validate() {
        refusals.push(format!("InvalidMcConfig({e})"));
    } else if config.paths() > esc.max_paths_per_round {
        refusals.push("RoundPathsAboveBudget".into());
    }
    if let Some(tol) = job.gpu_tolerance
        && (!tol.is_finite() || tol < 0.0)
    {
        refusals.push("InvalidGpuTolerance".into());
    }
    refusals.sort();
    refusals.dedup();
    refusals
}

/// Sample a distribution from a standard-normal shock, so antithetic
/// pairs (z, -z) are meaningful for every family.
fn distribution_from_z(d: &Distribution, z: f64) -> f64 {
    match *d {
        Distribution::Lognormal { median, sigma } => (median.ln() + sigma * z).exp(),
        Distribution::Normal { mean, std_dev } => (mean + std_dev * z).max(0.0),
        Distribution::Point(value) => value,
        Distribution::Triangular { min, mode, max } => {
            if max <= min {
                return mode;
            }
            let u = normal_cdf(z).clamp(1e-12, 1.0 - 1e-12);
            let c = (mode - min) / (max - min);
            if u < c {
                min + (u * (max - min) * (mode - min)).sqrt()
            } else {
                max - ((1.0 - u) * (max - min) * (max - mode)).sqrt()
            }
        }
    }
}

fn stratum_multiplier(strata: &[HypergraphStratum], z: f64) -> f64 {
    let u = normal_cdf(z).clamp(0.0, 1.0 - f64::EPSILON);
    let mut cumulative = 0.0;
    for s in strata {
        cumulative += s.weight;
        if u < cumulative {
            return s.loss_multiplier;
        }
    }
    strata.last().map_or(1.0, |s| s.loss_multiplier)
}

fn refused_outcome(job: &QuantifyJob, refusals: Vec<String>, attempts: u32) -> QuantifyOutcome {
    let refusal = if refusals.iter().any(|r| r == "SuppressionNeverAllowed") {
        Some(Refusal::SuppressionNotAllowed)
    } else {
        Some(Refusal::Malformed(refusals.join("; ")))
    };
    let evidence = serde_json::json!({
        "finding_id": job.finding.finding_id,
        "status": "refused",
        "refusals": refusals,
        "round": job.escalation.round,
    });
    let raw = serde_json::to_vec(&evidence).unwrap_or_default();
    QuantifyOutcome {
        tenant: job.tenant.clone(),
        idempotency_key: job.idempotency_key.clone(),
        chain_id: job.chain_id.clone(),
        finding_id: job.finding.finding_id.clone(),
        round: job.escalation.round,
        status: "refused".into(),
        refusal,
        refusals,
        attempts,
        ale_mean: None,
        ci95_low: None,
        ci95_high: None,
        quantiles: Vec::new(),
        var95: None,
        cvar95: None,
        residual_ale_mean: None,
        paths_run: 0,
        pairs: 0,
        seed: job.seed,
        currency: job.currency.clone(),
        confidence_label: "REFUSED".into(),
        calibration_state: CalibrationState::worst_of(
            &job.calibration.iter().map(|q| q.state).collect::<Vec<_>>(),
        )
        .label()
        .into(),
        per_quantity_calibration: job.calibration.clone(),
        guidance_hash: job.guidance_hash.clone(),
        gpu: detect_gpu(),
        gpu_verdict: "cpu-fallback-identical".into(),
        gpu_tolerance: job.gpu_tolerance,
        settles_with: job.settles_with.clone(),
        next_job: None,
        evidence_sha256: hex(&Sha256::digest(&raw)),
        evidence,
    }
}

/// Execute one quantify round synchronously (called inside
/// `spawn_blocking`; Rayon fan-out lives in `mitred-mc` batch
/// execution with ordered reduction).
pub fn execute_quantify(job: &QuantifyJob, attempt: u32) -> QuantifyOutcome {
    let refusals = gate_refusals(job);
    if !refusals.is_empty() {
        return refused_outcome(job, refusals, attempt);
    }
    let calibration_state =
        CalibrationState::worst_of(&job.calibration.iter().map(|q| q.state).collect::<Vec<_>>());
    let finding = job.finding.clone();
    let strata = job.strata.clone();
    let summary = run_antithetic(4, &job.mc_config(), calibration_state, |z| {
        let lef = distribution_from_z(&finding.lef, z[0]).max(0.0);
        let primary = distribution_from_z(&finding.lm.primary, z[1]).max(0.0);
        let secondary = distribution_from_z(&finding.lm.secondary, z[2]).max(0.0);
        let multiplier = stratum_multiplier(&strata, z[3]);
        let ale = lef * (primary + secondary) * multiplier;
        if ale.is_finite() {
            Ok(ale)
        } else {
            Err(mitred_mc::McError::InvalidInput(
                "non-finite ALE path".into(),
            ))
        }
    });
    let summary = match summary {
        Ok(s) => s,
        Err(e) => return refused_outcome(job, vec![format!("McRefused({e})")], attempt),
    };
    let d = &summary.diagnostics;
    let converged = d.verdict == ConvergenceVerdict::Converged;
    let next_job = if converged { None } else { job.next_round() };
    let status = if converged {
        "complete-converged"
    } else if next_job.is_some() {
        "inconclusive-debt-escalated"
    } else {
        "inconclusive-debt-exhausted"
    };
    let residual_factor: f64 = job
        .finding
        .controls
        .iter()
        .map(|c| c.lef_multiplier * c.lm_multiplier)
        .product();
    let gpu = detect_gpu();
    let gpu_verdict = match &gpu {
        GpuLane::CpuFallback => "cpu-fallback-identical",
        GpuLane::WgpuDetected { .. } => "detected-not-dispatched-cpu-identical",
    }
    .to_string();
    let quantiles: Vec<(f64, f64)> = summary
        .quantiles
        .iter()
        .map(|q| (q.level, q.value))
        .collect();
    let evidence = serde_json::json!({
        "finding_id": job.finding.finding_id,
        "status": status,
        "round": job.escalation.round,
        "ale_mean": summary.mean,
        "ci95": [d.ci95_low, d.ci95_high],
        "quantiles": quantiles,
        "var95": summary.var95,
        "cvar95": summary.cvar95,
        "residual_ale_mean": summary.mean * residual_factor,
        "paths_run": d.paths_run,
        "pairs": d.pairs,
        "seed": job.seed,
        "currency": job.currency,
        "verdict_reason": d.verdict_reason,
        "calibration_state": calibration_state.label(),
        "per_quantity_calibration": job.calibration,
        "guidance_hash": job.guidance_hash,
        "gpu_verdict": gpu_verdict,
        "gpu_tolerance": job.gpu_tolerance,
        "settles_with": job.settles_with,
        "next_round": next_job.as_ref().map(|n| n.escalation.round),
    });
    let raw = serde_json::to_vec(&evidence).unwrap_or_default();
    QuantifyOutcome {
        tenant: job.tenant.clone(),
        idempotency_key: job.idempotency_key.clone(),
        chain_id: job.chain_id.clone(),
        finding_id: job.finding.finding_id.clone(),
        round: job.escalation.round,
        status: status.into(),
        refusal: None,
        refusals: Vec::new(),
        attempts: attempt,
        ale_mean: Some(summary.mean),
        ci95_low: Some(d.ci95_low),
        ci95_high: Some(d.ci95_high),
        quantiles,
        var95: Some(summary.var95),
        cvar95: Some(summary.cvar95),
        residual_ale_mean: Some(summary.mean * residual_factor),
        paths_run: d.paths_run,
        pairs: d.pairs,
        seed: job.seed,
        currency: job.currency.clone(),
        confidence_label: if converged {
            "CONVERGED".into()
        } else {
            "BEST_EFFORT_INCONCLUSIVE".into()
        },
        calibration_state: calibration_state.label().into(),
        per_quantity_calibration: job.calibration.clone(),
        guidance_hash: job.guidance_hash.clone(),
        gpu,
        gpu_verdict,
        gpu_tolerance: job.gpu_tolerance,
        settles_with: job.settles_with.clone(),
        next_job: next_job.map(Box::new),
        evidence_sha256: hex(&Sha256::digest(&raw)),
        evidence,
    }
}

/// Apalis handler: terminal dedupe, attempt counting, wall-clock
/// timeout in `spawn_blocking`, escalation next-round enqueue on
/// the same backend, transient panic/timeout returned for retry
/// (seeded computation is idempotent).
pub async fn handle_quantify(
    job: QuantifyJob,
    ledger: Data<SharedQuantifyLedger>,
    sink: Data<QuantifyChainSink>,
) -> Result<(), LaneTransientError> {
    let attempt = {
        let mut l = ledger.lock().expect("quantify ledger poisoned");
        let key = (job.tenant.clone(), job.idempotency_key.clone());
        if l.terminal.contains(&key) || l.claimed.contains(&key) {
            // Terminal duplicate, or duplicate delivered while the
            // first attempt is in flight: dedupe, never re-execute.
            l.deduped += 1;
            return Ok(());
        }
        l.claimed.insert(key.clone());
        let attempt = l.attempts.entry(key).or_insert(0);
        *attempt += 1;
        let attempt = *attempt;
        l.executions += 1;
        l.queue_depth = l.queue_depth.saturating_sub(1);
        attempt
    };
    let job_for_blocking = job.clone();
    let run = tokio::task::spawn_blocking(move || execute_quantify(&job_for_blocking, attempt));
    let result = tokio::time::timeout(MAX_QUANTIFY_WALL_CLOCK, run).await;
    let out = match result {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => {
            if attempt < job.max_attempts {
                ledger
                    .lock()
                    .expect("quantify ledger poisoned")
                    .claimed
                    .remove(&(job.tenant.clone(), job.idempotency_key.clone()));
                return Err(LaneTransientError(format!("worker panic: {e}")));
            }
            refused_outcome(&job, vec![format!("WorkerPanicExhausted({e})")], attempt)
        }
        Err(_) => {
            if attempt < job.max_attempts {
                ledger
                    .lock()
                    .expect("quantify ledger poisoned")
                    .claimed
                    .remove(&(job.tenant.clone(), job.idempotency_key.clone()));
                return Err(LaneTransientError("quantify wall-clock exceeded".into()));
            }
            refused_outcome(&job, vec!["WallClockExceeded".into()], attempt)
        }
    };
    // Escalation chain: enqueue next round before recording terminal,
    // so a crash between the two re-delivers this round and dedupe
    // plus chain-derived keys keep the chain single.
    if let Some(next) = &out.next_job {
        match sink.enqueue((**next).clone()).await {
            Ok(()) => {
                ledger.lock().expect("quantify ledger poisoned").chained += 1;
            }
            Err(e) => {
                // Chain enqueue failure is transient for this round:
                // do not record terminal, let retry re-attempt. The
                // seeded round recomputes identically.
                if attempt < job.max_attempts {
                    ledger
                        .lock()
                        .expect("quantify ledger poisoned")
                        .claimed
                        .remove(&(job.tenant.clone(), job.idempotency_key.clone()));
                    return Err(LaneTransientError(format!("chain enqueue: {e}")));
                }
                let mut exhausted = out.clone();
                exhausted.status = "inconclusive-debt-exhausted".into();
                exhausted.refusals = vec![format!("ChainEnqueueFailed({e})")];
                exhausted.next_job = None;
                let mut l = ledger.lock().expect("quantify ledger poisoned");
                l.terminal
                    .insert((job.tenant.clone(), job.idempotency_key.clone()));
                l.outcomes.push(exhausted);
                return Ok(());
            }
        }
    }
    let mut l = ledger.lock().expect("quantify ledger poisoned");
    l.terminal
        .insert((job.tenant.clone(), job.idempotency_key.clone()));
    l.outcomes.push(out);
    Ok(())
}

/// Run quantify worker over shared in-memory backend (prototype/dev,
/// durable-unproven). Caller keeps a clone to push jobs; handler
/// enqueues escalation rounds through the same shared handle.
pub async fn run_quantify_memory_worker<F>(
    backend: MemoryStorage<QuantifyJob>,
    chain_sink: MemorySink<QuantifyJob>,
    ledger: SharedQuantifyLedger,
    concurrency: usize,
    shutdown: F,
) where
    F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
{
    let sink = QuantifyChainSink::Memory(chain_sink);
    let worker = WorkerBuilder::new("quantify")
        // Wake periodically so escalation rounds enqueued mid-run
        // are picked up promptly, not only at startup poll.
        .backend(backend.poll_with_interval(Duration::from_millis(50)))
        .concurrency(concurrency.clamp(1, 64))
        .parallelize(tokio::spawn)
        .retry(RetryPolicy::retries((MAX_QUANTIFY_ATTEMPTS - 1) as usize))
        .data(ledger)
        .data(sink)
        .build(handle_quantify);
    let _ = worker.run_until(shutdown).await;
}

/// Run quantify worker over Postgres backend (durable CP queue);
/// escalation rounds enqueue through a cloned storage handle.
#[cfg(feature = "postgres")]
pub async fn run_quantify_postgres_worker<F>(
    backend: apalis_postgres::PostgresStorage<QuantifyJob>,
    ledger: SharedQuantifyLedger,
    concurrency: usize,
    shutdown: F,
) where
    F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
{
    let sink = QuantifyChainSink::Postgres(backend.clone());
    let worker = WorkerBuilder::new("quantify")
        .backend(backend)
        .concurrency(concurrency.clamp(1, 64))
        .parallelize(tokio::spawn)
        .retry(RetryPolicy::retries((MAX_QUANTIFY_ATTEMPTS - 1) as usize))
        .data(ledger)
        .data(sink)
        .build(handle_quantify);
    let _ = worker.run_until(shutdown).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitred_quantify::{ControlEffect, InputQuality, LossMagnitude};

    fn strata() -> Vec<HypergraphStratum> {
        vec![
            HypergraphStratum {
                name: "hub".into(),
                weight: 0.25,
                loss_multiplier: 2.0,
            },
            HypergraphStratum {
                name: "leaf".into(),
                weight: 0.75,
                loss_multiplier: 1.0,
            },
        ]
    }

    fn job() -> QuantifyJob {
        let strata = strata();
        QuantifyJob {
            tenant: "t1".into(),
            chain_id: "q1".into(),
            idempotency_key: "q1:r0".into(),
            policy_version: "policy-2026-12-25".into(),
            suppression_allowed: false,
            finding: FindingQuantification {
                finding_id: "X1".into(),
                lef: Distribution::Lognormal {
                    median: 0.5,
                    sigma: 0.5,
                },
                lm: LossMagnitude {
                    primary: Distribution::Triangular {
                        min: 10_000.0,
                        mode: 50_000.0,
                        max: 200_000.0,
                    },
                    secondary: Distribution::Point(5_000.0),
                },
                controls: vec![ControlEffect {
                    control_id: "AC-2".into(),
                    lef_multiplier: 0.5,
                    lm_multiplier: 0.8,
                }],
                input_quality: InputQuality::Estimated,
            },
            currency: "EUR".into(),
            seed: 42,
            pairs_per_batch: 512,
            batches: 8,
            relative_tolerance: 0.05,
            parallel: true,
            calibration: ["lef", "lm_primary", "lm_secondary", "AC-2"]
                .into_iter()
                .map(|name| QuantityCalibration {
                    name: name.into(),
                    state: if name == "lef" {
                        CalibrationState::Uncalibrated
                    } else {
                        CalibrationState::FittedUnverified
                    },
                    provenance: "fixture provenance".into(),
                })
                .collect(),
            guidance_hash: guidance_hash(&strata),
            strata,
            escalation: EscalationBudget::default(),
            settles_with: "settled loss outcomes".into(),
            gpu_tolerance: Some(1e-9),
            max_attempts: 3,
        }
    }

    #[test]
    fn fair_ale_round_reports_calibration_per_quantity() {
        let out = execute_quantify(&job(), 1);
        assert!(out.ale_mean.is_some_and(|m| m > 0.0), "{out:?}");
        assert_eq!(out.calibration_state, "UNCALIBRATED");
        assert_eq!(out.per_quantity_calibration.len(), 4);
        assert!(out.residual_ale_mean.unwrap() < out.ale_mean.unwrap());
        assert!(out.cvar95.unwrap() >= out.var95.unwrap());
        assert_eq!(out.paths_run, 8192);
        assert_eq!(out.evidence_sha256.len(), 64);
        #[cfg(not(feature = "gpu"))]
        assert_eq!(out.gpu_verdict, "cpu-fallback-identical");
    }

    #[test]
    fn serial_and_rayon_parallel_bit_identical() {
        let parallel = execute_quantify(&job(), 1);
        let mut serial_job = job();
        serial_job.parallel = false;
        let serial = execute_quantify(&serial_job, 1);
        assert_eq!(parallel.ale_mean, serial.ale_mean);
        assert_eq!(parallel.quantiles, serial.quantiles);
        assert_eq!(parallel.ci95_low, serial.ci95_low);
    }

    #[test]
    fn inconclusive_round_emits_escalation_next_job() {
        let mut j = job();
        j.relative_tolerance = 1e-9;
        j.pairs_per_batch = 16;
        let out = execute_quantify(&j, 1);
        assert_eq!(out.status, "inconclusive-debt-escalated");
        assert_eq!(out.confidence_label, "BEST_EFFORT_INCONCLUSIVE");
        let next = out.next_job.expect("next round");
        assert_eq!(next.escalation.round, 1);
        assert_eq!(next.idempotency_key, "q1:r1");
        assert_eq!(next.pairs_per_batch, 64);
        // Best-effort estimate still travels with interval.
        assert!(out.ale_mean.is_some() && out.ci95_low.is_some());
    }

    #[test]
    fn escalation_exhaustion_at_million_path_ceiling() {
        let mut j = job();
        j.relative_tolerance = 1e-12;
        j.pairs_per_batch = 62_500;
        j.batches = 8; // 1,000,000 paths this round
        j.escalation.round = 6;
        j.idempotency_key = "q1:r6".into();
        let out = execute_quantify(&j, 1);
        assert_eq!(out.paths_run, 1_000_000);
        assert_eq!(out.status, "inconclusive-debt-exhausted");
        assert!(out.next_job.is_none());
    }

    #[test]
    fn forged_guidance_missing_calibration_and_over_ceiling_refuse() {
        let mut j = job();
        j.guidance_hash = "deadbeef".into();
        assert_eq!(execute_quantify(&j, 1).status, "refused");

        let mut j = job();
        j.calibration.retain(|q| q.name != "lef");
        let out = execute_quantify(&j, 1);
        assert_eq!(out.status, "refused");
        assert!(
            out.refusals
                .iter()
                .any(|r| r.contains("MissingCalibration(lef)"))
        );

        let mut j = job();
        j.escalation.max_paths_per_round = mitred_mc::MAX_PATHS + 1;
        assert_eq!(execute_quantify(&j, 1).status, "refused");

        let mut j = job();
        j.suppression_allowed = true;
        let out = execute_quantify(&j, 1);
        assert_eq!(out.refusal, Some(Refusal::SuppressionNotAllowed));
    }

    #[tokio::test]
    async fn apalis_quantify_chain_enqueues_next_round_and_dedupes() {
        let ledger: SharedQuantifyLedger = Arc::new(Mutex::new(QuantifyLedger::default()));
        let (backend, chain_sink) = quantify_memory_backend();
        let mut push_handle = chain_sink.clone();
        let mut j = job();
        j.relative_tolerance = 1e-9;
        j.pairs_per_batch = 16;
        j.escalation.max_rounds = 1;
        use futures_util::SinkExt;
        push_handle
            .send(TaskBuilder::new(j.clone()).build())
            .await
            .expect("push");
        push_handle
            .send(TaskBuilder::new(j).build())
            .await
            .expect("push duplicate");
        let shutdown_ledger = ledger.clone();
        run_quantify_memory_worker(backend, chain_sink, ledger.clone(), 2, async move {
            // Wait for the chained round, bounded; fixed sleeps flake
            // under parallel test load.
            for _ in 0..400 {
                if shutdown_ledger
                    .lock()
                    .unwrap()
                    .outcomes
                    .iter()
                    .any(|o| o.round == 1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
        let l = ledger.lock().unwrap();
        assert_eq!(
            l.chained, 1,
            "one escalation round enqueued: {:?}",
            l.outcomes
        );
        assert!(
            l.outcomes
                .iter()
                .any(|o| o.round == 0 && o.status == "inconclusive-debt-escalated")
        );
        assert!(
            l.outcomes
                .iter()
                .any(|o| o.round == 1 && o.status == "inconclusive-debt-exhausted"),
            "round 1 executed via chain: {:?}",
            l.outcomes
        );
    }

    #[test]
    fn quantify_shedding_refuses_typed() {
        let ledger: SharedQuantifyLedger = Arc::new(Mutex::new(QuantifyLedger {
            queue_depth: MAX_QUEUE_DEPTH,
            ..Default::default()
        }));
        assert!(matches!(
            check_quantify_enqueue(&ledger),
            Err(Refusal::QueueDepthShed { .. })
        ));
    }
}
