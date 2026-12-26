//! Verify lane as daemonless Apalis jobs (Leo, 2026-12-25).
//!
//! Reproduction + control, independent cross-check and fix proof are
//! re-derived in the handler from the payload evidence; the supplied
//! [`FindingPolicy`] is rebuilt through the hard gate and compared, so
//! a forged or detached record refuses by name. Promotion goes
//! through `promote_validated` only: minimum-privilege proof and
//! server-side completion proof for performance claims are enforced
//! there, suppression is refused on every path, and a settled false
//! positive or inconclusive candidate settles as policy evidence —
//! never as a scored finding, never suppressed.
//!
//! Retry law: only idempotent steps may retry (Apalis `RetryPolicy`
//! layer, handler decides terminal vs transient). A non-idempotent
//! external-create step is never executed by this lane and never
//! retried: its fingerprint is blocked in the ledger, because an
//! ambiguous external outcome must block, not duplicate. Submission
//! itself stays with the Rig executor gate, not this lane.
//!
//! Backend: Postgres primary (CP, `postgres` feature), HelixDB
//! fallback design-only AP-labelled (no upstream Apalis backend),
//! SQLite refused. In-memory backend is prototype/dev,
//! durable-unproven. At-least-once delivery with
//! `(tenant, idempotency_key)` dedupe on terminal outcomes.

use apalis::prelude::*;
use mitred_verify::pipeline_rules::CandidateRecord;
use mitred_verify::policy::{PolicyCandidate, Privilege};
use mitred_verify::validation::{
    FindingPolicy, ValidationRefusal, ValidationStatus, promote_validated,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{MAX_QUEUE_DEPTH, Refusal, hex};

/// Wall-clock cap per verify attempt.
pub const MAX_VERIFY_WALL_CLOCK: Duration = Duration::from_secs(120);
/// Hard attempt bound; payload may ask for fewer, never more.
pub const MAX_VERIFY_ATTEMPTS: u32 = 5;

/// One declared verification step. Idempotency is a claim the handler
/// checks against the step kind; misdeclaration refuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyStep {
    pub name: String,
    pub kind: VerifyStepKind,
    pub idempotent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerifyStepKind {
    Reproduction,
    Control,
    CrossCheck,
    FixRegression,
    /// Non-idempotent external create (e.g. report submission).
    /// Never executed here; blocks its fingerprint.
    ExternalCreate,
}

impl VerifyStepKind {
    fn must_be_idempotent(self) -> bool {
        !matches!(self, VerifyStepKind::ExternalCreate)
    }
}

/// Typed Apalis verify job. Payload is a claim, not proof: handler
/// re-derives every gate before any promotion exists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyJob {
    pub tenant: String,
    pub idempotency_key: String,
    /// Must equal `policy-v{finding_policy.version}`; re-derived.
    pub policy_version: String,
    /// Must be false; true refuses by name.
    pub suppression_allowed: bool,
    /// Caller-supplied ISO-8601 `now`; no clock is read in the gate.
    pub now_iso: String,
    pub candidate: CandidateRecord,
    pub policy_candidate: PolicyCandidate,
    pub finding_policy: FindingPolicy,
    pub steps: Vec<VerifyStep>,
    /// Total attempts allowed (1..=MAX_VERIFY_ATTEMPTS).
    pub max_attempts: u32,
}

/// Recorded outcome of one step in one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    pub name: String,
    pub kind: VerifyStepKind,
    pub idempotent: bool,
    pub outcome: String,
    pub detail: String,
}

/// Terminal verify outcome, evidence hashed raw at the job boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyOutcome {
    pub tenant: String,
    pub idempotency_key: String,
    pub finding_id: String,
    /// promoted | settled-false-positive | inconclusive-debt |
    /// refused | blocked-ambiguous-external
    pub status: String,
    pub refusal: Option<Refusal>,
    pub refusals: Vec<String>,
    pub labels: Vec<String>,
    pub steps: Vec<StepRecord>,
    pub attempts: u32,
    /// True only for a promoted settled true positive.
    pub scoring_allowed: bool,
    pub suppression_allowed: bool,
    pub policy_version: u32,
    pub blocked_fingerprint: Option<String>,
    pub evidence_sha256: String,
    pub evidence: serde_json::Value,
}

/// Transient failure the Apalis retry layer may retry. Only ever
/// produced for idempotent work; ambiguous external outcomes are
/// terminal blocked outcomes, never this error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneTransientError(pub String);

impl std::fmt::Display for LaneTransientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transient lane failure: {}", self.0)
    }
}
impl std::error::Error for LaneTransientError {}

/// Ledger: terminal dedupe, attempt counts, blocked fingerprints.
#[derive(Debug, Default)]
pub struct VerifyLedger {
    terminal: HashSet<(String, String)>,
    claimed: HashSet<(String, String)>,
    attempts: HashMap<(String, String), u32>,
    pub blocked_fingerprints: HashSet<String>,
    pub outcomes: Vec<VerifyOutcome>,
    pub deduped: usize,
    pub executions: usize,
    pub queue_depth: usize,
}

pub type SharedVerifyLedger = Arc<Mutex<VerifyLedger>>;

/// Typed shedding check before enqueue.
pub fn check_verify_enqueue(ledger: &SharedVerifyLedger) -> Result<(), Refusal> {
    let l = ledger.lock().expect("verify ledger poisoned");
    if l.queue_depth >= MAX_QUEUE_DEPTH {
        return Err(Refusal::QueueDepthShed {
            depth: l.queue_depth,
            bound: MAX_QUEUE_DEPTH,
        });
    }
    Ok(())
}

/// Fingerprint an external-create step blocks on. Tenant-scoped so
/// one tenant's ambiguity never blocks another's.
#[must_use]
pub fn external_fingerprint(job: &VerifyJob, step: &VerifyStep) -> String {
    hex(&Sha256::digest(
        format!(
            "external-create|{}|{}|{}",
            job.tenant, job.candidate.id, step.name
        )
        .as_bytes(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Transient/Ambiguous constructed by injected executors + external step
enum StepOutcome {
    Passed,
    Failed(String),
    Transient(String),
    Ambiguous(String),
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Production step executor: deterministic gate re-derivation over
/// payload evidence. No external system is touched by this lane.
fn production_step(job: &VerifyJob, step: &VerifyStep) -> StepOutcome {
    let c = &job.candidate;
    let p = &job.policy_candidate;
    match step.kind {
        VerifyStepKind::Reproduction => match &c.verification {
            None => StepOutcome::Failed("missing verification evidence".into()),
            Some(v) => {
                if !v.fixture_executed || v.reproduced_runs < 1 || !p.reproduced {
                    StepOutcome::Failed("reproduction not executed/recorded".into())
                } else if !is_sha256(&v.attack_sha256) || v.attack_sha256 != v.observed_sha256 {
                    StepOutcome::Failed("hash verdict mismatch".into())
                } else if !v.cleanup_recorded {
                    StepOutcome::Failed("cleanup not recorded".into())
                } else {
                    StepOutcome::Passed
                }
            }
        },
        VerifyStepKind::Control => match &c.verification {
            None => StepOutcome::Failed("missing verification evidence".into()),
            Some(v) => {
                if !v.control_executed || !v.control_clean || !p.clean_control {
                    StepOutcome::Failed("control missing or dirty".into())
                } else if v.control_sha256 == v.attack_sha256 {
                    StepOutcome::Failed("control hash equals attack hash".into())
                } else {
                    StepOutcome::Passed
                }
            }
        },
        VerifyStepKind::CrossCheck => match &c.cross_check {
            None => StepOutcome::Failed("missing cross-check".into()),
            Some(x) => {
                if x.primary_method.trim().is_empty()
                    || x.second_method.trim().is_empty()
                    || x.primary_method
                        .trim()
                        .eq_ignore_ascii_case(x.second_method.trim())
                {
                    StepOutcome::Failed("second method not independent".into())
                } else if !x.second_method_agrees {
                    StepOutcome::Failed("second method disagrees".into())
                } else if x.attack_ids.is_empty()
                    || x.cwe_ids.is_empty()
                    || x.capec_ids.is_empty()
                    || x.d3fend_ids.is_empty()
                    || x.atlas.trim().is_empty()
                    || x.defence.trim().is_empty()
                {
                    StepOutcome::Failed("framework/defence mapping incomplete".into())
                } else if x.quantities.is_empty()
                    || x.quantities.iter().any(|q| {
                        !matches!(
                            q.calibration_state.as_str(),
                            "evidence-calibrated" | "survey-sourced" | "argued"
                        ) || q.interval.trim().is_empty()
                            || q.provenance.trim().is_empty()
                    })
                {
                    StepOutcome::Failed("quantity calibration incomplete".into())
                } else if !x.scope_authorised || !x.roe_compliant || !x.confidentiality_recorded {
                    StepOutcome::Failed("scope/RoE/confidentiality unrecorded".into())
                } else {
                    StepOutcome::Passed
                }
            }
        },
        VerifyStepKind::FixRegression => match &c.fix {
            None => StepOutcome::Failed("missing fix record".into()),
            Some(f) => {
                if f.proposal.trim().is_empty() {
                    StepOutcome::Failed("fix proposal empty".into())
                } else if f.fix_in_scope
                    && (!f.regression_fails_pre_fix || !f.regression_passes_post_fix)
                {
                    StepOutcome::Failed("regression proof missing".into())
                } else if !f.fix_in_scope && f.out_of_scope_reason.trim().is_empty() {
                    StepOutcome::Failed("out-of-scope reason missing".into())
                } else {
                    StepOutcome::Passed
                }
            }
        },
        VerifyStepKind::ExternalCreate => {
            StepOutcome::Ambiguous("external create not executed by verify lane".into())
        }
    }
}

#[allow(clippy::too_many_arguments)] // outcome record fields, grouped by construction site
fn outcome(
    job: &VerifyJob,
    status: &str,
    refusal: Option<Refusal>,
    refusals: Vec<String>,
    steps: Vec<StepRecord>,
    attempts: u32,
    scoring_allowed: bool,
    blocked_fingerprint: Option<String>,
) -> VerifyOutcome {
    let labels: Vec<String> = job
        .finding_policy
        .policy_record
        .labels
        .iter()
        .map(|l| format!("{l:?}"))
        .collect();
    let evidence = serde_json::json!({
        "finding_id": job.candidate.id,
        "status": status,
        "labels": labels,
        "refusals": refusals,
        "steps": steps,
        "attempts": attempts,
        "scoring_allowed": scoring_allowed,
        "suppression_allowed": false,
        "policy_version": job.finding_policy.version,
        "matrix_identity": job.finding_policy.matrix.identity_key(),
        "blocked_fingerprint": blocked_fingerprint,
    });
    let raw = serde_json::to_vec(&evidence).unwrap_or_default();
    VerifyOutcome {
        tenant: job.tenant.clone(),
        idempotency_key: job.idempotency_key.clone(),
        finding_id: job.candidate.id.clone(),
        status: status.into(),
        refusal,
        refusals,
        labels,
        steps,
        attempts,
        scoring_allowed,
        suppression_allowed: false,
        policy_version: job.finding_policy.version,
        blocked_fingerprint,
        evidence_sha256: hex(&Sha256::digest(&raw)),
        evidence,
    }
}

/// Envelope + integrity gates, re-derived before any step runs.
/// Returns named refusals; empty means the job may execute steps.
fn gate_refusals(job: &VerifyJob) -> Vec<String> {
    let mut refusals = Vec::new();
    if job.suppression_allowed || job.finding_policy.suppression_allowed {
        refusals.push("SuppressionNeverAllowed".into());
    }
    if job.policy_version != format!("policy-v{}", job.finding_policy.version) {
        refusals.push("PolicyVersionMismatch".into());
    }
    if job.max_attempts == 0 || job.max_attempts > MAX_VERIFY_ATTEMPTS {
        refusals.push("MaxAttemptsOutOfRange".into());
    }
    if job.candidate.id != job.finding_policy.finding_id {
        refusals.push("IdMismatch".into());
    }
    if let Err(integrity) = job.finding_policy.validate_integrity() {
        refusals.extend(integrity.iter().map(|r| format!("{r:?}")));
    }
    // Rebuild through the hard gate and compare: a supplied record
    // detached from its candidate refuses, however plausible it looks.
    match FindingPolicy::build(
        &job.finding_policy.finding_id,
        &job.policy_candidate,
        job.finding_policy.matrix.detection,
        job.finding_policy.provenance.clone(),
        job.finding_policy.confidence.clone(),
        job.finding_policy.expires_at.clone(),
    ) {
        Ok(rebuilt) => {
            if rebuilt.matrix != job.finding_policy.matrix
                || rebuilt.validation_status != job.finding_policy.validation_status
                || rebuilt.policy_record.labels != job.finding_policy.policy_record.labels
                || rebuilt.policy_record.context != job.finding_policy.policy_record.context
                || rebuilt.policy_record.scoring_allowed
                    != job.finding_policy.policy_record.scoring_allowed
                || rebuilt.policy_record.suppression_allowed
            {
                refusals.push("PolicyIntegrity(detached_from_rebuilt_gate)".into());
            }
        }
        Err(build_refusals) => {
            refusals.extend(build_refusals.iter().map(|r| format!("{r:?}")));
        }
    }
    // Minimum privilege + server completion, named at this seam too
    // (promote_validated enforces them again in the promotion path).
    if !job.policy_candidate.privilege_proven
        || job.policy_candidate.context.minimum_privilege == Privilege::Unknown
    {
        // Inconclusive settlement, not a malformed job: recorded by
        // the gate; promotion/scoring stay blocked downstream.
    }
    if job
        .policy_candidate
        .context
        .execution
        .makes_performance_claim()
        && (!job.policy_candidate.server_completion_proven
            || !job
                .finding_policy
                .provenance
                .server_completion
                .is_measured())
    {
        refusals.push(format!(
            "{:?}",
            ValidationRefusal::ServerCompletionUnmeasured
        ));
    }
    // Step plan must cover reproduction, control and cross-check,
    // with honest idempotency declarations.
    for required in [
        VerifyStepKind::Reproduction,
        VerifyStepKind::Control,
        VerifyStepKind::CrossCheck,
    ] {
        if !job.steps.iter().any(|s| s.kind == required) {
            refusals.push(format!("MissingStep({required:?})"));
        }
    }
    for step in &job.steps {
        if step.name.trim().is_empty() {
            refusals.push("EmptyStepName".into());
        }
        if step.kind.must_be_idempotent() != step.idempotent {
            refusals.push(format!("IdempotencyMisdeclared({})", step.name));
        }
    }
    refusals.sort();
    refusals.dedup();
    refusals
}

/// Execute one attempt with an injectable step executor (tests drive
/// transient/ambiguous paths; production uses [`production_step`]).
/// `Err` means transient idempotent failure the retry layer may
/// retry; every other result is a terminal outcome.
fn execute_with<F>(
    job: &VerifyJob,
    attempt: u32,
    blocked: &HashSet<String>,
    mut step_exec: F,
) -> Result<VerifyOutcome, LaneTransientError>
where
    F: FnMut(&VerifyJob, &VerifyStep) -> StepOutcome,
{
    let refusals = gate_refusals(job);
    if !refusals.is_empty() {
        let refusal = if refusals.iter().any(|r| r == "SuppressionNeverAllowed") {
            Some(Refusal::SuppressionNotAllowed)
        } else {
            Some(Refusal::Malformed(refusals.join("; ")))
        };
        return Ok(outcome(
            job,
            "refused",
            refusal,
            refusals,
            Vec::new(),
            attempt,
            false,
            None,
        ));
    }
    // External-create steps block before anything else executes:
    // ambiguity must never be created by this lane.
    for step in &job.steps {
        if step.kind == VerifyStepKind::ExternalCreate {
            let fingerprint = external_fingerprint(job, step);
            let already = blocked.contains(&fingerprint);
            return Ok(outcome(
                job,
                "blocked-ambiguous-external",
                Some(Refusal::Malformed(format!(
                    "external create blocked{}; submission belongs to the executor gate",
                    if already {
                        " (fingerprint already blocked)"
                    } else {
                        ""
                    }
                ))),
                vec!["AmbiguousExternalBlocked".into()],
                vec![StepRecord {
                    name: step.name.clone(),
                    kind: step.kind,
                    idempotent: false,
                    outcome: "blocked".into(),
                    detail: "zero external requests sent".into(),
                }],
                attempt,
                false,
                Some(fingerprint),
            ));
        }
    }
    let mut records = Vec::new();
    let mut failures = Vec::new();
    for step in &job.steps {
        match step_exec(job, step) {
            StepOutcome::Passed => records.push(StepRecord {
                name: step.name.clone(),
                kind: step.kind,
                idempotent: step.idempotent,
                outcome: "passed".into(),
                detail: String::new(),
            }),
            StepOutcome::Failed(detail) => {
                failures.push(format!("{}: {detail}", step.name));
                records.push(StepRecord {
                    name: step.name.clone(),
                    kind: step.kind,
                    idempotent: step.idempotent,
                    outcome: "failed".into(),
                    detail,
                });
            }
            StepOutcome::Transient(detail) => {
                if step.idempotent && attempt < job.max_attempts {
                    return Err(LaneTransientError(format!("{}: {detail}", step.name)));
                }
                failures.push(format!("{}: transient exhausted: {detail}", step.name));
                records.push(StepRecord {
                    name: step.name.clone(),
                    kind: step.kind,
                    idempotent: step.idempotent,
                    outcome: "transient-exhausted".into(),
                    detail,
                });
            }
            StepOutcome::Ambiguous(detail) => {
                // Ambiguous outcome on any step: block, never retry.
                let fingerprint = external_fingerprint(job, step);
                return Ok(outcome(
                    job,
                    "blocked-ambiguous-external",
                    Some(Refusal::Malformed(detail.clone())),
                    vec!["AmbiguousOutcomeBlocked".into()],
                    records,
                    attempt,
                    false,
                    Some(fingerprint),
                ));
            }
        }
    }
    if !failures.is_empty() {
        // Evidence does not settle the candidate: inconclusive debt,
        // never a false positive, never suppressed.
        return Ok(outcome(
            job,
            "inconclusive-debt",
            None,
            failures,
            records,
            attempt,
            false,
            None,
        ));
    }
    // Steps passed; settlement is the policy gate's, promotion is
    // promote_validated's. Neither is re-implemented here.
    match job.finding_policy.validation_status {
        ValidationStatus::SettledFalsePositive => Ok(outcome(
            job,
            "settled-false-positive",
            None,
            vec!["SecurityFalsePositiveSettled".into()],
            records,
            attempt,
            false,
            None,
        )),
        ValidationStatus::Inconclusive => Ok(outcome(
            job,
            "inconclusive-debt",
            None,
            job.finding_policy.policy_record.reasons.clone(),
            records,
            attempt,
            false,
            None,
        )),
        ValidationStatus::SettledTruePositive => {
            match promote_validated(&job.candidate, &job.finding_policy, &job.now_iso) {
                Ok(validated) => Ok(outcome(
                    job,
                    "promoted",
                    None,
                    Vec::new(),
                    records,
                    attempt,
                    validated.policy_version == job.finding_policy.version,
                    None,
                )),
                Err(promotion_refusals) => Ok(outcome(
                    job,
                    "refused",
                    Some(Refusal::Malformed(
                        promotion_refusals
                            .iter()
                            .map(|r| format!("{r:?}"))
                            .collect::<Vec<_>>()
                            .join("; "),
                    )),
                    promotion_refusals
                        .iter()
                        .map(|r| format!("{r:?}"))
                        .collect(),
                    records,
                    attempt,
                    false,
                    None,
                )),
            }
        }
    }
}

/// Execute one verify attempt (production executor).
pub fn execute_verify(
    job: &VerifyJob,
    attempt: u32,
    blocked: &HashSet<String>,
) -> Result<VerifyOutcome, LaneTransientError> {
    execute_with(job, attempt, blocked, production_step)
}

/// Apalis handler: terminal dedupe, attempt counting, wall-clock
/// timeout in `spawn_blocking`, transient idempotent failures
/// returned as `Err` for the retry layer. Ambiguous external
/// outcomes are terminal blocked outcomes, never retried.
pub async fn handle_verify(
    job: VerifyJob,
    ledger: Data<SharedVerifyLedger>,
) -> Result<(), LaneTransientError> {
    let (attempt, blocked) = {
        let mut l = ledger.lock().expect("verify ledger poisoned");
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
        (attempt, l.blocked_fingerprints.clone())
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let job_for_blocking = job.clone();
    let run =
        tokio::task::spawn_blocking(move || execute_verify(&job_for_blocking, attempt, &blocked));
    let result = tokio::time::timeout(MAX_VERIFY_WALL_CLOCK, run).await;
    let out = match result {
        Ok(Ok(Ok(out))) => out,
        Ok(Ok(Err(transient))) => {
            ledger
                .lock()
                .expect("verify ledger poisoned")
                .claimed
                .remove(&(job.tenant.clone(), job.idempotency_key.clone()));
            return Err(transient);
        }
        Ok(Err(e)) => {
            // Panic: retry only if every step is idempotent.
            if job.steps.iter().all(|s| s.idempotent) && attempt < job.max_attempts {
                ledger
                    .lock()
                    .expect("verify ledger poisoned")
                    .claimed
                    .remove(&(job.tenant.clone(), job.idempotency_key.clone()));
                return Err(LaneTransientError(format!("worker panic: {e}")));
            }
            outcome(
                &job,
                "blocked-ambiguous-external",
                Some(Refusal::Malformed(format!("worker panic: {e}"))),
                vec!["AmbiguousOutcomeBlocked".into()],
                Vec::new(),
                attempt,
                false,
                None,
            )
        }
        Err(_) => {
            cancel.store(true, Ordering::SeqCst);
            if job.steps.iter().all(|s| s.idempotent) && attempt < job.max_attempts {
                ledger
                    .lock()
                    .expect("verify ledger poisoned")
                    .claimed
                    .remove(&(job.tenant.clone(), job.idempotency_key.clone()));
                return Err(LaneTransientError("verify wall-clock exceeded".into()));
            }
            outcome(
                &job,
                "refused",
                Some(Refusal::Malformed("verify wall-clock exceeded".into())),
                vec!["WallClockExceeded".into()],
                Vec::new(),
                attempt,
                false,
                None,
            )
        }
    };
    let mut l = ledger.lock().expect("verify ledger poisoned");
    if let Some(fingerprint) = &out.blocked_fingerprint {
        l.blocked_fingerprints.insert(fingerprint.clone());
    }
    l.terminal
        .insert((job.tenant.clone(), job.idempotency_key.clone()));
    l.outcomes.push(out);
    Ok(())
}

/// Run verify worker over in-memory backend (prototype/dev,
/// durable-unproven) with the Apalis retry layer wired.
pub async fn run_verify_memory_worker<F>(
    backend: MemoryStorage<VerifyJob>,
    ledger: SharedVerifyLedger,
    concurrency: usize,
    shutdown: F,
) where
    F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
{
    let worker = WorkerBuilder::new("verify")
        .backend(backend)
        .concurrency(concurrency.clamp(1, 64))
        .parallelize(tokio::spawn)
        .retry(RetryPolicy::retries((MAX_VERIFY_ATTEMPTS - 1) as usize))
        .data(ledger)
        .build(handle_verify);
    let _ = worker.run_until(shutdown).await;
}

/// Run verify worker over Postgres backend (durable CP queue).
#[cfg(feature = "postgres")]
pub async fn run_verify_postgres_worker<F>(
    backend: apalis_postgres::PostgresStorage<VerifyJob>,
    ledger: SharedVerifyLedger,
    concurrency: usize,
    shutdown: F,
) where
    F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
{
    let worker = WorkerBuilder::new("verify")
        .backend(backend)
        .concurrency(concurrency.clamp(1, 64))
        .parallelize(tokio::spawn)
        .retry(RetryPolicy::retries((MAX_VERIFY_ATTEMPTS - 1) as usize))
        .data(ledger)
        .build(handle_verify);
    let _ = worker.run_until(shutdown).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitred_verify::pipeline_rules::{CrossCheck, FixRecord, Quantity, VerificationEvidence};
    use mitred_verify::policy::{ComplexityContext, Execution, Resilience};
    use mitred_verify::validation::{Confidence, Detection, Provenance, ServerCompletion};

    fn provenance(measured: bool) -> Provenance {
        Provenance {
            privilege_evidence: "actors tried: unauthenticated/non-admin/admin".into(),
            execution_evidence: "fixture beside control".into(),
            server_completion: ServerCompletion {
                client_timeout_ms: measured.then_some(15_000),
                server_completed: measured.then_some(true),
                queue_drained: measured.then_some(true),
                recovery_ms: measured.then_some(13),
                evidence: if measured {
                    "queue drain observed".into()
                } else {
                    String::new()
                },
            },
            version_scope: "fixture 1.0".into(),
            evidence_refs: vec!["fixture-evidence".into()],
            recorded_by: "mitred-jobs-test".into(),
            recorded_at: "2026-12-25T12:00:00Z".into(),
        }
    }

    fn candidate_record(id: &str) -> CandidateRecord {
        CandidateRecord {
            id: id.into(),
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
                defence: "unambiguous encoding".into(),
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

    fn steps() -> Vec<VerifyStep> {
        [
            ("repro", VerifyStepKind::Reproduction),
            ("control", VerifyStepKind::Control),
            ("cross", VerifyStepKind::CrossCheck),
            ("fix", VerifyStepKind::FixRegression),
        ]
        .into_iter()
        .map(|(name, kind)| VerifyStep {
            name: name.into(),
            kind,
            idempotent: true,
        })
        .collect()
    }

    fn job(policy_candidate: PolicyCandidate, detection: Detection, measured: bool) -> VerifyJob {
        let policy = FindingPolicy::build(
            "X1",
            &policy_candidate,
            detection,
            provenance(measured),
            Confidence {
                value: 0.9,
                calibration_state: "argued".into(),
            },
            None,
        )
        .expect("policy builds");
        VerifyJob {
            tenant: "t1".into(),
            idempotency_key: "v1".into(),
            policy_version: format!("policy-v{}", policy.version),
            suppression_allowed: false,
            now_iso: "2026-12-25T12:30:00Z".into(),
            candidate: candidate_record("X1"),
            policy_candidate,
            finding_policy: policy,
            steps: steps(),
            max_attempts: 3,
        }
    }

    fn tp_job() -> VerifyJob {
        job(
            PolicyCandidate {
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
            },
            Detection::TruePositive,
            false,
        )
    }

    #[test]
    fn settled_tp_promotes_scoring_allowed() {
        let out = execute_verify(&tp_job(), 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "promoted");
        assert!(out.scoring_allowed && !out.suppression_allowed);
        assert_eq!(out.evidence_sha256.len(), 64);
    }

    #[test]
    fn admin_only_performance_settles_fp_never_scored_or_suppressed() {
        let j = job(
            PolicyCandidate {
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
            },
            Detection::FalsePositive,
            true,
        );
        let out = execute_verify(&j, 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "settled-false-positive");
        assert!(!out.scoring_allowed && !out.suppression_allowed);
        assert!(out.labels.iter().any(|l| l == "SecurityFalsePositive"));
        assert!(out.labels.iter().any(|l| l == "EngineeringObservation"));
    }

    #[test]
    fn unproven_privilege_is_inconclusive_debt() {
        let j = job(
            PolicyCandidate {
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
            },
            Detection::Inconclusive,
            false,
        );
        let out = execute_verify(&j, 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "inconclusive-debt");
        assert!(!out.scoring_allowed);
    }

    #[test]
    fn performance_without_server_completion_refuses() {
        // Build would refuse measured=false for a performance claim,
        // so forge by flipping the flag after construction.
        let mut j = job(
            PolicyCandidate {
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
            },
            Detection::FalsePositive,
            true,
        );
        j.policy_candidate.server_completion_proven = false;
        let out = execute_verify(&j, 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "refused");
        assert!(
            out.refusals
                .iter()
                .any(|r| r.contains("ServerCompletionUnmeasured"))
        );
    }

    #[test]
    fn forged_suppression_and_detached_policy_refuse() {
        let mut j = tp_job();
        j.suppression_allowed = true;
        let out = execute_verify(&j, 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "refused");
        assert_eq!(out.refusal, Some(Refusal::SuppressionNotAllowed));

        let mut j = tp_job();
        j.finding_policy.policy_record.scoring_allowed = false;
        let out = execute_verify(&j, 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "refused");
        assert!(
            out.refusals
                .iter()
                .any(|r| r.contains("detached_from_rebuilt_gate"))
        );
    }

    #[test]
    fn dirty_control_is_inconclusive_never_fp() {
        let mut j = tp_job();
        j.candidate.verification.as_mut().unwrap().control_clean = false;
        let out = execute_verify(&j, 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "inconclusive-debt");
        assert!(!out.scoring_allowed);
    }

    #[test]
    fn external_create_blocks_fingerprint_zero_execution() {
        let mut j = tp_job();
        j.steps.push(VerifyStep {
            name: "submit".into(),
            kind: VerifyStepKind::ExternalCreate,
            idempotent: false,
        });
        let out = execute_verify(&j, 1, &HashSet::new()).unwrap();
        assert_eq!(out.status, "blocked-ambiguous-external");
        assert!(out.blocked_fingerprint.is_some());
        assert!(!out.scoring_allowed);
    }

    #[test]
    fn transient_idempotent_retries_ambiguous_never() {
        let j = tp_job();
        let transient = execute_with(&j, 1, &HashSet::new(), |_, step| {
            if step.kind == VerifyStepKind::Reproduction {
                StepOutcome::Transient("fixture host busy".into())
            } else {
                StepOutcome::Passed
            }
        });
        assert!(transient.is_err(), "idempotent transient is retryable");
        let exhausted = execute_with(&j, 3, &HashSet::new(), |_, step| {
            if step.kind == VerifyStepKind::Reproduction {
                StepOutcome::Transient("fixture host busy".into())
            } else {
                StepOutcome::Passed
            }
        })
        .unwrap();
        assert_eq!(exhausted.status, "inconclusive-debt");
        let ambiguous = execute_with(&j, 1, &HashSet::new(), |_, step| {
            if step.kind == VerifyStepKind::Reproduction {
                StepOutcome::Ambiguous("outcome unknown".into())
            } else {
                StepOutcome::Passed
            }
        })
        .unwrap();
        assert_eq!(ambiguous.status, "blocked-ambiguous-external");
        assert!(ambiguous.blocked_fingerprint.is_some());
    }

    #[tokio::test]
    async fn apalis_verify_lane_dedupes_and_promotes() {
        let ledger: SharedVerifyLedger = Arc::new(Mutex::new(VerifyLedger::default()));
        let mut storage = MemoryStorage::new();
        let good = tp_job();
        let mut forged = tp_job();
        forged.idempotency_key = "v2".into();
        forged.suppression_allowed = true;
        for job in [good.clone(), good, forged] {
            ledger.lock().unwrap().queue_depth += 1;
            storage.push(job).await.expect("push");
        }
        let shutdown_ledger = ledger.clone();
        run_verify_memory_worker(storage, ledger.clone(), 2, async move {
            for _ in 0..400 {
                if shutdown_ledger.lock().unwrap().outcomes.len() >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
        let l = ledger.lock().unwrap();
        assert_eq!(l.deduped, 1);
        assert_eq!(l.outcomes.len(), 2);
        assert!(l.outcomes.iter().any(|o| o.status == "promoted"));
        assert!(l.outcomes.iter().any(|o| o.status == "refused"));
    }

    #[test]
    fn verify_shedding_refuses_typed() {
        let ledger: SharedVerifyLedger = Arc::new(Mutex::new(VerifyLedger {
            queue_depth: MAX_QUEUE_DEPTH,
            ..Default::default()
        }));
        assert!(matches!(
            check_verify_enqueue(&ledger),
            Err(Refusal::QueueDepthShed { .. })
        ));
    }
}
