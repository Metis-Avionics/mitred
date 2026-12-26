//! SAGA for report → disclose → payout tracking.
//!
//! The disclosure workflow is a multi-step distributed workflow:
//! validate the recipient, send the report, start the embargo,
//! schedule follow-ups, record the acknowledgement, record the
//! payout. No step is transactional with any other — the report may
//! live in one store, the send in another, the payout in a third —
//! so there is no two-phase commit. Instead each step has a named
//! compensating action, and a failure runs the compensations in
//! reverse order (docs/consistency.md, ruling S1).
//!
//! The saga state machine is real: states, transitions,
//! compensations, persisted state, and the outbox events for every
//! step. What is still scaffold is the *transport* — the actual
//! SMTP / HackerOne / Bugcrowd delivery. `ScaffoldTransport`
//! refuses every delivery honestly, so a saga run against it fails
//! at the send step and compensates (there is nothing to compensate
//! yet — validation has no side effects). `RecordingTransport` is
//! the test double that records deliveries in memory; a real
//! transport implements the same trait.
//!
//! Payout stays an `Option`: a recorded fact, never a promise. A
//! voided payout is preserved in `voided_payout`, never deleted.

use mitred_core::MitredError;
use mitred_events::{EventEnvelope, OutboxLog};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{Disclosure, DisclosureStatus};

/// One step of the disclosure saga.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SagaStep {
    /// Validate recipient + channel (pure: no side effects).
    ValidateRecipient,
    /// Deliver the report through the transport.
    SendReport,
    /// Start the embargo clock.
    StartEmbargo,
    /// Schedule the follow-up reminders.
    ScheduleFollowUps,
    /// Record the recipient's acknowledgement.
    RecordAcknowledgement,
    /// Record the payout.
    RecordPayout,
}

impl SagaStep {
    /// Short name, used in events and step records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ValidateRecipient => "validate-recipient",
            Self::SendReport => "send-report",
            Self::StartEmbargo => "start-embargo",
            Self::ScheduleFollowUps => "schedule-follow-ups",
            Self::RecordAcknowledgement => "record-acknowledgement",
            Self::RecordPayout => "record-payout",
        }
    }

    /// The named compensating action for this step, or `None` when
    /// the step has no side effects to undo.
    #[must_use]
    pub const fn compensating_action(self) -> Option<&'static str> {
        match self {
            Self::ValidateRecipient => None,
            Self::SendReport => {
                Some("record-retraction: emit DisclosureRetracted, status back to Draft")
            }
            Self::StartEmbargo => Some("lift-embargo: embargo voided, embargo clock cancelled"),
            Self::ScheduleFollowUps => Some("cancel-follow-ups: scheduled reminders cancelled"),
            Self::RecordAcknowledgement => Some("retract-acknowledgement: status back to Sent"),
            Self::RecordPayout => Some("void-payout: payout moved to voided_payout, never deleted"),
        }
    }
}

/// Outcome of one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepOutcome {
    /// The step completed.
    Succeeded,
    /// The step failed (the saga then compensates).
    Failed,
    /// The step's effect was undone by compensation.
    Compensated,
}

/// One step record in the saga's audit trail. Append-only: records
/// are never edited or truncated, so the trail is itself evidence
/// (the saga state is hashed into the evidence tree — see
/// `DisclosureSaga::state_hash`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SagaStepRecord {
    /// The step.
    pub step: SagaStep,
    /// What happened.
    pub outcome: StepOutcome,
    /// `true` once this step's effect has been compensated.
    pub compensated: bool,
    /// Human-readable note (failure reason, compensation detail).
    pub note: String,
}

/// Where the saga is. The send phase ends parked at
/// `AwaitingAcknowledgement`: the vendor's reply is an external
/// event, not something the saga can produce, so parking is a
/// stable state, not a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SagaPhase {
    /// Nothing run yet.
    NotStarted,
    /// Recipient validated.
    Validated,
    /// Report delivered through the transport.
    Sent,
    /// Embargo clock running.
    EmbargoStarted,
    /// Follow-ups scheduled.
    FollowUpsScheduled,
    /// Send phase done; waiting for the vendor's acknowledgement.
    AwaitingAcknowledgement,
    /// Vendor acknowledged; fix in progress.
    Acknowledged,
    /// Payout recorded; the saga is done.
    Completed,
    /// A failure is being compensated (transient; never persisted
    /// as a terminal state — the run ends in `Compensated`).
    Compensating,
    /// A failure was compensated: every completed step was undone.
    Compensated,
}

/// What `run` returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SagaOutcome {
    /// All send-phase steps succeeded; the saga is parked at
    /// `AwaitingAcknowledgement`.
    SendCompleted,
    /// A step failed and the completed steps were compensated, in
    /// reverse order. `compensated_steps` lists the steps that were
    /// undone (steps with no side effects are not listed).
    Compensated {
        /// The step that failed.
        failed_step: SagaStep,
        /// Why it failed.
        reason: String,
        /// Steps undone by compensation, in the order undone.
        compensated_steps: Vec<SagaStep>,
    },
}

/// The delivery transport: the one scaffold seam in the saga.
///
/// A real transport delivers the report (SMTP, HackerOne API,
/// Bugcrowd API, web form) and returns `Ok` only when the
/// recipient accepted it. `ScaffoldTransport` refuses every
/// delivery; `RecordingTransport` records deliveries in memory for
/// tests and demos.
pub trait Transport {
    /// Deliver the report. `Ok` only on recipient acceptance.
    fn deliver(&mut self, disclosure: &Disclosure) -> Result<(), MitredError>;
    /// Transport name, for step notes and events.
    fn name(&self) -> &'static str;
}

/// The scaffold transport: delivery is not implemented, and it says
/// so. A saga run against it fails at the send step — honestly.
#[derive(Debug, Default)]
pub struct ScaffoldTransport;

impl Transport for ScaffoldTransport {
    fn deliver(&mut self, _disclosure: &Disclosure) -> Result<(), MitredError> {
        Err(MitredError::Scaffold(
            "mitred_disclosure::ScaffoldTransport: delivery not implemented yet (SMTP / HackerOne / Bugcrowd transport is a follow-up)",
        ))
    }

    fn name(&self) -> &'static str {
        "scaffold"
    }
}

/// A test/double transport: records every delivery in memory and
/// accepts all of them. The deliveries it records are the proof
/// the saga's send step ran — they are never presented as real
/// deliveries to a vendor.
#[derive(Debug, Default)]
pub struct RecordingTransport {
    /// Deliveries accepted, in order.
    pub delivered: Vec<Disclosure>,
}

impl Transport for RecordingTransport {
    fn deliver(&mut self, disclosure: &Disclosure) -> Result<(), MitredError> {
        self.delivered.push(disclosure.clone());
        Ok(())
    }

    fn name(&self) -> &'static str {
        "recording-test-double"
    }
}

/// The disclosure saga: state machine + audit trail + outbox.
///
/// The saga owns its outbox: every step and every compensation
/// emits an event (dedup key `saga:<saga_id>:step:<step>`), so the
/// saga's progress is itself replayable evidence. The saga state
/// serializes to JSON (`to_json`) for persistence, and `state_hash`
/// commits to it for the evidence tree — a saga whose state hash
/// does not match its persisted state has been tampered with.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisclosureSaga {
    /// Stable saga id, e.g. `sg-mitred-2026-001`.
    pub saga_id: String,
    /// Tenant this saga runs for. Never empty: saga events are
    /// evidence, and evidence without a tenant is refused — the
    /// tenant scopes the saga's outbox events to the tenant's
    /// evidence tree (see docs/consistency.md, ruling M1).
    pub tenant_id: String,
    /// The disclosure being driven.
    pub disclosure: Disclosure,
    /// Current phase.
    pub phase: SagaPhase,
    /// Append-only audit trail.
    pub steps: Vec<SagaStepRecord>,
    /// A payout that was recorded and then voided. Preserved, never
    /// deleted: voiding moves the amount here, it does not erase it.
    pub voided_payout: Option<f64>,
    /// Whether the embargo clock is running.
    pub embargo_started: bool,
    /// When the embargo started (RFC 3339, caller-supplied).
    /// Excluded from `state_hash` (wall-clock input).
    pub embargo_start: Option<String>,
    /// Whether follow-ups are scheduled.
    pub follow_ups_scheduled: bool,
    /// Outbox of saga events.
    pub outbox: OutboxLog,
    /// Test-only fault injection: when `Some(step)`, that step
    /// fails on purpose. Never set outside tests — a saga with a
    /// fault injected is a test fixture, not a production run.
    #[serde(skip)]
    pub fail_at: Option<SagaStep>,
}

/// The input `state_hash` commits to: everything that defines the
/// saga's state except wall-clock timestamps and the outbox (the
/// outbox events are hashed as evidence artifacts in their own
/// right). `embargo_start` is excluded for the same reason.
#[derive(Serialize)]
struct StateHashInput<'a> {
    saga_id: &'a str,
    tenant_id: &'a str,
    phase: SagaPhase,
    steps: &'a [SagaStepRecord],
    disclosure: &'a Disclosure,
    voided_payout: Option<f64>,
    embargo_started: bool,
    follow_ups_scheduled: bool,
}

impl DisclosureSaga {
    /// A new saga in `NotStarted`. `saga_id` and `tenant_id` must
    /// not be empty.
    pub fn new(
        saga_id: impl Into<String>,
        tenant_id: impl Into<String>,
        disclosure: Disclosure,
    ) -> Result<Self, MitredError> {
        let saga_id = saga_id.into();
        let tenant_id = tenant_id.into();
        if saga_id.is_empty() {
            return Err(MitredError::InvalidInput(
                "saga id must not be empty".to_string(),
            ));
        }
        if tenant_id.is_empty() {
            return Err(MitredError::InvalidInput(
                "saga tenant must not be empty: tenant-less sagas are refused".to_string(),
            ));
        }
        Ok(Self {
            saga_id,
            tenant_id,
            disclosure,
            phase: SagaPhase::NotStarted,
            steps: Vec::new(),
            voided_payout: None,
            embargo_started: false,
            embargo_start: None,
            follow_ups_scheduled: false,
            outbox: OutboxLog::new(),
            fail_at: None,
        })
    }

    /// Run the send phase: validate → send → embargo → follow-ups.
    ///
    /// `now` is the caller-supplied RFC 3339 timestamp (the saga
    /// never reads the wall clock, so runs are reproducible in
    /// tests). May only run from `NotStarted` or `Compensated`
    /// (re-run after fixing the cause); any other phase is refused
    /// — a saga that already ran does not run twice.
    pub fn run(
        &mut self,
        transport: &mut dyn Transport,
        now: &str,
    ) -> Result<SagaOutcome, MitredError> {
        if !matches!(self.phase, SagaPhase::NotStarted | SagaPhase::Compensated) {
            return Err(MitredError::InvalidInput(format!(
                "saga {} cannot run from phase {:?}: it already ran",
                self.saga_id, self.phase
            )));
        }
        let steps = [
            SagaStep::ValidateRecipient,
            SagaStep::SendReport,
            SagaStep::StartEmbargo,
            SagaStep::ScheduleFollowUps,
        ];
        let mut completed: Vec<SagaStep> = Vec::new();
        for step in steps {
            match self.execute_step(step, transport, now) {
                Ok(()) => {
                    completed.push(step);
                    self.phase = match step {
                        SagaStep::ValidateRecipient => SagaPhase::Validated,
                        SagaStep::SendReport => SagaPhase::Sent,
                        SagaStep::StartEmbargo => SagaPhase::EmbargoStarted,
                        SagaStep::ScheduleFollowUps => SagaPhase::FollowUpsScheduled,
                        _ => self.phase,
                    };
                }
                Err(reason) => {
                    self.record(step, StepOutcome::Failed, reason.clone());
                    let compensated = self.compensate(&completed, now);
                    self.phase = SagaPhase::Compensated;
                    return Ok(SagaOutcome::Compensated {
                        failed_step: step,
                        reason,
                        compensated_steps: compensated,
                    });
                }
            }
        }
        self.phase = SagaPhase::AwaitingAcknowledgement;
        Ok(SagaOutcome::SendCompleted)
    }

    /// Record the vendor's acknowledgement. Only from
    /// `AwaitingAcknowledgement` — acknowledging a report that was
    /// never sent is refused.
    pub fn record_acknowledgement(&mut self, now: &str) -> Result<(), MitredError> {
        if self.phase != SagaPhase::AwaitingAcknowledgement {
            return Err(MitredError::InvalidInput(format!(
                "saga {} cannot record an acknowledgement from phase {:?}",
                self.saga_id, self.phase
            )));
        }
        // Emit first, mutate second: if the event cannot be
        // recorded, nothing has changed and the saga stays in
        // AwaitingAcknowledgement (the caller can retry).
        self.emit(
            "AcknowledgementRecorded",
            "record-acknowledgement",
            json!({"acknowledged_at": now}),
            now,
        )?;
        self.disclosure.status = DisclosureStatus::Acknowledged;
        self.phase = SagaPhase::Acknowledged;
        self.record(
            SagaStep::RecordAcknowledgement,
            StepOutcome::Succeeded,
            "acknowledgement recorded".to_string(),
        );
        Ok(())
    }

    /// Record the payout. Only from `Acknowledged`; the amount must
    /// be finite and non-negative — a negative payout is refused.
    /// Payout is a recorded fact, never a promise: this records
    /// money received, not money expected.
    pub fn record_payout(
        &mut self,
        amount: f64,
        currency: &str,
        now: &str,
    ) -> Result<(), MitredError> {
        if self.phase != SagaPhase::Acknowledged {
            return Err(MitredError::InvalidInput(format!(
                "saga {} cannot record a payout from phase {:?}",
                self.saga_id, self.phase
            )));
        }
        if !amount.is_finite() || amount < 0.0 {
            return Err(MitredError::InvalidInput(format!(
                "payout amount must be finite and non-negative, got {amount}"
            )));
        }
        // Emit first, mutate second (see record_acknowledgement).
        self.emit(
            "PayoutRecorded",
            "record-payout",
            json!({"amount": amount, "currency": currency, "recorded_at": now}),
            now,
        )?;
        self.disclosure.payout = Some(amount);
        self.disclosure.payout_currency = currency.to_string();
        self.phase = SagaPhase::Completed;
        self.record(
            SagaStep::RecordPayout,
            StepOutcome::Succeeded,
            format!("payout recorded: {amount} {currency}"),
        );
        Ok(())
    }

    /// Void a recorded payout: the compensation for `RecordPayout`.
    /// The amount moves to `voided_payout` — preserved, never
    /// deleted — and `payout` returns to `None`.
    pub fn void_payout(&mut self, now: &str) -> Result<(), MitredError> {
        let Some(amount) = self.disclosure.payout else {
            return Err(MitredError::InvalidInput(
                "no payout to void: payout is None".to_string(),
            ));
        };
        // Emit first, mutate second (see record_acknowledgement).
        // The voided payout is preserved, never deleted.
        self.emit(
            "PayoutVoided",
            "void-payout",
            json!({"voided_amount": amount, "voided_at": now}),
            now,
        )?;
        self.voided_payout = Some(amount);
        self.disclosure.payout = None;
        self.record(
            SagaStep::RecordPayout,
            StepOutcome::Compensated,
            format!("payout voided: {amount} moved to voided_payout"),
        );
        Ok(())
    }

    /// SHA-256 hex of the canonical saga state (see
    /// `StateHashInput`). Deterministic: two sagas with the same id,
    /// phase, steps, disclosure and flags hash identically. Wall
    /// clock is excluded, so the hash is stable across runs.
    pub fn state_hash(&self) -> String {
        let input = StateHashInput {
            saga_id: &self.saga_id,
            tenant_id: &self.tenant_id,
            phase: self.phase,
            steps: &self.steps,
            disclosure: &self.disclosure,
            voided_payout: self.voided_payout,
            embargo_started: self.embargo_started,
            follow_ups_scheduled: self.follow_ups_scheduled,
        };
        let bytes = serde_json::to_string(&input)
            .unwrap_or_default()
            .into_bytes();
        hex::encode(Sha256::digest(bytes))
    }

    /// Serialize the saga state for persistence.
    pub fn to_json(&self) -> Result<String, MitredError> {
        serde_json::to_string(self)
            .map_err(|e| MitredError::InvalidInput(format!("saga state is not serializable: {e}")))
    }

    /// Restore saga state from `to_json` output. `fail_at` is never
    /// persisted (test-only), so a restored saga has none.
    pub fn from_json(json: &str) -> Result<Self, MitredError> {
        serde_json::from_str(json)
            .map_err(|e| MitredError::InvalidInput(format!("saga state is not parseable: {e}")))
    }

    fn execute_step(
        &mut self,
        step: SagaStep,
        transport: &mut dyn Transport,
        now: &str,
    ) -> Result<(), String> {
        if self.fail_at == Some(step) {
            return Err(format!(
                "fault injected at step {} (test-only)",
                step.as_str()
            ));
        }
        match step {
            SagaStep::ValidateRecipient => {
                if self.disclosure.recipient.trim().is_empty() {
                    return Err("recipient is empty: no recipient, no send".to_string());
                }
                if !matches!(
                    self.disclosure.channel.as_str(),
                    "email" | "hackerone" | "bugcrowd" | "form"
                ) {
                    return Err(format!(
                        "channel '{}' is not a known channel (email | hackerone | bugcrowd | form)",
                        self.disclosure.channel
                    ));
                }
                // Emit first, mutate second: if the event cannot be
                // recorded, nothing has changed and the step fails
                // cleanly (the failed step is not in `completed`, so
                // compensation never has to undo a half-done step).
                self.emit(
                    "DisclosureValidated",
                    "validate-recipient",
                    json!({"recipient": self.disclosure.recipient, "channel": self.disclosure.channel}),
                    now,
                )
                .map_err(|e| e.to_string())?;
                self.record(
                    step,
                    StepOutcome::Succeeded,
                    format!(
                        "recipient '{}' via {} validated",
                        self.disclosure.recipient, self.disclosure.channel
                    ),
                );
                Ok(())
            }
            SagaStep::SendReport => {
                // Build the envelope BEFORE the external side effect,
                // so envelope construction cannot fail after the
                // report has left. The append itself happens after
                // delivery: the event claims a send, so it must not
                // exist before one. The residual window (delivered
                // but append failed) is closed by the dedup key:
                // the key is per-saga and the payload deterministic,
                // so a re-run appends idempotently and a conflict is
                // unreachable.
                let envelope = self
                    .make_envelope(
                        "DisclosureSent",
                        "send-report",
                        json!({"transport": transport.name(), "finding_ids": self.disclosure.finding_ids}),
                        now,
                    )
                    .map_err(|e| e.to_string())?;
                transport.deliver(&self.disclosure).map_err(|e| {
                    format!("transport '{}' refused the send: {e}", transport.name())
                })?;
                self.disclosure.status = DisclosureStatus::Sent;
                self.record(
                    step,
                    StepOutcome::Succeeded,
                    format!("report sent via {}", transport.name()),
                );
                self.outbox.append(envelope).map_err(|e| e.to_string())?;
                Ok(())
            }
            SagaStep::StartEmbargo => {
                // Emit first, mutate second (see ValidateRecipient).
                self.emit(
                    "EmbargoStarted",
                    "start-embargo",
                    json!({"embargo_days": self.disclosure.embargo_days, "started_at": now}),
                    now,
                )
                .map_err(|e| e.to_string())?;
                self.embargo_started = true;
                self.embargo_start = Some(now.to_string());
                self.record(
                    step,
                    StepOutcome::Succeeded,
                    format!(
                        "embargo clock started: {} days from {now}",
                        self.disclosure.embargo_days
                    ),
                );
                Ok(())
            }
            SagaStep::ScheduleFollowUps => {
                // Emit first, mutate second (see ValidateRecipient).
                self.emit(
                    "FollowUpsScheduled",
                    "schedule-follow-ups",
                    json!({"follow_up_days": self.disclosure.follow_up_days}),
                    now,
                )
                .map_err(|e| e.to_string())?;
                self.follow_ups_scheduled = true;
                let note = if self.disclosure.follow_up_days.is_empty() {
                    "no follow-ups scheduled (empty schedule)".to_string()
                } else {
                    format!(
                        "follow-ups scheduled at {:?} days",
                        self.disclosure.follow_up_days
                    )
                };
                self.record(step, StepOutcome::Succeeded, note);
                Ok(())
            }
            SagaStep::RecordAcknowledgement | SagaStep::RecordPayout => {
                // These steps run outside `run` (they need external
                // input: the vendor's reply, the money arriving).
                // Reaching here is a bug, not a user error.
                Err(format!(
                    "step {} does not run in the send phase",
                    step.as_str()
                ))
            }
        }
    }

    /// Compensate the completed steps, in reverse order. Returns the
    /// steps that were undone (steps with no side effects are not
    /// listed — there is nothing to undo for them).
    fn compensate(&mut self, completed: &[SagaStep], now: &str) -> Vec<SagaStep> {
        self.phase = SagaPhase::Compensating;
        let mut undone = Vec::new();
        for step in completed.iter().rev() {
            let Some(action) = step.compensating_action() else {
                continue;
            };
            match step {
                SagaStep::SendReport => {
                    self.disclosure.status = DisclosureStatus::Draft;
                    let _ = self.emit(
                        "DisclosureRetracted",
                        "compensate:send-report",
                        json!({"reason": "send-phase failure; send retracted"}),
                        now,
                    );
                }
                SagaStep::StartEmbargo => {
                    self.embargo_started = false;
                    self.embargo_start = None;
                    let _ = self.emit(
                        "EmbargoLifted",
                        "compensate:start-embargo",
                        json!({"reason": "send-phase failure; embargo lifted"}),
                        now,
                    );
                }
                SagaStep::ScheduleFollowUps => {
                    self.follow_ups_scheduled = false;
                    let _ = self.emit(
                        "FollowUpsCancelled",
                        "compensate:schedule-follow-ups",
                        json!({"reason": "send-phase failure; follow-ups cancelled"}),
                        now,
                    );
                }
                _ => {}
            }
            self.record(*step, StepOutcome::Compensated, action.to_string());
            undone.push(*step);
        }
        undone
    }

    fn record(&mut self, step: SagaStep, outcome: StepOutcome, note: String) {
        let compensated = outcome == StepOutcome::Compensated;
        self.steps.push(SagaStepRecord {
            step,
            outcome,
            compensated,
            note,
        });
    }

    /// Build the envelope for a saga event (without appending it).
    /// Split from `emit` so `SendReport` can build the envelope
    /// before the external delivery, then append it after.
    fn make_envelope(
        &self,
        kind: &str,
        step_name: &str,
        payload: serde_json::Value,
        now: &str,
    ) -> Result<EventEnvelope, MitredError> {
        EventEnvelope::new(
            kind,
            self.tenant_id.clone(),
            format!("saga:{}:step:{step_name}", self.saga_id),
            payload,
            now,
        )
    }

    fn emit(
        &mut self,
        kind: &str,
        step_name: &str,
        payload: serde_json::Value,
        now: &str,
    ) -> Result<(), MitredError> {
        let envelope = self.make_envelope(kind, step_name, payload, now)?;
        self.outbox.append(envelope)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-11T01:00:00Z";

    fn test_disclosure() -> Disclosure {
        Disclosure {
            finding_ids: vec!["F-1".to_string()],
            recipient: "security@example.com".to_string(),
            channel: "email".to_string(),
            status: DisclosureStatus::Draft,
            embargo_days: 90,
            follow_up_days: vec![30, 60],
            payout: None,
            payout_currency: "EUR".to_string(),
        }
    }

    fn test_saga() -> DisclosureSaga {
        DisclosureSaga::new("sg-1", "tenant-1", test_disclosure()).expect("test saga builds")
    }

    #[test]
    fn empty_tenant_is_refused() {
        let err = DisclosureSaga::new("sg-1", "", test_disclosure());
        assert!(matches!(err, Err(MitredError::InvalidInput(_))));
    }

    #[test]
    fn happy_path_parks_at_awaiting_acknowledgement() {
        let mut saga = test_saga();
        let mut transport = RecordingTransport::default();
        let outcome = saga.run(&mut transport, NOW).expect("run succeeds");
        assert_eq!(outcome, SagaOutcome::SendCompleted);
        assert_eq!(saga.phase, SagaPhase::AwaitingAcknowledgement);
        assert_eq!(saga.disclosure.status, DisclosureStatus::Sent);
        assert_eq!(transport.delivered.len(), 1);
        assert_eq!(saga.outbox.records().len(), 4);
        assert!(saga.embargo_started);
        assert!(saga.follow_ups_scheduled);
    }

    #[test]
    fn mid_flow_failure_compensates_in_reverse_order() {
        // The embargo step fails: the send must be undone (retraction
        // event, status back to Draft) and the embargo never started.
        let mut saga = test_saga();
        saga.fail_at = Some(SagaStep::StartEmbargo);
        let mut transport = RecordingTransport::default();
        let outcome = saga
            .run(&mut transport, NOW)
            .expect("run returns an outcome");
        let SagaOutcome::Compensated {
            failed_step,
            reason,
            compensated_steps,
        } = outcome
        else {
            panic!("expected a Compensated outcome, got {outcome:?}");
        };
        assert_eq!(failed_step, SagaStep::StartEmbargo);
        assert!(reason.contains("fault injected"));
        assert_eq!(compensated_steps, vec![SagaStep::SendReport]);
        assert_eq!(saga.phase, SagaPhase::Compensated);
        assert_eq!(saga.disclosure.status, DisclosureStatus::Draft);
        assert!(!saga.embargo_started);
        // The outbox holds the send event AND the retraction: the
        // trail shows both halves, so the compensation is auditable.
        let kinds: Vec<&str> = saga
            .outbox
            .records()
            .iter()
            .map(|r| r.envelope.kind.as_str())
            .collect();
        assert!(kinds.contains(&"DisclosureSent"));
        assert!(kinds.contains(&"DisclosureRetracted"));
        // The transport DID deliver (the failure was downstream) —
        // which is exactly why the retraction exists.
        assert_eq!(transport.delivered.len(), 1);
    }

    #[test]
    fn scaffold_transport_fails_at_send_with_nothing_to_compensate() {
        let mut saga = test_saga();
        let mut transport = ScaffoldTransport;
        let outcome = saga
            .run(&mut transport, NOW)
            .expect("run returns an outcome");
        let SagaOutcome::Compensated {
            failed_step,
            reason,
            compensated_steps,
        } = outcome
        else {
            panic!("expected a Compensated outcome, got {outcome:?}");
        };
        assert_eq!(failed_step, SagaStep::SendReport);
        assert!(reason.contains("scaffold"));
        assert!(compensated_steps.is_empty());
        assert_eq!(saga.disclosure.status, DisclosureStatus::Draft);
        assert_eq!(saga.phase, SagaPhase::Compensated);
    }

    #[test]
    fn empty_recipient_fails_validation_first() {
        let mut disclosure = test_disclosure();
        disclosure.recipient = String::new();
        let mut saga = DisclosureSaga::new("sg-1", "tenant-1", disclosure).expect("saga builds");
        let mut transport = RecordingTransport::default();
        let outcome = saga
            .run(&mut transport, NOW)
            .expect("run returns an outcome");
        assert!(matches!(
            outcome,
            SagaOutcome::Compensated {
                failed_step: SagaStep::ValidateRecipient,
                ..
            }
        ));
        assert_eq!(transport.delivered.len(), 0);
        assert!(saga.outbox.records().is_empty());
    }

    #[test]
    fn double_run_is_refused() {
        let mut saga = test_saga();
        let mut transport = RecordingTransport::default();
        saga.run(&mut transport, NOW).expect("first run");
        let err = saga.run(&mut transport, NOW);
        assert!(matches!(err, Err(MitredError::InvalidInput(_))));
    }

    #[test]
    fn full_lifecycle_acknowledgement_payout_and_void() {
        let mut saga = test_saga();
        let mut transport = RecordingTransport::default();
        saga.run(&mut transport, NOW).expect("send phase");
        saga.record_acknowledgement(NOW)
            .expect("acknowledgement records");
        assert_eq!(saga.phase, SagaPhase::Acknowledged);
        assert_eq!(saga.disclosure.status, DisclosureStatus::Acknowledged);
        saga.record_payout(1500.0, "EUR", NOW)
            .expect("payout records");
        assert_eq!(saga.phase, SagaPhase::Completed);
        assert_eq!(saga.disclosure.payout, Some(1500.0));
        saga.void_payout(NOW).expect("payout voids");
        assert_eq!(saga.disclosure.payout, None);
        assert_eq!(saga.voided_payout, Some(1500.0));
        // The void is preserved, not deleted: the trail still shows
        // the payout was recorded and then voided.
        let kinds: Vec<&str> = saga
            .outbox
            .records()
            .iter()
            .map(|r| r.envelope.kind.as_str())
            .collect();
        assert!(kinds.contains(&"PayoutRecorded"));
        assert!(kinds.contains(&"PayoutVoided"));
    }

    #[test]
    fn negative_payout_is_refused() {
        let mut saga = test_saga();
        let mut transport = RecordingTransport::default();
        saga.run(&mut transport, NOW).expect("send phase");
        saga.record_acknowledgement(NOW).expect("acknowledge");
        let err = saga.record_payout(-50.0, "EUR", NOW);
        assert!(matches!(err, Err(MitredError::InvalidInput(_))));
        assert_eq!(saga.disclosure.payout, None);
    }

    #[test]
    fn payout_before_acknowledgement_is_refused() {
        let mut saga = test_saga();
        let mut transport = RecordingTransport::default();
        saga.run(&mut transport, NOW).expect("send phase");
        let err = saga.record_payout(100.0, "EUR", NOW);
        assert!(matches!(err, Err(MitredError::InvalidInput(_))));
    }

    #[test]
    fn state_hash_is_deterministic_and_state_survives_json() {
        let mut first = test_saga();
        let mut second = test_saga();
        let mut transport = RecordingTransport::default();
        first.run(&mut transport, NOW).expect("first run");
        second.run(&mut transport, NOW).expect("second run");
        assert_eq!(first.state_hash(), second.state_hash());
        let json = first.to_json().expect("serializes");
        let restored = DisclosureSaga::from_json(&json).expect("parses");
        assert_eq!(restored.saga_id, first.saga_id);
        assert_eq!(restored.phase, first.phase);
        assert_eq!(restored.steps.len(), first.steps.len());
        assert_eq!(restored.state_hash(), first.state_hash());
        assert!(restored.fail_at.is_none());
    }

    #[test]
    fn every_step_names_its_compensation() {
        // Steps with side effects must name what undoes them; a
        // step that cannot name its compensation is a design gap.
        for step in [
            SagaStep::SendReport,
            SagaStep::StartEmbargo,
            SagaStep::ScheduleFollowUps,
            SagaStep::RecordAcknowledgement,
            SagaStep::RecordPayout,
        ] {
            assert!(
                step.compensating_action().is_some(),
                "step {} has no compensating action",
                step.as_str()
            );
        }
        assert_eq!(SagaStep::ValidateRecipient.compensating_action(), None);
    }
}
