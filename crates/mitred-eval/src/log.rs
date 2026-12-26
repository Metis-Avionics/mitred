//! Event-sourced eval state. The append-only event log is the evidence
//! record; state is a deterministic fold over it.
//!
//! Determinism rules:
//! - Evidence applies in log (recorded) order, never re-sorted.
//! - Evidence ids dedup: an identical replay is recorded as a duplicate
//!   and applied zero additional times; a conflicting replay (same id,
//!   different payload) is rejected fail-closed.
//! - Hypotheses iterate in sorted id order (`BTreeMap`).
//! - Live application and replay share one `apply` path, so
//!   `replay(log.events()) == log.state()` by construction — and a named
//!   test pins it anyway.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::EvalError;
use crate::probability::{Probability, validate_text};
use crate::types::{EvidenceItem, Hypothesis, Resolution, ResolutionOutcome, Thresholds, Verdict};

/// One append-only event. Serialized as one JSON object per line
/// (JSON Lines) by [`EvalLog::to_json_lines`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EvalEvent {
    HypothesisRegistered {
        hypothesis: Hypothesis,
    },
    EvidenceRecorded {
        evidence: EvidenceItem,
    },
    Resolved {
        hypothesis_id: String,
        outcome: ResolutionOutcome,
        resolved_at: String,
    },
}

/// What happened when evidence was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// New evidence; posterior updated.
    Applied,
    /// Identical evidence id already applied; recorded as a duplicate,
    /// posterior unchanged. Replay-safe by design.
    DuplicateIgnored,
}

/// Per-hypothesis derived record: the hypothesis, its applied evidence in
/// recorded order, duplicate replays, and the raw posterior log-odds sum.
#[derive(Debug, Clone, PartialEq)]
pub struct HypothesisRecord {
    hypothesis: Hypothesis,
    applied_evidence: Vec<EvidenceItem>,
    duplicate_evidence_ids: Vec<String>,
    posterior_log_odds: f64,
}

impl HypothesisRecord {
    fn new(hypothesis: Hypothesis) -> Self {
        let posterior_log_odds = hypothesis.prior().log_odds();
        Self {
            hypothesis,
            applied_evidence: Vec::new(),
            duplicate_evidence_ids: Vec::new(),
            posterior_log_odds,
        }
    }

    pub fn hypothesis(&self) -> &Hypothesis {
        &self.hypothesis
    }
    /// Applied evidence, in recorded (log) order. Duplicates excluded.
    pub fn evidence(&self) -> &[EvidenceItem] {
        &self.applied_evidence
    }
    /// Ids of identical evidence replays, in the order replayed. Recorded
    /// so an auditor can see the replay happened and changed nothing.
    pub fn duplicate_evidence_ids(&self) -> &[String] {
        &self.duplicate_evidence_ids
    }
    /// Raw `prior_log_odds + Σ LLR`, unclamped.
    pub fn posterior_log_odds(&self) -> f64 {
        self.posterior_log_odds
    }
    /// Posterior probability; saturates inside (0, 1), never certainty.
    pub fn posterior(&self) -> Probability {
        Probability::from_log_odds(self.posterior_log_odds)
    }
    pub fn verdict(&self) -> Verdict {
        self.verdict_with(Thresholds::default())
    }
    pub fn verdict_with(&self, thresholds: Thresholds) -> Verdict {
        thresholds.verdict(self.posterior())
    }
}

/// The full derived state. Equality is exact: replaying the same events
/// reproduces bit-identical floats because additions happen in the same
/// order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EvalState {
    records: BTreeMap<String, HypothesisRecord>,
}

impl EvalState {
    pub fn record(&self, hypothesis_id: &str) -> Option<&HypothesisRecord> {
        self.records.get(hypothesis_id)
    }
    /// All records, sorted by hypothesis id (deterministic).
    pub fn records(&self) -> impl Iterator<Item = &HypothesisRecord> {
        self.records.values()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    /// Ids of still-open hypotheses, sorted.
    pub fn unresolved_ids(&self) -> Vec<String> {
        self.records
            .values()
            .filter(|r| !r.hypothesis.is_resolved())
            .map(|r| r.hypothesis.id().to_owned())
            .collect()
    }

    /// The single fold step shared by live application and replay.
    /// Validates everything before mutating, so a rejected event leaves
    /// state untouched.
    fn apply(&mut self, event: &EvalEvent) -> Result<Option<RecordOutcome>, EvalError> {
        match event {
            EvalEvent::HypothesisRegistered { hypothesis } => {
                hypothesis.validate()?;
                if hypothesis.is_resolved() {
                    // Resolution only via a Resolved event, so the frozen
                    // posterior is always one this loop computed.
                    return Err(EvalError::AlreadyResolved(hypothesis.id().to_owned()));
                }
                if self.records.contains_key(hypothesis.id()) {
                    return Err(EvalError::DuplicateHypothesis(hypothesis.id().to_owned()));
                }
                self.records.insert(
                    hypothesis.id().to_owned(),
                    HypothesisRecord::new(hypothesis.clone()),
                );
                Ok(None)
            }
            EvalEvent::EvidenceRecorded { evidence } => {
                evidence.validate()?;
                // Evidence ids are globally unique, not per-hypothesis: the
                // same id under a different hypothesis is a conflict, not
                // a fresh item.
                let existing = self
                    .records
                    .values()
                    .flat_map(|r| r.applied_evidence.iter())
                    .find(|e| e.id() == evidence.id());
                if let Some(existing) = existing {
                    if existing != evidence {
                        return Err(EvalError::ConflictingEvidenceId(evidence.id().to_owned()));
                    }
                    // Identical replay: recorded, applied zero more times.
                    // (Checked before the resolved check so replaying the
                    // full log over a resolved state stays replay-safe.)
                    let record = self
                        .records
                        .get_mut(evidence.hypothesis_id())
                        .expect("existing evidence implies its hypothesis exists");
                    record.duplicate_evidence_ids.push(evidence.id().to_owned());
                    return Ok(Some(RecordOutcome::DuplicateIgnored));
                }
                let record = self
                    .records
                    .get_mut(evidence.hypothesis_id())
                    .ok_or_else(|| {
                        EvalError::UnknownHypothesis(evidence.hypothesis_id().to_owned())
                    })?;
                if record.hypothesis.is_resolved() {
                    return Err(EvalError::EvidenceAfterResolution(
                        evidence.hypothesis_id().to_owned(),
                    ));
                }
                record.posterior_log_odds += evidence.log_likelihood_ratio();
                record.applied_evidence.push(evidence.clone());
                Ok(Some(RecordOutcome::Applied))
            }
            EvalEvent::Resolved {
                hypothesis_id,
                outcome,
                resolved_at,
            } => {
                validate_text("resolved_at", resolved_at)?;
                let record = self
                    .records
                    .get_mut(hypothesis_id)
                    .ok_or_else(|| EvalError::UnknownHypothesis(hypothesis_id.clone()))?;
                if record.hypothesis.is_resolved() {
                    return Err(EvalError::AlreadyResolved(hypothesis_id.clone()));
                }
                let posterior_at_resolution = record.posterior();
                record.hypothesis.mark_resolved(Resolution {
                    outcome: *outcome,
                    posterior_at_resolution,
                    resolved_at: resolved_at.clone(),
                });
                Ok(None)
            }
        }
    }
}

/// Append-only event log plus its derived state. Events are appended only
/// after successful application — a rejected event never enters the record
/// (identical evidence replay is *successful* application with
/// [`RecordOutcome::DuplicateIgnored`], and is recorded).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EvalLog {
    events: Vec<EvalEvent>,
    state: EvalState,
}

impl EvalLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> &[EvalEvent] {
        &self.events
    }
    pub fn state(&self) -> &EvalState {
        &self.state
    }

    fn append(&mut self, event: EvalEvent) -> Result<Option<RecordOutcome>, EvalError> {
        let outcome = self.state.apply(&event)?;
        self.events.push(event);
        Ok(outcome)
    }

    pub fn register(&mut self, hypothesis: Hypothesis) -> Result<(), EvalError> {
        self.append(EvalEvent::HypothesisRegistered { hypothesis })?;
        Ok(())
    }

    pub fn record_evidence(&mut self, evidence: EvidenceItem) -> Result<RecordOutcome, EvalError> {
        Ok(self
            .append(EvalEvent::EvidenceRecorded { evidence })?
            .expect("evidence application always reports an outcome"))
    }

    /// Resolve a hypothesis, freezing the current posterior for scoring.
    /// Returns the frozen posterior.
    pub fn resolve(
        &mut self,
        hypothesis_id: &str,
        outcome: ResolutionOutcome,
        resolved_at: impl Into<String>,
    ) -> Result<Probability, EvalError> {
        self.append(EvalEvent::Resolved {
            hypothesis_id: hypothesis_id.to_owned(),
            outcome,
            resolved_at: resolved_at.into(),
        })?;
        Ok(self
            .state
            .record(hypothesis_id)
            .and_then(|r| r.hypothesis.resolution())
            .map(|r| r.posterior_at_resolution)
            .expect("just-resolved hypothesis has a resolution"))
    }

    /// Rebuild state from events alone. This is the replay half of the
    /// evidence record: anyone holding the JSON lines can reproduce every
    /// posterior and verdict exactly.
    pub fn replay(events: &[EvalEvent]) -> Result<EvalState, EvalError> {
        let mut state = EvalState::default();
        for event in events {
            state.apply(event)?;
        }
        Ok(state)
    }

    /// Rebuild a full log (events + state) from events, validating each.
    pub fn from_events(events: Vec<EvalEvent>) -> Result<Self, EvalError> {
        let state = Self::replay(&events)?;
        Ok(Self { events, state })
    }

    /// Serialize as JSON Lines: one event per line, trailing newline.
    /// Deterministic for a given event sequence.
    pub fn to_json_lines(&self) -> String {
        let mut out = String::new();
        for event in &self.events {
            // EvalEvent serialization is infallible in practice (plain data,
            // finite floats enforced at construction/apply).
            out.push_str(&serde_json::to_string(event).expect("event serialization"));
            out.push('\n');
        }
        out
    }

    /// Parse JSON Lines and replay. Blank lines are rejected (a blank line
    /// in an evidence record is corruption, not formatting) except the
    /// final newline. Errors name the 1-based line.
    pub fn from_json_lines(text: &str) -> Result<Self, EvalError> {
        let mut events = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if line.trim().is_empty() {
                return Err(EvalError::JsonLine {
                    line: line_no,
                    message: "blank line in event log".to_owned(),
                });
            }
            let event: EvalEvent = serde_json::from_str(line).map_err(|e| EvalError::JsonLine {
                line: line_no,
                message: e.to_string(),
            })?;
            events.push(event);
        }
        // Apply incrementally so a semantically invalid event is blamed on
        // its own line, not reported context-free.
        let mut log = EvalLog::new();
        for (idx, event) in events.into_iter().enumerate() {
            log.append(event).map_err(|e| EvalError::JsonLine {
                line: idx + 1,
                message: e.to_string(),
            })?;
        }
        Ok(log)
    }
}
