//! Event-sourced settled-candidate log, mirroring the eval loop's
//! discipline (`mitred-eval`): append-only JSON Lines, state is a
//! deterministic fold over events, live application and replay share one
//! `apply` path.
//!
//! Determinism rules:
//! - Events apply in log (recorded) order, never re-sorted.
//! - Candidate ids dedup: an identical replay is recorded as a duplicate
//!   and counted zero additional times; a conflicting replay (same id,
//!   different payload) is rejected fail-closed with state untouched —
//!   a settled record is never silently overwritten, because rewriting
//!   history would rewrite the calibration evidence built on it.
//! - Candidates iterate in sorted id order (`BTreeMap`).
//! - Blank lines in the JSONL are corruption, not formatting (except the
//!   final newline), and errors name the 1-based line.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ComplexityError;
use crate::matrix::{ConfusionMatrix, SliceReport};
use crate::types::SettledCandidate;

/// One append-only event. Serialized as one JSON object per line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ComplexityEvent {
    SettledCandidateRecorded { candidate: SettledCandidate },
}

/// What happened when a candidate was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// New candidate; matrices now include it.
    Applied,
    /// Identical candidate id already recorded; counted zero additional
    /// times. Replay-safe by design.
    DuplicateIgnored,
}

/// The log plus its folded state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ComplexityLog {
    events: Vec<ComplexityEvent>,
    candidates: BTreeMap<String, SettledCandidate>,
    duplicate_candidate_ids: Vec<String>,
}

impl ComplexityLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one candidate (validates, dedups, conflict-checks).
    pub fn record(
        &mut self,
        candidate: SettledCandidate,
    ) -> Result<RecordOutcome, ComplexityError> {
        self.append(ComplexityEvent::SettledCandidateRecorded { candidate })
    }

    /// Append one event through the single apply path shared with replay.
    pub fn append(&mut self, event: ComplexityEvent) -> Result<RecordOutcome, ComplexityError> {
        let ComplexityEvent::SettledCandidateRecorded { candidate } = &event;
        candidate.validate()?;
        match self.candidates.get(&candidate.candidate_id) {
            Some(existing) if existing == candidate => {
                self.duplicate_candidate_ids
                    .push(candidate.candidate_id.clone());
                self.events.push(event);
                Ok(RecordOutcome::DuplicateIgnored)
            }
            Some(_) => Err(ComplexityError::ConflictingCandidate {
                candidate_id: candidate.candidate_id.clone(),
            }),
            None => {
                self.candidates
                    .insert(candidate.candidate_id.clone(), candidate.clone());
                self.events.push(event);
                Ok(RecordOutcome::Applied)
            }
        }
    }

    /// Replay events into a fresh log. `replay(log.events()) == log` by
    /// construction — and a named test pins it anyway.
    pub fn replay(events: &[ComplexityEvent]) -> Result<Self, ComplexityError> {
        let mut log = ComplexityLog::new();
        for event in events {
            log.append(event.clone())?;
        }
        Ok(log)
    }

    pub fn events(&self) -> &[ComplexityEvent] {
        &self.events
    }

    /// Candidates in sorted id order (duplicates excluded).
    pub fn candidates(&self) -> Vec<&SettledCandidate> {
        self.candidates.values().collect()
    }

    pub fn candidate(&self, candidate_id: &str) -> Option<&SettledCandidate> {
        self.candidates.get(candidate_id)
    }

    /// Ids of identical replays, in replay order. Recorded so an auditor
    /// can see the replay happened and changed nothing.
    pub fn duplicate_candidate_ids(&self) -> &[String] {
        &self.duplicate_candidate_ids
    }

    /// Overall confusion matrix over recorded candidates.
    pub fn matrix(&self) -> ConfusionMatrix {
        let mut matrix = ConfusionMatrix::default();
        for candidate in self.candidates.values() {
            matrix.add_candidate(candidate);
        }
        matrix
    }

    /// Overall + per-slice matrices over recorded candidates.
    pub fn slice_report(&self) -> Result<SliceReport, ComplexityError> {
        let candidates: Vec<SettledCandidate> = self.candidates.values().cloned().collect();
        SliceReport::from_candidates(&candidates)
    }

    /// Serialize to JSON Lines (one event per line, trailing newline).
    pub fn to_json_lines(&self) -> String {
        let mut out = String::new();
        for event in &self.events {
            // Plain-data serialization of validated candidates is
            // infallible in practice (no non-finite floats in the schema).
            out.push_str(&serde_json::to_string(event).expect("event serialization"));
            out.push('\n');
        }
        out
    }

    /// Parse JSON Lines and replay. Errors name the 1-based line, and a
    /// semantically invalid event is blamed on its own line.
    pub fn from_json_lines(text: &str) -> Result<Self, ComplexityError> {
        let mut log = ComplexityLog::new();
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if line.trim().is_empty() {
                return Err(ComplexityError::Parse {
                    line: line_no,
                    reason: "blank line in event log".to_owned(),
                });
            }
            let event: ComplexityEvent =
                serde_json::from_str(line).map_err(|e| ComplexityError::Parse {
                    line: line_no,
                    reason: e.to_string(),
                })?;
            log.append(event).map_err(|e| ComplexityError::Parse {
                line: line_no,
                reason: e.to_string(),
            })?;
        }
        Ok(log)
    }

    /// SHA-256 hex digest of the canonical JSONL bytes. Same log, same
    /// digest, every run — the anchor a readout can cite.
    pub fn digest(&self) -> String {
        let digest = Sha256::digest(self.to_json_lines().as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        CandidateSource, ComplexityBand, PredictedVerdict, Severity, VerificationOutcome,
    };

    fn candidate(
        id: &str,
        predicted: PredictedVerdict,
        truth: VerificationOutcome,
    ) -> SettledCandidate {
        SettledCandidate {
            candidate_id: id.to_owned(),
            predicted,
            ground_truth: truth,
            framework: "atlas".to_owned(),
            severity: Severity::Medium,
            source: CandidateSource::Gnn,
            complexity_band: Some(ComplexityBand::High),
            recorded_at: "2026-12-18T01:04:00Z".to_owned(),
            provenance: "fixture".to_owned(),
        }
    }

    fn fixture_log() -> ComplexityLog {
        use PredictedVerdict as P;
        use VerificationOutcome as V;
        let mut log = ComplexityLog::new();
        log.record(candidate("cand-1", P::Verified, V::Verified))
            .unwrap(); // TP
        log.record(candidate("cand-2", P::Verified, V::Refuted))
            .unwrap(); // FP
        log.record(candidate("cand-3", P::Refuted, V::Verified))
            .unwrap(); // FN
        log.record(candidate("cand-4", P::Inconclusive, V::Verified))
            .unwrap(); // inconclusive
        log
    }

    #[test]
    fn replay_determinism_jsonl_round_trip_and_digest() {
        let log = fixture_log();
        let jsonl = log.to_json_lines();
        let replayed = ComplexityLog::from_json_lines(&jsonl).unwrap();
        assert_eq!(replayed, log);
        assert_eq!(replayed.to_json_lines(), jsonl);
        assert_eq!(replayed.digest(), log.digest());
        assert_eq!(log.digest().len(), 64);
        // Replay from events equals live application.
        assert_eq!(ComplexityLog::replay(log.events()).unwrap(), log);
        // Matrix from the log: TP1 FP1 FN1 TN0 + 1 inconclusive.
        let m = log.matrix();
        assert_eq!((m.tp, m.fp, m.fn_, m.tn), (1, 1, 1, 0));
        assert_eq!(m.inconclusive.predicted_only, 1);
        // Candidates iterate in sorted id order regardless of record order.
        let mut shuffled = ComplexityLog::new();
        for c in log.candidates().into_iter().rev() {
            shuffled.record(c.clone()).unwrap();
        }
        let ids: Vec<&str> = shuffled
            .candidates()
            .iter()
            .map(|c| c.candidate_id.as_str())
            .collect();
        assert_eq!(ids, vec!["cand-1", "cand-2", "cand-3", "cand-4"]);
        assert_eq!(shuffled.matrix(), log.matrix());
    }

    #[test]
    fn duplicate_ignored_conflict_rejected_state_untouched() {
        use PredictedVerdict as P;
        use VerificationOutcome as V;
        let mut log = fixture_log();
        let before = log.matrix();
        // Identical replay: recorded as duplicate, counted zero more times.
        let outcome = log
            .record(candidate("cand-1", P::Verified, V::Verified))
            .unwrap();
        assert_eq!(outcome, RecordOutcome::DuplicateIgnored);
        assert_eq!(log.duplicate_candidate_ids(), &["cand-1".to_owned()]);
        assert_eq!(log.matrix(), before);
        // Conflicting replay: same id, different ground truth. Refused,
        // and the original record stands.
        let conflict = log.record(candidate("cand-1", P::Verified, V::Refuted));
        assert_eq!(
            conflict,
            Err(ComplexityError::ConflictingCandidate {
                candidate_id: "cand-1".to_owned()
            })
        );
        assert_eq!(log.candidate("cand-1").unwrap().ground_truth, V::Verified);
        assert_eq!(log.matrix(), before);
    }

    #[test]
    fn jsonl_parse_errors_name_the_line() {
        let good = fixture_log().to_json_lines();
        let blank = format!("{good}\n{good}");
        assert!(matches!(
            ComplexityLog::from_json_lines(&blank),
            Err(ComplexityError::Parse { line: 5, .. })
        ));
        assert!(matches!(
            ComplexityLog::from_json_lines("{\"event\":\"nope\"}\n"),
            Err(ComplexityError::Parse { line: 1, .. })
        ));
        // Semantically invalid (empty id) blamed on its own line.
        let bad = "{\"event\":\"settled_candidate_recorded\",\"candidate\":{\
            \"candidate_id\":\"\",\"predicted\":\"verified\",\"ground_truth\":\"verified\",\
            \"framework\":\"attack\",\"severity\":\"high\",\"source\":\"gnn\",\
            \"recorded_at\":\"t\",\"provenance\":\"p\"}}\n";
        assert!(matches!(
            ComplexityLog::from_json_lines(bad),
            Err(ComplexityError::Parse { line: 1, .. })
        ));
        // Empty log is a valid empty log.
        assert_eq!(
            ComplexityLog::from_json_lines("").unwrap(),
            ComplexityLog::new()
        );
    }
}
