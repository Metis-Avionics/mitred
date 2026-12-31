//! Hash-chained audit log. Every gateway decision — executed or refused —
//! appends one entry chained to its predecessor with SHA-256, so editing,
//! reordering or inserting history is detectable by [`AuditLog::verify`].
//! Truncation is detectable only against an externally anchored
//! [`AuditLog::head_hash`]; anchoring (transparency log / signed report)
//! is the caller's recorded closure, stated in docs/agentic-mitred.md.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::tools::ToolKind;

/// Outcome recorded for one gateway decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Call passed every gate and executed.
    Executed,
    /// Call was refused; `reason` names the gate.
    Refused,
}

/// One audit entry. `hash` covers every other field plus `prev_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic sequence number, from 0.
    pub seq: u64,
    /// Hex SHA-256 of the previous entry (`"genesis"` for seq 0).
    pub prev_hash: String,
    /// Agent identity claimed by the call (authenticated iff executed or
    /// refused after signature verification; recorded either way).
    pub agent_id: String,
    /// Tool the call named.
    pub tool: ToolKind,
    /// Executed or refused.
    pub outcome: AuditOutcome,
    /// Refusal reason, or `"ok"`.
    pub reason: String,
    /// Caller-supplied decision time (unix seconds; the gateway reads no
    /// clock of its own, so tests are deterministic).
    pub at_unix: u64,
    /// Hex SHA-256 over the canonical encoding of this entry.
    pub hash: String,
}

fn entry_hash(
    seq: u64,
    prev_hash: &str,
    agent_id: &str,
    tool: ToolKind,
    outcome: AuditOutcome,
    reason: &str,
    at_unix: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mitred-agent/audit/v1");
    for field in [
        seq.to_be_bytes().as_slice(),
        prev_hash.as_bytes(),
        agent_id.as_bytes(),
        tool.name().as_bytes(),
        match outcome {
            AuditOutcome::Executed => b"executed".as_slice(),
            AuditOutcome::Refused => b"refused".as_slice(),
        },
        reason.as_bytes(),
        at_unix.to_be_bytes().as_slice(),
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    crate::hex(&hasher.finalize())
}

/// Append-only hash-chained audit log.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// Empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuild a log from exported entries (e.g. after persistence).
    /// Does not trust them: call [`AuditLog::verify`] before relying.
    #[must_use]
    pub fn from_entries(entries: Vec<AuditEntry>) -> Self {
        Self { entries }
    }

    /// Append one decision; returns the new entry's hash.
    pub fn append(
        &mut self,
        agent_id: &str,
        tool: ToolKind,
        outcome: AuditOutcome,
        reason: &str,
        at_unix: u64,
    ) -> String {
        let seq = self.entries.len() as u64;
        let prev_hash = self.head_hash();
        let hash = entry_hash(seq, &prev_hash, agent_id, tool, outcome, reason, at_unix);
        self.entries.push(AuditEntry {
            seq,
            prev_hash,
            agent_id: agent_id.to_string(),
            tool,
            outcome,
            reason: reason.to_string(),
            at_unix,
            hash: hash.clone(),
        });
        hash
    }

    /// All entries, in order.
    #[must_use]
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Hash of the latest entry, or `"genesis"` when empty. Anchor this
    /// externally to make truncation detectable.
    #[must_use]
    pub fn head_hash(&self) -> String {
        self.entries
            .last()
            .map_or_else(|| "genesis".to_string(), |e| e.hash.clone())
    }

    /// Verify sequence, linkage and every entry hash.
    ///
    /// # Errors
    /// The sequence number of the first entry that fails verification.
    pub fn verify(&self) -> Result<(), u64> {
        verify_entries(&self.entries)
    }
}

/// Verify an exported entry slice (tamper evidence for persisted logs).
///
/// # Errors
/// The sequence number of the first entry that fails verification.
pub fn verify_entries(entries: &[AuditEntry]) -> Result<(), u64> {
    let mut prev_hash = "genesis".to_string();
    for (index, entry) in entries.iter().enumerate() {
        if entry.seq != index as u64 || entry.prev_hash != prev_hash {
            return Err(entry.seq);
        }
        let expected = entry_hash(
            entry.seq,
            &entry.prev_hash,
            &entry.agent_id,
            entry.tool,
            entry.outcome,
            &entry.reason,
            entry.at_unix,
        );
        if expected != entry.hash {
            return Err(entry.seq);
        }
        prev_hash.clone_from(&entry.hash);
    }
    Ok(())
}
