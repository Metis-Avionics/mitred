//! Weak/default credential *proof* — lockout-aware, attempt-bounded.
//!
//! OSCP password attacks, proof-shaped: demonstrate that a weak or
//! default credential works on Leo's own fixture, then stop. The
//! planner refuses any plan that could trip a lockout threshold,
//! caps total attempts, and the evaluator stops at first success or
//! first lockout signal. No spraying at scale, no session kept, the
//! credential itself is redacted in evidence (proof it worked, not
//! the secret in a report).

use crate::{LoopbackAddr, OscpError};

/// Hard ceiling on attempts in any plan, whatever the caller asks.
pub const MAX_ATTEMPTS: usize = 12;

/// One candidate credential pair. Password held only in memory for
/// the attempt; evidence records the username + redacted marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub username: String,
    pub password: String,
}

/// A validated credential-proof plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialPlan {
    pub target: LoopbackAddr,
    pub candidates: Vec<Candidate>,
    /// Declared account-lockout threshold of the fixture; the plan
    /// must stay strictly below it per username.
    pub lockout_threshold: usize,
}

impl CredentialPlan {
    /// Build a plan, refusing anything lockout-unsafe or unbounded.
    pub fn new(
        target: LoopbackAddr,
        candidates: Vec<Candidate>,
        lockout_threshold: usize,
    ) -> Result<Self, OscpError> {
        if candidates.is_empty() {
            return Err(OscpError::Invalid("empty candidate list".into()));
        }
        if candidates.len() > MAX_ATTEMPTS {
            return Err(OscpError::BudgetExceeded(format!(
                "{} candidates exceeds MAX_ATTEMPTS {MAX_ATTEMPTS}",
                candidates.len()
            )));
        }
        if lockout_threshold == 0 {
            return Err(OscpError::Invalid(
                "lockout threshold unknown (0): refusing to guess".into(),
            ));
        }
        // Per-username attempts must stay strictly below threshold.
        let mut usernames: Vec<&str> = candidates.iter().map(|c| c.username.as_str()).collect();
        usernames.sort_unstable();
        let mut run = 1usize;
        for w in usernames.windows(2) {
            if w[0] == w[1] {
                run += 1;
                if run >= lockout_threshold {
                    return Err(OscpError::BudgetExceeded(format!(
                        "username {:?} would reach lockout threshold {lockout_threshold}",
                        w[0]
                    )));
                }
            } else {
                run = 1;
            }
        }
        Ok(Self {
            target,
            candidates,
            lockout_threshold,
        })
    }
}

/// Outcome of one attempt, as reported by the caller's transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    Success,
    Rejected,
    /// Fixture signalled lockout/rate-limit: stop immediately.
    LockoutSignal,
}

/// Proof evidence. Password never recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialProof {
    pub username: String,
    pub attempts_made: usize,
    pub stopped_reason: &'static str,
}

/// Execute a plan through a caller-supplied attempt function (the
/// transport is the caller's; tests use recorded responses, the
/// fixture runner uses loopback HTTP). Stops at first success or
/// lockout signal. Returns proof only on success.
pub fn execute<F: FnMut(&Candidate) -> AttemptOutcome>(
    plan: &CredentialPlan,
    mut attempt: F,
) -> Option<CredentialProof> {
    for (i, cand) in plan.candidates.iter().enumerate() {
        match attempt(cand) {
            AttemptOutcome::Success => {
                return Some(CredentialProof {
                    username: cand.username.clone(),
                    attempts_made: i + 1,
                    stopped_reason: "first success: proof complete, session not kept",
                });
            }
            AttemptOutcome::LockoutSignal => return None,
            AttemptOutcome::Rejected => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> LoopbackAddr {
        LoopbackAddr::parse("127.0.0.1:8057").unwrap()
    }

    fn cand(u: &str) -> Candidate {
        Candidate {
            username: u.into(),
            password: "fixture-only".into(),
        }
    }

    #[test]
    fn lockout_unsafe_plan_refused() {
        let plan = CredentialPlan::new(
            target(),
            vec![cand("admin"), cand("admin"), cand("admin")],
            3,
        );
        assert!(matches!(plan, Err(OscpError::BudgetExceeded(_))));
    }

    #[test]
    fn unknown_lockout_threshold_refused() {
        assert!(CredentialPlan::new(target(), vec![cand("admin")], 0).is_err());
    }

    #[test]
    fn attempt_ceiling_enforced() {
        let many: Vec<Candidate> = (0..MAX_ATTEMPTS + 1)
            .map(|i| cand(&format!("user{i}")))
            .collect();
        assert!(CredentialPlan::new(target(), many, 5).is_err());
    }

    #[test]
    fn stops_at_first_success_and_lockout() {
        let plan = CredentialPlan::new(target(), vec![cand("a"), cand("b"), cand("c")], 5).unwrap();
        let mut calls = 0;
        let proof = execute(&plan, |c| {
            calls += 1;
            if c.username == "b" {
                AttemptOutcome::Success
            } else {
                AttemptOutcome::Rejected
            }
        })
        .unwrap();
        assert_eq!(proof.attempts_made, 2);
        assert_eq!(calls, 2, "must not attempt after success");

        let mut calls = 0;
        let none = execute(&plan, |_| {
            calls += 1;
            AttemptOutcome::LockoutSignal
        });
        assert!(none.is_none());
        assert_eq!(calls, 1, "lockout signal stops immediately");
    }
}
