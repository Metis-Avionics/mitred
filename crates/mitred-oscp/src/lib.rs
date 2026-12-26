//! mitred-oscp — the OSCP process, encoded as far as proof-not-harm
//! allows, and refused in writing where it does not.
//!
//! Leo's direction (2026-12-19): map mitred against the full OSCP
//! (PEN-200) process and fill every gap the guardrails allow.
//! Guardrails are non-negotiable: authorised scope fail-closed,
//! non-destructive minimal-evidence proofs, persistence and lateral movement proven as routes (demonstrate,
//! disclose, show protection; no real backdoor left, cleanup
//! recorded, coordinated disclosure). OSCP material beyond that
//! line — destructive payloads, exfiltration beyond minimal proof,
//! unauthorised targets — is a deliberate refusal
//! with rationale in [`coverage`], not a gap.
//!
//! Lanes built here (std-only, loopback, bounded, deterministic):
//! * [`coverage`] — the matrix as data: every PEN-200 phase/technique
//!   family mapped to a named mitred lane with run evidence, a named
//!   closure with proof path, or a deliberate refusal.
//! * [`credential`] — weak/default credential *proof* planner:
//!   lockout-aware, attempt-bounded, stops at first success; the
//!   evidence is "this credential works", never a session kept.
//! * [`service`] — service-specific protocol probes for enumerated
//!   ports: banner capture + identification, anonymous-access proof
//!   shape, no exploitation.
//! * [`identity`] — identity-graph attack paths (AD-style) in
//!   hypergraph terms: principals/groups/roles as hyperedges, Dijkstra
//!   cheapest path to privilege, graphically calculable.
//! * [`pivot`] — pivoting-as-proof: demonstrate reachability across
//!   segments, do not traverse. The proof record states `traversed:
//!   false` by construction.
//! * [`detection`] — evasion surface as detection-gap analysis:
//!   what defences would/wouldn't see, D3FEND-mapped. Analysis, never
//!   bypass tooling.

#![forbid(unsafe_code)]

pub mod coverage;
pub mod credential;
pub mod detection;
pub mod identity;
pub mod persistence;
pub mod pivot;
pub mod service;

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Errors, all fail-closed refusals or bounded transport failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OscpError {
    /// Target is not a loopback IP literal.
    NotLoopback(String),
    /// A budget/bound would be exceeded; refused before acting.
    BudgetExceeded(String),
    /// Input shape invalid; refused, never coerced.
    Invalid(String),
    /// Transport failure talking to the loopback fixture.
    Transport(String),
}

impl fmt::Display for OscpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoopback(m) => write!(f, "refused (not loopback): {m}"),
            Self::BudgetExceeded(m) => write!(f, "refused (budget): {m}"),
            Self::Invalid(m) => write!(f, "refused (invalid): {m}"),
            Self::Transport(m) => write!(f, "transport: {m}"),
        }
    }
}

impl std::error::Error for OscpError {}

/// A validated loopback socket target. Constructible only through
/// [`LoopbackAddr::parse`]; hostnames and non-loopback IPs refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackAddr(SocketAddr);

impl LoopbackAddr {
    pub fn parse(value: &str) -> Result<Self, OscpError> {
        let addr: SocketAddr = value
            .trim()
            .parse()
            .map_err(|_| OscpError::NotLoopback(format!("{value:?} is not an IP:port literal")))?;
        if !addr.ip().is_loopback() {
            return Err(OscpError::NotLoopback(format!(
                "{value:?} is not loopback (127.0.0.0/8 or ::1)"
            )));
        }
        if addr.port() == 0 {
            return Err(OscpError::Invalid("port 0 is not a target".into()));
        }
        Ok(Self(addr))
    }

    #[must_use]
    pub fn socket(self) -> SocketAddr {
        self.0
    }

    #[must_use]
    pub fn ip(self) -> IpAddr {
        self.0.ip()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_literals_accepted_everything_else_refused() {
        assert!(LoopbackAddr::parse("127.0.0.1:8057").is_ok());
        assert!(LoopbackAddr::parse("[::1]:22").is_ok());
        for bad in [
            "8.8.8.8:53",
            "192.168.1.1:80",
            "10.0.0.5:22",
            "localhost:80",
            "example.com:443",
            "127.0.0.1:0",
            "127.0.0.1",
            "",
        ] {
            assert!(LoopbackAddr::parse(bad).is_err(), "{bad} must be refused");
        }
    }
}
