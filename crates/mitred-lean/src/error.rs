//! The typed error surface of the Lean suite.
//!
//! App code never unwraps: every failure mode the suite can hit has a
//! variant here, and every phase-gate violation refuses LOUDLY with the
//! phase it tried to leave, the phase it tried to enter, and the missing
//! artifacts (that loudness is the "gate" in the suite's name).

#![forbid(unsafe_code)]

/// The Lean suite's typed errors.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum LeanError {
    /// A caller-supplied input failed a bound or a shape check.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// A phase transition was refused: the machine-checked gate holds.
    /// `from -> to` plus the missing artifacts, spelled plainly.
    #[error(
        "phase gate refused: {from} -> {to} is not legal yet — missing: {missing} (the honest Black Belt rule: an artifact cannot be skipped, only added)"
    )]
    PhaseGateRefused {
        /// The phase the project sits in.
        from: String,
        /// The phase it tried to enter.
        to: String,
        /// The artifacts the target phase requires, joined.
        missing: String,
    },

    /// A computation degenerated (zero variance, an empty series, a
    /// singular design) — refused rather than silently reported.
    #[error("computation refused: {0}")]
    Degenerate(String),
}
