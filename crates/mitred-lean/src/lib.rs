//! mitred-lean — the Lean Six Sigma Black Belt suite.
//!
//! The suite is a phase-gated machine, not a bag of calculators:
//!
//! * [`dmaic`] — the DMAIC engine: Define → Measure → Analyze → Improve →
//!   Control with machine-checked gates. The honest Black Belt rule is
//!   enforced in code: no phase past Measure without an SPC baseline AND
//!   a passing, computed MSA on the record; illegal transitions refuse
//!   loudly with the artifacts they miss.
//! * [`dmadv`] — the DMADV engine for new-process work: QFD-style
//!   requirements trace, design scorecard, tolerance design (component
//!   search), and a verification gate mirroring the DMAIC discipline.
//! * [`spc`] — X-bar/R, I-MR, p/np/c/u attribute charts, EWMA, CUSUM, with
//!   the Western Electric + Nelson rule batteries (deterministic scans).
//! * [`capability`] — Cp/Cpk/Pp/Ppk + sigma level with Monte-Carlo
//!   confidence intervals on the splitmix64 harness (the seed convention
//!   the economics wave pins).
//! * [`doe`] — 2^k full factorial, 2^(k-p) fractional with computed
//!   defining relations, alias/confounding tables, effect estimation,
//!   ANOVA with pure-error df, center-point curvature.
//! * [`msa`] — Gage R&R (ANOVA crossed, AIAG %GRR bands, distinct
//!   categories), attribute agreement (Fleiss + Cohen kappa), and the
//!   bias/linearity/stability calibration studies.
//! * [`state`] — the phase vocabulary + transition records.
//! * [`report`] — the deterministic markdown renderers (the golden
//!   reports are byte-stable, two-run).
//!
//! Everything deterministic; boundaries carry proptests (SPC false-alarm
//! rate on in-control synthetic data, ANOVA permutation invariance, Gage
//! R&R decomposition reassembly, phase-machine legality by table).

#![forbid(unsafe_code)]

pub mod capability;
pub mod dmadv;
pub mod dmaic;
pub mod doe;
pub mod error;
pub mod msa;
pub mod numeric;
pub mod report;
pub mod spc;
pub mod state;

pub use error::LeanError;
pub use state::{DmadvPhase, DmaicPhase, TransitionRecord};
