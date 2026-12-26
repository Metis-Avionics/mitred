//! Core domain types: hypotheses, evidence, verdicts.
//!
//! Claim polarity convention, load-bearing for every sign in this crate:
//! a hypothesis claim reads "this finding is real" (e.g. "non-entitled
//! principals can write permission rows"). Positive LLR evidence supports
//! the claim; negative LLR evidence counts against it.

use serde::{Deserialize, Serialize};

use crate::error::EvalError;
use crate::probability::{Probability, validate_id, validate_text};

/// Bound on a single evidence item's |LLR|.
///
/// `e^20 ≈ 4.85e8`: one item may carry at most ~485-million-to-one odds.
/// Beyond that, a single observation is claiming more than any scanner,
/// oracle diff, or intel lookup in this platform can honestly carry, and
/// would swamp all other evidence. UNCALIBRATED guardrail, not a measured
/// quantity; accumulation across many items is bounded separately by
/// posterior saturation (see [`crate::MAX_LOG_ODDS`]).
pub const MAX_ABS_LLR: f64 = 20.0;

/// Default posterior threshold for [`Verdict::Verified`]: at or above 0.95
/// (19:1 odds) the loop calls the finding verified.
pub const DEFAULT_VERIFIED_THRESHOLD: f64 = 0.95;
/// Default posterior threshold for [`Verdict::Refuted`]: at or below 0.05
/// (1:19 odds) the loop calls the finding refuted.
pub const DEFAULT_REFUTED_THRESHOLD: f64 = 0.05;

/// Suggested LLRs by evidence kind — UNCALIBRATED starting points, encoded
/// as named constants so calibration work has exactly one place to revise.
/// Rationale per constant; all are log-odds (additive).
pub mod suggested_llr {
    /// A verification run confirmed the claim: 20:1 odds (e^3 ≈ 20.09).
    /// Strong but not decisive alone from a 0.5 prior (→ 0.953, just over
    /// the verified threshold); from a weak prior it correctly stays
    /// inconclusive pending corroboration.
    pub const VERIFICATION_VERIFIED: f64 = 3.0;
    /// A verification run refuted the claim: symmetric 1:20 odds.
    pub const VERIFICATION_REFUTED: f64 = -3.0;
    /// Inconclusive verification: exactly zero. First-class state, never
    /// coerced into a lean in either direction.
    pub const VERIFICATION_INCONCLUSIVE: f64 = 0.0;
    /// Oracle (old implementation) and port diverged on the claim's
    /// behaviour: ~7.4:1 odds. Weaker than direct verification because a
    /// diff can have benign causes (intended behaviour change).
    pub const ORACLE_DIVERGED: f64 = 2.0;
    /// Oracle and port agree: ~1:7.4 odds against. Parity on the tested
    /// path is real evidence against, but only for the paths exercised.
    pub const ORACLE_PARITY: f64 = -2.0;
    /// Intel says the weakness is known-exploited (e.g. CISA KEV): ~12:1.
    pub const INTEL_KNOWN_EXPLOITED: f64 = 2.5;
    /// Intel knows the vulnerability class/instance: ~4.5:1.
    pub const INTEL_KNOWN_VULNERABILITY: f64 = 1.5;
    /// Intel has a possible but unconfirmed match: ~1.28:1, a nudge.
    pub const INTEL_POSSIBLE_MATCH: f64 = 0.25;
    /// Intel lookup found nothing: weak evidence against (~0.61:1).
    /// Absence of a known-vuln record is not absence of risk — the
    /// candidate stays alive and is flagged novel at prior time.
    pub const INTEL_NO_MATCH: f64 = -0.5;
    /// A scanner observed the pattern: ~2.7:1. Scanners over-report;
    /// one observation should not verify anything by itself.
    pub const SCANNER_OBSERVATION: f64 = 1.0;
    /// Manual evidence has no honest default: zero until a human supplies
    /// an explicit LLR with provenance.
    pub const MANUAL: f64 = 0.0;
}

/// Outcome of a verification/cross-check run against a candidate finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationVerdict {
    Verified,
    Refuted,
    /// The check could not decide. Preserved as-is everywhere; never
    /// coerced to verified/refuted and carries zero LLR.
    Inconclusive,
}

/// What known-vulnerability intelligence says about a finding. Plain data
/// in — this crate does not depend on the intel-ingest crate; the caller
/// maps its verdicts onto these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntelVerdict {
    /// Known-exploited in the wild (e.g. present in CISA KEV).
    KnownExploited,
    /// A known vulnerability matches (CVE/OSV/advisory), exploitation not
    /// confirmed.
    KnownVulnerability,
    /// A possible match that could not be confirmed.
    PossibleMatch,
    /// Looked up, nothing found. Evidence, not absence of risk.
    NoMatch,
    /// No lookup performed. Distinct from `NoMatch`: unknown is labelled
    /// unknown, never silently treated as a negative result.
    NotChecked,
}

/// The kind of an evidence item. The kind constrains the LLR's sign
/// (enforced in [`EvidenceItem::new`] and again when an event is applied,
/// so deserialized events cannot smuggle in a contradiction).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceKind {
    VerificationOutcome {
        verdict: VerificationVerdict,
    },
    /// Old-vs-new implementation differential. `diverged: true` means the
    /// port behaved differently from the oracle on the claim's path.
    OracleDiff {
        diverged: bool,
        summary: String,
    },
    IntelVerdict {
        verdict: IntelVerdict,
    },
    ScannerObservation {
        scanner: String,
        summary: String,
    },
    Manual {
        note: String,
    },
}

impl EvidenceKind {
    /// The documented UNCALIBRATED LLR for this kind; see [`suggested_llr`].
    pub fn suggested_llr(&self) -> f64 {
        use suggested_llr as s;
        match self {
            Self::VerificationOutcome { verdict } => match verdict {
                VerificationVerdict::Verified => s::VERIFICATION_VERIFIED,
                VerificationVerdict::Refuted => s::VERIFICATION_REFUTED,
                VerificationVerdict::Inconclusive => s::VERIFICATION_INCONCLUSIVE,
            },
            Self::OracleDiff { diverged, .. } => {
                if *diverged {
                    s::ORACLE_DIVERGED
                } else {
                    s::ORACLE_PARITY
                }
            }
            Self::IntelVerdict { verdict } => match verdict {
                IntelVerdict::KnownExploited => s::INTEL_KNOWN_EXPLOITED,
                IntelVerdict::KnownVulnerability => s::INTEL_KNOWN_VULNERABILITY,
                IntelVerdict::PossibleMatch => s::INTEL_POSSIBLE_MATCH,
                IntelVerdict::NoMatch => s::INTEL_NO_MATCH,
                // Not checked is not evidence; it moves nothing.
                IntelVerdict::NotChecked => 0.0,
            },
            Self::ScannerObservation { .. } => s::SCANNER_OBSERVATION,
            Self::Manual { .. } => s::MANUAL,
        }
    }

    /// Sign-consistency rule between kind and LLR. Returns the rejection
    /// reason when inconsistent.
    fn check_llr_sign(&self, llr: f64) -> Result<(), EvalError> {
        let bad = |reason: &str| EvalError::InconsistentEvidence {
            reason: reason.to_owned(),
        };
        match self {
            Self::VerificationOutcome { verdict } => match verdict {
                VerificationVerdict::Verified if llr <= 0.0 => {
                    Err(bad("verified outcome requires a positive LLR"))
                }
                VerificationVerdict::Refuted if llr >= 0.0 => {
                    Err(bad("refuted outcome requires a negative LLR"))
                }
                VerificationVerdict::Inconclusive if llr != 0.0 => Err(bad(
                    "inconclusive outcome requires LLR exactly 0.0; inconclusive is never coerced",
                )),
                _ => Ok(()),
            },
            Self::OracleDiff { diverged, .. } => {
                if *diverged && llr <= 0.0 {
                    Err(bad("oracle divergence requires a positive LLR"))
                } else if !*diverged && llr >= 0.0 {
                    Err(bad("oracle parity requires a negative LLR"))
                } else {
                    Ok(())
                }
            }
            Self::IntelVerdict { verdict } => match verdict {
                IntelVerdict::KnownExploited
                | IntelVerdict::KnownVulnerability
                | IntelVerdict::PossibleMatch
                    if llr < 0.0 =>
                {
                    Err(bad("positive intel verdict requires a non-negative LLR"))
                }
                IntelVerdict::NoMatch if llr > 0.0 => {
                    Err(bad("intel no-match requires a non-positive LLR"))
                }
                IntelVerdict::NotChecked if llr != 0.0 => Err(bad(
                    "intel not-checked is not evidence and requires LLR exactly 0.0",
                )),
                _ => Ok(()),
            },
            // A scanner observation or manual note may argue either way
            // (e.g. a scanner observing the *absence* of a pattern); the
            // summary/note plus provenance carry the justification.
            Self::ScannerObservation { .. } | Self::Manual { .. } => Ok(()),
        }
    }

    fn validate_texts(&self) -> Result<(), EvalError> {
        match self {
            Self::OracleDiff { summary, .. } => validate_text("oracle diff summary", summary),
            Self::ScannerObservation { scanner, summary } => {
                validate_text("scanner name", scanner)?;
                validate_text("scanner observation summary", summary)
            }
            Self::Manual { note } => validate_text("manual evidence note", note),
            Self::VerificationOutcome { .. } | Self::IntelVerdict { .. } => Ok(()),
        }
    }
}

/// One piece of evidence bearing on one hypothesis.
///
/// `recorded_at` is an opaque timestamp string supplied by the caller (this
/// crate takes no clock dependency). It is provenance only: evidence is
/// applied in log order, never re-sorted by timestamp, so replay is
/// identical even if producer clocks skew.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceItem {
    id: String,
    hypothesis_id: String,
    kind: EvidenceKind,
    log_likelihood_ratio: f64,
    provenance: String,
    recorded_at: String,
}

impl EvidenceItem {
    /// Construct with an explicit LLR, fully validated.
    pub fn new(
        id: impl Into<String>,
        hypothesis_id: impl Into<String>,
        kind: EvidenceKind,
        log_likelihood_ratio: f64,
        provenance: impl Into<String>,
        recorded_at: impl Into<String>,
    ) -> Result<Self, EvalError> {
        let item = Self {
            id: id.into(),
            hypothesis_id: hypothesis_id.into(),
            kind,
            log_likelihood_ratio,
            provenance: provenance.into(),
            recorded_at: recorded_at.into(),
        };
        item.validate()?;
        Ok(item)
    }

    /// Construct using the kind's documented suggested LLR.
    pub fn with_suggested_llr(
        id: impl Into<String>,
        hypothesis_id: impl Into<String>,
        kind: EvidenceKind,
        provenance: impl Into<String>,
        recorded_at: impl Into<String>,
    ) -> Result<Self, EvalError> {
        let llr = kind.suggested_llr();
        Self::new(id, hypothesis_id, kind, llr, provenance, recorded_at)
    }

    /// Re-validate every invariant. Called by constructors and again when
    /// an event is applied, because deserialization bypasses constructors.
    pub fn validate(&self) -> Result<(), EvalError> {
        validate_id("evidence", &self.id)?;
        validate_id("hypothesis", &self.hypothesis_id)?;
        validate_text("evidence provenance", &self.provenance)?;
        validate_text("evidence recorded_at", &self.recorded_at)?;
        self.kind.validate_texts()?;
        let llr = self.log_likelihood_ratio;
        if !llr.is_finite() || llr.abs() > MAX_ABS_LLR {
            return Err(EvalError::InvalidLlr(llr));
        }
        self.kind.check_llr_sign(llr)
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn hypothesis_id(&self) -> &str {
        &self.hypothesis_id
    }
    pub fn kind(&self) -> &EvidenceKind {
        &self.kind
    }
    pub fn log_likelihood_ratio(&self) -> f64 {
        self.log_likelihood_ratio
    }
    pub fn provenance(&self) -> &str {
        &self.provenance
    }
    pub fn recorded_at(&self) -> &str {
        &self.recorded_at
    }
}

/// How a hypothesis was ultimately resolved — ground truth for scoring,
/// supplied by whoever closes the finding (fix confirmed, oracle parity
/// over the full battery, manual adjudication, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionOutcome {
    /// The claim was true: the finding was real.
    Confirmed,
    /// The claim was false: the finding was not real.
    Refuted,
}

impl ResolutionOutcome {
    pub fn as_bool(self) -> bool {
        matches!(self, Self::Confirmed)
    }
}

/// The frozen record of a resolution. `posterior_at_resolution` is the
/// posterior the loop held when the outcome became known; calibration
/// scoring compares exactly this number against the outcome, so later
/// evidence (rejected anyway) could never rewrite history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolution {
    pub outcome: ResolutionOutcome,
    pub posterior_at_resolution: Probability,
    pub resolved_at: String,
}

/// Lifecycle state of a hypothesis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HypothesisState {
    Open,
    Resolved(Resolution),
}

/// A finding as a hypothesis: a claim, a prior, and lifecycle state.
/// The posterior is not stored here; it is derived deterministically from
/// prior + applied evidence in the eval state (see [`crate::EvalLog`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hypothesis {
    id: String,
    claim: String,
    prior: Probability,
    /// Set when intel lookup found no known-vuln match: the finding may be
    /// novel. Novelty is a flag for attention, not evidence for or against.
    #[serde(default)]
    novelty_flag: bool,
    state: HypothesisState,
}

impl Hypothesis {
    pub fn new(
        id: impl Into<String>,
        claim: impl Into<String>,
        prior: Probability,
    ) -> Result<Self, EvalError> {
        let h = Self {
            id: id.into(),
            claim: claim.into(),
            prior,
            novelty_flag: false,
            state: HypothesisState::Open,
        };
        h.validate()?;
        Ok(h)
    }

    pub fn with_novelty_flag(mut self, novelty_flag: bool) -> Self {
        self.novelty_flag = novelty_flag;
        self
    }

    /// Re-validate invariants (deserialization bypasses constructors).
    /// Note: a deserialized hypothesis claiming to already be `Resolved`
    /// is rejected at registration time by the log — resolution only ever
    /// happens through a `Resolved` event, so the frozen posterior is
    /// always one the loop actually computed.
    pub fn validate(&self) -> Result<(), EvalError> {
        validate_id("hypothesis", &self.id)?;
        validate_text("hypothesis claim", &self.claim)
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn claim(&self) -> &str {
        &self.claim
    }
    pub fn prior(&self) -> Probability {
        self.prior
    }
    pub fn novelty_flag(&self) -> bool {
        self.novelty_flag
    }
    pub fn state(&self) -> &HypothesisState {
        &self.state
    }
    pub fn is_resolved(&self) -> bool {
        matches!(self.state, HypothesisState::Resolved(_))
    }
    pub fn resolution(&self) -> Option<&Resolution> {
        match &self.state {
            HypothesisState::Resolved(r) => Some(r),
            HypothesisState::Open => None,
        }
    }

    pub(crate) fn mark_resolved(&mut self, resolution: Resolution) {
        self.state = HypothesisState::Resolved(resolution);
    }
}

/// The loop's current call on a hypothesis, from its posterior.
/// `Inconclusive` is a first-class verdict, not a missing value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Verified,
    Refuted,
    Inconclusive,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Refuted => "refuted",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Posterior thresholds for verdicts. Validated:
/// `0 < refuted_at < 0.5 < verified_at < 1`, so the inconclusive band
/// always contains maximum uncertainty and the bands cannot overlap.
/// Boundaries are inclusive: posterior exactly at `verified_at` is
/// `Verified`; exactly at `refuted_at` is `Refuted`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    verified_at: f64,
    refuted_at: f64,
}

impl Thresholds {
    pub fn new(verified_at: f64, refuted_at: f64) -> Result<Self, EvalError> {
        let ok = verified_at.is_finite()
            && refuted_at.is_finite()
            && refuted_at > 0.0
            && refuted_at < 0.5
            && verified_at > 0.5
            && verified_at < 1.0;
        if ok {
            Ok(Self {
                verified_at,
                refuted_at,
            })
        } else {
            Err(EvalError::InvalidThresholds {
                verified_at,
                refuted_at,
            })
        }
    }

    pub fn verified_at(self) -> f64 {
        self.verified_at
    }
    pub fn refuted_at(self) -> f64 {
        self.refuted_at
    }

    pub fn verdict(self, posterior: Probability) -> Verdict {
        let p = posterior.get();
        if p >= self.verified_at {
            Verdict::Verified
        } else if p <= self.refuted_at {
            Verdict::Refuted
        } else {
            Verdict::Inconclusive
        }
    }
}

impl Default for Thresholds {
    /// 0.95 / 0.05 (19:1 odds either way).
    fn default() -> Self {
        Self {
            verified_at: DEFAULT_VERIFIED_THRESHOLD,
            refuted_at: DEFAULT_REFUTED_THRESHOLD,
        }
    }
}
