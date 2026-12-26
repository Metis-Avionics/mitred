//! Prior construction from plain-data inputs: severity, confidence, intel
//! verdict, framework mapping. No dependency on the intel or framework
//! crates — callers map their types onto these.
//!
//! Every constant here is UNCALIBRATED: a documented starting heuristic,
//! not a measured frequency. The calibration scoring in
//! [`crate::calibration`] exists precisely so these can be revised against
//! resolved outcomes instead of argued about. Each assessment carries
//! human-readable rationale strings naming every adjustment applied, so a
//! prior in a report can always be explained line by line.

use serde::{Deserialize, Serialize};

use crate::error::EvalError;
use crate::probability::Probability;
use crate::types::{Hypothesis, IntelVerdict};

/// UNCALIBRATED prior constants. Adjustments are in log-odds (additive on
/// top of the confidence base).
pub mod prior_constants {
    /// Base prior by reporter confidence in the finding.
    pub const BASE_LOW_CONFIDENCE: f64 = 0.30;
    pub const BASE_MEDIUM_CONFIDENCE: f64 = 0.50;
    pub const BASE_HIGH_CONFIDENCE: f64 = 0.70;
    /// Severity adjustment. Rationale (heuristic, contestable): severe
    /// claims reaching the loop have usually survived more triage and come
    /// from stronger signals; informational claims are the noisiest. This
    /// is the first constant calibration data should be allowed to kill.
    pub const SEVERITY_INFO: f64 = -0.5;
    pub const SEVERITY_LOW: f64 = -0.25;
    pub const SEVERITY_MEDIUM: f64 = 0.0;
    pub const SEVERITY_HIGH: f64 = 0.25;
    pub const SEVERITY_CRITICAL: f64 = 0.5;
    /// Intel adjustment. Known-exploited (KEV) is the strongest prior
    /// raiser: exploitation in the wild means the weakness class is real
    /// and reachable somewhere. No-match lowers the known-exploit prior
    /// but raises the novelty flag instead of closing the candidate.
    pub const INTEL_KNOWN_EXPLOITED: f64 = 1.5;
    pub const INTEL_KNOWN_VULNERABILITY: f64 = 1.0;
    pub const INTEL_POSSIBLE_MATCH: f64 = 0.25;
    pub const INTEL_NO_MATCH: f64 = -0.75;
    /// Not-checked adjusts nothing: unknown is labelled unknown.
    pub const INTEL_NOT_CHECKED: f64 = 0.0;
    /// Claim maps to a known framework technique (ATT&CK/CAPEC/CWE/ATLAS):
    /// small raise — the behaviour pattern is documented to exist.
    /// Unmapped adjusts nothing (novel techniques exist; absence of a
    /// mapping is not evidence against).
    pub const FRAMEWORK_MAPPED: f64 = 0.25;
    /// Priors are clamped to [0.01, 0.99] (log-odds ±ln 99 ≈ ±4.595):
    /// no combination of heuristics may assert near-certainty before any
    /// evidence about *this* finding has been seen.
    pub const PRIOR_FLOOR: f64 = 0.01;
    pub const PRIOR_CEILING: f64 = 0.99;
}

/// Finding severity (plain data; caller maps from its own scale).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Reporter confidence in the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// Inputs to prior construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorInputs {
    pub severity: Severity,
    pub confidence: Confidence,
    pub intel: IntelVerdict,
    /// Whether the claim maps to at least one known framework technique
    /// (ATT&CK / D3FEND / CAPEC / CWE / ATLAS).
    pub framework_mapped: bool,
}

/// A constructed prior plus its full audit trail.
#[derive(Debug, Clone, PartialEq)]
pub struct PriorAssessment {
    pub prior: Probability,
    /// True exactly when intel lookup returned `NoMatch`: no known-vuln
    /// record, so if real, this may be novel. Attention flag, not evidence.
    pub novelty_flag: bool,
    /// One string per adjustment applied, in application order, each
    /// naming its UNCALIBRATED constant. Deterministic.
    pub rationale: Vec<String>,
}

/// Build a prior from plain-data inputs. Infallible: every input
/// combination yields a clamped probability in [0.01, 0.99].
pub fn assess_prior(inputs: PriorInputs) -> PriorAssessment {
    use prior_constants as c;
    let mut rationale = Vec::new();

    let base = match inputs.confidence {
        Confidence::Low => c::BASE_LOW_CONFIDENCE,
        Confidence::Medium => c::BASE_MEDIUM_CONFIDENCE,
        Confidence::High => c::BASE_HIGH_CONFIDENCE,
    };
    rationale.push(format!(
        "base prior {base:.2} from {:?} confidence (UNCALIBRATED)",
        inputs.confidence
    ));
    // Base constants are in (0,1) by construction.
    let mut log_odds = Probability::new(base)
        .expect("base prior constants are in (0, 1)")
        .log_odds();

    let severity_adj = match inputs.severity {
        Severity::Info => c::SEVERITY_INFO,
        Severity::Low => c::SEVERITY_LOW,
        Severity::Medium => c::SEVERITY_MEDIUM,
        Severity::High => c::SEVERITY_HIGH,
        Severity::Critical => c::SEVERITY_CRITICAL,
    };
    log_odds += severity_adj;
    rationale.push(format!(
        "severity {:?} adjustment {severity_adj:+.2} log-odds (UNCALIBRATED)",
        inputs.severity
    ));

    let intel_adj = match inputs.intel {
        IntelVerdict::KnownExploited => c::INTEL_KNOWN_EXPLOITED,
        IntelVerdict::KnownVulnerability => c::INTEL_KNOWN_VULNERABILITY,
        IntelVerdict::PossibleMatch => c::INTEL_POSSIBLE_MATCH,
        IntelVerdict::NoMatch => c::INTEL_NO_MATCH,
        IntelVerdict::NotChecked => c::INTEL_NOT_CHECKED,
    };
    log_odds += intel_adj;
    let novelty_flag = matches!(inputs.intel, IntelVerdict::NoMatch);
    rationale.push(match inputs.intel {
        IntelVerdict::NoMatch => format!(
            "intel NoMatch adjustment {intel_adj:+.2} log-odds (UNCALIBRATED); \
             novelty flag raised: no known-vuln record is not absence of risk"
        ),
        IntelVerdict::NotChecked => {
            "intel NotChecked adjustment +0.00 log-odds; unknown labelled unknown".to_owned()
        }
        other => format!("intel {other:?} adjustment {intel_adj:+.2} log-odds (UNCALIBRATED)"),
    });

    if inputs.framework_mapped {
        log_odds += c::FRAMEWORK_MAPPED;
        rationale.push(format!(
            "framework-mapped adjustment {:+.2} log-odds (UNCALIBRATED)",
            c::FRAMEWORK_MAPPED
        ));
    } else {
        rationale.push(
            "no framework mapping: +0.00 log-odds (unmapped is not evidence against)".to_owned(),
        );
    }

    let unclamped = Probability::from_log_odds(log_odds).get();
    let clamped = unclamped.clamp(c::PRIOR_FLOOR, c::PRIOR_CEILING);
    if clamped != unclamped {
        rationale.push(format!(
            "prior clamped from {unclamped:.4} to {clamped:.2}: heuristics may not assert near-certainty"
        ));
    }
    let prior = Probability::new(clamped).expect("clamp bounds are in (0, 1)");

    PriorAssessment {
        prior,
        novelty_flag,
        rationale,
    }
}

impl Hypothesis {
    /// Register-ready hypothesis with a prior built from plain-data inputs.
    /// Returns the assessment alongside so the caller can record the
    /// rationale in its evidence trail.
    pub fn from_prior_inputs(
        id: impl Into<String>,
        claim: impl Into<String>,
        inputs: PriorInputs,
    ) -> Result<(Self, PriorAssessment), EvalError> {
        let assessment = assess_prior(inputs);
        let hypothesis = Hypothesis::new(id, claim, assessment.prior)?
            .with_novelty_flag(assessment.novelty_flag);
        Ok((hypothesis, assessment))
    }
}
