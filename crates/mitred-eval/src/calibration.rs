//! The loop scores itself: Brier score, log-loss, and reliability bins
//! over resolved hypotheses, comparing the posterior frozen at resolution
//! against the actual outcome.
//!
//! Fail-closed: scoring refuses an empty set and refuses a state with
//! unresolved hypotheses (scoring only the early resolvers would bias the
//! calibration picture). No NaN is ever produced — posteriors are in the
//! open interval (0, 1) by construction, so log-loss is always finite,
//! and empty reliability bins report `None`, not 0/0.

use crate::error::ScoringError;
use crate::log::EvalState;
use crate::probability::Probability;

/// Default reliability-bin count (deciles of predicted probability).
pub const DEFAULT_BIN_COUNT: usize = 10;

/// One scored case: the posterior the loop held at resolution, and whether
/// the claim turned out true.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedCase {
    pub hypothesis_id: String,
    pub posterior_at_resolution: Probability,
    pub outcome: bool,
}

/// One reliability bin over `[lower, upper)` predicted probability (the
/// last bin also absorbs anything up to 1.0; posteriors are < 1 anyway).
#[derive(Debug, Clone, PartialEq)]
pub struct ReliabilityBin {
    pub lower: f64,
    pub upper: f64,
    pub count: usize,
    /// Mean predicted posterior in the bin; `None` when empty.
    pub mean_predicted: Option<f64>,
    /// Fraction of cases that resolved true; `None` when empty.
    pub observed_frequency: Option<f64>,
}

/// Calibration summary. Lower Brier / log-loss is better; a loop that
/// always says 0.5 scores Brier 0.25 and log-loss ln 2 ≈ 0.693.
#[derive(Debug, Clone, PartialEq)]
pub struct CalibrationReport {
    pub n: usize,
    /// Mean squared error `(p − y)²`.
    pub brier: f64,
    /// Mean negative log-likelihood `−[y·ln p + (1−y)·ln(1−p)]`.
    pub log_loss: f64,
    pub bins: Vec<ReliabilityBin>,
}

/// Extract resolved cases from state (sorted by hypothesis id). Explicit
/// helper for callers who deliberately want the resolved subset; the
/// state-level [`score`] refuses to do this silently.
pub fn resolved_cases(state: &EvalState) -> Vec<ResolvedCase> {
    state
        .records()
        .filter_map(|record| {
            record.hypothesis().resolution().map(|r| ResolvedCase {
                hypothesis_id: record.hypothesis().id().to_owned(),
                posterior_at_resolution: r.posterior_at_resolution,
                outcome: r.outcome.as_bool(),
            })
        })
        .collect()
}

/// Score a whole state. Refuses (typed error) when there is nothing
/// resolved, or when any hypothesis is still unresolved.
pub fn score(state: &EvalState) -> Result<CalibrationReport, ScoringError> {
    score_with_bins(state, DEFAULT_BIN_COUNT)
}

/// [`score`] with a chosen reliability-bin count (1..=100).
pub fn score_with_bins(
    state: &EvalState,
    bin_count: usize,
) -> Result<CalibrationReport, ScoringError> {
    let unresolved = state.unresolved_ids();
    if !unresolved.is_empty() {
        return Err(ScoringError::Unresolved {
            hypothesis_ids: unresolved,
        });
    }
    score_cases_with_bins(&resolved_cases(state), bin_count)
}

/// Score an explicit case list. The caller asserts these are the resolved
/// cases; empty is still refused.
pub fn score_cases(cases: &[ResolvedCase]) -> Result<CalibrationReport, ScoringError> {
    score_cases_with_bins(cases, DEFAULT_BIN_COUNT)
}

/// [`score_cases`] with a chosen reliability-bin count (1..=100).
pub fn score_cases_with_bins(
    cases: &[ResolvedCase],
    bin_count: usize,
) -> Result<CalibrationReport, ScoringError> {
    if cases.is_empty() {
        return Err(ScoringError::Empty);
    }
    if !(1..=100).contains(&bin_count) {
        return Err(ScoringError::InvalidBinCount(bin_count));
    }
    let n = cases.len() as f64;
    let mut brier_sum = 0.0;
    let mut log_loss_sum = 0.0;
    // (count, predicted sum, outcome sum) per bin, accumulated in input
    // order — deterministic for a given case list.
    let mut bin_acc = vec![(0usize, 0.0f64, 0.0f64); bin_count];
    for case in cases {
        let p = case.posterior_at_resolution.get();
        let y = if case.outcome { 1.0 } else { 0.0 };
        brier_sum += (p - y) * (p - y);
        // p ∈ (0, 1) by construction: both logs finite, no epsilon fudge.
        log_loss_sum += -(y * p.ln() + (1.0 - y) * (1.0 - p).ln());
        let idx = ((p * bin_count as f64) as usize).min(bin_count - 1);
        let acc = &mut bin_acc[idx];
        acc.0 += 1;
        acc.1 += p;
        acc.2 += y;
    }
    let bins = bin_acc
        .into_iter()
        .enumerate()
        .map(|(i, (count, predicted_sum, outcome_sum))| ReliabilityBin {
            lower: i as f64 / bin_count as f64,
            upper: (i + 1) as f64 / bin_count as f64,
            count,
            mean_predicted: (count > 0).then(|| predicted_sum / count as f64),
            observed_frequency: (count > 0).then(|| outcome_sum / count as f64),
        })
        .collect();
    Ok(CalibrationReport {
        n: cases.len(),
        brier: brier_sum / n,
        log_loss: log_loss_sum / n,
        bins,
    })
}
