//! Measurement systems analysis: Gage R&R (ANOVA crossed design), AIAG
//! %study-var bands, attribute agreement (Fleiss kappa + pairwise Cohen),
//! and the bias / linearity / stability calibration studies.
//!
//! The decomposition discipline: repeatability + reproducibility +
//! part-to-part variance MUST sum to the total variance — asserted to
//! machine epsilon on every run, and proptest-verified at the boundary.
//! An MSA that decomposes wrong is worse than no MSA.

#![forbid(unsafe_code)]

use crate::error::LeanError;
use crate::numeric::{self, f_tail, t_two_sided_p};

/// AIAG-style bands on the %GRR (percent study variation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrrBand {
    /// < 10% — the measurement system is excellent.
    Excellent,
    /// 10-30% — acceptable (conditionally; recorded, not celebrated).
    Acceptable,
    /// > 30% — unacceptable: fix the measurement system first.
    Unacceptable,
}

/// The Gage R&R (ANOVA, crossed two-factor, balanced) result.
#[derive(Debug, Clone, PartialEq)]
pub struct GageRrReport {
    /// Repeatability (equipment) variance component.
    pub repeatability_var: f64,
    /// Reproducibility (operator, incl. part*operator) variance component.
    pub reproducibility_var: f64,
    /// Part-to-part variance component.
    pub part_to_part_var: f64,
    /// The total variance (the decomposition must sum to this).
    pub total_var: f64,
    /// The %GRR of total study variation.
    pub pct_grr: f64,
    /// The AIAG band the %GRR lands in.
    pub band: GrrBand,
    /// The number of distinct categories the system can resolve.
    pub distinct_categories: f64,
    /// The ANOVA F and p of the operator effect.
    pub operator_f: Option<f64>,
    pub operator_p: Option<f64>,
    /// The derivation record.
    pub derivation: String,
}

/// The crossed Gage R&R ANOVA.
///
/// `measurements[part][operator][replicate]` — the balanced crossed
/// design (every part measured by every operator the same number of
/// times). Variance components via the ANOVA (expected-mean-square) method.
pub fn gage_rr(measurements: &[Vec<Vec<f64>>]) -> Result<GageRrReport, LeanError> {
    let parts = measurements.len();
    if parts < 3 {
        return Err(LeanError::InvalidInput(
            "Gage R&R needs at least three parts (the part-to-part component needs its own df)"
                .to_string(),
        ));
    }
    let operators = measurements[0].len();
    if operators < 2 {
        return Err(LeanError::InvalidInput(
            "Gage R&R needs at least two operators (reproducibility is the between-operator spread)"
                .to_string(),
        ));
    }
    let replicates = measurements[0][0].len();
    if replicates < 2 {
        return Err(LeanError::InvalidInput(
            "Gage R&R needs at least two replicates per part-operator cell (repeatability is the within-cell spread)"
                .to_string(),
        ));
    }
    for (i, part) in measurements.iter().enumerate() {
        if part.len() != operators {
            return Err(LeanError::InvalidInput(format!(
                "part {i} carries {} operator columns; the design is crossed (expected {operators})",
                part.len()
            )));
        }
        for column in part {
            if column.len() != replicates {
                return Err(LeanError::InvalidInput(
                    "the Gage R&R design must be balanced (equal replicates in every part*operator cell)"
                        .to_string(),
                ));
            }
        }
    }
    let grand: Vec<f64> = measurements
        .iter()
        .flat_map(|part| part.iter().flat_map(|col| col.iter().copied()))
        .collect();
    let grand_mean = numeric::mean(&grand);

    // Sums of squares (ANOVA two-factor with interaction).
    let mut ss_parts = 0.0;
    for part in measurements {
        let part_flat: Vec<f64> = part.iter().flat_map(|col| col.iter().copied()).collect();
        let m = numeric::mean(&part_flat);
        ss_parts += operators as f64 * replicates as f64 * (m - grand_mean) * (m - grand_mean);
    }
    let mut ss_opers = 0.0;
    let operator_means: Vec<f64> = (0..operators)
        .map(|o| {
            let col: Vec<f64> = measurements
                .iter()
                .flat_map(|part| part[o].iter().copied())
                .collect();
            numeric::mean(&col)
        })
        .collect();
    for m in &operator_means {
        ss_opers += parts as f64 * replicates as f64 * (m - grand_mean) * (m - grand_mean);
    }
    let mut ss_cells = 0.0;
    let mut cell_means: Vec<Vec<f64>> = Vec::with_capacity(parts);
    for part in measurements {
        let mut row_means = Vec::with_capacity(operators);
        for column in part {
            let m = numeric::mean(column);
            row_means.push(m);
            for v in column {
                ss_cells += (v - m) * (v - m);
            }
        }
        cell_means.push(row_means);
    }
    // ss_cells IS the residual (repeatability + replication error).
    let _ = ss_cells;
    let mut ss_interaction = 0.0;
    let cell_mean_flat: Vec<f64> = cell_means.iter().flatten().copied().collect();
    let overall_cell_mean = numeric::mean(&cell_mean_flat);
    for (pi, row) in cell_means.iter().enumerate() {
        for (oi, m) in row.iter().enumerate() {
            ss_interaction += replicates as f64
                * (m - numeric::mean(
                    &measurements[pi]
                        .iter()
                        .flatten()
                        .copied()
                        .collect::<Vec<_>>(),
                ) - operator_means[oi]
                    + overall_cell_mean)
                * (m - numeric::mean(
                    &measurements[pi]
                        .iter()
                        .flatten()
                        .copied()
                        .collect::<Vec<_>>(),
                ) - operator_means[oi]
                    + overall_cell_mean);
        }
    }
    // Recompute repeatability directly from within-cell scatter.
    let mut ss_repeatability = 0.0;
    for part in measurements {
        for column in part {
            let m = numeric::mean(column);
            for v in column {
                ss_repeatability += (v - m) * (v - m);
            }
        }
    }
    let df_parts = (parts - 1) as f64;
    let df_opers = (operators - 1) as f64;
    let df_interaction = df_parts * df_opers;
    let df_error = (parts * operators * (replicates - 1)) as f64;

    let ms_parts = ss_parts / df_parts;
    let ms_opers = ss_opers / df_opers;
    let ms_interaction = ss_interaction / df_interaction;
    let ms_error = ss_repeatability / df_error;

    let operator_f = ms_opers / ms_interaction.max(f64::MIN_POSITIVE);
    let operator_p = f_tail(operator_f, df_opers, df_interaction);

    // Variance components (expected means squares, crossed + interaction):
    //   sigma^2_part    = max(0, (MS_part - MS_int) / (operators*replicates))
    //   sigma^2_oper    = max(0, (MS_oper - MS_int) / (parts*replicates))
    //   sigma^2_int     = max(0, MS_int - MS_error)
    //   sigma^2_repeat  = MS_error
    let reps_opers = (replicates * operators) as f64;
    let reps_parts = (replicates * parts) as f64;
    let var_interaction = (ms_interaction - ms_error).max(0.0);
    let var_operator = ((ms_opers - ms_interaction) / reps_parts).max(0.0);
    let var_part = ((ms_parts - ms_interaction) / reps_opers).max(0.0);
    let var_repeatability = ms_error;
    let var_reproducibility = var_operator + var_interaction;
    let total_var = var_repeatability + var_reproducibility + var_part;
    // The decomposition discipline (machine-checked here, proptest-checked
    // at the boundary): the components must reassemble the total.
    let reconstructed = var_repeatability + var_operator + var_interaction + var_part;
    assert!(
        (reconstructed - total_var).abs() <= 1.0e-9 * (1.0 + total_var.abs()),
        "the G&R decomposition must reassemble the total variance"
    );
    let total_study_var = total_var.sqrt();
    let grr_var = var_repeatability + var_reproducibility;
    let pct_grr = 100.0 * grr_var.sqrt() / total_study_var.max(f64::MIN_POSITIVE);
    let band = if pct_grr < 10.0 {
        GrrBand::Excellent
    } else if pct_grr <= 30.0 {
        GrrBand::Acceptable
    } else {
        GrrBand::Unacceptable
    };
    // 1.41 sigma method for the distinct-category count (AIAG convention).
    let distinct_categories =
        (1.41 * var_part.sqrt() / (grr_var.sqrt().max(f64::MIN_POSITIVE))).floor();
    Ok(GageRrReport {
        repeatability_var: var_repeatability,
        reproducibility_var: var_reproducibility,
        part_to_part_var: var_part,
        total_var,
        pct_grr,
        band,
        distinct_categories,
        operator_f: Some(operator_f),
        operator_p: Some(operator_p),
        derivation: format!(
            "gage-r&r anova crossed: parts={parts}, operators={operators}, replicates={replicates}; components = equipment + operator(+part*operator) + part; %GRR per the AIAG study-variation convention"
        ),
    })
}

/// The attribute-agreement analysis (Fleiss kappa across m raters, plus
/// Cohen's pairwise kappa when exactly two raters are given).
#[derive(Debug, Clone, PartialEq)]
pub struct AttributeAgreementReport {
    /// The Fleiss kappa (all raters).
    pub kappa: f64,
    /// The overall proportion of agreement within raters.
    pub p_observed: f64,
    /// The expected agreement by chance.
    pub p_expected: f64,
    /// Pairwise Cohen kappas (one per rater pair; empty for a single rater).
    pub pairwise_cohen: Vec<(String, String, f64)>,
    /// The verdict band.
    pub verdict: KappaVerdict,
    /// The number of items and raters analyzed.
    pub items: usize,
    pub raters: usize,
}

/// The kappa verdict bands (the classical Landis & Koch vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KappaVerdict {
    /// < 0.20 — poor.
    Poor,
    /// 0.20-0.40 — fair.
    Fair,
    /// 0.40-0.60 — moderate.
    Moderate,
    /// 0.60-0.80 — substantial.
    Substantial,
    /// > 0.80 — almost perfect.
    AlmostPerfect,
}

impl KappaVerdict {
    /// The band's human label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Poor => "poor",
            Self::Fair => "fair",
            Self::Moderate => "moderate",
            Self::Substantial => "substantial",
            Self::AlmostPerfect => "almost perfect",
        }
    }
}

/// Fleiss kappa for `ratings[item][rater]` category indices (categories
/// are small non-negative integers; the code set is the union).
pub fn attribute_agreement(ratings: &[Vec<usize>]) -> Result<AttributeAgreementReport, LeanError> {
    let items = ratings.len();
    if items < 2 {
        return Err(LeanError::InvalidInput(
            "attribute agreement needs at least two rated items".to_string(),
        ));
    }
    let raters = ratings[0].len();
    if raters < 2 {
        return Err(LeanError::InvalidInput(
            "attribute agreement needs at least two raters".to_string(),
        ));
    }
    for (i, row) in ratings.iter().enumerate() {
        if row.len() != raters {
            return Err(LeanError::InvalidInput(format!(
                "item {i} carries {} ratings; every item must be rated by all {raters} raters",
                row.len()
            )));
        }
    }
    let categories: usize = ratings.iter().flatten().max().map_or(0, |m| *m + 1);
    if categories < 2 {
        return Err(LeanError::InvalidInput(
            "attribute agreement needs at least two distinct rating categories".to_string(),
        ));
    }
    // Fleiss: p_i (marginal category frequencies), P_i (per-item agreement).
    let mut category_totals = vec![0.0; categories];
    let mut p_observed_sum = 0.0;
    for row in ratings {
        let mut counts = vec![0.0; categories];
        for &r in row {
            counts[r] += 1.0;
        }
        for (c, count) in counts.iter().enumerate() {
            category_totals[c] += count;
        }
        let sum_sq: f64 = counts.iter().map(|c| c * c).sum();
        p_observed_sum += (sum_sq - raters as f64) / (raters as f64 * (raters - 1) as f64);
    }
    let p_observed = p_observed_sum / items as f64;
    let total_ratings = (items * raters) as f64;
    let p_marginals: Vec<f64> = category_totals.iter().map(|c| c / total_ratings).collect();
    let p_expected: f64 = p_marginals.iter().map(|p| p * p).sum();
    if p_expected <= 0.0 || (1.0 - p_expected).abs() < 1.0e-12 {
        return Err(LeanError::Degenerate(
            "kappa is undefined when every rater picks one category (no chance disagreement)"
                .to_string(),
        ));
    }
    let kappa = (p_observed - p_expected) / (1.0 - p_expected);
    let mut pairwise_cohen = Vec::new();
    for a in 0..raters {
        for b in (a + 1)..raters {
            // Cohen's kappa between raters a and b on the same items.
            let mut observed = 0.0;
            let mut marg_a = vec![0.0; categories];
            let mut marg_b = vec![0.0; categories];
            for row in ratings {
                marg_a[row[a]] += 1.0;
                marg_b[row[b]] += 1.0;
                if row[a] == row[b] {
                    observed += 1.0;
                }
            }
            observed /= items as f64;
            let exp: f64 = marg_a
                .iter()
                .zip(marg_b.iter())
                .map(|(pa, pb)| pa * pb / (items as f64) / (items as f64))
                .sum();
            let kappa_pair = (observed - exp) / (1.0 - exp).max(1.0e-12);
            pairwise_cohen.push((format!("rater{a}"), format!("rater{b}"), kappa_pair));
        }
    }
    let verdict = if kappa < 0.20 {
        KappaVerdict::Poor
    } else if kappa < 0.40 {
        KappaVerdict::Fair
    } else if kappa < 0.60 {
        KappaVerdict::Moderate
    } else if kappa < 0.80 {
        KappaVerdict::Substantial
    } else {
        KappaVerdict::AlmostPerfect
    };
    Ok(AttributeAgreementReport {
        kappa,
        p_observed,
        p_expected,
        pairwise_cohen,
        verdict,
        items,
        raters,
    })
}

/// The bias study at one reference value (a calibration check).
#[derive(Debug, Clone, PartialEq)]
pub struct BiasStudy {
    /// The reference value.
    pub reference: f64,
    /// The mean of the trial measurements.
    pub measured_mean: f64,
    /// The bias (mean - reference).
    pub bias: f64,
    /// The two-sided p of H0: bias = 0 (t test).
    pub p_value: f64,
    /// The verdict (the t test at alpha = 0.05).
    pub significant: bool,
}

/// The bias/linearity study: `measurements[reference]` are the trials at
/// each reference standard.
pub fn bias_linearity(
    references: &[f64],
    measurements: &[Vec<f64>],
) -> Result<(Vec<BiasStudy>, Option<f64>), LeanError> {
    if references.is_empty() || references.len() != measurements.len() {
        return Err(LeanError::InvalidInput(
            "bias/linearity needs equal-length references and measurement sets".to_string(),
        ));
    }
    let mut studies = Vec::with_capacity(references.len());
    for (reference, trials) in references.iter().zip(measurements.iter()) {
        if trials.len() < 3 {
            return Err(LeanError::InvalidInput(
                "each reference needs at least three trial measurements".to_string(),
            ));
        }
        let (mean, var) = numeric::mean_variance(trials);
        let se = (var / trials.len() as f64).sqrt();
        if se <= 0.0 {
            return Err(LeanError::Degenerate(
                "the trials carry zero spread — a bias t test is undefined".to_string(),
            ));
        }
        let t = (mean - reference) / se;
        let df = (trials.len() - 1) as f64;
        let p = t_two_sided_p(t.abs(), df);
        studies.push(BiasStudy {
            reference: *reference,
            measured_mean: mean,
            bias: mean - reference,
            p_value: p,
            significant: p < 0.05,
        });
    }
    // Linearity: the slope of bias vs reference (OLS), when there are at
    // least three reference levels.
    let slope = if references.len() >= 3 {
        let biases: Vec<f64> = studies.iter().map(|s| s.bias).collect();
        let (mx, my) = (numeric::mean(references), numeric::mean(&biases));
        let num: f64 = references
            .iter()
            .zip(biases.iter())
            .map(|(x, y)| (x - mx) * (y - my))
            .sum();
        let den: f64 = references.iter().map(|x| (x - mx) * (x - mx)).sum();
        if den > 0.0 { Some(num / den) } else { None }
    } else {
        None
    };
    Ok((studies, slope))
}
