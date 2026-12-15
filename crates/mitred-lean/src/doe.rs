//! Design of experiments: 2^k full factorial, 2^(k-p) fractional with
//! generators, alias/confounding tables, effect estimation, ANOVA with
//! pure-error degrees of freedom, and center-point curvature.
//!
//! Conventions (recorded once):
//! * factors are coded plus/minus one, run order is standard order,
//! * a generator `f_i = f_a * f_b * ...` is a list of indices into the
//!   factor list; the defining relation is every non-empty product of
//!   generator words (computed, never hand-typed),
//! * effect estimates are the plus-side minus minus-side averages of the
//!   within-cell-replicated responses,
//! * the ANOVA uses pure error from replicates when `replicates > 1`, and
//!   refuses (typed, loud) when a design carries neither replicates nor
//!   center points nor an estimable hidden-replication pool.

#![forbid(unsafe_code)]

use crate::error::LeanError;
use crate::numeric;
use crate::numeric::f_tail;
use std::collections::BTreeSet;

/// The experimental design in plus/minus one coding.
#[derive(Debug, Clone, PartialEq)]
pub struct Design {
    /// The factor names, in the declared order.
    pub factor_names: Vec<String>,
    /// The run matrix (standard order; each row is the plus/minus coding).
    pub runs: Vec<Vec<f64>>,
    /// Replicates per design point (all cells are balanced).
    pub replicates: usize,
    /// The defining relation words (subset-product computed; empty for a
    /// full factorial).
    pub defining_relation: Vec<Vec<usize>>,
    /// The human design label.
    pub label: String,
}

/// Build the full 2^k factorial with `replicates` replicates per cell.
pub fn full_factorial(factor_names: Vec<String>, replicates: usize) -> Result<Design, LeanError> {
    let k = factor_names.len();
    if !(1..=8).contains(&k) {
        return Err(LeanError::InvalidInput(
            "the 2^k factorial covers k in 1..=8 (above that, build a fractional design deliberately)"
                .to_string(),
        ));
    }
    if replicates == 0 {
        return Err(LeanError::InvalidInput(
            "replicates must be at least one".to_string(),
        ));
    }
    let mut runs = Vec::new();
    for code in 0..(1_usize << k) {
        let row: Vec<f64> = (0..k)
            .map(|f| if (code >> f) & 1 == 1 { 1.0 } else { -1.0 })
            .collect();
        runs.push(row);
    }
    Ok(Design {
        factor_names,
        runs,
        replicates,
        defining_relation: Vec::new(),
        label: format!("full factorial 2^{k}, {replicates} replicate(s)"),
    })
}

/// Build the 2^(k-p) fractional factorial from generators.
///
/// `generators[i]` says the (i + base)-th factor equals the product of the
/// listed (already-declared) factor indices, i.e. the word; the first
/// `k - p` factors run as the full design. Words must be non-empty,
/// resolved, distinct and must not include the factor they define.
pub fn fractional_factorial(
    factor_names: Vec<String>,
    generators: &[Vec<usize>],
    replicates: usize,
) -> Result<Design, LeanError> {
    let k = factor_names.len();
    let p = generators.len();
    if k < 2 {
        return Err(LeanError::InvalidInput(
            "a fractional design needs at least two factors".to_string(),
        ));
    }
    if p == 0 || p >= k {
        return Err(LeanError::InvalidInput(format!(
            "generators must number between 1 and k-1; got {p} of k={k}"
        )));
    }
    let base = k - p;
    if replicates == 0 {
        return Err(LeanError::InvalidInput(
            "replicates must be at least one".to_string(),
        ));
    }
    for (i, word) in generators.iter().enumerate() {
        if word.is_empty() {
            return Err(LeanError::InvalidInput(format!("generator {i} is empty")));
        }
        if word.iter().any(|f| *f >= base) {
            return Err(LeanError::InvalidInput(format!(
                "generator {i} references factor {} outside the base set 0..{base} (generators define later factors from base factors, never from each other)",
                word.iter().max().map_or(0, |m| *m),
            )));
        }
    }
    // Build the run matrix: base factors run the full 2^base; each
    // generator factor is the sign product of its word.
    let mut runs = Vec::new();
    for code in 0..(1_usize << base) {
        let mut row = vec![0.0; k];
        for (f, slot) in row.iter_mut().enumerate().take(base) {
            *slot = if (code >> f) & 1 == 1 { 1.0 } else { -1.0 };
        }
        for (i, word) in generators.iter().enumerate() {
            let sign = word.iter().map(|f| row[*f]).product::<f64>();
            row[base + i] = sign;
        }
        runs.push(row);
    }
    // The defining relation: every non-empty product of generator words,
    // IN THE FULL K-FACTOR SPACE — a generator `f_i = f_a f_b ...` induces
    // the word `{a, b, ..., i}` (D = ABC induces I = A*B*C*D), and subset
    // products are the symmetric differences (computed, never hand-typed).
    let mut defining_relation: Vec<Vec<usize>> = generators
        .iter()
        .enumerate()
        .map(|(i, word)| {
            let mut full: BTreeSet<usize> = word.iter().copied().collect();
            full.insert(base + i);
            full.into_iter().collect()
        })
        .collect();
    let generator_words_full: Vec<Vec<usize>> = defining_relation.clone();
    for mask in 1..(1_usize << p) {
        if mask.count_ones() > 1 {
            let mut word: BTreeSet<usize> = BTreeSet::new();
            for (i, gen_word) in generator_words_full.iter().enumerate().take(p) {
                if (mask >> i) & 1 == 1 {
                    for f in gen_word {
                        if !word.insert(*f) {
                            word.remove(f);
                        }
                    }
                }
            }
            if !word.is_empty() {
                defining_relation.push(word.into_iter().collect());
            }
        }
    }
    defining_relation.sort_by_key(|word| (word.len(), word.clone()));
    Ok(Design {
        factor_names,
        runs,
        replicates,
        defining_relation,
        label: format!("fractional factorial 2^{k}-{p}, {replicates} replicate(s)"),
    })
}

impl Design {
    /// The design's resolution: the minimum word length of the defining
    /// relation (infinite — represented by `u32::MAX` — for a full factorial).
    #[must_use]
    pub fn resolution(&self) -> u32 {
        if self.defining_relation.is_empty() {
            return u32::MAX;
        }
        self.defining_relation
            .iter()
            .map(|word| word.len() as u32)
            .min()
            .unwrap_or(u32::MAX)
    }

    /// The alias set of one factor-subset effect under the defining
    /// relation: `E, E*word_1, ...` rendered as term names. The identity
    /// term is the grand mean, never listed as its own alias.
    #[must_use]
    pub fn aliases(&self, effect: &[usize]) -> Vec<String> {
        if self.defining_relation.is_empty() {
            return vec![self.term_name(effect)];
        }
        let mut out = vec![self.term_name(effect)];
        for word in &self.defining_relation {
            // alias = effect XOR word (symmetric difference)
            let mut set: BTreeSet<usize> = effect.iter().copied().collect();
            for f in word {
                if set.contains(f) {
                    set.remove(f);
                } else {
                    set.insert(*f);
                }
            }
            let alias = if set.is_empty() {
                "I".to_string()
            } else {
                let alias: Vec<usize> = set.into_iter().collect();
                self.term_name(&alias)
            };
            if alias != self.term_name(effect) {
                out.push(alias);
            }
        }
        out
    }

    /// A term name like `A` or `A*B*C`.
    #[must_use]
    pub fn term_name(&self, effect: &[usize]) -> String {
        effect
            .iter()
            .map(|f| self.factor_names[*f].clone())
            .collect::<Vec<_>>()
            .join("*")
    }
}

/// One ANOVA row (effect, sum of squares, df, F, p).
#[derive(Debug, Clone, PartialEq)]
pub struct EffectRow {
    /// The term name.
    pub term: String,
    /// The effect estimate (plus-side mean minus minus-side mean).
    pub estimate: f64,
    /// The sum of squares.
    pub ss: f64,
    /// Degrees of freedom (1 per factorial contrast).
    pub df: f64,
    /// Mean square.
    pub ms: f64,
    /// The F statistic against the error estimate (absent with no error df).
    pub f: Option<f64>,
    /// The F left-tail p-value (absent with no error df).
    pub p: Option<f64>,
    /// The alias set as recorded evidence (the confounding table row).
    pub aliases: Vec<String>,
}

/// The ANOVA result.
#[derive(Debug, Clone, PartialEq)]
pub struct AnovaResult {
    /// The design analyzed.
    pub design_label: String,
    /// The effect rows, deterministic order (subset size, then index).
    pub effects: Vec<EffectRow>,
    /// The error mean square (absent when the design admits no error df).
    pub error_ms: Option<f64>,
    /// The error degrees of freedom.
    pub error_df: Option<f64>,
    /// The center-point curvature row, when center points were supplied.
    pub curvature: Option<EffectRow>,
    /// The number of observations the analysis consumed.
    pub observations: usize,
}

/// Analyze a DOE: responses are run-major, replicate-minor, i.e.
/// `responses[cell * replicates + replicate]`.
pub fn factorial_anova(
    design: &Design,
    center_points: &[f64],
    responses: &[f64],
) -> Result<AnovaResult, LeanError> {
    let cells = design.runs.len();
    let expected = cells * design.replicates;
    if responses.len() != expected {
        return Err(LeanError::InvalidInput(format!(
            "the design {} expects {expected} responses ({} cells x {} replicates); got {}",
            design.label,
            cells,
            design.replicates,
            responses.len()
        )));
    }
    for r in responses {
        if !r.is_finite() {
            return Err(LeanError::InvalidInput(
                "DOE responses must be finite".to_string(),
            ));
        }
    }
    let k = design.factor_names.len();
    // Effect estimation: every non-empty factor subset.
    let mut effects: Vec<EffectRow> = Vec::new();
    let n_total = responses.len() as f64;
    let grand_mean = numeric::mean(responses);
    // pure error SS (replicates within cells)
    let mut pure_error_ss = 0.0;
    if design.replicates > 1 {
        for cell in 0..cells {
            let slice = &responses[cell * design.replicates..(cell + 1) * design.replicates];
            let cell_mean = numeric::mean(slice);
            for v in slice {
                pure_error_ss += (v - cell_mean) * (v - cell_mean);
            }
        }
    }
    let pure_error_df = (cells * (design.replicates - 1)) as f64;
    for subset_size in 1..=k {
        // enumerate subsets of the given size in index order (deterministic)
        for subset in subsets_of(k, subset_size) {
            let estimate = contrast_estimate(design, responses, &subset);
            // SS = N/4 * effect^2 for balanced two-level contrast
            let ss = n_total * 0.25 * estimate * estimate;
            let aliases = design.aliases(&subset);
            effects.push(EffectRow {
                term: design.term_name(&subset),
                estimate,
                ss,
                df: 1.0,
                ms: ss,
                f: None,
                p: None,
                aliases,
            });
        }
    }
    // Error estimate: replicates > 1 give pure error; else the highest-order
    // interaction is the classical hidden-replication pool (declared, one
    // df); a design with neither refuses loudly.
    let (error_ms, error_df, pooled_terms) = if pure_error_df > 0.0 {
        (
            pure_error_ss / pure_error_df,
            Some(pure_error_df),
            BTreeSet::new(),
        )
    } else if !center_points.is_empty() {
        // With center points but no replicates, error is refused: this v0
        // will not borrow pseudo-df from curvature.
        return Err(LeanError::Degenerate(
            "center points alone do not provide an interaction-free error df in this v0 — add replicates or an estimable highest-order pool".to_string(),
        ));
    } else if k >= 3 {
        let pool: Vec<&EffectRow> = effects
            .iter()
            .filter(|e| e.term.split('*').count() == k)
            .collect();
        if pool.is_empty() {
            return Err(LeanError::Degenerate(
                "the design carries no error degrees of freedom — add replicates (the fractional's confounded top term is not a clean error estimate)"
                    .to_string(),
            ));
        }
        let pooled_terms: BTreeSet<String> = pool.iter().map(|e| e.term.clone()).collect();
        let pooled_ss: f64 = pool.iter().map(|e| e.ss).sum();
        let df = pool.len() as f64;
        (pooled_ss / df, Some(df), pooled_terms)
    } else {
        return Err(LeanError::Degenerate(
            "a 2^2 single-run design carries no error df — add replicates".to_string(),
        ));
    };
    for row in &mut effects {
        if pooled_terms.contains(&row.term) {
            continue;
        }
        if error_ms > 0.0 {
            let ms = row.ms / row.df;
            let f = ms / error_ms;
            let df2 = error_df.unwrap_or(f64::NAN);
            row.f = Some(f);
            row.p = Some(f_tail(f, row.df, df2));
        }
    }
    // Curvature from center points (the classical one-df block test).
    let curvature = if center_points.is_empty() {
        None
    } else {
        let center_mean = numeric::mean(center_points);
        let n_c = center_points.len() as f64;
        let n_f = responses.len() as f64;
        let diff = center_mean - grand_mean;
        let ss = n_c * diff * diff / (1.0 + n_c / n_f);
        let (f, p) = if error_ms > 0.0 && error_df > Some(0.0) {
            let f_stat = ss / error_ms;
            (Some(f_stat), Some(f_tail(f_stat, 1.0, error_df.unwrap())))
        } else {
            (None, None)
        };
        Some(EffectRow {
            term: "center-point curvature".to_string(),
            estimate: diff,
            ss,
            df: 1.0,
            ms: ss,
            f,
            p,
            aliases: vec![],
        })
    };
    Ok(AnovaResult {
        design_label: design.label.clone(),
        effects,
        error_ms: Some(error_ms),
        error_df,
        curvature,
        observations: responses.len() + center_points.len(),
    })
}

/// The mean of `y + side` minus the mean of `y - side` for one contrast.
fn contrast_estimate(design: &Design, responses: &[f64], subset: &[usize]) -> f64 {
    let mut plus_sum = 0.0;
    let mut plus_n = 0.0;
    let mut minus_sum = 0.0;
    let mut minus_n = 0.0;
    for (cell, row) in design.runs.iter().enumerate() {
        let sign = subset.iter().map(|f| row[*f]).product::<f64>();
        for rep in 0..design.replicates {
            let y = responses[cell * design.replicates + rep];
            if sign > 0.0 {
                plus_sum += y;
                plus_n += 1.0;
            } else {
                minus_sum += y;
                minus_n += 1.0;
            }
        }
    }
    plus_sum / plus_n - minus_sum / minus_n
}

/// All combinational subsets of `k` factors of exactly `size`, index order.
fn subsets_of(k: usize, size: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut current = Vec::with_capacity(size);
    fn go(
        start: usize,
        k: usize,
        size: usize,
        current: &mut Vec<usize>,
        out: &mut Vec<Vec<usize>>,
    ) {
        if current.len() == size {
            out.push(current.clone());
            return;
        }
        for f in start..k {
            current.push(f);
            go(f + 1, k, size, current, out);
            current.pop();
        }
    }
    go(0, k, size, &mut current, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_factorial_estimates_known_effects() {
        let design = full_factorial(vec!["A".into(), "B".into(), "C".into()], 2).expect("design");
        // y = 3A + 2B - C + AB (interactions beyond AB are 0). The DOE
        // convention for an effect is the PLUS-side mean minus the
        // MINUS-side mean, i.e. twice the regression coefficient on the
        // +-1 coding: the A effect of coefficient 3 estimates 6.
        let responses: Vec<f64> = design
            .runs
            .iter()
            .flat_map(|row| {
                (0..design.replicates).map(move |_| {
                    let a = row[0];
                    let b = row[1];
                    let c = row[2];
                    3.0 * a + 2.0 * b - c + a * b
                })
            })
            .collect();
        let anova = factorial_anova(&design, &[], &responses).expect("anova");
        let a = anova.effects.iter().find(|e| e.term == "A").expect("A row");
        assert!(
            (a.estimate - 6.0).abs() < 1.0e-12,
            "A estimate {}",
            a.estimate
        );
        let ab = anova
            .effects
            .iter()
            .find(|e| e.term == "A*B")
            .expect("A*B row");
        assert!((ab.estimate - 2.0).abs() < 1.0e-12);
        // Pure error is exactly zero for a noiseless response.
        assert!((anova.error_ms.unwrap_or(f64::NAN)).abs() < 1.0e-15);
    }

    #[test]
    fn fractional_design_resolves_and_aliases() {
        // 2^(4-1), D = ABC -> I = A*B*C*D -> resolution IV.
        let design = fractional_factorial(
            vec!["A".into(), "B".into(), "C".into(), "D".into()],
            &[vec![0, 1, 2]],
            1,
        )
        .expect("design");
        assert_eq!(design.runs.len(), 8);
        assert_eq!(design.resolution(), 4);
        // A's alias set: A and A*(ABCD) = B*CD.
        let aliases = design.aliases(&[0]);
        assert_eq!(aliases[0], "A");
        assert!(aliases.iter().any(|a| a == "B*C*D"));
        // D = ABC: D's alias set is {D, A*B*C}.
        let d_aliases = design.aliases(&[3]);
        assert!(d_aliases.contains(&"A*B*C".to_string()));
    }

    #[test]
    fn anova_refuses_a_design_without_error_df() {
        let design = full_factorial(vec!["A".into(), "B".into()], 1).expect("design");
        let responses: Vec<f64> = design.runs.iter().map(|r| 1.0 + r[0]).collect();
        assert!(factorial_anova(&design, &[], &responses).is_err());
    }

    #[test]
    fn subset_enumeration_is_complete_and_ordered() {
        let s = subsets_of(3, 2);
        assert_eq!(s, vec![vec![0, 1], vec![0, 2], vec![1, 2]]);
    }
}
