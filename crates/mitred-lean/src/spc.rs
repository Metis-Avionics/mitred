//! Statistical process control: X-bar/R, I-MR, p/np/c/u, EWMA, CUSUM.
//!
//! Everything is deterministic and documented-once:
//! * the Shewhart factors are the published ASTM tables for subgroup
//!   sizes 2..=10 (`d2`, `A2`, `D3`, `D4`), verified in tests by the
//!   identity `A2 = 3 / (d2 sqrt(n))`;
//! * violation detection scans ONE standardized series
//!   `z = (x - center) / sigma` through the Western Electric rules
//!   (W1..W4) and the Nelson rules (N1..N8), emitting the window end of
//!   every hit — scan order is the sample order, so results are
//!   byte-stable;
//! * control limits carry their derivation string so a rendered chart
//!   always says where its center line and sigma came from.
//!
//! This module is the Measure-phase baseline substrate: the phase gate in
//! `crate::state` refuses an Analyze advance without a computed SPC
//! baseline from HERE, not from a hand-typed table.

#![forbid(unsafe_code)]

use crate::error::LeanError;
use crate::numeric;

/// The published ASTM `d2` factors (expected range for subgroup size n).
const D2: [f64; 9] = [
    1.128, 1.693, 2.059, 2.326, 2.534, 2.704, 2.847, 2.970, 3.078,
];
/// The published ASTM `A2` factors (X-bar chart sigma multiplier).
const A2: [f64; 9] = [
    1.880, 1.023, 0.729, 0.577, 0.483, 0.419, 0.373, 0.337, 0.308,
];
/// The published ASTM `D3` factors (range chart lower limit).
const D3: [f64; 9] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.076, 0.136, 0.184, 0.223];
/// The published ASTM `D4` factors (range chart upper limit).
const D4: [f64; 9] = [
    3.267, 2.574, 2.282, 2.114, 2.004, 1.924, 1.864, 1.816, 1.777,
];

/// The `d2` factor for subgroup size `n` (2..=10), typed refusal outside.
pub fn d2_factor(n: usize) -> Result<f64, LeanError> {
    factor(&D2, n, "d2")
}

/// The `A2` factor for subgroup size `n` (2..=10).
pub fn a2_factor(n: usize) -> Result<f64, LeanError> {
    factor(&A2, n, "A2")
}

/// The `D3` factor for subgroup size `n` (2..=10).
pub fn d3_factor(n: usize) -> Result<f64, LeanError> {
    factor(&D3, n, "D3")
}

/// The `D4` factor for subgroup size `n` (2..=10).
pub fn d4_factor(n: usize) -> Result<f64, LeanError> {
    factor(&D4, n, "D4")
}

fn factor(table: &[f64; 9], n: usize, name: &str) -> Result<f64, LeanError> {
    if (2..=10).contains(&n) {
        Ok(table[n - 2])
    } else {
        Err(LeanError::InvalidInput(format!(
            "{name} factor covers subgroup sizes 2..=10; got {n} — size the subgroups inside the published table"
        )))
    }
}

/// One control chart's center line, limits, within-sigma estimate and its
/// derivation label (every rendered chart says where its numbers came
/// from — a control limit with no derivation is a defect).
#[derive(Debug, Clone, PartialEq)]
pub struct ControlLimits {
    /// The center line of the charting statistic.
    pub center: f64,
    /// Upper control limit.
    pub ucl: f64,
    /// Lower control limit (may equal the center for one-sided charts).
    pub lcl: f64,
    /// The within-subgroup sigma estimate the limits were built from.
    pub sigma: f64,
    /// The derivation string (e.g. `xbar+r: A2*Rbar/d2`).
    pub derivation: String,
}

/// A rule violation: the rule, the violating index and a human detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The violated rule.
    pub rule: RuleId,
    /// The end index of the violating window (0-based).
    pub index: usize,
    /// Human detail (the same-side description etc.).
    pub detail: String,
}

/// The Western Electric and Nelson run-rule vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum RuleId {
    /// W1 / N1: one point beyond 3 sigma.
    Beyond3Sigma,
    /// W2 / N5: two of three consecutive points beyond 2 sigma, same side.
    TwoOf3Beyond2Sigma,
    /// W3 / N6: four of five consecutive points beyond 1 sigma, same side.
    FourOf5Beyond1Sigma,
    /// W4: eight consecutive points on one side of the center line.
    EightSameSide,
    /// N2: nine consecutive points on one side of the center line.
    NineSameSide,
    /// N3: six consecutive points steadily increasing or decreasing.
    SixTrending,
    /// N4: fourteen consecutive points alternating up/down.
    FourteenAlternating,
    /// N7: fifteen consecutive points within 1 sigma of the center (both
    /// sides — stratification).
    FifteenWithin1Sigma,
    /// N8: eight consecutive points beyond 1 sigma (either side —
    /// mixture).
    EightBeyond1Sigma,
}

impl RuleId {
    /// The short recorded id (rendered in reports).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Beyond3Sigma => "W1/N1",
            Self::TwoOf3Beyond2Sigma => "W2/N5",
            Self::FourOf5Beyond1Sigma => "W3/N6",
            Self::EightSameSide => "W4",
            Self::NineSameSide => "N2",
            Self::SixTrending => "N3",
            Self::FourteenAlternating => "N4",
            Self::FifteenWithin1Sigma => "N7",
            Self::EightBeyond1Sigma => "N8",
        }
    }
}

/// Scan one standardized series (`z = (x - center)/sigma`) through the
/// WECO and Nelson rules. Emitting rule-end indices only; order is sample
/// order (deterministic end to end).
#[must_use]
fn scan_rules(z: &[f64]) -> Vec<Violation> {
    let mut out = Vec::new();
    let n = z.len();
    let same_side_z = |v: f64| {
        if v > 0.0 {
            Some(1)
        } else if v < 0.0 {
            Some(-1)
        } else {
            None
        }
    };
    for i in 0..n {
        // W1/N1: a single point beyond 3 sigma.
        if z[i].abs() > 3.0 {
            out.push(Violation {
                rule: RuleId::Beyond3Sigma,
                index: i,
                detail: format!("|z| = {:.3} > 3sigma", z[i].abs()),
            });
        }
        // W2/N5: two of the last three beyond 2 sigma on the same side.
        if i >= 2 {
            let w = &z[i - 2..=i];
            for side in [1.0, -1.0] {
                let hits = w.iter().filter(|v| **v * side > 2.0).count();
                if hits >= 2 && w[2] * side > 2.0 {
                    out.push(Violation {
                        rule: RuleId::TwoOf3Beyond2Sigma,
                        index: i,
                        detail: format!("2 of 3 points beyond 2 sigma on {:.0}-sigma side", side),
                    });
                    break;
                }
            }
        }
        // W3/N6: four of the last five beyond 1 sigma on the same side.
        if i >= 4 {
            let w = &z[i - 4..=i];
            for side in [1.0, -1.0] {
                let hits = w.iter().filter(|v| **v * side > 1.0).count();
                if hits >= 4 && w[4] * side > 1.0 {
                    out.push(Violation {
                        rule: RuleId::FourOf5Beyond1Sigma,
                        index: i,
                        detail: format!("4 of 5 points beyond 1 sigma on {:.0}-sigma side", side),
                    });
                    break;
                }
            }
        }
        // W4: eight consecutive points on one side of the center line.
        if i >= 7 {
            let w = &z[i - 7..=i];
            if let Some(side) = same_side_z(w[0])
                && w.iter().all(|v| same_side_z(*v) == Some(side))
            {
                out.push(Violation {
                    rule: RuleId::EightSameSide,
                    index: i,
                    detail: format!("8 consecutive points on the {side:+} side"),
                });
            }
        }
        // N2: nine consecutive points on one side.
        if i >= 8 {
            let w = &z[i - 8..=i];
            if let Some(side) = same_side_z(w[0])
                && w.iter().all(|v| same_side_z(*v) == Some(side))
            {
                out.push(Violation {
                    rule: RuleId::NineSameSide,
                    index: i,
                    detail: format!("9 consecutive points on the {side:+} side"),
                });
            }
        }
        // N3: six consecutive steadily increasing or decreasing.
        if i >= 5 {
            let w = &z[i - 5..=i];
            let rising = w.windows(2).all(|p| p[1] > p[0]);
            let falling = w.windows(2).all(|p| p[1] < p[0]);
            if rising || falling {
                out.push(Violation {
                    rule: RuleId::SixTrending,
                    index: i,
                    detail: if rising {
                        "6 points rising".to_string()
                    } else {
                        "6 points falling".to_string()
                    },
                });
            }
        }
        // N4: fourteen consecutive points alternating up/down.
        if i >= 13 {
            let w = &z[i - 13..=i];
            let steps: Vec<bool> = w.windows(2).map(|p| p[1] > p[0]).collect();
            let alternating = steps.windows(2).all(|s| s[0] != s[1]);
            if alternating {
                out.push(Violation {
                    rule: RuleId::FourteenAlternating,
                    index: i,
                    detail: "14 points alternating".to_string(),
                });
            }
        }
        // N7: fifteen consecutive points within 1 sigma on either side.
        if i >= 14 && z[i - 14..=i].iter().all(|v| v.abs() < 1.0) {
            out.push(Violation {
                rule: RuleId::FifteenWithin1Sigma,
                index: i,
                detail: "15 points within 1 sigma (stratification)".to_string(),
            });
        }
        // N8: eight consecutive points beyond 1 sigma (either side).
        if i >= 7 {
            let w = &z[i - 7..=i];
            if w.iter().all(|v| v.abs() > 1.0) {
                out.push(Violation {
                    rule: RuleId::EightBeyond1Sigma,
                    index: i,
                    detail: "8 points beyond 1 sigma (mixture)".to_string(),
                });
            }
        }
    }
    out
}

/// The X-bar/R chart: subgroup means charted against the grand mean, with
/// within-sigma from the average range.
#[derive(Debug, Clone, PartialEq)]
pub struct XbarRChart {
    /// The subgroup means.
    pub subgroup_means: Vec<f64>,
    /// The subgroup ranges.
    pub subgroup_ranges: Vec<f64>,
    /// The X-bar chart limits.
    pub xbar_limits: ControlLimits,
    /// The R chart limits.
    pub r_limits: ControlLimits,
    /// WECO/Nelson violations on the X-bar series.
    pub violations: Vec<Violation>,
    /// Violations on the range series.
    pub range_violations: Vec<Violation>,
}

/// Build the X-bar/R chart from uniform subgroups of size 2..=10.
pub fn xbar_r_chart(subgroups: &[Vec<f64>]) -> Result<XbarRChart, LeanError> {
    if subgroups.len() < 2 {
        return Err(LeanError::InvalidInput(
            "X-bar/R needs at least two subgroups".to_string(),
        ));
    }
    let n = subgroups[0].len();
    for (i, g) in subgroups.iter().enumerate() {
        if g.len() != n {
            return Err(LeanError::InvalidInput(format!(
                "subgroup {i} has size {} — the X-bar/R factor table covers uniform subgroups; got mixed sizes (first was {n})",
                g.len()
            )));
        }
    }
    let d2 = d2_factor(n)?;
    let a2 = a2_factor(n)?;
    let d3 = d3_factor(n)?;
    let d4 = d4_factor(n)?;
    let means: Vec<f64> = subgroups.iter().map(|g| numeric::mean(g)).collect();
    let ranges: Vec<f64> = subgroups
        .iter()
        .map(|g| {
            g.iter()
                .fold((g[0], g[0]), |(mn, mx), v| (mn.min(*v), mx.max(*v)))
        })
        .map(|(mn, mx)| mx - mn)
        .collect();
    let grand = numeric::mean(&means);
    let rbar = numeric::mean(&ranges);
    let sigma_within = rbar / d2;
    let xbar_limits = ControlLimits {
        center: grand,
        ucl: grand + a2 * rbar,
        lcl: grand - a2 * rbar,
        sigma: sigma_within,
        derivation: format!(
            "xbar+r of {n}: center=grand mean, limits=grand +- A2({a2})*Rbar({rbar}), sigma=Rbar/d2({d2})"
        ),
    };
    let z: Vec<f64> = means
        .iter()
        .map(|m| {
            if sigma_within > 0.0 {
                (m - grand) / sigma_within
            } else {
                0.0
            }
        })
        .collect();
    let violations = scan_rules(&z);
    let r_limits = ControlLimits {
        center: rbar,
        ucl: d4 * rbar,
        lcl: d3 * rbar,
        sigma: rbar * (d4 - 1.0) / 3.0,
        derivation: format!(
            "range+r of {n}: center=Rbar({rbar}), limits=D4({d4})*Rbar, D3({d3})*Rbar"
        ),
    };
    let rz: Vec<f64> = if rbar > 0.0 {
        ranges
            .iter()
            .map(|r| (r - rbar) / (rbar * (d4 - 1.0) / 3.0))
            .collect()
    } else {
        vec![0.0; ranges.len()]
    };
    let range_violations = scan_rules(&rz);
    Ok(XbarRChart {
        subgroup_means: means,
        subgroup_ranges: ranges,
        xbar_limits,
        r_limits,
        violations,
        range_violations,
    })
}

/// The I-MR chart (individuals + moving range) — the Measure-phase
/// baseline for single-observation processes.
#[derive(Debug, Clone, PartialEq)]
pub struct ImrChart {
    /// The individuals.
    pub individuals: Vec<f64>,
    /// The moving ranges (first value is 0.0 — no prior point pairs with the first observation).
    pub moving_ranges: Vec<f64>,
    /// The I chart limits (sigma from MRbar/d2 with d2 = 1.128).
    pub i_limits: ControlLimits,
    /// The MR chart limits (0 ..= D4*MRbar).
    pub mr_limits: ControlLimits,
    /// WECO/Nelson violations on the individuals series.
    pub violations: Vec<Violation>,
    /// Violations on the moving-range series.
    pub range_violations: Vec<Violation>,
}

/// The `d2` for a two-point moving range (published constant 1.128).
const D2_MR: f64 = 1.128;

/// Build the I-MR chart from single-observation data.
pub fn i_mr_chart(values: &[f64]) -> Result<ImrChart, LeanError> {
    if values.len() < 3 {
        return Err(LeanError::InvalidInput(
            "the I-MR chart needs at least three individuals".to_string(),
        ));
    }
    let center = numeric::mean(values);
    let mut moving_ranges = vec![0.0];
    for w in values.windows(2) {
        moving_ranges.push((w[1] - w[0]).abs());
    }
    let mrbar = numeric::mean(&moving_ranges[1..]);
    let sigma = mrbar / D2_MR;
    let i_limits = ControlLimits {
        center,
        ucl: center + 3.0 * sigma,
        lcl: center - 3.0 * sigma,
        sigma,
        derivation: format!(
            "i-mr: center=mean, limits=mean +- 3*(MRbar({mrbar})/1.128), sigma=MRbar/1.128"
        ),
    };
    let z: Vec<f64> = values
        .iter()
        .map(|v| {
            if sigma > 0.0 {
                (v - center) / sigma
            } else {
                0.0
            }
        })
        .collect();
    let violations = scan_rules(&z);
    let mr_limits = ControlLimits {
        center: mrbar,
        ucl: 3.267 * mrbar,
        lcl: 0.0,
        sigma: mrbar * (3.267 - 1.0) / 3.0,
        derivation: format!("i-mr range: center=MRbar({mrbar}), upper=D4(3.267)*MRbar"),
    };
    let rz: Vec<f64> = if mrbar > 0.0 {
        moving_ranges[1..]
            .iter()
            .map(|r| (r - mrbar) / (mrbar * (3.267 - 1.0) / 3.0))
            .collect()
    } else {
        vec![0.0; moving_ranges[1..].len()]
    };
    let range_violations = scan_rules(&rz);
    Ok(ImrChart {
        individuals: values.to_vec(),
        moving_ranges,
        i_limits,
        mr_limits,
        violations,
        range_violations,
    })
}

/// The attribute chart family (p/np/c/u) with per-point limits.
#[derive(Debug, Clone, PartialEq)]
pub struct AttributeChart {
    /// Which attribute chart this is.
    pub kind: AttributeChartKind,
    /// The center line (pbar / npbar / cbar / ubar).
    pub center: f64,
    /// Per-point upper limits (variable-n charts carry per-point limits).
    pub ucl: Vec<f64>,
    /// Per-point lower limits.
    pub lcl: Vec<f64>,
    /// The standardized positions the rules scanned.
    pub violations: Vec<Violation>,
    /// The observation counts (the charted values, per point).
    pub plotted: Vec<f64>,
}

/// The attribute chart kinds and their Poisson/binomial conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeChartKind {
    /// Proportion defective (binomial).
    P,
    /// Number defective (binomial).
    Np,
    /// Count of defects (Poisson).
    C,
    /// Defects per unit (Poisson, variable n).
    U,
}

/// Build the p/np/c/u chart. `defectives` are the counts per sample and
/// `n` the opportunity size per sample. The p and u charts accept variable
/// opportunity sizes; the np and c charts require uniform opportunity
/// sizes (a typed refusal otherwise) — their center line is a count, not
/// a rate, and only a uniform n makes that a chart.
pub fn attribute_chart(
    kind: AttributeChartKind,
    defectives: &[f64],
    n: &[f64],
) -> Result<AttributeChart, LeanError> {
    if defectives.is_empty() || defectives.len() != n.len() {
        return Err(LeanError::InvalidInput(
            "attribute chart: defectives and n must be non-empty and equal length".to_string(),
        ));
    }
    for (i, (d, ni)) in defectives.iter().zip(n.iter()).enumerate() {
        if *ni <= 0.0 {
            return Err(LeanError::InvalidInput(format!(
                "attribute chart: sample {i} has non-positive n"
            )));
        }
        if *d < 0.0 {
            return Err(LeanError::InvalidInput(format!(
                "attribute chart: sample {i} carries a negative count"
            )));
        }
    }
    let uniform = |n: &[f64]| n.iter().all(|ni| (ni - n[0]).abs() < f64::EPSILON);
    if matches!(kind, AttributeChartKind::Np | AttributeChartKind::C) && !uniform(n) {
        return Err(LeanError::InvalidInput(
            "the np and c charts need a uniform opportunity size per sample (pass n_i = 1 for c); the p and u charts take variable sizes"
                .to_string(),
        ));
    }
    let total_defect: f64 = defectives.iter().sum();
    let total_n: f64 = n.iter().sum();
    let (center, plotted): (f64, Vec<f64>) = match kind {
        AttributeChartKind::P => {
            let pbar = total_defect / total_n;
            if pbar <= 0.0 || pbar >= 1.0 {
                return Err(LeanError::InvalidInput(
                    "p chart needs 0 < pbar < 1 (a degenerate defect fraction has no binomial sigma)"
                        .to_string(),
                ));
            }
            (
                pbar,
                defectives
                    .iter()
                    .zip(n.iter())
                    .map(|(d, ni)| d / ni)
                    .collect(),
            )
        }
        AttributeChartKind::Np => {
            let pbar = total_defect / total_n;
            if !(pbar > 0.0 && pbar < 1.0) {
                return Err(LeanError::InvalidInput(
                    "np chart needs 0 < pbar < 1".to_string(),
                ));
            }
            (pbar * n[0], defectives.to_vec())
        }
        AttributeChartKind::C => {
            let cbar = total_defect / total_n;
            if cbar <= 0.0 {
                return Err(LeanError::InvalidInput(
                    "c chart needs a positive cbar".to_string(),
                ));
            }
            (cbar, defectives.to_vec())
        }
        AttributeChartKind::U => {
            let ubar = total_defect / total_n;
            if ubar <= 0.0 {
                return Err(LeanError::InvalidInput(
                    "u chart needs a positive ubar".to_string(),
                ));
            }
            (
                ubar,
                defectives
                    .iter()
                    .zip(n.iter())
                    .map(|(d, ni)| d / ni)
                    .collect(),
            )
        }
    };
    let mut ucl = Vec::with_capacity(n.len());
    let mut lcl = Vec::with_capacity(n.len());
    let mut z = Vec::with_capacity(n.len());
    for (i, ni) in n.iter().enumerate() {
        let s: f64 = match kind {
            AttributeChartKind::P => (center * (1.0 - center) / ni).sqrt(),
            AttributeChartKind::Np => (n[0] * (center / n[0]) * (1.0 - center / n[0])).sqrt(),
            AttributeChartKind::C => center.sqrt(),
            AttributeChartKind::U => (center / ni).sqrt(),
        };
        ucl.push(center + 3.0 * s);
        lcl.push((center - 3.0 * s).max(0.0));
        z.push(if s > 0.0 {
            (plotted[i] - center) / s
        } else {
            0.0
        });
    }
    let violations = scan_rules(&z);
    Ok(AttributeChart {
        kind,
        center,
        ucl,
        lcl,
        violations,
        plotted,
    })
}

/// The EWMA chart: `z_t = lambda * x_t + (1 - lambda) * z_{t-1}`, with the
/// exact sequential control limits `center +- L sigma sqrt(lam (1 -
/// (1-lam)^(2t)) / (2 - lam))`.
#[derive(Debug, Clone, PartialEq)]
pub struct EwmaChart {
    /// Which lambda the chart ran at.
    pub lambda: f64,
    /// The L multiplier (the ARL-design constant).
    pub l: f64,
    /// The z series (z_0 = center by convention).
    pub z: Vec<f64>,
    /// Per-point upper limits.
    pub ucl: Vec<f64>,
    /// Per-point lower limits.
    pub lcl: Vec<f64>,
    /// Points beyond their limits (the EWMA signals).
    pub violations: Vec<Violation>,
}

/// Build the EWMA chart at the given `(lambda, L)` design; the conventional
/// pair is `(0.2, 2.860)` — recorded, not assumed: pass yours.
pub fn ewma_chart(
    values: &[f64],
    center: f64,
    sigma: f64,
    lambda: f64,
    l: f64,
) -> Result<EwmaChart, LeanError> {
    if values.is_empty() {
        return Err(LeanError::InvalidInput(
            "the EWMA chart needs at least one observation".to_string(),
        ));
    }
    if !(0.0 < lambda && lambda <= 1.0) {
        return Err(LeanError::InvalidInput(
            "EWMA lambda must lie in (0, 1]".to_string(),
        ));
    }
    if sigma <= 0.0 {
        return Err(LeanError::InvalidInput(
            "EWMA sigma must be positive".to_string(),
        ));
    }
    let mut z = vec![center];
    for (t, x) in values.iter().enumerate() {
        let prev = z[t];
        z.push(lambda * x + (1.0 - lambda) * prev);
    }
    let mut ucl = Vec::with_capacity(values.len());
    let mut lcl = Vec::with_capacity(values.len());
    let mut violations = Vec::new();
    for t in 0..values.len() {
        let t1 = (t + 1) as f64;
        let factor =
            l * sigma * (lambda * (1.0 - (1.0 - lambda).powf(2.0 * t1)) / (2.0 - lambda)).sqrt();
        ucl.push(center + factor);
        lcl.push(center - factor);
        if z[t + 1] > center + factor || z[t + 1] < center - factor {
            violations.push(Violation {
                rule: RuleId::Beyond3Sigma, // reuse: the plotted point beyond limits
                index: t + 1,
                detail: format!("EWMA z {:.4} beyond lambda={lambda} L={l} limits", z[t + 1]),
            });
        }
    }
    Ok(EwmaChart {
        lambda,
        l,
        z: z[1..].to_vec(),
        ucl,
        lcl,
        violations,
    })
}

/// The two-sided CUSUM chart (standardized decision interval): `c+_t =
/// max(0, c+_{t-1} + z_t - k)`, `c-_t = max(0, c-_{t-1} - z_t - k)` with
/// `z_t = (x_t - mu0)/sigma`, k the slack and h the decision interval.
#[derive(Debug, Clone, PartialEq)]
pub struct CusumChart {
    /// The one-sided high sum series.
    pub high: Vec<f64>,
    /// The one-sided low sum series.
    pub low: Vec<f64>,
    /// The slack k (in sigma units).
    pub k: f64,
    /// The decision interval h (in sigma units).
    pub h: f64,
    /// The signal points (which side, index, magnitude).
    pub violations: Vec<Violation>,
}

/// Build the CUSUM chart with the conventional `(k=0.5, h=4.0)` design
/// (ARL ~ 465 in control at 1 sigma shifts... recorded: pass your own).
pub fn cusum_chart(
    values: &[f64],
    mu0: f64,
    sigma: f64,
    k: f64,
    h: f64,
) -> Result<CusumChart, LeanError> {
    if values.is_empty() {
        return Err(LeanError::InvalidInput(
            "the CUSUM chart needs at least one observation".to_string(),
        ));
    }
    if sigma <= 0.0 {
        return Err(LeanError::InvalidInput(
            "CUSUM sigma must be positive".to_string(),
        ));
    }
    if !(0.0 < k && 0.0 < h) {
        return Err(LeanError::InvalidInput(
            "CUSUM k and h must be positive (in sigma units)".to_string(),
        ));
    }
    let mut high = Vec::with_capacity(values.len());
    let mut low = Vec::with_capacity(values.len());
    let mut ch = 0.0;
    let mut cl = 0.0;
    let mut violations = Vec::new();
    for (i, x) in values.iter().enumerate() {
        let zt = (x - mu0) / sigma;
        ch = (ch + zt - k).max(0.0);
        cl = (cl - zt - k).max(0.0);
        if ch > h {
            violations.push(Violation {
                rule: RuleId::Beyond3Sigma, // reuse: the CUSUM decision signal
                index: i,
                detail: format!("CUSUM high {ch:.4} > h({h}) — upward shift signal"),
            });
            ch = 0.0; // the OCAP reset — a signal restarts the sum
        }
        if cl > h {
            violations.push(Violation {
                rule: RuleId::Beyond3Sigma,
                index: i,
                detail: format!("CUSUM low {cl:.4} > h({h}) — downward shift signal"),
            });
            cl = 0.0;
        }
        high.push(ch);
        low.push(cl);
    }
    Ok(CusumChart {
        high,
        low,
        k,
        h,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numeric::SplitMix64;

    #[test]
    fn shewhart_factors_are_self_consistent() {
        // The published identity: A2 = 3 / (d2 * sqrt(n)).
        for n in 2..=10usize {
            let d2 = d2_factor(n).expect("d2");
            let a2 = a2_factor(n).expect("A2");
            let expect = 3.0 / (d2 * (n as f64).sqrt());
            assert!(
                (a2 - expect).abs() < 4.0e-3,
                "A2/{n} deviates from 3/(d2*sqrt(n)) by {}",
                (a2 - expect).abs()
            );
            // Range limits: D4 > 1, D3 in [0, 1).
            assert!(d4_factor(n).expect("D4") > 1.0);
            assert!((0.0..1.0).contains(&d3_factor(n).expect("D3")));
        }
        // Spot anchors from the published tables.
        assert!((d2_factor(5).unwrap() - 2.326).abs() < 1.0e-9);
        assert!((d4_factor(2).unwrap() - 3.267).abs() < 1.0e-9);
        assert!((a2_factor(3).unwrap() - 1.023).abs() < 1.0e-9);
    }

    #[test]
    fn xbar_r_sees_a_two_sigma_shift() {
        // In-control base + a 2-sigma upward shift after the midpoint.
        let mut rng = SplitMix64::new(42);
        let subgroups: Vec<Vec<f64>> = (0..20)
            .map(|g| {
                (0..5)
                    .map(|_| {
                        if g < 10 {
                            rng.next_standard_normal()
                        } else {
                            2.0 + rng.next_standard_normal()
                        }
                    })
                    .collect()
            })
            .collect();
        let chart = xbar_r_chart(&subgroups).expect("chart");
        let shifted: Vec<&Violation> = chart.violations.iter().filter(|v| v.index >= 10).collect();
        assert!(
            !shifted.is_empty(),
            "the 2-sigma shift must trip at least one rule (got {} total)",
            chart.violations.len()
        );
    }

    #[test]
    fn i_mr_baseline_is_stable_and_typed() {
        let values: Vec<f64> = (0..25).map(|i| (i as f64 % 7.0 - 3.0) * 0.25).collect();
        let chart = i_mr_chart(&values).expect("i-mr");
        assert_eq!(chart.individuals.len(), 25);
        assert_eq!(chart.moving_ranges.len(), 25);
        assert!(chart.i_limits.sigma > 0.0);
        // Too-few individuals is a typed refusal.
        assert!(i_mr_chart(&values[..2]).is_err());
    }

    #[test]
    fn p_chart_flags_a_burst() {
        // Ten samples of 200 units, first 8 at ~1% defective then a burst.
        let defectives: Vec<f64> = [2.0, 1.0, 3.0, 2.0, 2.0, 1.0, 2.0, 2.0, 14.0, 15.0].to_vec();
        let ns: Vec<f64> = vec![200.0; 10];
        let chart = attribute_chart(AttributeChartKind::P, &defectives, &ns).expect("p chart");
        assert!(
            chart.violations.iter().any(|v| v.index >= 8),
            "the last two points must breach the p-chart limits"
        );
    }

    #[test]
    fn ewma_and_cusum_signal_a_shift_and_are_deterministic() {
        let mut rng = SplitMix64::new(42);
        let values: Vec<f64> = (0..40)
            .map(|i| {
                if i < 20 {
                    rng.next_standard_normal()
                } else {
                    2.5 + rng.next_standard_normal()
                }
            })
            .collect();
        let ewma = ewma_chart(&values, 0.0, 1.0, 0.2, 2.860).expect("ewma");
        assert!(
            ewma.violations.iter().any(|v| v.index > 20),
            "EWMA must flag the late shift"
        );
        let cusum = cusum_chart(&values, 0.0, 1.0, 0.5, 4.0).expect("cusum");
        assert!(
            cusum.violations.iter().any(|v| v.index > 20),
            "CUSUM must flag the late shift"
        );
        // Determinism: a rebuild is byte-equal.
        let ewma2 = ewma_chart(&values, 0.0, 1.0, 0.2, 2.860).expect("ewma");
        assert_eq!(ewma, ewma2);
    }

    #[test]
    fn in_control_data_runs_lean_on_false_alarms() {
        // A loose, non-flaky bound: 100 in-control N(0,1) points trip < 8
        // violations across the whole WECO+Nelson battery (the nominal
        // per-rule ARLs make the expectation a handful).
        let mut rng = SplitMix64::new(7);
        let values: Vec<f64> = (0..100).map(|_| rng.next_standard_normal()).collect();
        let chart = i_mr_chart(&values).expect("chart");
        assert!(
            chart.violations.len() <= 8,
            "in-control data exceeded the false-alarm bound: {} violations",
            chart.violations.len()
        );
    }
}
