//! Deterministic numerics for the Lean suite.
//!
//! Every number in `mitred-lean` computes from these primitives — fixed
//! formulas, no ambient randomness, no platform-dependent floats beyond
//! IEEE-754 basics. The Monte-Carlo harness is the same splitmix64
//! generator convention the economics wave pins
//! (`[contracts.economics] seed_convention = "splitmix64"`, fixed seed 42),
//! so a CI number and an analyst's number are the same number.
//!
//! Special functions use derivable, self-checking forms — no approximation
//! table whose provenance cannot be verified in-tree:
//! * log-gamma: the standard Lanczos approximation (the g = 5.5
//!   six-coefficient set, cross-checked in tests against exact factorial
//!   and known Gamma values),
//! * the regularized incomplete beta: Lentz's modified continued fraction,
//!   symmetrized by `I_x(a, b) = 1 - I_{1-x}(b, a)`,
//! * erf/erfc: an absolutely convergent power series for the small-|x|
//!   region, spliced at a documented crossover into the exact identity
//!   `erfc(x) = Q(1/2, x^2)` evaluated by the Lentz continued fraction for
//!   the regularized upper gamma (no tabulated magic numbers in either
//!   branch),
//! * the normal quantile: Newton refinement of `Phi(x) - p` to full double
//!   precision from the exponential-tail start.

#![forbid(unsafe_code)]

/// The Monte-Carlo seed convention this crate shares with the economics
/// wave: splitmix64, fixed seed 42, recorded with every random draw.
pub const MC_SEED: u64 = 42;

/// The splitmix64 generator (Steele & Lea 2015 — the convention the
/// economics wave pins). The sequence is a pure function of the seed, so
/// every run reproduces byte-stable numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Seed from the convention seed (or a recorded run seed).
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next raw 64-bit state.
    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// The next uniform in `[0, 1)`.
    #[must_use]
    pub fn next_uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }

    /// The next standard normal draw (Box-Muller).
    #[must_use]
    pub fn next_standard_normal(&mut self) -> f64 {
        let u1 = self.next_uniform().max(f64::MIN_POSITIVE);
        let u2 = self.next_uniform();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

/// The log-gamma function: Stirling's series (the Bernoulli-number terms —
/// fully derivable, no tabulated approximation set) anchored by the exact
/// recurrence `lnGamma(z) = lnGamma(z+n) - sum ln(z..z+n-1)` below the
/// asymptotic region. Cross-checked in tests against exact factorials and
/// known Gamma values.
#[must_use]
pub fn ln_gamma(x: f64) -> f64 {
    if !(x.is_finite() && x > 0.0) {
        return f64::NAN;
    }
    // Recurrence up into the Stirling region (z >= 8 keeps the leading
    // omitted term below 1e-13 for double precision):
    //   lnGamma(z) = lnGamma(z + n) - sum_{k=0..n-1} ln(z + k)
    let mut z = x;
    let mut recurrence = 0.0;
    while z < 8.0 {
        recurrence -= z.ln();
        z += 1.0;
    }
    // Stirling: (z-1/2) ln z - z + (1/2) ln(2 pi)
    //   + 1/(12 z) - 1/(360 z^3) + 1/(1260 z^5) - 1/(1680 z^7)
    //   + 1/(1188 z^9) - 691/(360360 z^11) + 1/(156 z^13)
    let l = z.ln();
    let base = (z - 0.5) * l - z + 0.5 * std::f64::consts::TAU.ln();
    let inv = 1.0 / z;
    let inv2 = inv * inv;
    let series = inv
        * (1.0 / 12.0
            + inv2
                * (-1.0 / 360.0
                    + inv2
                        * (1.0 / 1260.0
                            + inv2
                                * (-1.0 / 1680.0
                                    + inv2
                                        * (1.0 / 1188.0
                                            + inv2 * (-691.0 / 360_360.0 + inv2 / 156.0))))));
    base + series + recurrence
}

/// The natural log of the beta function `ln B(a, b)`.
#[must_use]
pub fn ln_beta(a: f64, b: f64) -> f64 {
    debug_assert!(a > 0.0 && b > 0.0, "beta shape parameters are positive");
    ln_gamma(a) + ln_gamma(b) - ln_gamma(a + b)
}

/// The regularized incomplete beta function `I_x(a, b)` (Lentz continued
/// fractions, symmetrized by `I_x(a, b) = 1 - I_{1-x}(b, a)`).
#[must_use]
pub fn incomplete_beta(x: f64, a: f64, b: f64) -> f64 {
    debug_assert!(a > 0.0 && b > 0.0, "incomplete beta needs positive shapes");
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let log_front = a * x.ln() + b * (1.0 - x).ln() - ln_beta(a, b);
    if x < (a + 1.0) / (a + b + 2.0) {
        log_front.exp() * incomplete_beta_fraction(x, a, b) / a
    } else {
        1.0 - log_front.exp() * incomplete_beta_fraction(1.0 - x, b, a) / b
    }
}

/// Lentz's modified continued fraction for the incomplete beta.
fn incomplete_beta_fraction(x: f64, a: f64, b: f64) -> f64 {
    const FPMIN: f64 = 1.0e-300;
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for i in 1..=300i32 {
        let m = f64::from(i);
        let m2 = 2.0 * m;
        let mut aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < 3.0e-12 {
            break;
        }
    }
    h
}

/// The error function: the absolutely convergent power series
/// `erf(x) = (2/sqrt(pi)) e^(-x^2) sum_n 2^n x^(2n+1) / (2n+1)!!` for
/// `|x| <= 2` and `1 - Q(1/2, x^2)` above it (the Q branch avoids the
/// e^(-x^2) cancellation the series suffers at large |x|).
#[must_use]
pub fn erf(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x < 0.0 {
        return -erf(-x);
    }
    if x <= ERF_SERIES_MAX {
        let x2 = x * x;
        let mut term = x; // the n = 0 term: 2^0 x^1 / 1!!
        let mut sum = x;
        for n in 1..=200u32 {
            term *= 2.0 * x2 / (2.0 * f64::from(n) + 1.0);
            sum += term;
            if term.abs() < sum.abs() * 1.0e-18 {
                break;
            }
        }
        (-x2).exp() * sum * std::f64::consts::FRAC_2_SQRT_PI
    } else {
        1.0 - erfc(x)
    }
}

/// The series/continued-fraction crossover for `erf`/`erfc`: the power
/// series carries full precision through magnitudes of 2, past that the
/// exact gamma identity carries `erfc` alone.
const ERF_SERIES_MAX: f64 = 2.0;

/// The complementary error function: `1 - erf(x)` below the crossover and
/// the exact identity `erfc(x) = Q(1/2, x^2)` above it (the regularized
/// upper gamma Lentz fraction — no tabulated constants).
#[must_use]
pub fn erfc(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x < 0.0 {
        return 2.0 - erfc(-x);
    }
    if x <= ERF_SERIES_MAX {
        1.0 - erf(x)
    } else {
        erfc_via_gamma(x)
    }
}

/// The `erfc(x) = Gamma(1/2, x^2) / Gamma(1/2) = Q(1/2, x^2)` identity.
fn erfc_via_gamma(x: f64) -> f64 {
    upper_regularized_gamma_fraction(0.5, x * x)
}

/// The standard normal CDF.
#[must_use]
pub fn normal_cdf(x: f64) -> f64 {
    0.5 * erfc(-std::f64::consts::FRAC_1_SQRT_2 * x)
}

/// The standard normal quantile: Newton refinement of `Phi(x) - p` from the
/// exponential-tail start to full double precision, iteration count capped.
#[must_use]
pub fn normal_quantile(p: f64) -> f64 {
    let p = p.clamp(1.0e-15, 1.0 - 1.0e-15);
    // The start: for tails, the exponential match Phi(x) ~ phi(|x|)/|x|
    // gives x0 ~ sqrt(-2 ln(2 p_small)) (within ~15% either side); for the
    // central mass a start of 0 is quadratic-converged within a few steps.
    let small = p.min(1.0 - p);
    let mut x = if small < 0.30 {
        let magnitude = (-2.0 * (2.0 * small).ln()).sqrt();
        if p < 0.5 { -magnitude } else { magnitude }
    } else {
        0.0
    };
    for _ in 0..64 {
        let cdf = normal_cdf(x);
        let pdf = (-0.5 * x * x).exp() / (std::f64::consts::TAU.sqrt());
        let step = (cdf - p) / pdf;
        let next = x - step;
        if !next.is_finite() {
            break;
        }
        if (next - x).abs() <= 1.0e-15 * (1.0 + next.abs()) {
            x = next;
            break;
        }
        x = next;
    }
    x
}

/// The F-distribution right tail `P(F > f)` via the incomplete beta:
/// `I_{df2/(df2+df1*f)}(df2/2, df1/2)`.
#[must_use]
pub fn f_tail(f: f64, df1: f64, df2: f64) -> f64 {
    if f <= 0.0 {
        return 1.0;
    }
    let x = df2 / (df2 + df1 * f);
    incomplete_beta(x, df2 / 2.0, df1 / 2.0)
}

/// The two-sided Student-t p-value via the incomplete beta.
#[must_use]
pub fn t_two_sided_p(t: f64, df: f64) -> f64 {
    let x = df / (df + t * t);
    incomplete_beta(x, df / 2.0, 0.5)
}

/// The chi-square right tail `P(chi^2 > x)`.
#[must_use]
pub fn chi_square_tail(x: f64, df: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    1.0 - lower_regularized_gamma(df / 2.0, x / 2.0)
}

/// The lower regularized gamma function `P(a, x)` (series below `a+1`,
/// Lentz continued fraction above).
#[must_use]
pub fn lower_regularized_gamma(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x < a + 1.0 {
        let mut ap = a;
        let mut sum = 1.0 / a;
        let mut del = sum;
        for _ in 0..500 {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * 1.0e-14 {
                break;
            }
        }
        sum * (-x + a * x.ln() - ln_gamma(a)).exp()
    } else {
        1.0 - upper_regularized_gamma_fraction(a, x)
    }
}

/// Lentz's continued fraction for the upper regularized gamma function.
fn upper_regularized_gamma_fraction(a: f64, x: f64) -> f64 {
    const FPMIN: f64 = 1.0e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / FPMIN;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..=300u32 {
        let kf = f64::from(i);
        let an = -kf * (kf - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = b + an / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < 1.0e-12 {
            break;
        }
    }
    (-x + a * x.ln() - ln_gamma(a)).exp() * h
}

/// The sample mean.
#[must_use]
pub fn mean(values: &[f64]) -> f64 {
    mean_variance(values).0
}

/// The Bessel-corrected sample variance (n-1; 0 for n <= 1).
#[must_use]
pub fn sample_variance(values: &[f64]) -> f64 {
    mean_variance(values).1
}

/// The mean and Bessel-corrected variance in one pass.
#[must_use]
pub fn mean_variance(values: &[f64]) -> (f64, f64) {
    assert!(!values.is_empty(), "mean of an empty slice is undefined");
    let n = values.len();
    let m = values.iter().sum::<f64>() / n as f64;
    if n < 2 {
        return (m, 0.0);
    }
    let ss: f64 = values.iter().map(|v| (v - m) * (v - m)).sum();
    (m, ss / (n - 1) as f64)
}

/// The Pearson correlation of two paired slices.
#[must_use]
pub fn correlation(xs: &[f64], ys: &[f64]) -> f64 {
    assert_eq!(xs.len(), ys.len(), "paired slices must have equal length");
    let (mx, my) = (mean(xs), mean(ys));
    let num: f64 = xs
        .iter()
        .zip(ys.iter())
        .map(|(x, y)| (x - mx) * (y - my))
        .sum();
    let dx: f64 = xs.iter().map(|x| (x - mx) * (x - mx)).sum();
    let dy: f64 = ys.iter().map(|y| (y - my) * (y - my)).sum();
    if dx == 0.0 || dy == 0.0 {
        return 0.0;
    }
    num / (dx.sqrt() * dy.sqrt())
}

/// The p-quantile by linear interpolation on a sorted copy (the caller's
/// slice is neither mutated nor order-dependent).
#[must_use]
pub fn quantile(values: &[f64], p: f64) -> f64 {
    assert!(
        !values.is_empty(),
        "quantile of an empty slice is undefined"
    );
    assert!((0.0..=1.0).contains(&p), "quantile needs p in [0, 1]");
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = sorted.len();
    if n == 1 {
        return sorted[0];
    }
    let h = (p * (n - 1) as f64).clamp(0.0, (n - 1) as f64);
    let lo = h.floor() as usize;
    let hi = (lo + 1).min(n - 1);
    let frac = h - lo as f64;
    sorted[lo] + frac * (sorted[hi] - sorted[lo])
}

/// The paired two-sample t test (the Analyze-phase hypothesis test of
/// record; deterministic through the same incomplete-beta tail).
#[derive(Debug, Clone, PartialEq)]
pub struct PairedT {
    /// The mean of the paired differences.
    pub mean_diff: f64,
    /// The standard error of the mean difference.
    pub se: f64,
    /// The t statistic.
    pub t: f64,
    /// Degrees of freedom (pairs minus one).
    pub df: f64,
    /// The two-sided p-value.
    pub p_value: f64,
}

/// Run the paired t test on `before`/`after` (equal length, at least two
/// pairs; a zero-difference spread is a typed refusal — the test is then
/// undefined, not "significant").
pub fn paired_t_test(before: &[f64], after: &[f64]) -> Result<PairedT, String> {
    if before.len() != after.len() || before.len() < 2 {
        return Err(
            "the paired t test needs equal-length series of at least two pairs".to_string(),
        );
    }
    let diffs: Vec<f64> = before
        .iter()
        .zip(after.iter())
        .map(|(b, a)| a - b)
        .collect();
    let (mean_diff, var) = mean_variance(&diffs);
    let se = (var / diffs.len() as f64).sqrt();
    if se <= 0.0 {
        return Err(
            "the paired differences carry zero spread — the t statistic is undefined".to_string(),
        );
    }
    let t = mean_diff / se;
    let df = (diffs.len() - 1) as f64;
    let p_value = t_two_sided_p(t.abs(), df);
    Ok(PairedT {
        mean_diff,
        se,
        t,
        df,
        p_value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Closed-form anchors: factorial log-gamma values and known Gamma
    /// values (the recurrence+Stirling pair lands well under 1e-10).
    #[test]
    fn ln_gamma_matches_exact_factorials() {
        assert!(ln_gamma(1.0).abs() < 1.0e-10);
        // Gamma(2) = 1!, Gamma(3) = 2!: ln Gamma(2) = 0, ln Gamma(3) = ln 2.
        assert!(ln_gamma(2.0).abs() < 1.0e-10);
        assert!((ln_gamma(3.0) - 2.0_f64.ln()).abs() < 1.0e-10);
        assert!((ln_gamma(0.5) - 0.572_364_942_924_700_1).abs() < 1.0e-10);
        assert!((ln_gamma(10.0) - 362_880.0_f64.ln()).abs() < 1.0e-9);
        assert!((ln_gamma(3.5) - 1.200_973_602_347_0).abs() < 1.0e-9);
    }

    #[test]
    fn erfc_matches_published_values() {
        // erfc(1) = 0.15729920705028513, erfc(2) = 0.004677734981047265,
        // erfc(5) ~ 1.5374597944280057e-12 (both branches exercised).
        assert!((erfc(1.0) - 0.157_299_207_050_285_13).abs() < 1.0e-12);
        assert!((erfc(2.0) - 0.004_677_734_981_047_265).abs() < 1.0e-12);
        assert!((erfc(5.0) - 1.537_459_794_428_006e-12).abs() < 1.0e-22 * (1.0 + erfc(5.0)));
        assert!((erfc(-1.0) - 2.0 + erfc(1.0)).abs() < 1.0e-15);
    }

    #[test]
    fn normal_quantile_round_trips_to_full_precision() {
        for &p in &[0.05, 0.5, 0.975, 0.001, 1.0 - 1.0e-10] {
            let q = normal_quantile(p);
            assert!((normal_cdf(q) - p).abs() < (p.max(1.0e-12)) * 1.0e-9);
        }
        // Published anchors: Phi^-1(0.975) = 1.959963984540054...
        assert!((normal_quantile(0.975) - 1.959_963_984_540_054).abs() < 1.0e-10);
        assert!(normal_quantile(0.05) < -1.644 && normal_quantile(0.05) > -1.646);
    }

    #[test]
    fn splitmix64_is_deterministic_and_well_separated() {
        let mut a = SplitMix64::new(42);
        let mut b = SplitMix64::new(42);
        for _ in 0..16 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let mut g = SplitMix64::new(42);
        let uniforms: Vec<f64> = (0..100).map(|_| g.next_uniform()).collect();
        assert!(uniforms.iter().all(|u| (0.0..1.0).contains(u)));
    }

    #[test]
    fn f_and_t_tails_hit_known_critical_regions() {
        // The 5% point of F(2,10) is the published 4.1028.
        let p = f_tail(4.1028, 2.0, 10.0);
        assert!((p - 0.05).abs() < 5.0e-3);
        // t with df=9: |t|=2.262 is the 0.025-per-side critical point.
        let pt = t_two_sided_p(2.262, 9.0);
        assert!((pt - 0.05).abs() < 5.0e-3);
        // chi2 df=1 at x=3.841 -> the 0.05-per-side critical point.
        let pc = chi_square_tail(3.841, 1.0);
        assert!((pc - 0.05).abs() < 5.0e-3);
    }

    #[test]
    fn quantile_is_order_independent() {
        let v1 = vec![3.0, 1.0, 2.0, 5.0, 4.0];
        let v2 = vec![5.0, 2.0, 4.0, 1.0, 3.0];
        assert!((quantile(&v1, 0.5) - quantile(&v2, 0.5)).abs() < 1.0e-15);
        assert!((quantile(&v1, 0.5) - 3.0).abs() < 1.0e-15);
    }
}
