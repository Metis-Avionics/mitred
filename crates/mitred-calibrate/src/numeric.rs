//! Normal CDF/PDF/inverse-CDF, compact and self-contained.
//!
//! `normal_cdf` follows the same approach as `mitred-economics::bsm`
//! (Maclaurin-series erf centrally, Laplace continued-fraction erfc in
//! the tail, far tails clamped) reimplemented compactly here because
//! this crate takes no sibling dependencies. `normal_quantile` is
//! Acklam's rational approximation refined by one Newton step against
//! `normal_cdf`, giving ~machine precision over the range the sigma
//! table needs.

/// Standard normal PDF φ(x).
#[must_use]
pub fn normal_pdf(x: f64) -> f64 {
    (-0.5 * x * x).exp() / (2.0 * std::f64::consts::PI).sqrt()
}

/// Standard normal CDF Φ(x). Φ(0) = 0.5 exactly; |x| > 6 clamps
/// (bounded CDF error ≤ 1e-9, same convention as mitred-economics).
#[must_use]
pub fn normal_cdf(x: f64) -> f64 {
    debug_assert!(x.is_finite());
    if x < -6.0 {
        return 0.0;
    }
    if x > 6.0 {
        return 1.0;
    }
    let t = x / std::f64::consts::SQRT_2;
    if x < 0.0 {
        0.5 * erfc(-t)
    } else if t < 2.0 {
        0.5 * (1.0 + erf_series(t))
    } else {
        1.0 - 0.5 * erfc(t)
    }
}

fn erf_series(t: f64) -> f64 {
    // erf(t) = 2/√π Σ (−1)ⁿ t^(2n+1)/(n!(2n+1)), |t| < 2.
    let mut term = t;
    let mut sum = 0.0_f64;
    for n in 0..40_u32 {
        sum += term;
        let k = f64::from(n);
        term *= -(t * t) * (2.0 * k + 1.0) / ((k + 1.0) * (2.0 * k + 3.0));
        if term.abs() < 1e-19 {
            break;
        }
    }
    (2.0 / std::f64::consts::PI.sqrt()) * sum
}

fn erfc(t: f64) -> f64 {
    if t < 2.0 {
        return 1.0 - erf_series(t);
    }
    // Laplace continued fraction (A&S 7.1.14), modified Lentz.
    let tiny = 1e-300_f64;
    let mut f = tiny;
    let mut c = tiny;
    let mut d = 0.0_f64;
    for i in 1..200_u32 {
        let a = if i == 1 { 1.0 } else { f64::from(i - 1) / 2.0 };
        let b = t;
        d = b + a * d;
        if d == 0.0 {
            d = tiny;
        }
        c = b + a / c;
        if c == 0.0 {
            c = tiny;
        }
        d = 1.0 / d;
        let delta = c * d;
        f *= delta;
        if (delta - 1.0).abs() < 1e-16 {
            break;
        }
    }
    (-t * t).exp() / std::f64::consts::PI.sqrt() * f
}

/// Inverse standard normal CDF Φ⁻¹(p) for p ∈ (0, 1).
/// Caller guarantees the open interval (yield exactly 0/1 is refused
/// upstream — its Z is infinite and must not be asserted).
#[must_use]
pub fn normal_quantile(p: f64) -> f64 {
    debug_assert!(p > 0.0 && p < 1.0);
    // Acklam's coefficients.
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838,
        -2.549_732_539_343_734,
        4.374_664_141_464_968,
        2.938_163_982_698_783,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_854,
        3.754_408_661_907_416,
    ];
    const P_LOW: f64 = 0.02425;
    let mut x = if p < P_LOW {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= 1.0 - P_LOW {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    };
    // One Newton refinement against our own CDF.
    let pdf = normal_pdf(x);
    if pdf > 0.0 {
        x -= (normal_cdf(x) - p) / pdf;
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdf_and_quantile_known_values() {
        assert_eq!(normal_cdf(0.0), 0.5);
        // Φ(1) = 0.8413447460685429, Φ(−1.96) = 0.02499789514822043.
        assert!((normal_cdf(1.0) - 0.841_344_746_068_542_9).abs() < 1e-12);
        assert!((normal_cdf(-1.96) - 0.024_997_895_148_220_43).abs() < 1e-12);
        assert!((normal_quantile(0.975) - 1.959_963_984_540_054).abs() < 1e-9);
        assert!((normal_quantile(0.5)).abs() < 1e-12);
        // Round-trip in the far tail the 6σ table lives in.
        let z = normal_quantile(1.0 - 3.4e-6);
        assert!((z - 4.499_854_470_025_836).abs() < 1e-6, "z={z}");
    }
}
