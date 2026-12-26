//! Exact GeLU: `x * Φ(x)`, where Φ is the standard normal CDF.
//!
//! Φ follows the proven implementation in mitred-economics `bsm.rs`
//! (`normal_cdf`): Maclaurin-series erf in the central range and the
//! Laplace continued fraction for erfc in the tail, Φ(0) exact, far
//! tails clamped at |x| > 6 (bounded CDF error ≤ 1e-9 there).
//! Reimplemented in-crate to keep this crate standalone.

/// Standard normal CDF Φ(x), machine precision in the central range.
#[must_use]
pub fn normal_cdf(x: f64) -> f64 {
    assert!(x.is_finite(), "normal_cdf over a finite argument");
    if x < -6.0 {
        return 0.0;
    }
    if x > 6.0 {
        return 1.0;
    }
    let t = x / std::f64::consts::SQRT_2;
    if x < 0.0 {
        0.5 * erfc_tail(-t)
    } else if t < 2.0 {
        0.5 * (1.0 + erf_series(t))
    } else {
        1.0 - 0.5 * erfc_tail(t)
    }
}

fn erf_series(t: f64) -> f64 {
    debug_assert!((0.0..2.0).contains(&t));
    let mut term = t;
    let mut sum = 0.0_f64;
    let factor = 2.0 / std::f64::consts::PI.sqrt();
    for n in 0..40_u32 {
        sum += term;
        let k = f64::from(n);
        term *= -(t * t) * (2.0 * k + 1.0) / ((k + 1.0) * (2.0 * k + 3.0));
        if term.abs() < 1e-19 {
            break;
        }
    }
    factor * sum
}

fn erfc_tail(t: f64) -> f64 {
    debug_assert!(t >= 0.0);
    if t < 2.0 {
        return 1.0 - erf_series(t);
    }
    const TINY: f64 = 1e-300;
    let mut a = 1.0_f64;
    let mut f = TINY;
    let mut c = f;
    let mut d = 0.0_f64;
    for k in 1..=400_usize {
        if k > 1 {
            a = (k - 1) as f64 / 2.0;
        }
        d = t + a * d;
        d = if d.abs() < TINY { TINY } else { 1.0 / d };
        c = t + a / c;
        c = if c.abs() < TINY { TINY } else { c };
        let delta = c * d;
        f *= delta;
        if (delta - 1.0).abs() < 1e-16 {
            break;
        }
    }
    (-t * t).exp() / std::f64::consts::PI.sqrt() * f
}

/// Standard normal PDF φ(x).
#[must_use]
pub fn normal_pdf(x: f64) -> f64 {
    (-0.5 * x * x).exp() / (2.0 * std::f64::consts::PI).sqrt()
}

/// Exact GeLU activation: x·Φ(x).
#[must_use]
pub fn gelu(x: f64) -> f64 {
    x * normal_cdf(x)
}

/// d/dx GeLU(x) = Φ(x) + x·φ(x).
#[must_use]
pub fn gelu_derivative(x: f64) -> f64 {
    normal_cdf(x) + x * normal_pdf(x)
}

/// Logistic sigmoid, overflow-safe.
#[must_use]
pub fn sigmoid(x: f64) -> f64 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let e = x.exp();
        e / (1.0 + e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_cdf_known_values() {
        // Reference values (standard normal table / high-precision).
        let cases = [
            (0.0, 0.5),
            (1.0, 0.841_344_746_068_542_9),
            (-1.0, 0.158_655_253_931_457_07),
            (1.96, 0.975_002_104_851_779_5),
            (2.0, 0.977_249_868_051_820_8),
            (-3.0, 0.001_349_898_031_630_093_5),
            (4.0, 0.999_968_328_758_166_9),
        ];
        for (x, want) in cases {
            assert!(
                (normal_cdf(x) - want).abs() < 1e-12,
                "Phi({x}) = {} want {want}",
                normal_cdf(x)
            );
        }
    }

    #[test]
    fn gelu_known_values() {
        assert_eq!(gelu(0.0), 0.0);
        assert!((gelu(1.0) - 0.841_344_746_068_542_9).abs() < 1e-12);
        assert!((gelu(-1.0) - (-0.158_655_253_931_457_07)).abs() < 1e-12);
        // Large positive: identity. Large negative: ~0.
        assert!((gelu(8.0) - 8.0).abs() < 1e-9);
        assert!(gelu(-8.0).abs() < 1e-9);
    }

    #[test]
    fn gelu_derivative_matches_finite_difference() {
        for x in [-2.5, -0.7, 0.0, 0.3, 1.4, 3.0] {
            let h = 1e-6;
            let fd = (gelu(x + h) - gelu(x - h)) / (2.0 * h);
            assert!(
                (gelu_derivative(x) - fd).abs() < 1e-6,
                "x={x} analytic={} fd={fd}",
                gelu_derivative(x)
            );
        }
    }
}
