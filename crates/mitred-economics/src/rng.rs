//! Seeded RNG — splitmix64, the program-wide convention.
//!
//! The same seeded splitmix64 convention `mitred-matchgorithm`
//! carries (`crates/mitred-matchgorithm/src/rng.rs`): same golden
//! increment, same 53-bit-mantissa float mapping, same "clone
//! resumes" semantics, and the same fixed-vector test at seed 42
//! pinned in both crates — any divergence between the two
//! implementations fails one of the suites. No external RNG
//! dependency; the algorithm is the standard splitmix64 finalizer
//! (Steele, Lea, Flood 2014).
//!
//! Every economics run records its seed; the same seed + same input
//! reproduces the run byte for byte. This is a sampler, never a
//! cryptographic RNG.

use mitred_core::MitredError;

/// A seeded splitmix64 generator. Cloning resumes; it does not restart.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

/// Golden-gamma increment from the splitmix64 paper.
const GOLDEN_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// The first four u64 outputs at seed 42 — the cross-suite fixed
/// vector (asserted identically in `mitred-matchgorithm`).
pub const SEQUENCE_42: [u64; 4] = [
    0xbdd7_3226_2feb_6e95,
    0x28ef_e333_b266_f103,
    0x4752_6757_130f_9f52,
    0x581c_e1ff_0e4a_e394,
];

impl SplitMix64 {
    /// Seed the generator. The seed is recorded with every result.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Next raw 64-bit state, splitmix64 step.
    pub fn next_u64(&mut self) -> u64 {
        assert!(u64::from_le_bytes(self.state.to_le_bytes()) == self.state);
        self.state = self.state.wrapping_add(GOLDEN_GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Next uniform float in `[0, 1)` — 53 bits of mantissa.
    pub fn next_f64(&mut self) -> f64 {
        let top = self.next_u64() >> 11; // 53 significant bits
        let unit = unit_from_top_bits(top);
        assert!((0.0..1.0).contains(&unit), "splitmix64 unit out of range");
        unit
    }

    /// Standard normal via Box-Muller (`z1` of the pair). The two
    /// uniforms come from the generator deterministically, so the
    /// normal stream is reproducible from the seed.
    ///
    /// Returns `Err` when the first uniform underflows to zero
    /// (`-2·ln(0)` is +inf) — the caller re-draws; this keeps the
    /// transform total without a silent fudge.
    pub fn normal(&mut self) -> Result<f64, MitredError> {
        let u1 = self.next_f64();
        let u2 = self.next_f64();
        if u1 < f64::MIN_POSITIVE {
            // Probability ~2^-53; the caller's contract is to redraw
            // by calling `normal` again with a fresh state.
            return Err(MitredError::Economics(
                "Box-Muller underflow — redraw required".to_string(),
            ));
        }
        let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::TAU * u2).cos();
        assert!(z.is_finite(), "Box-Muller produced a non-finite normal");
        Ok(z)
    }
}

/// `(2^53)`-scaled u64 → f64 helper, kept as a named function so the
/// scaling (and the 53-bit mantissa limit) is documented once.
fn unit_from_top_bits(top: u64) -> f64 {
    top as f64 / (1u64 << 53) as f64
}

/// Deterministically derive the seed for one batch from the run's
/// base seed and the batch index — the PR #9 "deterministic batch
/// seed derivation" discipline: batch *b* of a run keyed on
/// (base, batch) always sees the same stream, so a resumed run is
/// byte-identical. Derivation is two splitmix64 steps: mix the base
/// seed, then fold in the batch index.
#[must_use]
pub fn batch_seed(base_seed: u64, batch_index: u32) -> u64 {
    let mut mixer = SplitMix64::new(base_seed ^ 0xDA7A_5EED_5EED_DA7A);
    let mixed = mixer.next_u64();
    let mut folder = SplitMix64::new(mixed ^ (u64::from(batch_index) << 32));
    folder.next_u64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_sequence() {
        let mut a = SplitMix64::new(42);
        let mut b = SplitMix64::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn fixed_vector_seed_42_matches_the_matchgorithm_convention() {
        // Cross-suite pin: `mitred-matchgorithm/src/rng.rs` asserts
        // this exact sequence at seed 42. If the two implementations
        // ever diverge, one of the two fixtures fails.
        let mut rng = SplitMix64::new(42);
        for expected in SEQUENCE_42 {
            assert_eq!(rng.next_u64(), expected, "splitmix64(42) fixed vector");
        }
    }

    #[test]
    fn unit_floats_are_in_range() {
        let mut rng = SplitMix64::new(0xFEED_CAFE);
        for _ in 0..1000 {
            let x = rng.next_f64();
            assert!(x >= 0.0, "unit below zero: {x}");
            assert!(x < 1.0, "unit at or above one: {x}");
        }
    }

    #[test]
    fn normals_are_finite_and_reproducible() {
        let mut a = SplitMix64::new(9);
        let mut b = SplitMix64::new(9);
        for _ in 0..100 {
            let za = a.normal().unwrap_or_else(|e| panic!("{e}"));
            let zb = b.normal().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(za, zb);
            assert!(za.abs() < 1e17, "normal far outside Box-Muller range");
        }
    }

    #[test]
    fn batch_seeds_are_deterministic_and_differ_per_batch() {
        assert_eq!(batch_seed(42, 0), batch_seed(42, 0));
        assert_ne!(batch_seed(42, 0), batch_seed(42, 1));
        assert_ne!(batch_seed(42, 1), batch_seed(43, 1));
    }

    #[test]
    fn clone_resumes_the_sequence() {
        let mut rng = SplitMix64::new(7);
        let _first = rng.next_u64();
        let mut fork = rng.clone();
        let a = rng.next_u64();
        let b = fork.next_u64();
        assert_eq!(a, b, "clone must resume at the same state");
    }
}
