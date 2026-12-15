//! Deterministic RNG — splitmix64, seeded.
//!
//! The suite's only randomness source. Everything downstream (K-means
//! init, optional tie-breaking) consumes this type, so results are
//! reproducible from the recorded seed: same seed + same input → same
//! output, byte for byte. No external RNG dependency; the algorithm is
//! the standard splitmix64 finalizer (Steele, Lea, Flood 2014).

/// A seeded splitmix64 generator. Cloning resumes; it does not restart.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

/// Golden-gamma increment from the splitmix64 paper.
const GOLDEN_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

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
}

/// `(2^53)`-scaled u64 → f64 helper, kept as a named function so the
/// scaling (and the 53-bit mantissa limit) is documented once.
fn unit_from_top_bits(top: u64) -> f64 {
    top as f64 / (1u64 << 53) as f64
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
    fn fixed_vector_seed_42_matches_the_economics_convention() {
        // Cross-suite pin: `mitred-economics/src/rng.rs` asserts this
        // exact sequence at seed 42 (SEQUENCE_42). The two crates carry
        // the standard splitmix64 finalizer independently — if either
        // implementation ever diverges, one of the two fixtures fails
        // and the convention is repaired, not quietly forked.
        let expected: [u64; 4] = [
            0xbdd7_3226_2feb_6e95,
            0x28ef_e333_b266_f103,
            0x4752_6757_130f_9f52,
            0x581c_e1ff_0e4a_e394,
        ];
        let mut rng = SplitMix64::new(42);
        for value in expected {
            assert_eq!(rng.next_u64(), value, "splitmix64(42) fixed vector");
        }
    }

    #[test]
    fn different_seeds_diverge() {
        let mut a = SplitMix64::new(42);
        let mut b = SplitMix64::new(43);
        let mut same = 0;
        for _ in 0..100 {
            if a.next_u64() == b.next_u64() {
                same += 1;
            }
        }
        assert!(same < 10, "sequences must diverge across seeds");
    }

    #[test]
    fn unit_floats_are_in_range() {
        let mut rng = SplitMix64::new(0xDEAD_BEEF);
        for _ in 0..1000 {
            let x = rng.next_f64();
            assert!(x >= 0.0, "unit below zero: {x}");
            assert!(x < 1.0, "unit at or above one: {x}");
        }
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
