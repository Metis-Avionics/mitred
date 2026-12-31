//! Unhappy-path battery (2026-12-19): bounded deterministic
//! fuzz-style mutation of the Nuclei template YAML parser and the
//! loopback target parser. No cargo-fuzz/libFuzzer in the lockfile
//! (adopt-vs-build recorded in docs/unhappy-path.md); a seeded
//! splitmix64 mutator gives reproducible in-gate coverage instead:
//! every mutation must yield Ok-or-typed-Err, never a panic, and the
//! verdict must be deterministic across replays of the same bytes.

use mitred_native::http::LoopbackTarget;
use mitred_native::nuclei::parse_template;

fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[allow(clippy::cast_possible_truncation)] // seeded mutator: truncation is the point
fn mutate(seed: &[u8], state: &mut u64) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    if bytes.is_empty() {
        return bytes;
    }
    match next(state) % 4 {
        0 => bytes.truncate((next(state) as usize) % bytes.len()),
        1 => {
            let i = (next(state) as usize) % bytes.len();
            bytes[i] = next(state) as u8;
        }
        2 => {
            let i = (next(state) as usize) % bytes.len();
            let end = (i + 1 + (next(state) as usize) % 32).min(bytes.len());
            bytes.drain(i..end);
        }
        _ => {
            let i = (next(state) as usize) % (bytes.len() + 1);
            bytes.splice(i..i, b"{{7*7}}: [unclosed\n- ".iter().copied());
        }
    }
    bytes
}

const TEMPLATE: &str = include_str!("../../../templates/nuclei/mitred-serve-contract.yaml");

#[test]
fn nuclei_template_mutations_never_panic_and_are_deterministic() {
    let mut state = 0x2026_1219_u64;
    for _ in 0..512 {
        let mutated = mutate(TEMPLATE.as_bytes(), &mut state);
        let text = String::from_utf8_lossy(&mutated);
        let first = parse_template(&text);
        let second = parse_template(&text);
        assert_eq!(
            first.is_ok(),
            second.is_ok(),
            "verdict must replay identically for {text:?}"
        );
        if let (Ok(a), Ok(b)) = (first, second) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.plan.is_ok(), b.plan.is_ok());
        }
    }
}

#[test]
fn loopback_target_mutations_never_widen_scope() {
    // Scope guard: no mutation of a loopback URL may parse into a
    // non-loopback target, and known non-loopback shapes refuse.
    for bad in [
        "http://8.8.8.8:8857",
        "http://0.0.0.0:8857",
        "http://[::1]:8857@8.8.8.8/",
        "http://127.0.0.1.evil.example:8857",
        "http://2130706433:8857",
        "http://0x7f000001:8857",
        "https://localhost:8857",
        "http://127.0.0.1:99999",
        "",
        "127.0.0.1:8857",
    ] {
        assert!(
            LoopbackTarget::parse(bad).is_err(),
            "non-loopback/malformed target must refuse: {bad:?}"
        );
    }
    let mut state = 0x5EED_u64;
    for _ in 0..512 {
        let mutated = mutate(b"http://127.0.0.1:8857", &mut state);
        let text = String::from_utf8_lossy(&mutated);
        if let Ok(target) = LoopbackTarget::parse(&text) {
            assert!(
                target.addr().ip().is_loopback(),
                "parsed target escaped loopback: {text:?} -> {}",
                target.addr()
            );
        }
    }
}
