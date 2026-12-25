//! Unhappy-path battery (2026-12-19): bounded deterministic
//! fuzz-style mutation of every intel feed parser (KEV/NVD/OSV/
//! Exploit-DB/VulnHub fixtures). Mutated feed bytes are attacker-
//! shaped input: parse must be total (Ok xor typed Err, never a
//! panic) and deterministic on replay. See docs/unhappy-path.md.
use mitred_intel::{parse_exploitdb, parse_kev, parse_nvd, parse_osv, parse_vulnhub_fixtures};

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
            bytes.splice(i..i, b"\x00\xff{{7*7}}: [unclosed\n".iter().copied());
        }
    }
    bytes
}

const AT: &str = "2026-12-19T00:00:00Z";
#[test]
fn intel_feed_mutations_never_panic_and_are_deterministic() {
    type FeedParser = fn(&[u8], &str, &str) -> Result<usize, String>;
    let feeds: [(&str, &[u8], FeedParser); 5] = [
        (
            "kev",
            include_bytes!("../fixtures/kev-excerpt.json"),
            |b, o, a| {
                parse_kev(b, o, a)
                    .map(|i| i.records.len())
                    .map_err(|e| e.to_string())
            },
        ),
        (
            "nvd",
            include_bytes!("../fixtures/nvd-excerpt.json"),
            |b, o, a| {
                parse_nvd(b, o, a)
                    .map(|i| i.records.len())
                    .map_err(|e| e.to_string())
            },
        ),
        (
            "osv",
            include_bytes!("../fixtures/osv-excerpt.json"),
            |b, o, a| {
                parse_osv(b, o, a)
                    .map(|i| i.records.len())
                    .map_err(|e| e.to_string())
            },
        ),
        (
            "exploitdb",
            include_bytes!("../fixtures/exploitdb-excerpt.csv"),
            |b, o, a| {
                parse_exploitdb(b, o, a)
                    .map(|i| i.records.len())
                    .map_err(|e| e.to_string())
            },
        ),
        (
            "vulnhub",
            include_bytes!("../fixtures/vulnhub-scenarios.json"),
            |b, o, a| {
                parse_vulnhub_fixtures(b, o, a)
                    .map(|i| i.scenarios.len())
                    .map_err(|e| e.to_string())
            },
        ),
    ];
    for (name, seed, parse) in feeds {
        let mut state = 0x2026_1219_u64 ^ (name.len() as u64);
        for _ in 0..256 {
            let mutated = mutate(seed, &mut state);
            let first = parse(&mutated, "fuzz:mutated-fixture", AT);
            let second = parse(&mutated, "fuzz:mutated-fixture", AT);
            assert_eq!(first, second, "{name} verdict must replay identically");
        }
        // Empty / garbage documents refuse typed, never Ok-empty.
        assert!(
            parse(b"", "fuzz:empty", AT).is_err(),
            "{name} empty must refuse"
        );
        assert!(
            parse(b"\x00\xff not a feed", "fuzz:garbage", AT).is_err(),
            "{name} garbage must refuse"
        );
    }
}
