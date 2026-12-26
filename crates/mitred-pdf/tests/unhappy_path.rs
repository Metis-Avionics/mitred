//! Unhappy-path battery (2026-12-19): report-input parser fuzz
//! (bounded deterministic mutation of the sample JSON: deserialize
//! and validate must be total and deterministic), schema contract
//! refusals (unknown top-level fields, technique-name spelling
//! variants at board altitude), and render determinism soak
//! (repeated renders byte-identical). See docs/unhappy-path.md.

use mitred_pdf::schema::validate;
use mitred_pdf::{ReportInput, render_report, technique_names};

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
    match next(state) % 4 {
        0 => bytes.truncate((next(state) as usize) % bytes.len().max(1)),
        1 => {
            let i = (next(state) as usize) % bytes.len();
            bytes[i] = next(state) as u8;
        }
        2 => {
            let i = (next(state) as usize) % bytes.len();
            let end = (i + 1 + (next(state) as usize) % 48).min(bytes.len());
            bytes.drain(i..end);
        }
        _ => {
            let i = (next(state) as usize) % (bytes.len() + 1);
            bytes.splice(i..i, b"\"board\":null,\"x\":1e999,".iter().copied());
        }
    }
    bytes
}

#[test]
fn report_input_mutations_never_panic_and_are_deterministic() {
    let sample = mitred_pdf::sample::sample_input();
    let seed = serde_json::to_vec(&sample).expect("sample serialises");
    let mut state = 0x2026_1219_u64;
    for _ in 0..384 {
        let mutated = mutate(&seed, &mut state);
        let verdict = |bytes: &[u8]| -> bool {
            match serde_json::from_slice::<ReportInput>(bytes) {
                Ok(input) => validate(&input).is_ok(),
                Err(_) => false,
            }
        };
        assert_eq!(verdict(&mutated), verdict(&mutated));
    }
}

#[test]
fn report_input_unknown_top_level_field_is_refused() {
    // Contract: a smuggled/typo'd top-level field must not be
    // silently ignored by the report schema.
    let sample = mitred_pdf::sample::sample_input();
    let mut value = serde_json::to_value(&sample).expect("sample to value");
    value
        .as_object_mut()
        .expect("object")
        .insert("board_layerr".into(), serde_json::json!({"decision": "x"}));
    let text = serde_json::to_string(&value).expect("serialise");
    assert!(
        serde_json::from_str::<ReportInput>(&text).is_err(),
        "unknown top-level field must refuse"
    );
}

#[test]
fn technique_name_spelling_variants_still_fail_board_gate() {
    for text in [
        "Priced with Black\u{2013}Scholes before the deadline.",
        "Monte  Carlo   simulation says wait.",
        "Monte\nCarlo says wait.",
        "Almgren\u{2014}Chriss schedule attached.",
        "See [[black-scholes-merton]] for detail.",
        "Exposure T1068 remains open.",
    ] {
        assert!(
            !technique_names(&[text]).is_empty(),
            "technique name must be detected: {text:?}"
        );
    }
    // Ordinary executive language stays clean.
    assert!(
        technique_names(&["Approve the budget by November or accept the exposure."]).is_empty()
    );
}

#[test]
fn render_soak_is_byte_identical() {
    // Cheap soak: 25 renders of the sample, one byte stream.
    let sample = mitred_pdf::sample::sample_input();
    let first = render_report(&sample).expect("render");
    for _ in 0..25 {
        assert_eq!(render_report(&sample).expect("render"), first);
    }
}
