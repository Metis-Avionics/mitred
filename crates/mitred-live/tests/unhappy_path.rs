//! Unhappy-path battery (2026-12-19): SPARQL is an attacker-shaped
//! parser surface. Bounded deterministic mutation must never panic,
//! a refused UPDATE must leave graph + event log untouched, and
//! nondeterministic functions must refuse under spelling variants
//! (`NOW ()` with whitespace bypassed the token scan before this
//! battery — replay would have diverged from live).

use mitred_live::{LiveError, LiveGraph};

const TS: &str = "2026-12-19T00:00:00Z";
const GOOD_UPDATE: &str = "INSERT DATA { GRAPH <urn:mitred:graph:database> { \
    <urn:mitred:db:directus> <urn:mitred:kind> \"database\" } }";
const GOOD_QUERY: &str = "SELECT ?s WHERE { GRAPH <urn:mitred:graph:database> { ?s ?p ?o } }";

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
            let end = (i + 1 + (next(state) as usize) % 24).min(bytes.len());
            bytes.drain(i..end);
        }
        _ => {
            let i = (next(state) as usize) % (bytes.len() + 1);
            bytes.splice(i..i, b" NOW () } DROP ALL #".iter().copied());
        }
    }
    bytes
}

#[test]
fn sparql_mutations_never_panic_and_refused_updates_are_atomic() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .update(GOOD_UPDATE, "operator", TS)
        .expect("seed update");
    let quads_before = graph.quad_count().expect("count");
    let events_before = graph.events().len();
    let mut state = 0x2026_1219_u64;
    for _ in 0..256 {
        let mutated = mutate(GOOD_QUERY.as_bytes(), &mut state);
        let text = String::from_utf8_lossy(&mutated);
        // Query: total + deterministic verdict, never a panic.
        assert_eq!(graph.query(&text).is_ok(), graph.query(&text).is_ok());
        // Update on a fresh graph: refusal leaves it pristine.
        let mut fresh = LiveGraph::new_in_memory().expect("graph");
        if fresh.update(&text, "operator", TS).is_err() {
            assert_eq!(fresh.quad_count().expect("count"), 0);
            assert!(fresh.events().is_empty(), "refused update must not log");
        }
    }
    assert_eq!(graph.quad_count().expect("count"), quads_before);
    assert_eq!(graph.events().len(), events_before);
}

#[test]
fn nondeterministic_sparql_refused_under_spelling_variants() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    for token in [
        "NOW()", "NOW ()", "now\n()", "RAND ()", "UUID ()", "BNODE ()",
    ] {
        let update = format!(
            "INSERT {{ GRAPH <urn:mitred:graph:database> {{ ?s <urn:mitred:seen-at> {token} }} }} \
             WHERE {{ ?s ?p ?o }}"
        );
        assert!(
            matches!(
                graph.update(&update, "operator", TS),
                Err(LiveError::NonDeterministicUpdate(_))
            ),
            "{token:?} must refuse as nondeterministic"
        );
    }
    assert_eq!(graph.quad_count().expect("count"), 0);
    assert_eq!(graph.events().len(), 0);
}
