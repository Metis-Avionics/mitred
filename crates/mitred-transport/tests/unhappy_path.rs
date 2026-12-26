//! Unhappy-path battery (2026-12-19): bounded deterministic
//! fuzz-style mutation of the wire parsers — GraphQL-WS messages,
//! SSE decoder, QUIC-ready stream framing, sequenced-log JSONL.
//! Every mutation: Ok-or-typed-Err, never a panic, deterministic
//! verdict on replay. See docs/unhappy-path.md.

use mitred_transport::graphql_ws::{parse_client_message, parse_server_message};
use mitred_transport::log::SequencedEventLog;
use mitred_transport::sse::SseDecoder;
use mitred_transport::stream::{StreamFrameDecoder, StreamMessage, encode_frame};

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
            let end = (i + 1 + (next(state) as usize) % 24).min(bytes.len());
            bytes.drain(i..end);
        }
        _ => {
            let i = (next(state) as usize) % (bytes.len() + 1);
            bytes.splice(
                i..i,
                b"\x00\xff\xff\xff\xff{\"type\":\"x\"}".iter().copied(),
            );
        }
    }
    bytes
}

#[test]
fn wire_parser_mutations_never_panic_and_are_deterministic() {
    let mut log = SequencedEventLog::new();
    log.append(
        "graph/codebase",
        "quad-batch",
        "2026-12-19T00:00:00Z",
        "unhappy-path",
        serde_json::json!({"insert": 1}),
    )
    .expect("append");
    let jsonl = log.to_jsonl().expect("jsonl");
    let frame = encode_frame(&StreamMessage::Heartbeat { head_seq: Some(1) }).expect("frame");
    let seeds: Vec<&[u8]> = vec![
        br#"{"type":"connection_init","payload":{"auth":"x"}}"#,
        br#"{"type":"subscribe","id":"1","payload":{"query":"subscription { events }"}}"#,
        b"id: 1\nevent: quad\ndata: {\"insert\":1}\n\n",
        jsonl.as_bytes(),
        &frame,
    ];
    let mut state = 0x2026_1219_u64;
    for seed in seeds {
        for _ in 0..256 {
            let mutated = mutate(seed, &mut state);
            let text = String::from_utf8_lossy(&mutated);
            assert_eq!(
                parse_client_message(&text).is_ok(),
                parse_client_message(&text).is_ok()
            );
            assert_eq!(
                parse_server_message(&text).is_ok(),
                parse_server_message(&text).is_ok()
            );
            assert_eq!(
                SequencedEventLog::parse_jsonl(&text).is_ok(),
                SequencedEventLog::parse_jsonl(&text).is_ok()
            );
            let mut sse = SseDecoder::new();
            let _ = sse.push(&text); // typed Err or events; never panic
            let mut stream = StreamFrameDecoder::new();
            let _ = stream.push(&mutated);
            // Chunked feeding of the same bytes must not panic either.
            let mut stream = StreamFrameDecoder::new();
            for chunk in mutated.chunks(3) {
                if stream.push(chunk).is_err() {
                    break; // dead-by-contract after refusal
                }
            }
        }
    }
}

#[test]
fn oversize_stream_prefix_refused_before_buffering() {
    // A length prefix claiming ~4 GiB must refuse immediately, not
    // buffer toward it (memory-exhaustion unhappy path).
    let mut decoder = StreamFrameDecoder::new();
    let hostile = [0xff, 0xff, 0xff, 0xff];
    assert!(decoder.push(&hostile).is_err());
}
