//! Named tests for the transport core. Scope: this crate only,
//! hermetic (no sockets, no network, no wall clock).

use mitred_transport::graphql_ws::{
    CLOSE_FORBIDDEN, CLOSE_INVALID_MESSAGE, CLOSE_SUBSCRIBER_EXISTS, CLOSE_TOO_MANY_INIT,
    CLOSE_UNAUTHORIZED, ClientMessage, ExecutionResult, GraphQLError, GraphqlWsSession,
    ServerMessage, SessionState, SubscriptionState, parse_client_message, parse_server_message,
    serialise_client_message, serialise_server_message,
};
use mitred_transport::ingress::{PollDecision, Provenance, RepublishOutcome, poll_decision};
use mitred_transport::log::parse_last_event_id;
use mitred_transport::sse::{SseDecoder, SseFrame, comment_frame, heartbeat_frame};
use mitred_transport::stream::{StreamFrameDecoder, StreamMessage, answer_hello, encode_frame};
use mitred_transport::{
    CursorError, LogError, ReplayError, Republisher, SequencedEventLog, SubscriberCursor,
    ValidatedIngress,
};
use serde_json::json;

fn log_with(n: u64) -> SequencedEventLog {
    let mut log = SequencedEventLog::new();
    for i in 0..n {
        log.append(
            "graph/codebase",
            "quad_batch",
            "2026-12-18T01:23:00Z",
            "test",
            json!({"i": i}),
        )
        .expect("append");
    }
    log
}

// ── Sequenced log ────────────────────────────────────────────────────

#[test]
fn log_append_assigns_global_seq_and_chains_hashes() {
    let mut log = SequencedEventLog::new();
    let a = log
        .append("graph/codebase", "quad_batch", "t0", "test", json!({}))
        .expect("a")
        .clone();
    let b = log
        .append("graph/intel", "intel_feed", "t1", "test", json!({}))
        .expect("b")
        .clone();
    assert_eq!((a.seq, b.seq), (0, 1));
    assert_eq!(b.prev_hash, a.hash);
    assert_eq!(log.head_seq(), Some(1));
    assert_eq!(log.head_hash(), b.hash);
    log.verify().expect("chain verifies");
}

#[test]
fn log_append_refuses_non_object_payload_and_bad_labels() {
    let mut log = SequencedEventLog::new();
    assert!(matches!(
        log.append("graph/codebase", "k", "t", "s", json!([1, 2])),
        Err(LogError::Invalid(_))
    ));
    assert!(matches!(
        log.append("", "k", "t", "s", json!({})),
        Err(LogError::Invalid(_))
    ));
    assert!(matches!(
        log.append("graph/codebase", "k\nid: 999", "t", "s", json!({})),
        Err(LogError::Invalid(_))
    ));
    assert_eq!(log.len(), 0, "refused appends record nothing");
}

#[test]
fn log_jsonl_roundtrip_replays_identically() {
    let log = log_with(5);
    let text = log.to_jsonl().expect("jsonl");
    let parsed = SequencedEventLog::parse_jsonl(&text).expect("parse");
    assert_eq!(parsed.events(), log.events());
    assert_eq!(parsed.head_hash(), log.head_hash());
}

#[test]
fn log_tampered_payload_fails_chain_verification() {
    let log = log_with(3);
    let mut events = log.events().to_vec();
    events[1].payload = json!({"i": 999});
    assert!(matches!(
        SequencedEventLog::verify_chain(&events),
        Err(LogError::Integrity(_))
    ));
}

#[test]
fn log_reordered_or_gapped_events_fail_chain_verification() {
    let log = log_with(3);
    let mut reordered = log.events().to_vec();
    reordered.swap(1, 2);
    assert!(SequencedEventLog::verify_chain(&reordered).is_err());
    let gapped = vec![log.events()[0].clone(), log.events()[2].clone()];
    assert!(SequencedEventLog::verify_chain(&gapped).is_err());
}

#[test]
fn log_blank_line_in_jsonl_is_refused() {
    let log = log_with(2);
    let text = format!("{}\n", log.to_jsonl().expect("jsonl"));
    assert!(SequencedEventLog::parse_jsonl(&text).is_err());
}

#[test]
fn resume_from_cursor_replays_only_missed_events() {
    let log = log_with(5);
    let replay = log.replay_from(Some(2), None).expect("replay");
    let seqs: Vec<u64> = replay.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![3, 4]);
    assert_eq!(log.replay_from(Some(4), None).expect("caught up").len(), 0);
    assert_eq!(log.replay_from(None, None).expect("all").len(), 5);
}

#[test]
fn resume_filtered_by_stream_keeps_global_seq() {
    let mut log = SequencedEventLog::new();
    for (stream, kind) in [
        ("graph/codebase", "quad_batch"),
        ("graph/intel", "intel_feed"),
        ("graph/codebase", "quad_batch"),
    ] {
        log.append(stream, kind, "t", "test", json!({}))
            .expect("append");
    }
    let replay = log
        .replay_from(None, Some("graph/codebase"))
        .expect("filtered");
    let seqs: Vec<u64> = replay.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![0, 2], "filtered seqs skip; resume stays global");
}

#[test]
fn resume_older_than_retention_floor_is_typed_gap_refusal() {
    let mut log = log_with(5);
    log.prune_before(3);
    assert_eq!(log.floor_seq(), 3);
    assert_eq!(
        log.replay_from(Some(1), None),
        Err(ReplayError::Gap {
            cursor: 1,
            floor_seq: 3
        })
    );
    // Cursor exactly at floor-1 missed nothing retained: fine.
    let replay = log.replay_from(Some(2), None).expect("at floor");
    assert_eq!(replay.len(), 2);
    log.verify().expect("retained segment verifies from anchor");
}

#[test]
fn resume_ahead_of_head_is_future_cursor_refusal_not_clamped() {
    let log = log_with(2);
    assert_eq!(
        log.replay_from(Some(99), None),
        Err(ReplayError::FutureCursor {
            cursor: 99,
            head_seq: Some(1)
        })
    );
}

#[test]
fn prune_past_head_does_not_invent_sequence_numbers() {
    let mut log = log_with(2);
    log.prune_before(100);
    assert_eq!(log.next_seq(), 2);
    assert_eq!(log.head_seq(), Some(1));
    let next = log
        .append("graph/codebase", "quad_batch", "t", "test", json!({}))
        .expect("append after prune")
        .clone();
    assert_eq!(next.seq, 2);
    log.verify().expect("chain continuous across full prune");
}

#[test]
fn cursor_observe_advances_and_refuses_duplicate_or_regress() {
    let log = log_with(3);
    let mut cursor = SubscriberCursor::new(None);
    assert!(cursor.observe(&log.events()[0]).expect("first"));
    assert!(
        cursor
            .observe(&log.events()[2])
            .expect("skip ok unfiltered")
    );
    assert_eq!(
        cursor.observe(&log.events()[1]),
        Err(CursorError::DuplicateOrRegress {
            seq: 1,
            last_seen: 2
        })
    );
    assert_eq!(cursor.last_event_id().as_deref(), Some("2"));
}

#[test]
fn cursor_stream_filter_ignores_other_streams() {
    let mut log = SequencedEventLog::new();
    log.append("graph/intel", "intel_feed", "t", "test", json!({}))
        .expect("append");
    let mut cursor = SubscriberCursor::new(Some("graph/codebase".to_owned()));
    assert!(!cursor.observe(&log.events()[0]).expect("filtered"));
    assert_eq!(cursor.last_seen, None);
}

#[test]
fn last_event_id_parse_accepts_decimal_and_refuses_malformed() {
    assert_eq!(parse_last_event_id(None).expect("absent"), None);
    assert_eq!(parse_last_event_id(Some("41")).expect("decimal"), Some(41));
    for bad in [
        "",
        "-1",
        "+1",
        " 41",
        "41 ",
        "4.1",
        "abc",
        "99999999999999999999999",
    ] {
        assert!(
            matches!(
                parse_last_event_id(Some(bad)),
                Err(CursorError::MalformedLastEventId(_))
            ),
            "malformed {bad:?} must be refused, not defaulted"
        );
    }
}

// ── SSE ──────────────────────────────────────────────────────────────

#[test]
fn sse_frame_for_event_encodes_id_event_data_deterministically() {
    let log = log_with(1);
    let frame = SseFrame::for_event(&log.events()[0]).expect("frame");
    let wire = frame.encode().expect("encode");
    assert!(wire.starts_with("id: 0\nevent: quad_batch\ndata: {"));
    assert!(wire.ends_with("\n\n"));
    assert_eq!(wire, frame.encode().expect("encode again"), "deterministic");
}

#[test]
fn sse_multiline_data_splits_and_roundtrips_through_decoder() {
    let frame = SseFrame {
        id: Some(7),
        event: Some("note".to_owned()),
        data: "line one\nline two".to_owned(),
        retry_ms: Some(3000),
    };
    let wire = frame.encode().expect("encode");
    assert_eq!(
        wire,
        "id: 7\nevent: note\nretry: 3000\ndata: line one\ndata: line two\n\n"
    );
    let mut decoder = SseDecoder::new();
    let events = decoder.push(&wire).expect("decode");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id.as_deref(), Some("7"));
    assert_eq!(events[0].event, "note");
    assert_eq!(events[0].data, "line one\nline two");
    assert_eq!(events[0].retry_ms, Some(3000));
    assert_eq!(decoder.last_event_id(), Some("7"));
}

#[test]
fn sse_decoder_is_chunk_boundary_safe_including_split_crlf() {
    let mut decoder = SseDecoder::new();
    assert_eq!(decoder.push("id: 1\r").expect("partial").len(), 0);
    assert_eq!(decoder.push("\ndata: hel").expect("partial").len(), 0);
    let events = decoder.push("lo\r\n\r\n").expect("complete");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "hello");
    assert_eq!(events[0].event, "message", "default event name");
}

#[test]
fn sse_heartbeat_and_comments_are_consumed_not_dispatched() {
    let mut decoder = SseDecoder::new();
    let events = decoder.push(heartbeat_frame()).expect("heartbeat");
    assert_eq!(events.len(), 0);
    let head = comment_frame("head 41").expect("comment");
    assert_eq!(head, ": head 41\n\n");
    assert_eq!(decoder.push(&head).expect("comment").len(), 0);
    assert!(
        comment_frame("bad\nid: 1").is_err(),
        "frame injection refused"
    );
}

#[test]
fn sse_encoder_refuses_event_name_frame_injection() {
    let frame = SseFrame {
        id: None,
        event: Some("x\ndata: forged".to_owned()),
        data: "real".to_owned(),
        retry_ms: None,
    };
    assert!(frame.encode().is_err());
}

#[test]
fn sse_decoder_oversize_frame_is_typed_refusal() {
    let mut decoder = SseDecoder::new();
    let huge = format!(
        "data: {}\n",
        "x".repeat(mitred_transport::sse::MAX_FRAME_BYTES)
    );
    assert!(decoder.push(&huge).is_err());
}

#[test]
fn sse_resume_end_to_end_replays_missed_events_only() {
    // Consumer saw seq 0..=1, disconnected, reconnects with
    // Last-Event-ID: 1; server replays 2.. as SSE frames.
    let log = log_with(4);
    let cursor = parse_last_event_id(Some("1")).expect("parse");
    let replay = log.replay_from(cursor, None).expect("replay");
    let mut wire = String::new();
    for event in replay {
        wire.push_str(
            &SseFrame::for_event(event)
                .expect("frame")
                .encode()
                .expect("encode"),
        );
    }
    let mut decoder = SseDecoder::new();
    let events = decoder.push(&wire).expect("decode");
    let ids: Vec<&str> = events.iter().filter_map(|e| e.id.as_deref()).collect();
    assert_eq!(ids, vec!["2", "3"]);
}

// ── GraphQL-WS ───────────────────────────────────────────────────────

fn ready_session() -> GraphqlWsSession {
    let mut session = GraphqlWsSession::new();
    let out = session
        .handle_client(ClientMessage::ConnectionInit {
            payload: Some(json!({"authToken": "secret-not-logged"})),
        })
        .expect("init parks for auth");
    assert_eq!(out.len(), 0, "no ack before authorisation");
    assert_eq!(session.state(), SessionState::AwaitingAuth);
    assert!(session.pending_init_payload().is_some());
    let ack = session.authorise_init(true, None).expect("ack");
    assert!(matches!(ack, ServerMessage::ConnectionAck { .. }));
    assert_eq!(session.state(), SessionState::Ready);
    session
}

fn subscribe(session: &mut GraphqlWsSession, id: &str) {
    session
        .handle_client(ClientMessage::Subscribe {
            id: id.to_owned(),
            payload: mitred_transport::graphql_ws::SubscribePayload {
                query: "subscription { graphEvents { seq } }".to_owned(),
                variables: None,
                operation_name: None,
                extensions: None,
            },
        })
        .expect("subscribe parks pending");
}

#[test]
fn graphql_ws_happy_path_init_ack_subscribe_next_complete() {
    let mut session = ready_session();
    subscribe(&mut session, "1");
    assert_eq!(
        session.subscriptions(),
        vec![("1", SubscriptionState::Pending)]
    );
    // Data must not flow before subscription authorisation.
    let early = session.next(
        "1",
        ExecutionResult {
            data: Some(json!({"graphEvents": {"seq": 0}})),
            errors: None,
            extensions: None,
        },
    );
    assert!(early.is_err(), "next before authorisation refused");
    session
        .authorise_subscription("1", true, vec![])
        .expect("authorise");
    let next = session
        .next(
            "1",
            ExecutionResult {
                data: Some(json!({"graphEvents": {"seq": 0}})),
                errors: None,
                extensions: None,
            },
        )
        .expect("next after authorisation");
    let wire = serialise_server_message(&next).expect("serialise");
    assert_eq!(
        parse_server_message(&wire).expect("roundtrip"),
        next,
        "wire roundtrip"
    );
    let complete = session.complete("1").expect("complete");
    assert!(matches!(complete, ServerMessage::Complete { .. }));
    // Id is reusable after complete; next for the dead id refused.
    assert!(
        session
            .next(
                "1",
                ExecutionResult {
                    data: None,
                    errors: None,
                    extensions: None
                }
            )
            .is_err()
    );
    subscribe(&mut session, "1");
}

#[test]
fn graphql_ws_subscribe_before_ack_closes_4401() {
    let mut session = GraphqlWsSession::new();
    let err = session
        .handle_client(ClientMessage::Subscribe {
            id: "1".to_owned(),
            payload: mitred_transport::graphql_ws::SubscribePayload {
                query: "subscription { x }".to_owned(),
                variables: None,
                operation_name: None,
                extensions: None,
            },
        })
        .expect_err("subscribe before init");
    assert_eq!(err.close_code, Some(CLOSE_UNAUTHORIZED));
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn graphql_ws_second_init_closes_4429_and_auth_refusal_closes_4403() {
    let mut session = ready_session();
    let err = session
        .handle_client(ClientMessage::ConnectionInit { payload: None })
        .expect_err("second init");
    assert_eq!(err.close_code, Some(CLOSE_TOO_MANY_INIT));

    let mut refused = GraphqlWsSession::new();
    refused
        .handle_client(ClientMessage::ConnectionInit { payload: None })
        .expect("init");
    let err = refused
        .authorise_init(false, None)
        .expect_err("auth refused");
    assert_eq!(err.close_code, Some(CLOSE_FORBIDDEN));
    assert_eq!(refused.state(), SessionState::Closed);
    assert!(
        refused.pending_init_payload().is_none(),
        "auth material dropped"
    );
}

#[test]
fn graphql_ws_duplicate_subscriber_id_closes_4409() {
    let mut session = ready_session();
    subscribe(&mut session, "1");
    let err = session
        .handle_client(ClientMessage::Subscribe {
            id: "1".to_owned(),
            payload: mitred_transport::graphql_ws::SubscribePayload {
                query: "subscription { y }".to_owned(),
                variables: None,
                operation_name: None,
                extensions: None,
            },
        })
        .expect_err("duplicate id");
    assert_eq!(err.close_code, Some(CLOSE_SUBSCRIBER_EXISTS));
}

#[test]
fn graphql_ws_ping_pong_echoes_payload_any_time() {
    let mut session = GraphqlWsSession::new();
    let out = session
        .handle_client(ClientMessage::Ping {
            payload: Some(json!({"n": 1})),
        })
        .expect("ping before init is legal");
    assert_eq!(
        out,
        vec![ServerMessage::Pong {
            payload: Some(json!({"n": 1}))
        }]
    );
    assert_eq!(
        session
            .handle_client(ClientMessage::Pong { payload: None })
            .expect("pong silent")
            .len(),
        0
    );
}

#[test]
fn graphql_ws_client_complete_cancels_and_unknown_complete_is_ignored() {
    let mut session = ready_session();
    subscribe(&mut session, "1");
    session
        .handle_client(ClientMessage::Complete {
            id: "nope".to_owned(),
        })
        .expect("unknown complete ignored per protocol");
    session
        .handle_client(ClientMessage::Complete { id: "1".to_owned() })
        .expect("cancel");
    assert_eq!(session.subscriptions().len(), 0);
    subscribe(&mut session, "1"); // id reusable after cancel
}

#[test]
fn graphql_ws_subscription_refusal_emits_error_and_drops_id() {
    let mut session = ready_session();
    subscribe(&mut session, "1");
    let out = session
        .authorise_subscription(
            "1",
            false,
            vec![GraphQLError {
                message: "not authorised for this graph".to_owned(),
                locations: None,
                path: None,
                extensions: Some(json!({"code": "FORBIDDEN"})),
            }],
        )
        .expect("refusal");
    assert!(matches!(out, Some(ServerMessage::Error { .. })));
    assert_eq!(session.subscriptions().len(), 0);
}

#[test]
fn graphql_ws_parse_refuses_garbage_unknown_type_and_bad_shapes() {
    for bad in [
        "not json",
        r#"{"type":"connection_error"}"#,
        r#"{"type":"subscribe","id":"","payload":{"query":"subscription { x }"}}"#,
        r#"{"type":"subscribe","id":"1","payload":{"query":"  "}}"#,
        r#"{"type":"subscribe","id":"1","payload":{"query":"subscription { x }","variables":[1]}}"#,
        r#"{"type":"subscribe","id":"1","payload":{"query":"subscription { x }","operationName":"not a name"}}"#,
        r#"{"type":"subscribe","id":"1","payload":{"query":"subscription { x }"},"extra":true}"#,
    ] {
        let err = parse_client_message(bad).expect_err("must refuse");
        assert_eq!(err.close_code, Some(CLOSE_INVALID_MESSAGE), "input: {bad}");
    }
    let ok = parse_client_message(
        r#"{"type":"subscribe","id":"1","payload":{"query":"subscription { x }","operationName":"Watch"}}"#,
    )
    .expect("valid subscribe");
    let wire = serialise_client_message(&ok).expect("serialise");
    assert_eq!(parse_client_message(&wire).expect("roundtrip"), ok);
}

// ── Ingress ──────────────────────────────────────────────────────────

fn github_push(delivery_id: &str) -> ValidatedIngress {
    ValidatedIngress::new(
        "github",
        "push",
        delivery_id,
        "2026-12-18T01:23:00Z",
        json!({"ref": "refs/heads/main"}),
        Provenance::SignatureVerified {
            verifier: "mitred-live".to_owned(),
            algorithm: "hmac-sha256".to_owned(),
            verified_at: "2026-12-18T01:23:00Z".to_owned(),
        },
    )
    .expect("validated ingress")
}

#[test]
fn ingress_republish_appends_sequenced_event_with_provenance() {
    let mut log = SequencedEventLog::new();
    let mut republisher = Republisher::new();
    let outcome = republisher
        .republish(&mut log, &github_push("delivery-1"))
        .expect("republish");
    assert_eq!(outcome, RepublishOutcome::Appended { seq: 0 });
    let event = &log.events()[0];
    assert_eq!(event.stream, "ingress/github");
    assert_eq!(event.kind, "ingress.github.push");
    assert_eq!(event.payload["delivery_id"], json!("delivery-1"));
    assert_eq!(
        event.payload["provenance"]["method"],
        json!("signature_verified")
    );
    assert_eq!(event.payload["payload"]["ref"], json!("refs/heads/main"));
    log.verify().expect("chain");
}

#[test]
fn ingress_redelivery_is_duplicate_never_second_event() {
    let mut log = SequencedEventLog::new();
    let mut republisher = Republisher::new();
    republisher
        .republish(&mut log, &github_push("delivery-1"))
        .expect("first");
    let outcome = republisher
        .republish(&mut log, &github_push("delivery-1"))
        .expect("redelivery");
    assert_eq!(outcome, RepublishOutcome::Duplicate { original_seq: 0 });
    assert_eq!(log.len(), 1);
}

#[test]
fn ingress_dedupe_rebuilds_from_log_after_restart() {
    let mut log = SequencedEventLog::new();
    Republisher::new()
        .republish(&mut log, &github_push("delivery-1"))
        .expect("first");
    let mut rebuilt = Republisher::rebuild_from_log(&log);
    assert_eq!(rebuilt.seen_count(), 1);
    assert_eq!(
        rebuilt
            .republish(&mut log, &github_push("delivery-1"))
            .expect("redelivery after restart"),
        RepublishOutcome::Duplicate { original_seq: 0 }
    );
}

#[test]
fn ingress_refuses_unattested_or_invented_validation() {
    // Unknown algorithm: the attestation does not hold up.
    assert!(
        ValidatedIngress::new(
            "github",
            "push",
            "d1",
            "t",
            json!({}),
            Provenance::SignatureVerified {
                verifier: "mitred-live".to_owned(),
                algorithm: "trust-me".to_owned(),
                verified_at: "t".to_owned(),
            },
        )
        .is_err()
    );
    // Empty verifier.
    assert!(
        ValidatedIngress::new(
            "github",
            "push",
            "d1",
            "t",
            json!({}),
            Provenance::SignatureVerified {
                verifier: " ".to_owned(),
                algorithm: "hmac-sha256".to_owned(),
                verified_at: "t".to_owned(),
            },
        )
        .is_err()
    );
    // Non-slug provider / non-object payload.
    assert!(
        ValidatedIngress::new(
            "GitHub/../evil",
            "push",
            "d1",
            "t",
            json!({}),
            Provenance::Internal {
                producer: "test".to_owned()
            },
        )
        .is_err()
    );
    assert!(
        ValidatedIngress::new(
            "github",
            "push",
            "d1",
            "t",
            json!("not an object"),
            Provenance::Internal {
                producer: "test".to_owned()
            },
        )
        .is_err()
    );
}

#[test]
fn poll_decision_requires_matching_etags_to_skip() {
    assert_eq!(
        poll_decision(Some("\"abc\""), Some("\"abc\"")),
        PollDecision::NotModified
    );
    assert_eq!(
        poll_decision(Some("\"abc\""), Some("\"def\"")),
        PollDecision::Changed
    );
    assert_eq!(poll_decision(None, Some("\"abc\"")), PollDecision::Changed);
    assert_eq!(poll_decision(Some("\"abc\""), None), PollDecision::Changed);
    assert_eq!(poll_decision(None, None), PollDecision::Changed);
}

// ── Internal stream framing (QUIC-ready codec) ───────────────────────

#[test]
fn stream_frames_roundtrip_across_arbitrary_chunk_boundaries() {
    let log = log_with(3);
    let mut wire = Vec::new();
    for event in log.events() {
        wire.extend(
            encode_frame(&StreamMessage::Event {
                event: event.clone(),
            })
            .expect("encode"),
        );
    }
    wire.extend(
        encode_frame(&StreamMessage::Heartbeat {
            head_seq: log.head_seq(),
        })
        .expect("heartbeat"),
    );
    let mut decoder = StreamFrameDecoder::new();
    let mut messages = Vec::new();
    for chunk in wire.chunks(7) {
        messages.extend(decoder.push(chunk).expect("decode chunk"));
    }
    assert_eq!(messages.len(), 4);
    assert!(matches!(
        messages[3],
        StreamMessage::Heartbeat { head_seq: Some(2) }
    ));
    assert_eq!(decoder.buffered_bytes(), 0);
}

#[test]
fn stream_decoder_refuses_oversize_prefix_before_buffering_body() {
    let mut decoder = StreamFrameDecoder::new();
    let prefix = (u32::try_from(mitred_transport::stream::MAX_STREAM_FRAME_BYTES).expect("fits")
        + 1)
    .to_be_bytes();
    assert!(decoder.push(&prefix).is_err());
}

#[test]
fn stream_decoder_refuses_tampered_event_hash() {
    let log = log_with(1);
    let mut event = log.events()[0].clone();
    event.payload = json!({"i": 999});
    // Encoder refuses to emit it...
    assert!(encode_frame(&StreamMessage::Event { event }).is_err());
    // ...and a hand-forged frame is refused at decode.
    let forged = {
        let mut e = log.events()[0].clone();
        e.payload = json!({"i": 999});
        let json = serde_json::to_vec(&json!({"type": "event", "event": e})).expect("json");
        let mut frame = u32::try_from(json.len())
            .expect("fits")
            .to_be_bytes()
            .to_vec();
        frame.extend(json);
        frame
    };
    let mut decoder = StreamFrameDecoder::new();
    assert!(decoder.push(&forged).is_err());
}

#[test]
fn stream_hello_replays_missed_events_for_its_graph_only() {
    let mut log = SequencedEventLog::new();
    for stream in ["graph/codebase", "graph/intel", "graph/codebase"] {
        log.append(stream, "quad_batch", "t", "test", json!({}))
            .expect("append");
    }
    let hello = StreamMessage::hello("graph/codebase", Some(0), "mtls:worker-1").expect("hello");
    let frames = answer_hello(&hello, true, &log).expect("answer");
    assert_eq!(frames.len(), 1, "only the missed codebase event");
    match &frames[0] {
        StreamMessage::Event { event } => assert_eq!(event.seq, 2),
        other => panic!("expected event frame, got {other:?}"),
    }
}

#[test]
fn stream_hello_gap_and_future_cursor_are_refusal_frames() {
    let mut log = log_with(5);
    log.prune_before(3);
    let gap_hello =
        StreamMessage::hello("graph/codebase", Some(1), "mtls:worker-1").expect("hello");
    let frames = answer_hello(&gap_hello, true, &log).expect("answer");
    assert!(matches!(
        &frames[0],
        StreamMessage::Refusal { code, .. } if code == "resume_gap"
    ));
    let future_hello =
        StreamMessage::hello("graph/codebase", Some(99), "mtls:worker-1").expect("hello");
    let frames = answer_hello(&future_hello, true, &log).expect("answer");
    assert!(matches!(
        &frames[0],
        StreamMessage::Refusal { code, .. } if code == "future_cursor"
    ));
}

#[test]
fn stream_hello_unauthorised_learns_nothing_about_the_log() {
    let log = log_with(5);
    let hello = StreamMessage::hello("graph/codebase", None, "mtls:stranger").expect("hello");
    let frames = answer_hello(&hello, false, &log).expect("answer");
    assert_eq!(frames.len(), 1);
    match &frames[0] {
        StreamMessage::Refusal { code, detail } => {
            assert_eq!(code, "unauthorised");
            assert!(!detail.contains('4'), "no head/floor leakage: {detail}");
        }
        other => panic!("expected refusal, got {other:?}"),
    }
    // Anonymous hello cannot even be constructed.
    assert!(StreamMessage::hello("graph/codebase", None, "").is_err());
}

// ── End to end: webhook edge → log → SSE + GraphQL-WS + stream ──────

#[test]
fn end_to_end_ingress_to_all_three_consumer_transports() {
    let mut log = SequencedEventLog::new();
    let mut republisher = Republisher::new();
    republisher
        .republish(&mut log, &github_push("delivery-1"))
        .expect("ingress");
    log.append(
        "graph/codebase",
        "quad_batch",
        "2026-12-18T01:24:00Z",
        "mitred-live",
        json!({"quads": 3}),
    )
    .expect("graph event");

    // SSE consumer resuming from scratch.
    let mut decoder = SseDecoder::new();
    let mut ids = Vec::new();
    for event in log.replay_from(None, None).expect("replay") {
        let wire = SseFrame::for_event(event)
            .expect("frame")
            .encode()
            .expect("encode");
        for sse_event in decoder.push(&wire).expect("decode") {
            ids.push(sse_event.id.expect("id"));
        }
    }
    assert_eq!(ids, vec!["0".to_owned(), "1".to_owned()]);

    // GraphQL-WS consumer: subscription authorised, then next.
    let mut session = ready_session();
    subscribe(&mut session, "sub-1");
    session
        .authorise_subscription("sub-1", true, vec![])
        .expect("authorise");
    let next = session
        .next(
            "sub-1",
            ExecutionResult {
                data: Some(json!({"graphEvents": {"seq": 1, "kind": "quad_batch"}})),
                errors: None,
                extensions: None,
            },
        )
        .expect("next");
    assert!(matches!(next, ServerMessage::Next { .. }));

    // Internal stream consumer resuming after seq 0.
    let hello = StreamMessage::hello("graph/codebase", Some(0), "mtls:eval-loop").expect("hello");
    let frames = answer_hello(&hello, true, &log).expect("answer");
    assert_eq!(frames.len(), 1);
    log.verify().expect("chain intact end to end");
}
