//! Named tests for the verification layer. Scope: this crate only
//! (mitred-verify standalone), hermetic except for in-test loopback
//! TcpListener fixture servers on 127.0.0.1:0 — nothing external is
//! contacted, ever.

use mitred_verify::fixture::grc2_first_case;
use mitred_verify::{
    CandidateFinding, Capture, Confidence, DifferentialCheck, DivergenceDirection,
    ExpectedBehaviour, FrameworkIds, GateRoute, HermeticFixtureCheck, InconclusiveKind,
    LoopbackHttpCheck, LoopbackTarget, Outcome, ProbeSpec, Severity, Side, StatusExpectation,
    VerifyError, emit_quads, judge, regression_gate, sha256_hex,
};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn candidate() -> CandidateFinding {
    CandidateFinding {
        id: "synthetic-create-gate".into(),
        claim: "synthetic: oracle 403, port 200 on POST /permissions as read".into(),
        frameworks: FrameworkIds {
            cwe: Some("CWE-862".into()),
            capec: Some("CAPEC-1".into()),
            attack: vec!["T1068".into()],
            atlas: vec!["AML.T0051".into()],
        },
        severity: Severity::High,
        confidence: Confidence::High,
        probe: ProbeSpec {
            method: "POST".into(),
            path: "/permissions".into(),
            persona: "read".into(),
            body_template: Some("{\"policy\":\"{{policy}}\"}".into()),
            auth_env: Some("SYNTHETIC_READ_TOKEN".into()),
        },
        expected: ExpectedBehaviour {
            oracle: StatusExpectation::Exact(403),
            port: StatusExpectation::Exact(200),
            direction: DivergenceDirection::PortMorePermissive,
        },
        source_ref: "synthetic test candidate".into(),
    }
}

fn capture(c: &CandidateFinding, side: Side, status: u16, body: &[u8]) -> Capture {
    Capture::from_body(
        &c.id,
        side,
        &c.probe,
        status,
        body,
        "2026-12-18T00:00:00Z",
        "synthetic test capture",
    )
}

/// The first case, replayed hermetically from the register's recorded
/// captures, yields the verdict the evidence supports: Inconclusive.
/// The oracle 403 is recorded (goldens row 60); the pre-fix port 200
/// exists only as register prose — no capture — so Verified would be a
/// fabrication. This is Leo's "potentially caught, not verified", encoded.
#[test]
fn grc2_first_case_replay_is_inconclusive_missing_port_capture() {
    let fixture = grc2_first_case().expect("fixture parses and validates");
    assert_eq!(
        fixture.candidate.id,
        "grc2-create-gate-read-action-403-parity"
    );
    assert_eq!(fixture.candidate.frameworks.cwe.as_deref(), Some("CWE-862"));
    assert_eq!(
        fixture.candidate.frameworks.capec.as_deref(),
        Some("CAPEC-1")
    );
    assert_eq!(fixture.candidate.frameworks.attack, vec!["T1068"]);
    assert_eq!(fixture.captures.len(), 1, "only the oracle capture exists");
    assert_eq!(fixture.captures[0].side, Side::Oracle);
    assert_eq!(fixture.captures[0].status, 403);
    assert!(
        fixture.absent.iter().any(|a| a.contains("port capture")),
        "the absent port capture is named: {:?}",
        fixture.absent
    );

    let check = HermeticFixtureCheck {
        captures: fixture.captures.clone(),
    };
    let verdict = check.check(&fixture.candidate);
    assert_eq!(
        verdict.outcome,
        Outcome::Inconclusive {
            reason: InconclusiveKind::MissingCapture { side: Side::Port }
        }
    );
    assert_eq!(verdict.llr.llr, 0.0, "inconclusive moves no posterior");
    assert_eq!(verdict.evidence.len(), 1);
    // Deterministic replay: same captures, same verdict, byte for byte.
    let again = check.check(&fixture.candidate);
    assert_eq!(verdict, again);
    // And no regression gate may be minted from it.
    let gate = regression_gate(&fixture.candidate, &verdict, &[], &[]);
    assert!(matches!(gate, Err(VerifyError::GateRequiresVerified(_))));
}

#[test]
fn verified_when_port_diverges_in_claimed_direction() {
    let c = candidate();
    let verdict = judge(
        &c,
        &[
            capture(&c, Side::Oracle, 403, b"forbidden"),
            capture(&c, Side::Port, 200, b"{\"data\":{}}"),
        ],
    );
    assert_eq!(verdict.outcome, Outcome::Verified);
    assert!(verdict.llr.llr > 0.0);
    assert_eq!(verdict.llr.calibration, "UNCALIBRATED");
    assert_eq!(verdict.evidence.len(), 2);
    assert_eq!(verdict.evidence[0].side, Side::Oracle);
}

#[test]
fn refuted_on_parity() {
    let c = candidate();
    let verdict = judge(
        &c,
        &[
            capture(&c, Side::Oracle, 403, b"forbidden"),
            capture(&c, Side::Port, 403, b"forbidden"),
        ],
    );
    assert_eq!(verdict.outcome, Outcome::Refuted);
    assert!(verdict.llr.llr < 0.0);
}

#[test]
fn refuted_on_opposite_divergence() {
    let c = candidate();
    let verdict = judge(
        &c,
        &[
            capture(&c, Side::Oracle, 200, b"ok"),
            capture(&c, Side::Port, 403, b"forbidden"),
        ],
    );
    assert_eq!(verdict.outcome, Outcome::Refuted);
}

#[test]
fn inconclusive_on_missing_oracle_capture() {
    let c = candidate();
    let verdict = judge(&c, &[capture(&c, Side::Port, 200, b"ok")]);
    assert_eq!(
        verdict.outcome,
        Outcome::Inconclusive {
            reason: InconclusiveKind::MissingCapture { side: Side::Oracle }
        }
    );
}

#[test]
fn inconclusive_on_conflicting_captures_same_side() {
    let c = candidate();
    let verdict = judge(
        &c,
        &[
            capture(&c, Side::Oracle, 403, b"forbidden"),
            capture(&c, Side::Oracle, 401, b"bad token"),
            capture(&c, Side::Port, 200, b"ok"),
        ],
    );
    assert!(matches!(
        verdict.outcome,
        Outcome::Inconclusive {
            reason: InconclusiveKind::AmbiguousCaptures {
                side: Side::Oracle,
                ..
            }
        }
    ));
}

#[test]
fn inconclusive_on_server_error_either_side() {
    let c = candidate();
    for (oracle, port) in [(503, 200), (403, 500)] {
        let verdict = judge(
            &c,
            &[
                capture(&c, Side::Oracle, oracle, b"x"),
                capture(&c, Side::Port, port, b"x"),
            ],
        );
        assert!(
            matches!(
                verdict.outcome,
                Outcome::Inconclusive {
                    reason: InconclusiveKind::ServerError { .. }
                }
            ),
            "oracle {oracle} port {port}"
        );
    }
}

#[test]
fn inconclusive_on_unexpected_pair() {
    let c = candidate();
    // Oracle 404 (not the expected 403), port 201 (not the expected 200):
    // divergence, but not the claimed pair — settles nothing.
    let verdict = judge(
        &c,
        &[
            capture(&c, Side::Oracle, 404, b"nope"),
            capture(&c, Side::Port, 201, b"created"),
        ],
    );
    assert!(matches!(
        verdict.outcome,
        Outcome::Inconclusive {
            reason: InconclusiveKind::UnexpectedPair { .. }
        }
    ));
}

#[test]
fn inconclusive_on_malformed_digest() {
    let c = candidate();
    let mut bad = capture(&c, Side::Oracle, 403, b"forbidden");
    bad.body_digest = "not-a-digest".into();
    let verdict = judge(&c, &[bad, capture(&c, Side::Port, 200, b"ok")]);
    assert!(matches!(
        verdict.outcome,
        Outcome::Inconclusive {
            reason: InconclusiveKind::MalformedEvidence { .. }
        }
    ));
}

#[test]
fn captures_for_other_probes_do_not_settle_this_candidate() {
    let c = candidate();
    let mut other_persona = capture(&c, Side::Port, 200, b"ok");
    other_persona.persona = "plain".into();
    let verdict = judge(
        &c,
        &[capture(&c, Side::Oracle, 403, b"forbidden"), other_persona],
    );
    assert_eq!(
        verdict.outcome,
        Outcome::Inconclusive {
            reason: InconclusiveKind::MissingCapture { side: Side::Port }
        }
    );
}

#[test]
fn candidate_validation_is_fail_closed() {
    let mut c = candidate();
    c.frameworks.cwe = Some("862".into());
    assert!(matches!(
        c.validate(),
        Err(VerifyError::InvalidCandidate(_))
    ));
    let mut c = candidate();
    c.frameworks.attack = vec!["T106".into()];
    assert!(c.validate().is_err());
    let mut c = candidate();
    c.probe.path = "permissions".into();
    assert!(c.validate().is_err());
    assert!(candidate().validate().is_ok());
}

#[test]
fn body_template_substitution_is_exact_and_fail_closed() {
    let c = candidate();
    let mut values = BTreeMap::new();
    values.insert("policy".to_owned(), "policy-123".to_owned());
    assert_eq!(
        c.probe.render_body(&values).expect("renders"),
        Some("{\"policy\":\"policy-123\"}".into())
    );
    assert!(matches!(
        c.probe.render_body(&BTreeMap::new()),
        Err(VerifyError::MalformedProbe(_))
    ));
}

#[test]
fn regression_gate_from_verified_is_co_g_pattern() {
    let c = candidate();
    let verdict = judge(
        &c,
        &[
            capture(&c, Side::Oracle, 403, b"forbidden"),
            capture(&c, Side::Port, 200, b"{\"data\":{}}"),
        ],
    );
    assert_eq!(verdict.outcome, Outcome::Verified);
    let principals: Vec<String> = ["plain", "read", "service", "anonymous", "bad-token"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let routes: Vec<GateRoute> = ["/collections", "/relations", "/permissions", "/policies"]
        .iter()
        .map(|p| GateRoute {
            method: "POST".into(),
            path: (*p).into(),
            body_template: None,
        })
        .collect();
    let gate = regression_gate(&c, &verdict, &principals, &routes).expect("gate minted");
    assert_eq!(gate.id, "CO-G-synthetic-create-gate");
    assert_eq!(gate.principals.len(), 5);
    assert_eq!(gate.routes.len(), 4);
    assert!(gate.expectation.passes(403));
    assert!(gate.expectation.passes(401));
    assert!(!gate.expectation.passes(200));
    assert!(!gate.expectation.passes(204), "204 is a write too");
    assert!(!gate.expectation.passes(500));
    let md = gate.to_markdown();
    assert!(md.contains("| read | POST /permissions | 4xx, never 2xx |"));
    assert_eq!(md, gate.to_markdown(), "markdown is deterministic");
    // Serializable data round-trips.
    let json = serde_json::to_string(&gate).expect("serializes");
    let back: mitred_verify::RegressionGateSpec =
        serde_json::from_str(&json).expect("deserializes");
    assert_eq!(gate, back);
}

#[test]
fn quads_are_deterministic_and_in_verification_graph() {
    let fixture = grc2_first_case().expect("fixture");
    let check = HermeticFixtureCheck {
        captures: fixture.captures.clone(),
    };
    let verdict = check.check(&fixture.candidate);
    let quads = emit_quads(&fixture.candidate, &verdict);
    assert_eq!(quads, emit_quads(&fixture.candidate, &verdict));
    for line in quads.lines() {
        assert!(
            line.ends_with("<urn:mitred:graph:verification> ."),
            "every quad lands in the verification graph: {line}"
        );
    }
    assert!(quads.contains("<urn:mitred:cwe:CWE-862>"));
    assert!(quads.contains("<urn:mitred:capec:CAPEC-1>"));
    assert!(quads.contains("<urn:mitred:attack:T1068>"));
    assert!(quads.contains("\"inconclusive\""));
    assert!(
        !quads.contains("urn:mitred:atlas:"),
        "no ATLAS id, no edge invented"
    );
    let mut sorted: Vec<&str> = quads.lines().collect();
    sorted.sort_unstable();
    assert_eq!(quads.lines().collect::<Vec<_>>(), sorted, "lines sorted");
}

#[test]
fn sha256_hex_matches_known_vector() {
    // SHA-256("") — the empty-body digest (e.g. a 204 read-back).
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn loopback_target_refuses_non_loopback_fail_closed() {
    for url in [
        "http://192.168.1.10:8074",
        "http://10.0.0.5:8074",
        "http://8.8.8.8:80",
        "http://example.com:8074",
        "http://localhost:8074", // hostname: resolver-dependent, refused
        "http://[2001:db8::1]:8074",
    ] {
        assert!(
            matches!(
                LoopbackTarget::parse(url),
                Err(VerifyError::NonLoopbackHost(_))
            ),
            "{url} must be refused as non-loopback"
        );
    }
    assert!(matches!(
        LoopbackTarget::parse("https://127.0.0.1:8074"),
        Err(VerifyError::UnsupportedScheme(_))
    ));
    assert!(LoopbackTarget::parse("http://127.0.0.1:8074").is_ok());
    assert!(
        LoopbackTarget::parse("http://127.0.0.2:8074").is_ok(),
        "127/8 is loopback"
    );
    assert!(LoopbackTarget::parse("http://[::1]:8074").is_ok());
}

/// Spawn a one-shot fixture HTTP server on 127.0.0.1:0 answering with the
/// given raw response; returns its origin and a handle yielding the
/// request bytes it received.
fn fixture_server(raw_response: &'static str) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback fixture");
    let addr = listener.local_addr().expect("addr");
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        // Read until headers + declared body arrive (small fixture bodies).
        loop {
            let n = stream.read(&mut buf).expect("read request");
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&request).into_owned();
            if let Some(split) = text.find("\r\n\r\n") {
                let head = &text[..split];
                let declared: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                if text.len() - (split + 4) >= declared {
                    break;
                }
            }
        }
        stream
            .write_all(raw_response.as_bytes())
            .expect("write response");
        String::from_utf8_lossy(&request).into_owned()
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn loopback_check_against_in_test_fixture_servers_verifies() {
    let c = candidate();
    let (oracle_origin, oracle_req) = fixture_server(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden",
    );
    // Chunked port response, to pin the chunked decoder too.
    let (port_origin, port_req) = fixture_server(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    );
    let mut credentials = BTreeMap::new();
    credentials.insert("read".to_owned(), "fixture-token".to_owned());
    let mut body_values = BTreeMap::new();
    body_values.insert("policy".to_owned(), "policy-123".to_owned());
    let check = LoopbackHttpCheck {
        oracle: LoopbackTarget::parse(&oracle_origin).expect("oracle loopback"),
        port: LoopbackTarget::parse(&port_origin).expect("port loopback"),
        credentials,
        body_values,
        timeout: Duration::from_secs(5),
        recorded_at: "2026-12-18T00:00:00Z".into(),
    };
    let verdict = check.check(&c);
    assert_eq!(verdict.outcome, Outcome::Verified, "{}", verdict.reason);
    assert_eq!(verdict.evidence.len(), 2);
    assert_eq!(
        verdict.evidence[1].body_digest,
        sha256_hex(b"ok"),
        "chunked body decoded before digesting"
    );
    for request in [
        oracle_req.join().expect("oracle thread"),
        port_req.join().expect("port thread"),
    ] {
        assert!(
            request.starts_with("POST /permissions HTTP/1.1"),
            "{request}"
        );
        assert!(
            request.contains("Authorization: Bearer fixture-token"),
            "{request}"
        );
        assert!(request.contains("{\"policy\":\"policy-123\"}"), "{request}");
    }
}

#[test]
fn loopback_check_unreachable_side_is_inconclusive_never_coerced() {
    let c = candidate();
    // Bind then drop: a loopback port with nothing listening.
    let dead = TcpListener::bind("127.0.0.1:0").expect("bind");
    let dead_origin = format!("http://{}", dead.local_addr().expect("addr"));
    drop(dead);
    let (port_origin, _port_req) =
        fixture_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let mut body_values = BTreeMap::new();
    body_values.insert("policy".to_owned(), "policy-123".to_owned());
    let check = LoopbackHttpCheck {
        oracle: LoopbackTarget::parse(&dead_origin).expect("loopback"),
        port: LoopbackTarget::parse(&port_origin).expect("loopback"),
        credentials: BTreeMap::new(),
        body_values,
        timeout: Duration::from_secs(2),
        recorded_at: "2026-12-18T00:00:00Z".into(),
    };
    let verdict = check.check(&c);
    assert!(matches!(
        verdict.outcome,
        Outcome::Inconclusive {
            reason: InconclusiveKind::Unreachable {
                side: Side::Oracle,
                ..
            }
        }
    ));
    assert_eq!(verdict.llr.llr, 0.0);
}
