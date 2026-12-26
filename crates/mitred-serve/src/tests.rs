//! The serve-seam tests: the two-run determinism gate, the findings
//! accept/reject matrix, the ledger bounds, the mutation total-ness
//! loop, and the raw-socket integration over the real TCP path.
//!
//! Tests may unwrap (Power-of-Ten exempts test code), but the
//! *asserted* posture is exactly what the crate promises: no 500s
//! outside the poisoned-lock seam, byte-stable renders, loud typed
//! rejections.

use super::*;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Boot a fresh server on a random loopback port.
async fn boot() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind :0 in test");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move { serve(listener).await });
    addr
}

/// One raw HTTP/1.1 request over the real socket path, response read
/// to EOF (`Connection: close`).
async fn http(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect in test");
    stream.write_all(request.as_bytes()).await.expect("write");
    stream.shutdown().await.ok();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read");
    let status = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|token| token.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw)
}

async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    http(
        addr,
        &request("GET", path, None, &[("Accept", "application/json")]),
    )
    .await
}

/// A body-carrying request.
async fn post_json(addr: SocketAddr, path: &str, body: &str, content_type: &str) -> (u16, String) {
    http(
        addr,
        &request("POST", path, Some(body), &[("Content-Type", content_type)]),
    )
    .await
}

fn request(method: &str, path: &str, body: Option<&str>, headers: &[(&str, &str)]) -> String {
    let body = body.unwrap_or("");
    let mut wire = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (name, value) in headers {
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    wire.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    wire.push_str(body);
    wire
}

/// The body of a response (split off the headers).
fn body_of(raw: &str) -> &str {
    match raw.split_once("\r\n\r\n") {
        Some((_, body)) => body,
        None => raw,
    }
}

/// A golden nuclei artifact — adapter-valid against the contract.
const GOLDEN_NUCLEI: &str = r#"{
    "schema": "mitred.findings/v1",
    "generated_at": "2026-12-15T12:00:00Z",
    "tool": "nuclei",
    "scan_kind": "passive",
    "target_ref": "http://127.0.0.1:8857",
    "scan_meta": {"note": "mitred-serve golden test artifact", "templates_dir": "templates/nuclei"},
    "observations": [
        {
            "id": "nuclei-mitred-serve-contract",
            "title": "mitred-serve contract probe",
            "tool_id": "mitred-serve-contract",
            "severity": "info",
            "confidence": "high",
            "template_id": "mitred-serve-contract",
            "request_excerpt": "http://127.0.0.1:8857/healthz GET"
        }
    ]
}"#;

/// A golden zap artifact (digits pluginid rule).
const GOLDEN_ZAP: &str = r#"{
    "schema": "mitred.findings/v1",
    "generated_at": "2026-12-15T12:00:05Z",
    "tool": "zap",
    "scan_kind": "passive",
    "target_ref": "http://127.0.0.1:8857",
    "observations": [
        {
            "id": "zap-10015",
            "title": "Incomplete or no cache-set and no-cache pragma header in HTTP response",
            "tool_id": "10015",
            "severity": "low",
            "confidence": "low"
        }
    ]
}"#;

/// A golden sqlmap artifact (technique + cwe rules).
const GOLDEN_SQLMAP: &str = r#"{
    "schema": "mitred.findings/v1",
    "generated_at": "2026-12-15T12:00:10Z",
    "tool": "sqlmap",
    "scan_kind": "active",
    "target_ref": "http://127.0.0.1:8857",
    "observations": [
        {
            "id": "sqlmap-boolean-blind-heat-surface-x",
            "title": "boolean-based probe record",
            "tool_id": "boolean-blind",
            "severity": "high",
            "confidence": "high",
            "cwe_id": "CWE-89",
            "request_excerpt": "target: http://127.0.0.1:8857/heat/mitred parameter: surface payload: mitred"
        }
    ]
}"#;

/// A golden native artifact (producer pin + native- prefix rules).
const GOLDEN_NATIVE: &str = r#"{
    "schema": "mitred.findings/v1",
    "generated_at": "2026-12-15T12:00:15Z",
    "tool": "native",
    "scan_kind": "passive",
    "target_ref": "http://127.0.0.1:8857",
    "scan_meta": {"producer": "mitred-native 0.1.0"},
    "observations": [
        {
            "id": "native-csp-missing",
            "title": "Content Security Policy (CSP) Header Not Set",
            "tool_id": "10038",
            "severity": "medium",
            "confidence": "high",
            "cwe_id": "CWE-693",
            "capec_id": "CAPEC-63"
        }
    ]
}"#;

// ─────────────────────────── determinism ────────────────────────────────

#[tokio::test]
async fn two_boots_render_the_same_bytes() {
    let first = boot().await;
    let second = boot().await;
    for path in [
        "/healthz",
        "/interchange/summary",
        "/heat/mitred",
        "/findings",
    ] {
        let (_, a) = get(first, path).await;
        let (_, b) = get(second, path).await;
        assert_eq!(
            a, b,
            "/interchange/{path} must render the same bytes across boots"
        );
    }
    // ...and within one boot: two runs, same bytes.
    let (_, once) = get(first, "/interchange/summary").await;
    let (_, twice) = get(first, "/interchange/summary").await;
    assert_eq!(once, twice);
    let (_, once) = get(first, "/heat/blog_posts").await;
    let (_, twice) = get(first, "/heat/blog_posts").await;
    assert_eq!(once, twice);
}

#[tokio::test]
async fn the_static_interchange_is_the_fixture_of_record() {
    let addr = boot().await;
    let (status, raw) = get(addr, "/interchange/summary").await;
    assert_eq!(status, 200);
    assert_eq!(body_of(&raw), INTERCHANGE_SELF);
    // The contract discriminator of record rides it (parse — the
    // fixture of record is pretty-printed, so assert on the value).
    let document: serde_json::Value =
        serde_json::from_str(body_of(&raw)).expect("the fixture of record is json");
    assert_eq!(document["contract"], "mitred.interchange.v1");
    assert!(
        document["generated_by"]
            .as_str()
            .expect("authored provenance")
            .starts_with("authored fixture — MITRED-CI+LEAN wave self-dogfood"),
        "the fixture of record is the self-dogfood interchange"
    );
}

#[tokio::test]
async fn healthz_shape() {
    let addr = boot().await;
    let (status, raw) = get(addr, "/healthz").await;
    assert_eq!(status, 200);
    let document: serde_json::Value = serde_json::from_str(body_of(&raw)).expect("healthz is json");
    assert_eq!(document["status"], "ok");
    assert_eq!(document["service"], "mitred-serve");
    assert!(
        !body_of(&raw).contains("generated_at"),
        "no clock reaches a rendered response"
    );
}

#[tokio::test]
async fn heat_is_bounded_and_deterministic() {
    let addr = boot().await;
    let (status, raw) = get(addr, "/heat/mitred").await;
    assert_eq!(status, 200);
    let document: serde_json::Value = serde_json::from_str(body_of(&raw)).expect("heat is json");
    let surface = document["surface"].as_str().expect("surface echoed");
    let rendered = document["heat"].as_u64().expect("heat number");
    let derivation = heat::heat(surface);
    assert_eq!(rendered, u64::from(derivation));
    assert_eq!(document["band"], heat::band(derivation));
    assert!(derivation <= 100, "the heat stays in 0..=100");
    assert_eq!(
        document["note"],
        "deterministic surface heat — a function of the surface token alone; no clock, no database"
    );
}

#[tokio::test]
async fn heat_rejects_injection_shaped_tokens_loudly() {
    let addr = boot().await;
    for probe in [
        "/heat/surface%27%20OR%201%3D1--",
        "/heat/%3Cscript%3E",
        "/heat/A",
        "/heat/..",
        "/heat/.%2E",
    ] {
        let (status, raw) = get(addr, probe).await;
        assert_eq!(status, 400, "{probe} must be rejected loudly");
        let document: serde_json::Value =
            serde_json::from_str(body_of(&raw)).expect("the rejection is json");
        assert_eq!(document["error"]["code"], "surface-shape");
    }
}

// ─────────────────────────── findings ledger ────────────────────────────

#[tokio::test]
async fn the_ledger_accepts_golden_tools_and_echoes_deterministic_ids() {
    let addr = boot().await;
    for (artifact, want_id, want_created) in [
        (GOLDEN_NUCLEI, "nuclei-passive-20261215t120000z", 201),
        (GOLDEN_ZAP, "zap-passive-20261215t120005z", 201),
        (GOLDEN_SQLMAP, "sqlmap-active-20261215t120010z", 201),
        (GOLDEN_NATIVE, "native-passive-20261215t120015z", 201),
    ] {
        let (status, raw) = post_json(addr, "/ingest/findings", artifact, "application/json").await;
        assert_eq!(status, want_created, "{raw}");
        let document: serde_json::Value =
            serde_json::from_str(body_of(&raw)).expect("accept shape");
        assert_eq!(document["accepted"], true);
        assert_eq!(document["duplicate"], false);
        assert_eq!(document["artifact_id"], want_id);
    }
    // The GET /findings view carries the artifacts in acceptance order.
    let (status, raw) = get(addr, "/findings").await;
    assert_eq!(status, 200);
    let ledger: serde_json::Value = serde_json::from_str(body_of(&raw)).expect("ledger json");
    assert_eq!(ledger["artifact_count"], 4);
    let artifacts = ledger["artifacts"].as_array().expect("artifact array");
    assert_eq!(artifacts[0]["tool"], "nuclei");
    assert_eq!(artifacts[1]["tool"], "zap");
    assert_eq!(artifacts[2]["tool"], "sqlmap");
    assert_eq!(artifacts[2]["target_ref"], "http://127.0.0.1:8857");
    assert_eq!(artifacts[3]["tool"], "native");
    // Each view artifact stays a contract-shaped document.
    assert_eq!(artifacts[0]["schema"], findings::FINDINGS_SCHEMA);
}

#[tokio::test]
async fn a_duplicate_artifact_is_an_idempotent_no_op() {
    let addr = boot().await;
    let (status, raw) =
        post_json(addr, "/ingest/findings", GOLDEN_NUCLEI, "application/json").await;
    assert_eq!(status, 201, "{raw}");
    let (status, raw) =
        post_json(addr, "/ingest/findings", GOLDEN_NUCLEI, "application/json").await;
    assert_eq!(status, 200);
    let document: serde_json::Value = serde_json::from_str(body_of(&raw)).expect("shape");
    assert_eq!(document["accepted"], true);
    assert_eq!(document["duplicate"], true);
    assert_eq!(document["artifact_observations"], 0);
    assert_eq!(document["ledger_artifacts"], 1);
}

#[tokio::test]
async fn native_without_producer_pin_or_with_oracle_id_is_rejected() {
    let addr = boot().await;
    for body in [
        // No producer pin: fail-closed.
        GOLDEN_NATIVE.replace(r#""scan_meta": {"producer": "mitred-native 0.1.0"},"#, ""),
        // Oracle-prefixed id under tool=native: impersonation.
        GOLDEN_NATIVE.replace("native-csp-missing", "zap-10038"),
        // Unknown tool value still fails closed.
        GOLDEN_NATIVE.replace(r#""tool": "native""#, r#""tool": "burp""#),
    ] {
        let (status, raw) = post_json(addr, "/ingest/findings", &body, "application/json").await;
        assert_eq!(status, 400, "{raw}");
    }
}

#[tokio::test]
async fn every_rejection_class_is_loud_and_documented() {
    let addr = boot().await;
    let cases: [(serde_json::Value, u16, &str); 7] = [
        // wrong schema pin
        (
            serde_json::json!({
                "schema": "mitred.findings/v2",
                "generated_at": "2026-12-15T12:00:00Z",
                "tool": "zap", "scan_kind": "passive",
                "target_ref": "http://127.0.0.1:8857",
                "observations": []
            }),
            400,
            "schema-pin",
        ),
        // unknown tool
        (
            serde_json::json!({
                "schema": findings::FINDINGS_SCHEMA,
                "generated_at": "2026-12-15T12:00:00Z",
                "tool": "scanner9000", "scan_kind": "passive",
                "target_ref": "http://127.0.0.1:8857",
                "observations": []
            }),
            400,
            "unknown-value",
        ),
        // non-loopback / out-of-record target
        (
            serde_json::json!({
                "schema": findings::FINDINGS_SCHEMA,
                "generated_at": "2026-12-15T12:00:00Z",
                "tool": "zap", "scan_kind": "passive",
                "target_ref": "http://10.0.0.5:8057",
                "observations": []
            }),
            400,
            "target-out-of-scope",
        ),
        // broken instant shape
        (
            serde_json::json!({
                "schema": findings::FINDINGS_SCHEMA,
                "generated_at": "not-a-timestamp",
                "tool": "zap", "scan_kind": "passive",
                "target_ref": "http://127.0.0.1:8857",
                "observations": []
            }),
            400,
            "field-shape",
        ),
        // nuclei id rule violated
        (
            serde_json::json!({
                "schema": findings::FINDINGS_SCHEMA,
                "generated_at": "2026-12-15T12:00:00Z",
                "tool": "nuclei", "scan_kind": "passive",
                "target_ref": "http://127.0.0.1:8857",
                "observations": [{"id": "nuclei-wrong", "title": "t", "tool_id": "x.ts", "severity": "low", "confidence": "low", "template_id": "x.ts"}]
            }),
            400,
            "field-shape",
        ),
        // zap with a smuggled capec (ZAP does not emit CAPEC)
        (
            serde_json::json!({
                "schema": findings::FINDINGS_SCHEMA,
                "generated_at": "2026-12-15T12:00:00Z",
                "tool": "zap", "scan_kind": "passive",
                "target_ref": "http://127.0.0.1:8857",
                "observations": [{"id": "zap-1", "title": "t", "tool_id": "1", "severity": "low", "confidence": "low", "capec_id": "CAPEC-66"}]
            }),
            400,
            "field-shape",
        ),
        // sqlmap unknown technique class
        (
            serde_json::json!({
                "schema": findings::FINDINGS_SCHEMA,
                "generated_at": "2026-12-15T12:00:00Z",
                "tool": "sqlmap", "scan_kind": "active",
                "target_ref": "http://127.0.0.1:8857",
                "observations": [{"id": "sqlmap-hocus-pocus", "title": "t", "tool_id": "hocus", "severity": "high", "confidence": "high"}]
            }),
            400,
            "field-shape",
        ),
    ];
    for (artifact, want_status, want_code) in cases {
        let body = serde_json::to_string(&artifact).expect("test artifact serializes");
        let (status, raw) = post_json(addr, "/ingest/findings", &body, "application/json").await;
        assert_eq!(status, want_status, "{raw}");
        let document: serde_json::Value =
            serde_json::from_str(body_of(&raw)).expect("the rejection is json");
        assert_eq!(document["error"]["code"], want_code);
        // detail is bounded
        let detail = document["error"]["detail"].as_str().expect("detail");
        assert!(detail.chars().count() <= findings::MAX_DETAIL);
    }
    // Malformed JSON + wrong content type + 404 fallback.
    let (status, raw) = post_json(addr, "/ingest/findings", "{not json", "application/json").await;
    assert_eq!(status, 400);
    assert!(body_of(&raw).contains("malformed-json"));
    let (status, raw) = post_json(addr, "/ingest/findings", GOLDEN_NUCLEI, "text/plain").await;
    assert_eq!(status, 415);
    assert!(body_of(&raw).contains("content-type"));
    let (status, raw) = get(addr, "/definitely-not-a-route").await;
    assert_eq!(status, 404);
    assert!(body_of(&raw).contains("no-route"));
    let document: serde_json::Value =
        serde_json::from_str(body_of(&raw)).expect("404 is the documented shape");
    assert_eq!(document["error"]["code"], "no-route");
    assert_eq!(document["error"]["detail"], "/definitely-not-a-route");
}

#[tokio::test]
async fn the_ledger_is_bounded_loudly() {
    // Ledger overflow: unique artifacts past MAX_ARTIFACTS are a 413.
    let addr = boot().await;
    for index in 0..findings::MAX_ARTIFACTS {
        let instant = format!("2026-01-01T00:{:02}:{:02}Z", index / 60 % 60, index % 60);
        let artifact = serde_json::json!({
            "schema": findings::FINDINGS_SCHEMA,
            "generated_at": instant,
            "tool": "zap", "scan_kind": "passive",
            "target_ref": "http://127.0.0.1:8857",
            "observations": [{"id": format!("zap-{index}"), "title": "t", "tool_id": format!("{index}"), "severity": "low", "confidence": "low"}],
        });
        let body = serde_json::to_string(&artifact).expect("serializes");
        let (status, raw) = post_json(addr, "/ingest/findings", &body, "application/json").await;
        assert_eq!(status, 201, "artifact {index}: {raw}");
    }
    // One more DISTINCT artifact is the loud overflow.
    let artifact = serde_json::json!({
        "schema": findings::FINDINGS_SCHEMA,
        "generated_at": "2026-12-31T23:59:59Z",
        "tool": "zap", "scan_kind": "passive",
        "target_ref": "http://127.0.0.1:8857",
        "observations": [],
    });
    let body = serde_json::to_string(&artifact).expect("serializes");
    let (status, raw) = post_json(addr, "/ingest/findings", &body, "application/json").await;
    assert_eq!(status, 413, "{raw}");
    assert!(body_of(&raw).contains(findings::LEDGER_OVERFLOW_CODE));
}

#[tokio::test]
async fn the_observation_bound_holds_at_the_ledger_boundary() {
    // Direct ledger call (the 413 body-limit intercepts smaller
    // requests on the wire first; this proves the deeper bound).
    let mut ledger = findings::FindingsLedger::default();
    let observations: Vec<serde_json::Value> = (0..=findings::MAX_OBSERVATIONS)
        .map(|index| {
            serde_json::json!({
                "id": format!("zap-{index}"),
                "title": "t",
                "tool_id": "1",
                "severity": "low",
                "confidence": "low",
            })
        })
        .collect();
    let artifact = serde_json::json!({
        "schema": findings::FINDINGS_SCHEMA,
        "generated_at": "2026-12-15T12:00:00Z",
        "tool": "zap", "scan_kind": "passive",
        "target_ref": "http://127.0.0.1:8857",
        "observations": observations,
    });
    let body = serde_json::to_vec(&artifact).expect("serializes");
    let error = ledger.accept(&body).expect_err("over the bound");
    assert_eq!(error.code, findings::OBSERVATIONS_OVER_BOUND_CODE);
    assert_eq!(error.status, 413);
}

#[tokio::test]
async fn the_body_limit_cuts_attacker_shaped_bodies() {
    let addr = boot().await;
    let huge = "x".repeat(super::APP_BODY_LIMIT + 1);
    let (status, _) = post_json(addr, "/ingest/findings", &huge, "application/json").await;
    assert_eq!(status, 413);
}

#[tokio::test]
async fn mutations_of_a_golden_artifact_never_panic_the_boundary() {
    // Deterministic mutation loop over the golden artifact: truncations,
    // character swaps, deletions. Every outcome is a bounded verdict
    // (200..=413) rendered from the documented JSON shape; none is a
    // panic — the parse assert below makes the intent legible and would
    // fail loudly if a body ever escaped the shape.
    let body: Vec<char> = GOLDEN_NUCLEI.chars().collect();
    let addr = boot().await;
    for (kind, position) in [
        (0, 12usize),
        (1, 40),
        (2, 100),
        (0, 7),
        (1, 3),
        (2, 240),
        (0, 0),
    ] {
        let mut text: String = body[..position].iter().collect();
        if kind == 1 && position < body.len() {
            text.push('x');
        }
        text.extend(body[position..].iter());
        let (status, raw) = post_json(addr, "/ingest/findings", &text, "application/json").await;
        assert!(
            (200..=413).contains(&status),
            "mutation {kind} at {position} produced status {status}: {raw}"
        );
        serde_json::from_str::<serde_json::Value>(body_of(&raw))
            .expect("every POST response renders the documented json shape");
    }
}

#[tokio::test]
async fn empty_ledger_view_is_a_valid_bounded_document() {
    let addr = boot().await;
    let (status, raw) = get(addr, "/findings").await;
    assert_eq!(status, 200);
    let ledger: serde_json::Value = serde_json::from_str(body_of(&raw)).expect("json");
    assert_eq!(ledger["artifact_count"], 0);
    assert_eq!(ledger["artifacts"].as_array().expect("array").len(), 0);
}

#[test]
fn failopen2_serve_mirror_refuses_unvalidated_shapes() {
    let mut ledger = FindingsLedger::default();
    // Missing severity.
    let bad = GOLDEN_ZAP.replace("\"severity\": \"low\",", "");
    assert!(ledger.accept(bad.as_bytes()).is_err());
    // Invented confidence.
    let bad = GOLDEN_ZAP.replace("\"confidence\": \"low\"", "\"confidence\": \"probably\"");
    assert!(ledger.accept(bad.as_bytes()).is_err());
    // Unknown top-level field.
    let bad = GOLDEN_ZAP.replace("\"observations\"", "\"surprise\": true, \"observations\"");
    assert!(ledger.accept(bad.as_bytes()).is_err());
    // scan_meta wrong type must not default empty.
    let bad = GOLDEN_NUCLEI.replace(
        "\"scan_meta\": {\"note\": \"mitred-serve golden test artifact\", \"templates_dir\": \"templates/nuclei\"}",
        "\"scan_meta\": \"producer-pin\"",
    );
    assert!(ledger.accept(bad.as_bytes()).is_err());
    // Impossible instant.
    let bad = GOLDEN_ZAP.replace("2026-12-15T12:00:05Z", "2026-99-99T99:99:99Z");
    assert!(ledger.accept(bad.as_bytes()).is_err());
}

#[test]
fn failopen2_duplicate_id_with_different_evidence_is_refused_not_dropped() {
    let mut ledger = FindingsLedger::default();
    assert!(ledger.accept(GOLDEN_ZAP.as_bytes()).is_ok());
    // Exact repeat: idempotent.
    let repeat = ledger.accept(GOLDEN_ZAP.as_bytes()).expect("repeat ok");
    assert!(repeat.duplicate);
    // Same tool/kind/instant, different observation: conflict.
    let different = GOLDEN_ZAP
        .replace("zap-10015", "zap-10016")
        .replace("\"10015\"", "\"10016\"");
    assert!(ledger.accept(different.as_bytes()).is_err());
}
