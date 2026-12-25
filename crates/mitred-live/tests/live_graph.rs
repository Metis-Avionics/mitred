//! Named tests for mitred-live. Scope: this standalone crate only,
//! hermetic (in-memory store, temp dirs, no network, no HTTP server).

use hmac::{Hmac, Mac};
use mitred_live::{
    EventLog, LiveError, LiveGraph, QuadBatch, QuadInput, QueryOutput, SourceGraph, TermInput,
};
use sha2::Sha256;

const TS: &str = "2026-12-18T00:00:00Z";
const SECRET: &[u8] = b"test-webhook-secret";

fn quad(s: &str, p: &str, o: TermInput, g: SourceGraph) -> QuadInput {
    QuadInput::new(s, p, o, g)
}

fn solutions(graph: &LiveGraph, sparql: &str) -> Vec<std::collections::BTreeMap<String, String>> {
    match graph.query(sparql).expect("query") {
        QueryOutput::Solutions { rows, .. } => rows,
        other => panic!("expected solutions, got {other:?}"),
    }
}

fn signed_headers(event_type: &str, body: &[u8]) -> Vec<(String, String)> {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET).expect("hmac key");
    mac.update(body);
    let sig = mac.finalize().into_bytes();
    let hex = sig.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    vec![
        ("X-GitHub-Event".into(), event_type.into()),
        ("X-Hub-Signature-256".into(), format!("sha256={hex}")),
    ]
}

#[test]
fn insert_and_query_sparql_across_named_graphs() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .apply_batch(
            &QuadBatch::inserting(vec![
                quad(
                    "urn:mitred:file:repo/src/auth.rs",
                    "urn:mitred:kind",
                    TermInput::literal("file"),
                    SourceGraph::Codebase,
                ),
                quad(
                    "urn:mitred:cwe:CWE-89",
                    "urn:mitred:label",
                    TermInput::literal("SQL Injection"),
                    SourceGraph::Cwe,
                ),
                quad(
                    "urn:mitred:file:repo/src/auth.rs",
                    "urn:mitred:exploits",
                    TermInput::iri("urn:mitred:cwe:CWE-89"),
                    SourceGraph::Findings,
                ),
            ]),
            "test",
            TS,
        )
        .expect("apply");
    assert_eq!(graph.quad_count().expect("count"), 3);
    // Cross-graph join: codebase file -> findings edge -> cwe label.
    let rows = solutions(
        &graph,
        "SELECT ?label WHERE {
           GRAPH <urn:mitred:graph:codebase> { ?f <urn:mitred:kind> \"file\" }
           GRAPH <urn:mitred:graph:findings> { ?f <urn:mitred:exploits> ?c }
           GRAPH <urn:mitred:graph:cwe> { ?c <urn:mitred:label> ?label }
         }",
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["label"], "\"SQL Injection\"");
    // ASK + CONSTRUCT passthrough shapes.
    assert_eq!(
        graph
            .query("ASK { GRAPH <urn:mitred:graph:atlas> { ?s ?p ?o } }")
            .expect("ask"),
        QueryOutput::Boolean { value: false }
    );
}

#[test]
fn provenance_separation_same_subject_different_graphs() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    let subject = "urn:mitred:candidate:priv-esc-1";
    graph
        .apply_batch(
            &QuadBatch::inserting(vec![
                quad(
                    subject,
                    "urn:mitred:status",
                    TermInput::literal("unverified"),
                    SourceGraph::Findings,
                ),
                quad(
                    subject,
                    "urn:mitred:status",
                    TermInput::literal("known-exploited"),
                    SourceGraph::Intel,
                ),
            ]),
            "test",
            TS,
        )
        .expect("apply");
    // Neither assertion overwrote the other; graph names the source.
    let rows = solutions(
        &graph,
        "SELECT ?g ?status WHERE { GRAPH ?g { <urn:mitred:candidate:priv-esc-1> <urn:mitred:status> ?status } }",
    );
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .any(|r| r["g"] == "<urn:mitred:graph:findings>" && r["status"] == "\"unverified\"")
    );
    assert!(
        rows.iter()
            .any(|r| r["g"] == "<urn:mitred:graph:intel>" && r["status"] == "\"known-exploited\"")
    );
}

#[test]
fn batch_rejection_is_atomic() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    let good = quad(
        "urn:mitred:attack:T1059",
        "urn:mitred:label",
        TermInput::literal("Command and Scripting Interpreter"),
        SourceGraph::Attack,
    );
    // One malformed IRI poisons the whole batch: nothing applies.
    let bad = quad(
        "not an iri",
        "urn:mitred:label",
        TermInput::literal("x"),
        SourceGraph::Attack,
    );
    let err = graph
        .apply_batch(&QuadBatch::inserting(vec![good.clone(), bad]), "test", TS)
        .expect_err("malformed quad must refuse");
    assert!(matches!(err, LiveError::InvalidQuad(_)), "{err}");
    assert_eq!(graph.quad_count().expect("count"), 0);
    assert!(graph.events().is_empty(), "refused batch must not log");

    // Unknown provenance graph is refused the same way.
    let mut invented = good.clone();
    invented.graph = "urn:mitred:graph:invented".into();
    assert!(matches!(
        graph.apply_batch(&QuadBatch::inserting(vec![invented]), "test", TS),
        Err(LiveError::InvalidQuad(_))
    ));
    assert_eq!(graph.quad_count().expect("count"), 0);

    // Insert+delete of the same quad is ambiguous and refused.
    let conflict = QuadBatch {
        insert: vec![good.clone()],
        delete: vec![good],
    };
    assert!(matches!(
        graph.apply_batch(&conflict, "test", TS),
        Err(LiveError::InvalidQuad(_))
    ));
    assert_eq!(graph.quad_count().expect("count"), 0);
}

#[test]
fn sparql_update_executes_and_malformed_or_nondeterministic_is_refused() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .update(
            "INSERT DATA { GRAPH <urn:mitred:graph:database> {
               <urn:mitred:db:directus> <urn:mitred:kind> \"database\" } }",
            "operator",
            TS,
        )
        .expect("update");
    assert_eq!(graph.quad_count().expect("count"), 1);

    assert!(matches!(
        graph.update("INSERT DATA { this is not sparql", "operator", TS),
        Err(LiveError::Sparql(_))
    ));
    assert!(matches!(
        graph.update(
            "INSERT { GRAPH <urn:mitred:graph:database> { ?s <urn:mitred:seen-at> NOW() } }
             WHERE { ?s ?p ?o }",
            "operator",
            TS
        ),
        Err(LiveError::NonDeterministicUpdate(_))
    ));
    assert_eq!(graph.quad_count().expect("count"), 1);
    assert_eq!(graph.events().len(), 1, "only the good update logged");
    // Malformed query is a typed refusal too.
    assert!(matches!(
        graph.query("SELECT WHERE {"),
        Err(LiveError::Sparql(_))
    ));
}

#[test]
fn event_log_replay_rebuilds_same_graph() {
    let mut live = LiveGraph::new_in_memory().expect("graph");
    live.assert_unverified_candidate("priv-esc-1", "ext-host capability seam", "mitred-watch", TS)
        .expect("candidate");
    live.update(
        "INSERT DATA { GRAPH <urn:mitred:graph:attack> {
           <urn:mitred:attack:T1068> <urn:mitred:label> \"Exploitation for Privilege Escalation\" } }",
        "operator",
        TS,
    )
    .expect("update");
    let push = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "abc123",
        "repository": {"full_name": "Metis-Avionics/directus-rs"},
        "commits": [{"added": ["src/ext.rs"], "modified": [], "removed": ["src/old.rs"]}]
    })
    .to_string();
    live.handle_webhook(
        &signed_headers("push", push.as_bytes()),
        push.as_bytes(),
        SECRET,
        TS,
    )
    .expect("webhook");

    let jsonl = EventLog::to_jsonl(live.events()).expect("jsonl");
    let parsed = EventLog::parse_jsonl(&jsonl).expect("parse + verify");
    let replayed = LiveGraph::replay(&parsed).expect("replay");

    assert_eq!(
        replayed.quad_count().expect("count"),
        live.quad_count().expect("count")
    );
    assert_eq!(
        replayed.nquads_snapshot().expect("snapshot"),
        live.nquads_snapshot().expect("snapshot"),
        "replay must reproduce the exact quad set"
    );
    let sparql = "SELECT ?s ?status WHERE { GRAPH <urn:mitred:graph:findings> { ?s <urn:mitred:status> ?status } }";
    assert_eq!(
        solutions(&replayed, sparql),
        solutions(&live, sparql),
        "same SPARQL answer after replay"
    );
}

#[test]
fn tampered_log_is_detected_fail_closed() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .assert_unverified_candidate("c1", "label one", "test", TS)
        .expect("candidate");
    graph
        .assert_unverified_candidate("c2", "label two", "test", TS)
        .expect("candidate");
    let jsonl = EventLog::to_jsonl(graph.events()).expect("jsonl");

    // Flip a payload character: hash chain must catch it.
    let tampered = jsonl.replacen("label one", "label 0ne", 1);
    assert!(matches!(
        EventLog::parse_jsonl(&tampered),
        Err(LiveError::LogIntegrity(_))
    ));
    // Reorder events: sequence/linkage must catch it.
    let lines: Vec<&str> = jsonl.lines().collect();
    let reordered = format!("{}\n{}\n", lines[1], lines[0]);
    assert!(matches!(
        EventLog::parse_jsonl(&reordered),
        Err(LiveError::LogIntegrity(_))
    ));
    // Forge an event with a plausible shape but wrong hash.
    let mut events = graph.events().to_vec();
    events[0].source = "attacker".into();
    assert!(matches!(
        LiveGraph::replay(&events),
        Err(LiveError::LogIntegrity(_))
    ));
    // The honest log still replays.
    assert!(LiveGraph::replay(graph.events()).is_ok());
}

#[test]
fn webhook_hmac_accept_and_reject() {
    let body = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "deadbeef",
        "repository": {"full_name": "Metis-Avionics/mitred"},
        "commits": [{"added": ["src/lib.rs"], "modified": [], "removed": []}]
    })
    .to_string();
    let mut graph = LiveGraph::new_in_memory().expect("graph");

    // Wrong secret: refused, nothing applied, nothing recorded.
    let err = graph
        .handle_webhook(
            &signed_headers("push", body.as_bytes()),
            body.as_bytes(),
            b"wrong-secret",
            TS,
        )
        .expect_err("bad signature must refuse");
    assert!(matches!(err, LiveError::BadSignature(_)), "{err}");
    assert_eq!(graph.quad_count().expect("count"), 0);
    assert_eq!(graph.events().len(), 0);

    // Missing signature header: refused.
    let unsigned = vec![("X-GitHub-Event".into(), "push".into())];
    assert!(matches!(
        graph.handle_webhook(&unsigned, body.as_bytes(), SECRET, TS),
        Err(LiveError::BadSignature(_))
    ));

    // Tampered body under a valid signature for the original: refused.
    let tampered = body.replace("src/lib.rs", "src/evil.rs");
    assert!(matches!(
        graph.handle_webhook(
            &signed_headers("push", body.as_bytes()),
            tampered.as_bytes(),
            SECRET,
            TS
        ),
        Err(LiveError::BadSignature(_))
    ));
    assert_eq!(graph.quad_count().expect("count"), 0);

    // Correct signature: accepted and logged.
    let events = graph
        .handle_webhook(
            &signed_headers("push", body.as_bytes()),
            body.as_bytes(),
            SECRET,
            TS,
        )
        .expect("valid webhook");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "quad_batch");
    assert!(graph.quad_count().expect("count") > 0);
}

#[test]
fn push_event_produces_deterministic_codebase_quads() {
    let body = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "cafe01",
        "repository": {"full_name": "Metis-Avionics/directus-rs"},
        "commits": [
            {"added": ["src/ext host.rs"], "modified": ["src/main.rs"], "removed": []},
            {"added": [], "modified": [], "removed": ["src/main.rs", "src/gone.rs"]}
        ]
    })
    .to_string();
    let mut a = LiveGraph::new_in_memory().expect("graph a");
    let mut b = LiveGraph::new_in_memory().expect("graph b");
    for graph in [&mut a, &mut b] {
        graph
            .handle_webhook(
                &signed_headers("push", body.as_bytes()),
                body.as_bytes(),
                SECRET,
                TS,
            )
            .expect("push");
    }
    // Deterministic: identical quad sets and identical event hashes.
    assert_eq!(
        a.nquads_snapshot().expect("snapshot a"),
        b.nquads_snapshot().expect("snapshot b")
    );
    assert_eq!(a.events()[0].hash, b.events()[0].hash);

    // main.rs modified then removed in one push: removal wins, tombstone.
    let rows = solutions(
        &a,
        "SELECT ?status ?change WHERE { GRAPH <urn:mitred:graph:codebase> {
           <urn:mitred:file:Metis-Avionics/directus-rs/src/main.rs>
             <urn:mitred:status> ?status ; <urn:mitred:last-change> ?change } }",
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["status"], "\"removed\"");
    assert_eq!(rows[0]["change"], "\"removed\"");
    // Path with a space is percent-encoded into a valid IRI.
    let rows = solutions(
        &a,
        "SELECT ?path WHERE { GRAPH <urn:mitred:graph:codebase> {
           <urn:mitred:file:Metis-Avionics/directus-rs/src/ext%20host.rs>
             <urn:mitred:path> ?path } }",
    );
    assert_eq!(rows[0]["path"], "\"src/ext host.rs\"");
}

#[test]
fn unknown_webhook_event_is_recorded_ignored() {
    let body = serde_json::json!({"zen": "Keep it logically awesome."}).to_string();
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    let events = graph
        .handle_webhook(
            &signed_headers("ping", body.as_bytes()),
            body.as_bytes(),
            SECRET,
            TS,
        )
        .expect("ping is recorded, not dropped");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "ignored");
    assert_eq!(graph.quad_count().expect("count"), 0);
    // And it survives replay as a recorded no-op.
    let replayed = LiveGraph::replay(graph.events()).expect("replay");
    assert_eq!(replayed.events().len(), 1);
    assert_eq!(replayed.quad_count().expect("count"), 0);
}

#[test]
fn intel_feed_and_verification_outcome_events() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .assert_unverified_candidate("priv-esc-1", "ext-host seam", "mitred-watch", TS)
        .expect("candidate");

    let intel = serde_json::json!({
        "feed": "kev",
        "records": [{"id": "CVE-2026-0001", "kind": "known-exploited",
                     "label": "Example KEV entry", "severity": "high", "cwe": "CWE-862"}]
    })
    .to_string();
    let headers = vec![
        ("X-Mitred-Event".into(), "intel_feed".into()),
        signed_headers("intel_feed", intel.as_bytes())[1].clone(),
    ];
    graph
        .handle_webhook(&headers, intel.as_bytes(), SECRET, TS)
        .expect("intel feed");
    let rows = solutions(
        &graph,
        "SELECT ?cwe WHERE { GRAPH <urn:mitred:graph:intel> {
           <urn:mitred:intel:kev/CVE-2026-0001> <urn:mitred:references-cwe> ?cwe } }",
    );
    assert_eq!(rows[0]["cwe"], "<urn:mitred:cwe:CWE-862>");

    // Verification flips the candidate; the unverified status is gone.
    let outcome = serde_json::json!({
        "candidate_id": "priv-esc-1",
        "outcome": "verified",
        "evidence_ref": "oracle-diff:directus-node-vs-rust#42",
        "verifier": "oracle-cross-check"
    })
    .to_string();
    let headers = vec![
        ("X-Mitred-Event".into(), "verification_outcome".into()),
        signed_headers("verification_outcome", outcome.as_bytes())[1].clone(),
    ];
    graph
        .handle_webhook(&headers, outcome.as_bytes(), SECRET, TS)
        .expect("verification");
    let rows = solutions(
        &graph,
        "SELECT ?status WHERE { GRAPH <urn:mitred:graph:findings> {
           <urn:mitred:candidate:priv-esc-1> <urn:mitred:status> ?status } }",
    );
    assert_eq!(rows.len(), 1, "status is single-valued: {rows:?}");
    assert_eq!(rows[0]["status"], "\"verified\"");
    let rows = solutions(
        &graph,
        "SELECT ?evidence WHERE { GRAPH <urn:mitred:graph:verification> {
           <urn:mitred:verification:priv-esc-1> <urn:mitred:evidence> ?evidence } }",
    );
    assert_eq!(
        rows[0]["evidence"],
        "\"oracle-diff:directus-node-vs-rust#42\""
    );

    // A nonsense outcome is refused, not recorded as a finding.
    let bad = serde_json::json!({
        "candidate_id": "priv-esc-1", "outcome": "probably-fine", "evidence_ref": "vibes"
    })
    .to_string();
    let headers = vec![
        ("X-Mitred-Event".into(), "verification_outcome".into()),
        signed_headers("verification_outcome", bad.as_bytes())[1].clone(),
    ];
    assert!(matches!(
        graph.handle_webhook(&headers, bad.as_bytes(), SECRET, TS),
        Err(LiveError::InvalidPayload(_))
    ));
}

#[test]
fn unverified_candidate_unknown_stays_unknown() {
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .assert_unverified_candidate("mystery-1", "no intel match", "intel-lookup", TS)
        .expect("candidate");
    // The candidate exists, explicitly unverified, lookup recorded.
    let rows = solutions(
        &graph,
        "SELECT ?status ?lookup WHERE { GRAPH <urn:mitred:graph:findings> {
           <urn:mitred:candidate:mystery-1> <urn:mitred:status> ?status ;
             <urn:mitred:intel-lookup> ?lookup } }",
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["status"], "\"unverified\"");
    assert_eq!(rows[0]["lookup"], "\"no-match\"");
    // It is not in the intel graph: absence there is not safety here.
    assert_eq!(
        graph
            .query(
                "ASK { GRAPH <urn:mitred:graph:intel> { <urn:mitred:candidate:mystery-1> ?p ?o } }"
            )
            .expect("ask"),
        QueryOutput::Boolean { value: false }
    );
}

#[test]
fn open_disk_persists_and_reopens_via_replay() {
    let dir = std::env::temp_dir().join(format!(
        "mitred-live-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    {
        let mut graph = LiveGraph::open_disk(&dir).expect("open fresh");
        graph
            .assert_unverified_candidate("disk-1", "persisted", "test", TS)
            .expect("candidate");
    }
    {
        let mut graph = LiveGraph::open_disk(&dir).expect("reopen replays log");
        assert_eq!(graph.events().len(), 1);
        assert_eq!(graph.quad_count().expect("count"), 4);
        graph
            .assert_unverified_candidate("disk-2", "second", "test", TS)
            .expect("append after reopen");
        assert_eq!(graph.events()[1].seq, 1);
    }
    // Tamper with the on-disk log: reopening refuses.
    let log_path = dir.join("events.jsonl");
    let text = std::fs::read_to_string(&log_path).expect("read log");
    std::fs::write(&log_path, text.replacen("persisted", "tampered!", 1)).expect("tamper");
    assert!(matches!(
        LiveGraph::open_disk(&dir),
        Err(LiveError::LogIntegrity(_))
    ));
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn nquads_ingest_roundtrip_and_blank_nodes_refused() {
    // mitred-ingest's emission shape into urn:mitred:graph:threat.
    let nquads = "\
<urn:mitred:attack:T1059.001> <urn:mitred:label> \"PowerShell\" <urn:mitred:graph:threat> .\n\
<urn:mitred:capec:CAPEC-88> <urn:mitred:exploits> <urn:mitred:cwe:CWE-78> <urn:mitred:graph:threat> .\n";
    let batch = QuadBatch::from_nquads(nquads).expect("parse nquads");
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .apply_batch(&batch, "mitred-ingest", TS)
        .expect("apply");
    assert_eq!(graph.quad_count().expect("count"), 2);
    let rows = solutions(
        &graph,
        "SELECT ?label WHERE { GRAPH <urn:mitred:graph:threat> {
           <urn:mitred:attack:T1059.001> <urn:mitred:label> ?label } }",
    );
    assert_eq!(rows[0]["label"], "\"PowerShell\"");

    // Blank nodes and default-graph quads are refused at ingest.
    assert!(matches!(
        QuadBatch::from_nquads("_:b0 <urn:mitred:label> \"x\" <urn:mitred:graph:threat> ."),
        Err(LiveError::InvalidQuad(_))
    ));
    assert!(matches!(
        QuadBatch::from_nquads("<urn:mitred:a:1> <urn:mitred:label> \"x\" ."),
        Err(LiveError::InvalidQuad(_))
    ));
    assert!(matches!(
        QuadBatch::from_nquads("this is not n-quads"),
        Err(LiveError::InvalidQuad(_))
    ));
}

#[test]
fn pull_request_event_updates_codebase_graph() {
    let body = serde_json::json!({
        "action": "closed",
        "number": 68,
        "repository": {"full_name": "Metis-Avionics/theDAF"},
        "pull_request": {
            "title": "wave",
            "merged": true,
            "head": {"sha": "feed42"}
        },
        "changed_files_list": ["crates/daf-http/src/lib.rs"]
    })
    .to_string();
    let mut graph = LiveGraph::new_in_memory().expect("graph");
    graph
        .handle_webhook(
            &signed_headers("pull_request", body.as_bytes()),
            body.as_bytes(),
            SECRET,
            TS,
        )
        .expect("pr webhook");
    let rows = solutions(
        &graph,
        "SELECT ?status WHERE { GRAPH <urn:mitred:graph:codebase> {
           <urn:mitred:pr:Metis-Avionics/theDAF/68> <urn:mitred:status> ?status } }",
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["status"], "\"merged\"");
}
