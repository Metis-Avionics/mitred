//! Webhook watcher core: HMAC verification + deterministic translation
//! of deliveries into quad batches. Transport-agnostic — no HTTP server
//! lives here (recorded closure: transport is the caller's CI/webhook
//! relay; this core is proven hermetically).
//!
//! Recognised event types (`X-GitHub-Event`, or `X-Mitred-Event` for
//! mitred's own feeds):
//! - `push` → codebase graph: repo, head commit, changed-file surface
//!   nodes (added/modified/removed; removal tombstones the file node).
//! - `pull_request` → codebase graph: PR node, status, head commit,
//!   optional `changed_files_list` relay extension.
//! - `intel_feed` → intel graph: known-vuln records (KEV/VulnHub-shaped
//!   priors for the eval loop).
//! - `verification_outcome` → findings + verification graphs: flips a
//!   candidate's status from `unverified` to the verified outcome, with
//!   the evidence reference recorded. A candidate recording is not a
//!   verified finding until this event lands.
//!
//! Anything else authenticated is recorded as ignored-with-reason.
//! Unauthenticated deliveries (missing/wrong signature) are refused
//! outright and record nothing.

use crate::event_log::GraphEvent;
use crate::graph::{LiveGraph, QuadBatch, QuadInput, SourceGraph, TermInput};
use crate::{LiveError, Result, require_non_empty};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

/// What a verified delivery translates to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookAction {
    /// Apply this batch (source `webhook:<event_type>`).
    Batch(QuadBatch),
    /// Recorded in the log with its reason; no quads.
    Ignored { event_type: String, reason: String },
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// Verify the GitHub-shaped `X-Hub-Signature-256: sha256=<hex HMAC>`
/// header over the raw body. Constant-time comparison via the `hmac`
/// crate. Empty secret is refused: no secret, no watcher.
///
/// # Errors
/// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
/// on error nothing is applied or recorded.
pub fn verify_signature(headers: &[(String, String)], body: &[u8], secret: &[u8]) -> Result<()> {
    if secret.is_empty() {
        return Err(LiveError::BadSignature(
            "empty webhook secret refused".into(),
        ));
    }
    let header_value = header(headers, "x-hub-signature-256")
        .ok_or_else(|| LiveError::BadSignature("missing X-Hub-Signature-256 header".into()))?;
    let hex_sig = header_value.strip_prefix("sha256=").ok_or_else(|| {
        LiveError::BadSignature("signature header is not in sha256=<hex> shape".into())
    })?;
    let sig = decode_hex(hex_sig)
        .ok_or_else(|| LiveError::BadSignature("signature is not valid hex".into()))?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| LiveError::BadSignature(format!("hmac key: {e}")))?;
    mac.update(body);
    mac.verify_slice(&sig)
        .map_err(|_| LiveError::BadSignature("HMAC-SHA256 mismatch".into()))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    Some(out)
}

/// Percent-encode a payload-derived IRI segment deterministically:
/// unreserved characters and `/` pass through, everything else becomes
/// `%XX` of its UTF-8 bytes. Same input, same IRI, always — file paths
/// with spaces cannot break quad validation or replay.
fn iri_escape(segment: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(char::from(b));
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// Optional string field: absent is `None`, present-but-not-a-string
/// is a typed refusal (never silently dropped evidence).
fn opt_str<'a>(value: &'a Value, field: &str) -> Result<Option<&'a str>> {
    match value.get(field) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| payload_err(format!("field {field:?} is not a string"))),
    }
}

fn payload_err(msg: impl Into<String>) -> LiveError {
    LiveError::InvalidPayload(msg.into())
}

fn get_str<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| payload_err(format!("missing or empty string field {field:?}")))
}

fn quad(subject: &str, predicate: &str, object: TermInput, graph: SourceGraph) -> QuadInput {
    QuadInput::new(subject, predicate, object, graph)
}

fn lit(value: &str) -> TermInput {
    TermInput::literal(value)
}

/// Translate a verified delivery body into an action. Pure and
/// deterministic: same event type + same body → same batch.
///
/// # Errors
/// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
/// on error nothing is applied or recorded.
pub fn translate_webhook(event_type: &str, body: &[u8]) -> Result<WebhookAction> {
    let payload: Value = serde_json::from_slice(body)
        .map_err(|e| payload_err(format!("body is not valid JSON: {e}")))?;
    match event_type {
        "push" => translate_push(&payload),
        "pull_request" => translate_pull_request(&payload),
        "intel_feed" => translate_intel_feed(&payload),
        "verification_outcome" => translate_verification(&payload),
        other => Ok(WebhookAction::Ignored {
            event_type: other.to_owned(),
            reason: format!("no handler for event type {other:?}"),
        }),
    }
}

fn repo_full_name(payload: &Value) -> Result<&str> {
    let repo = payload
        .get("repository")
        .ok_or_else(|| payload_err("missing repository object"))?;
    get_str(repo, "full_name")
}

fn file_quads(
    repo: &str,
    path: &str,
    action: &str,
    touched_by: &str,
    insert: &mut Vec<QuadInput>,
    delete: &mut Vec<QuadInput>,
) {
    let g = SourceGraph::Codebase;
    let file = format!("urn:mitred:file:{}/{}", iri_escape(repo), iri_escape(path));
    let repo_iri = format!("urn:mitred:repo:{}", iri_escape(repo));
    if action == "removed" {
        // Tombstone: retract the presence assertions we would have made,
        // assert the removal. The node stays addressable — history is
        // not erased, it is superseded.
        delete.push(quad(&file, "urn:mitred:kind", lit("file"), g));
        delete.push(quad(&file, "urn:mitred:path", lit(path), g));
        delete.push(quad(&file, "urn:mitred:repo", TermInput::iri(&repo_iri), g));
        delete.push(quad(&file, "urn:mitred:status", lit("present"), g));
        insert.push(quad(&file, "urn:mitred:status", lit("removed"), g));
    } else {
        insert.push(quad(&file, "urn:mitred:kind", lit("file"), g));
        insert.push(quad(&file, "urn:mitred:path", lit(path), g));
        insert.push(quad(&file, "urn:mitred:repo", TermInput::iri(&repo_iri), g));
        insert.push(quad(&file, "urn:mitred:status", lit("present"), g));
        delete.push(quad(&file, "urn:mitred:status", lit("removed"), g));
    }
    // last-change is single-valued: retract the other actions.
    for other in ["added", "modified", "removed"] {
        if other != action {
            delete.push(quad(&file, "urn:mitred:last-change", lit(other), g));
        }
    }
    insert.push(quad(&file, "urn:mitred:last-change", lit(action), g));
    insert.push(quad(
        &file,
        "urn:mitred:touched-by",
        TermInput::iri(touched_by),
        g,
    ));
}

fn translate_push(payload: &Value) -> Result<WebhookAction> {
    let repo = repo_full_name(payload)?;
    let after = get_str(payload, "after")?;
    if after.chars().all(|c| c == '0') {
        return Ok(WebhookAction::Ignored {
            event_type: "push".into(),
            reason: "branch-deletion push (after is all zeros) carries no new head".into(),
        });
    }
    let g = SourceGraph::Codebase;
    let repo_iri = format!("urn:mitred:repo:{}", iri_escape(repo));
    let commit_iri = format!("urn:mitred:commit:{}", iri_escape(after));
    let mut insert = vec![
        quad(&repo_iri, "urn:mitred:kind", lit("repo"), g),
        quad(&repo_iri, "urn:mitred:label", lit(repo), g),
        quad(&commit_iri, "urn:mitred:kind", lit("commit"), g),
        quad(&commit_iri, "urn:mitred:repo", TermInput::iri(&repo_iri), g),
    ];
    if let Some(reference) = opt_str(payload, "ref")? {
        insert.push(quad(&commit_iri, "urn:mitred:ref", lit(reference), g));
    }
    // Changed files across all commits. Precedence removed > modified >
    // added when a path appears in several commits of one push: the
    // final state wins, deterministically.
    let rank = |action: &str| match action {
        "added" => 1,
        "modified" => 2,
        _ => 3,
    };
    let mut files: BTreeMap<String, &'static str> = BTreeMap::new();
    let commits = payload
        .get("commits")
        .and_then(Value::as_array)
        .ok_or_else(|| payload_err("push payload missing commits array"))?;
    for commit in commits {
        for action in ["added", "modified", "removed"] {
            if commit.get(action).is_some()
                && commit.get(action).and_then(Value::as_array).is_none()
            {
                return Err(payload_err(format!("push commit {action} is not an array")));
            }
            if let Some(paths) = commit.get(action).and_then(Value::as_array) {
                for path in paths {
                    let path = path
                        .as_str()
                        .filter(|p| !p.trim().is_empty())
                        .ok_or_else(|| {
                            payload_err(format!("push commit {action} entry is not a path"))
                        })?;
                    let entry = files.entry(path.to_owned()).or_insert(action);
                    if rank(action) > rank(entry) {
                        *entry = action;
                    }
                }
            }
        }
    }
    let mut delete = Vec::new();
    for (path, action) in &files {
        file_quads(repo, path, action, &commit_iri, &mut insert, &mut delete);
    }
    Ok(WebhookAction::Batch(QuadBatch { insert, delete }))
}

fn translate_pull_request(payload: &Value) -> Result<WebhookAction> {
    let repo = repo_full_name(payload)?;
    let action = get_str(payload, "action")?;
    let number = payload
        .get("number")
        .and_then(Value::as_u64)
        .ok_or_else(|| payload_err("pull_request payload missing number"))?;
    let pr = payload
        .get("pull_request")
        .ok_or_else(|| payload_err("missing pull_request object"))?;
    let head_sha = pr
        .get("head")
        .and_then(|h| h.get("sha"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| payload_err("pull_request.head.sha missing"))?;
    let merged = match pr.get("merged") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| payload_err("pull_request.merged is not a bool"))?,
    };
    let status = if merged { "merged" } else { action };
    let g = SourceGraph::Codebase;
    let repo_iri = format!("urn:mitred:repo:{}", iri_escape(repo));
    let pr_iri = format!("urn:mitred:pr:{}/{number}", iri_escape(repo));
    let commit_iri = format!("urn:mitred:commit:{}", iri_escape(head_sha));
    let mut insert = vec![
        quad(&pr_iri, "urn:mitred:kind", lit("pull-request"), g),
        quad(&pr_iri, "urn:mitred:repo", TermInput::iri(&repo_iri), g),
        quad(&pr_iri, "urn:mitred:head", TermInput::iri(&commit_iri), g),
        quad(&pr_iri, "urn:mitred:status", lit(status), g),
    ];
    if let Some(title) = opt_str(pr, "title")? {
        insert.push(quad(&pr_iri, "urn:mitred:label", lit(title), g));
    }
    // Status is single-valued: retract every other known status.
    let mut delete = Vec::new();
    for other in [
        "opened",
        "reopened",
        "closed",
        "merged",
        "synchronize",
        "edited",
        "ready_for_review",
        "converted_to_draft",
    ] {
        if other != status {
            delete.push(quad(&pr_iri, "urn:mitred:status", lit(other), g));
        }
    }
    // Relay extension: GitHub's payload carries only a changed-file
    // count; a relay that enriches it with the list gets file nodes.
    if payload.get("changed_files_list").is_some()
        && payload
            .get("changed_files_list")
            .and_then(Value::as_array)
            .is_none()
    {
        return Err(payload_err("changed_files_list is not an array"));
    }
    if let Some(paths) = payload.get("changed_files_list").and_then(Value::as_array) {
        for path in paths {
            let path = path
                .as_str()
                .filter(|p| !p.trim().is_empty())
                .ok_or_else(|| payload_err("changed_files_list entry is not a path"))?;
            file_quads(repo, path, "modified", &pr_iri, &mut insert, &mut delete);
        }
    }
    Ok(WebhookAction::Batch(QuadBatch { insert, delete }))
}

fn translate_intel_feed(payload: &Value) -> Result<WebhookAction> {
    let feed = get_str(payload, "feed")?;
    let records = payload
        .get("records")
        .and_then(Value::as_array)
        .ok_or_else(|| payload_err("intel_feed payload missing records array"))?;
    if records.is_empty() {
        return Ok(WebhookAction::Ignored {
            event_type: "intel_feed".into(),
            reason: format!("intel feed {feed:?} delivered zero records: nothing to assert"),
        });
    }
    let g = SourceGraph::Intel;
    let mut insert = Vec::new();
    for record in records {
        let id = get_str(record, "id")?;
        let label = get_str(record, "label")?;
        let kind = opt_str(record, "kind")?.unwrap_or("intel-record");
        let subject = format!("urn:mitred:intel:{}/{}", iri_escape(feed), iri_escape(id));
        insert.push(quad(&subject, "urn:mitred:kind", lit(kind), g));
        insert.push(quad(&subject, "urn:mitred:label", lit(label), g));
        insert.push(quad(&subject, "urn:mitred:feed", lit(feed), g));
        if let Some(severity) = opt_str(record, "severity")? {
            insert.push(quad(&subject, "urn:mitred:severity", lit(severity), g));
        }
        if let Some(cwe) = opt_str(record, "cwe")? {
            insert.push(quad(
                &subject,
                "urn:mitred:references-cwe",
                TermInput::iri(format!("urn:mitred:cwe:{}", iri_escape(cwe))),
                g,
            ));
        }
    }
    Ok(WebhookAction::Batch(QuadBatch::inserting(insert)))
}

fn translate_verification(payload: &Value) -> Result<WebhookAction> {
    let candidate_id = get_str(payload, "candidate_id")?;
    if candidate_id.chars().any(char::is_whitespace) {
        return Err(payload_err(
            "candidate_id must not contain whitespace (it becomes an IRI)",
        ));
    }
    let outcome = get_str(payload, "outcome")?;
    if !["verified", "refuted", "inconclusive"].contains(&outcome) {
        return Err(payload_err(format!(
            "outcome {outcome:?} is not verified|refuted|inconclusive"
        )));
    }
    let evidence_ref = get_str(payload, "evidence_ref")?;
    let candidate = format!("urn:mitred:candidate:{candidate_id}");
    let verification = format!("urn:mitred:verification:{candidate_id}");
    let findings = SourceGraph::Findings;
    let verif = SourceGraph::Verification;
    let mut insert = vec![
        quad(&candidate, "urn:mitred:kind", lit("candidate"), findings),
        quad(&candidate, "urn:mitred:status", lit(outcome), findings),
        quad(&verification, "urn:mitred:kind", lit("verification"), verif),
        quad(
            &verification,
            "urn:mitred:candidate",
            TermInput::iri(&candidate),
            verif,
        ),
        quad(&verification, "urn:mitred:outcome", lit(outcome), verif),
        quad(
            &verification,
            "urn:mitred:evidence",
            lit(evidence_ref),
            verif,
        ),
    ];
    if let Some(verifier) = opt_str(payload, "verifier")? {
        insert.push(quad(
            &verification,
            "urn:mitred:verifier",
            lit(verifier),
            verif,
        ));
    }
    // Status/outcome are single-valued in both graphs.
    let mut delete = Vec::new();
    for other in ["unverified", "verified", "refuted", "inconclusive"] {
        if other != outcome {
            delete.push(quad(&candidate, "urn:mitred:status", lit(other), findings));
            delete.push(quad(&verification, "urn:mitred:outcome", lit(other), verif));
        }
    }
    Ok(WebhookAction::Batch(QuadBatch { insert, delete }))
}

impl LiveGraph {
    /// The webhook watcher entry point: verify the HMAC signature over
    /// the raw body, translate deterministically, apply + log. Returns
    /// the recorded events (one per delivery today; the `Vec` leaves
    /// room for multi-event deliveries without an API break).
    ///
    /// Refusals, all fail-closed with nothing applied or recorded:
    /// bad/missing signature, malformed JSON, missing required fields.
    /// Authenticated unknown event kinds are recorded as ignored.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn handle_webhook(
        &mut self,
        headers: &[(String, String)],
        body: &[u8],
        secret: &[u8],
        recorded_at: &str,
    ) -> Result<Vec<GraphEvent>> {
        require_non_empty(recorded_at, "recorded_at")?;
        verify_signature(headers, body, secret)?;
        let event_type =
            header(headers, "x-github-event").or_else(|| header(headers, "x-mitred-event"));
        let Some(event_type) = event_type.filter(|t| !t.is_empty()) else {
            let event = self.record_ignored(
                "unknown",
                "missing X-GitHub-Event / X-Mitred-Event header",
                "webhook:unknown",
                recorded_at,
            )?;
            return Ok(vec![event]);
        };
        let source = format!("webhook:{event_type}");
        match translate_webhook(event_type, body)? {
            WebhookAction::Batch(batch) => {
                Ok(vec![self.apply_batch(&batch, &source, recorded_at)?])
            }
            WebhookAction::Ignored { event_type, reason } => Ok(vec![self.record_ignored(
                &event_type,
                &reason,
                &source,
                recorded_at,
            )?]),
        }
    }
}
