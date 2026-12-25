//! External scanner lanes — pinned subprocess oracles (Leo, 2026-12-19).
//!
//! feroxbuster (content discovery, docs/native-scanners.md §2.4),
//! Dalfox (XSS oracle, §5.2) and plessor (Nuclei-template oracle,
//! §5.1) run as pinned subprocesses, never embedded. This module is
//! the mitred boundary around them:
//!
//! * **Scope guard first.** Every plan is built from a
//!   [`LoopbackTarget`]; a non-loopback target is a typed refusal
//!   before any argv exists, so no caller can spawn a lane at a
//!   shared/production instance by accident.
//! * **Constrained argv.** Bounded threads/rate/depth, JSON output,
//!   explicit wordlist/template pins. The plan is data — the caller
//!   spawns it; this crate stays deterministic and clock-free.
//! * **Normalisation.** Tool output parses into findings-v1
//!   [`Observation`]s under the settled `tool: "native"` producer
//!   ruling: ids carry the `native-` prefix, `tool_id` keeps the
//!   lane join key, and no lane impersonates an oracle tool value.
//!   feroxbuster discovery is enumeration evidence (`info`), never a
//!   vulnerability claim. Dalfox/plessor hits stay candidates
//!   (confidence capped at `medium`) until oracle agreement is
//!   measured — a subprocess agreeing with itself is not proof.
//!
//! Pins (verified 2026-12-19): feroxbuster 2.14.0 (MIT, crates.io),
//! dalfox 3.3.0 (MIT, crates.io), plessor/crossfyre-toolchain
//! v0.1.42 (Apache-2.0, git tag `182658fa…`). Binary sha256 values
//! are recorded in the run record, not compiled in: a rebuilt binary
//! is a new pin, reviewed, not drifted into.

use crate::http::LoopbackTarget;
use crate::{Confidence, NativeError, Observation, Severity, kebab};
use serde_json::Value;

/// Pinned feroxbuster version (crates.io, MIT).
pub const FEROXBUSTER_PIN: &str = "2.14.0";
/// Pinned Dalfox version (crates.io, MIT).
pub const DALFOX_PIN: &str = "3.3.0";
/// Pinned plessor release (crossfyre-toolchain git tag, Apache-2.0).
pub const PLESSOR_PIN: &str = "v0.1.42";

/// One lane invocation, as data: program + argv + the provenance a
/// findings artifact must carry in `scan_meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanePlan {
    /// Lane name (`feroxbuster` / `dalfox` / `plessor`).
    pub lane: &'static str,
    /// Pinned tool version the plan was built for.
    pub pin: &'static str,
    /// Program to spawn (resolved by the caller, never a shell).
    pub program: &'static str,
    /// Constrained argv (no shell interpolation anywhere).
    pub argv: Vec<String>,
}

impl LanePlan {
    /// `scan_meta` provenance for artifacts from this lane.
    #[must_use]
    pub fn scan_meta(&self) -> std::collections::BTreeMap<String, String> {
        let mut meta = std::collections::BTreeMap::new();
        meta.insert("lane".to_string(), self.lane.to_string());
        meta.insert("lane_pin".to_string(), self.pin.to_string());
        meta
    }
}

/// feroxbuster content-discovery plan (§2.4 shape): JSON-lines,
/// bounded depth/threads/rate, explicit wordlist pin, wildcard
/// filtering left on (`--dont-filter` off). Discovery only.
pub fn feroxbuster_plan(target: &LoopbackTarget, wordlist: &str) -> Result<LanePlan, NativeError> {
    if wordlist.is_empty() || wordlist.starts_with('-') {
        return Err(NativeError::Malformed(format!(
            "wordlist {wordlist:?} is not an explicit path pin"
        )));
    }
    Ok(LanePlan {
        lane: "feroxbuster",
        pin: FEROXBUSTER_PIN,
        program: "feroxbuster",
        argv: vec![
            "-u".into(),
            target.origin().to_string(),
            "-w".into(),
            wordlist.to_string(),
            "--json".into(),
            "--silent".into(),
            "--depth".into(),
            "1".into(),
            "--threads".into(),
            "10".into(),
            "--rate-limit".into(),
            "50".into(),
            "--timeout".into(),
            "5".into(),
            "--no-recursion".into(),
            "--status-codes".into(),
            "200,204,301,302,307,308,401,403,405".into(),
        ],
    })
}

/// Dalfox XSS-oracle plan (§5.2 shape): single loopback URL, JSON
/// output, bounded workers/timeout. Detection only — Dalfox's own
/// verification claims are recorded as candidate confidence, capped.
pub fn dalfox_plan(target: &LoopbackTarget, path_and_query: &str) -> Result<LanePlan, NativeError> {
    if !path_and_query.starts_with('/') || path_and_query.contains(char::is_whitespace) {
        return Err(NativeError::Malformed(format!(
            "dalfox path {path_and_query:?} must be a whitespace-free absolute path"
        )));
    }
    Ok(LanePlan {
        lane: "dalfox",
        pin: DALFOX_PIN,
        program: "dalfox",
        argv: vec![
            "url".into(),
            format!("{}{}", target.origin(), path_and_query),
            "--format".into(),
            "json".into(),
            "--workers".into(),
            "5".into(),
            "--timeout".into(),
            "5".into(),
            "--scan-timeout".into(),
            "120".into(),
            "--delay".into(),
            "20".into(),
            "--skip-mining".into(),
            "--no-color".into(),
            "--silence".into(),
        ],
    })
}

/// plessor template-oracle plan (§5.1 shape): scan the loopback
/// origin with an explicit templates directory pin (the curated
/// corpus), JSON events on stdout. The daemon/Postgres state plessor
/// needs is the caller's recorded setup, not hidden in the plan.
pub fn plessor_plan(target: &LoopbackTarget, templates_dir: &str) -> Result<LanePlan, NativeError> {
    if templates_dir.is_empty() || templates_dir.starts_with('-') {
        return Err(NativeError::Malformed(format!(
            "templates dir {templates_dir:?} is not an explicit path pin"
        )));
    }
    Ok(LanePlan {
        lane: "plessor",
        pin: PLESSOR_PIN,
        program: "plessor",
        argv: vec![
            "--no-tui".into(),
            "scan".into(),
            target.origin().to_string(),
            "--templates".into(),
            templates_dir.to_string(),
        ],
    })
}

/// Parse feroxbuster `--json` JSON-lines into enumeration
/// observations. Only `type: "response"` lines count; config/log
/// lines are skipped, malformed lines are a typed refusal (never
/// silently dropped evidence). Status is recorded, not graded:
/// discovery is enumeration evidence, severity `info`.
pub fn parse_feroxbuster(stdout: &str) -> Result<Vec<Observation>, NativeError> {
    let mut out = Vec::new();
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let value: Value = serde_json::from_str(line)
            .map_err(|e| NativeError::MalformedResponse(format!("feroxbuster JSON line: {e}")))?;
        if value.get("type").and_then(Value::as_str) != Some("response") {
            continue;
        }
        let url = value.get("url").and_then(Value::as_str).ok_or_else(|| {
            NativeError::MalformedResponse("feroxbuster response without url".into())
        })?;
        let status = value.get("status").and_then(Value::as_u64).unwrap_or(0);
        let path = url
            .splitn(4, '/')
            .nth(3)
            .map(|p| format!("/{p}"))
            .unwrap_or_else(|| "/".to_string());
        out.push(Observation {
            id: format!("native-feroxbuster-{}", kebab(&path.replace('/', "-"))),
            title: format!("Content discovery: {path} responded {status}"),
            tool_id: "feroxbuster-discovery".to_string(),
            severity: Severity::Info,
            confidence: Confidence::High,
            cwe_id: None,
            capec_id: None,
            attack_ids: Vec::new(),
            atlas_ids: Vec::new(),
            template_id: None,
            request_excerpt: Some(format!("{url} GET -> {status}")),
            remediation_ref: None,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}

/// Parse Dalfox JSON output (array of findings, or JSON-lines) into
/// candidate observations. CWE-79 / CAPEC-63 / ATT&CK T1059.007 join
/// keys; confidence capped at `medium` — Dalfox execution claims are
/// oracle evidence to be measured against the native marker, not
/// settled proof on arrival.
pub fn parse_dalfox(stdout: &str) -> Result<Vec<Observation>, NativeError> {
    let values = json_values(stdout, "dalfox")?;
    let mut out = Vec::new();
    for (i, value) in values.iter().enumerate() {
        let kind = value
            .get("inject_type")
            .or_else(|| value.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("xss");
        let data = value
            .get("data")
            .or_else(|| value.get("url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let param = value
            .get("param")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        out.push(Observation {
            id: format!("native-dalfox-{}-{}", kebab(kind), i),
            title: format!("Dalfox XSS candidate ({kind}) on parameter {param}"),
            tool_id: "dalfox-xss".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            cwe_id: Some("CWE-79".to_string()),
            capec_id: Some("CAPEC-63".to_string()),
            attack_ids: vec!["T1059.007".to_string()],
            atlas_ids: Vec::new(),
            template_id: None,
            request_excerpt: Some(data.chars().take(300).collect()),
            remediation_ref: None,
        });
    }
    Ok(out)
}

/// Parse plessor JSON events (JSON-lines or array) into candidate
/// observations. Only events carrying a template/finding identity
/// count; progress/log events are skipped. Severity is parsed, never
/// coerced; confidence capped at `medium` until agreement with the
/// native executor is measured on the curated corpus.
pub fn parse_plessor(stdout: &str) -> Result<Vec<Observation>, NativeError> {
    let values = json_values(stdout, "plessor")?;
    let mut out = Vec::new();
    for value in &values {
        // Real v0.1.42 envelope: {"type":"finding","data":{...}} with
        // the template identity in data.template. Progress/ack/log/
        // done events carry no finding and are skipped.
        let body = if value.get("type").and_then(Value::as_str) == Some("finding") {
            value.get("data").unwrap_or(value)
        } else if value.get("type").is_some() {
            continue;
        } else {
            value
        };
        let template_id = body
            .get("template")
            .or_else(|| body.get("template_id"))
            .or_else(|| body.get("template-id"))
            .or_else(|| body.get("id"))
            .and_then(Value::as_str);
        let Some(template_id) = template_id else {
            continue;
        };
        let title = body
            .get("name")
            .or_else(|| body.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(template_id)
            .to_string();
        let severity = body
            .get("severity")
            .and_then(Value::as_str)
            .map_or(Severity::Unknown, Severity::parse);
        let matched = body
            .get("matched_at")
            .or_else(|| body.get("matched-at"))
            .or_else(|| body.get("url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        out.push(Observation {
            id: format!("native-plessor-{}", kebab(template_id)),
            title,
            tool_id: template_id.to_string(),
            severity,
            confidence: Confidence::Medium,
            cwe_id: body
                .get("cwe_id")
                .and_then(Value::as_str)
                .map(str::to_string),
            capec_id: None,
            attack_ids: Vec::new(),
            atlas_ids: Vec::new(),
            template_id: Some(template_id.to_string()),
            request_excerpt: Some(matched.chars().take(300).collect()),
            remediation_ref: None,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}

/// Accept either a JSON array or JSON-lines; anything else is a
/// typed refusal. Empty output is an honest empty result.
fn json_values(stdout: &str, lane: &str) -> Result<Vec<Value>, NativeError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        match value {
            Value::Array(items) => return Ok(items),
            // Dalfox v3 envelope: {"findings": [...], "meta": {...}}.
            Value::Object(mut map) => {
                if let Some(Value::Array(items)) = map.remove("findings") {
                    return Ok(items);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for line in trimmed.lines().filter(|l| !l.trim().is_empty()) {
        let value: Value = serde_json::from_str(line)
            .map_err(|e| NativeError::MalformedResponse(format!("{lane} JSON line: {e}")))?;
        match value {
            Value::Array(items) => out.extend(items),
            other => out.push(other),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Adapter contract (2026-12-25): canonical discovery observations, shared by
// the adopted feroxbuster lane and any external content-discovery engine.
// External output is an existence lead, never a vulnerability finding.
// ---------------------------------------------------------------------------

use crate::toolmark::{LaneState, ScopeAllowlist, VerificationStatus, raw_sha256};
use serde::{Deserialize, Serialize};

/// SHA-256 of the locally pinned feroxbuster 2.14.0 binary, measured
/// 2026-12-25. Re-verify against the upstream release before production
/// packaging; a rebuilt binary is a new pin, reviewed, not drifted into.
pub const FEROXBUSTER_BINARY_SHA256: &str =
    "fc370a80ce141c3cfd1137bde9a13a5b7cf8c445740a63ca0f4a3ac2be30d906";

/// Canonical content-discovery observation: the one shape every discovery
/// engine maps to (engine/version/digest, target/scope, timestamp, raw
/// reference, method, verification status, confidence/limitations,
/// privilege/execution context).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoveryObservation {
    pub engine: String,
    pub engine_version: String,
    pub binary_sha256: String,
    pub target_origin: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub body_length: Option<i64>,
    pub final_url: Option<String>,
    pub authorised_scope: Vec<String>,
    /// Caller-supplied instant (this crate reads no clock).
    pub observed_at: String,
    /// SHA-256 of the raw engine stream, taken before normalisation.
    pub raw_sha256: String,
    /// SHA-256 of the wordlist, where the method is wordlist-bound.
    /// Absence of a route is wordlist-bound evidence, never proof of
    /// non-existence.
    pub wordlist_sha256: Option<String>,
    pub method: String,
    pub verification_status: VerificationStatus,
    /// Engine-reported confidence where present; a claim, not a
    /// calibrated probability. Discovery engines report none here.
    pub engine_confidence: Option<u64>,
    pub limitations: Vec<String>,
    /// e.g. `non-admin-unauthenticated`, `non-admin-authenticated`.
    pub privilege_context: String,
    /// `functional` vs `performance`; discovery is functional.
    pub execution_context: String,
}

/// Parsed discovery stream: observations plus negative-evidence counts.
#[derive(Debug, Clone, PartialEq)]
pub struct DiscoverySummary {
    pub observations: Vec<DiscoveryObservation>,
    pub not_found: usize,
    pub tested: Option<usize>,
}

/// Origin (`http://host:port`) of a discovery URL, or a typed refusal.
pub fn origin_of(url: &str) -> Result<String, NativeError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| NativeError::Malformed(format!("discovery url {url:?} is not http")))?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(NativeError::Malformed(format!(
            "discovery url {url:?} has no clean authority"
        )));
    }
    Ok(format!("http://{authority}"))
}

/// Re-check an output URL against authorised scope. An observation about
/// a target outside scope quarantines the whole stream: egress already
/// happened, so this never retro-authorises it, it refuses the evidence.
pub fn check_url_in_scope(scope: &ScopeAllowlist, url: &str) -> Result<String, NativeError> {
    let origin = origin_of(url)?;
    scope
        .authorise(&origin)
        .map(|t| t.origin().to_string())
        .map_err(|_| {
            NativeError::MalformedResponse(format!(
                "discovery observation url {url:?} outside authorised scope; stream quarantined"
            ))
        })
}

/// Validate a wordlist digest pin (64 lowercase hex chars).
pub fn check_sha256_hex(value: &str, what: &str) -> Result<(), NativeError> {
    if value.len() == 64
        && value
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        Ok(())
    } else {
        Err(NativeError::Malformed(format!(
            "{what} must be a SHA-256 hex digest pin"
        )))
    }
}

/// Independent mitred-side validation of a discovery claim against a
/// captured status for the same URL in the same privilege context.
/// Matching status confirms existence only; a 404 capture refutes a
/// non-404 claim; anything else is inconclusive, never absent.
#[must_use]
pub fn validate_discovery_claim(
    obs: &DiscoveryObservation,
    capture_status: u16,
) -> VerificationStatus {
    match obs.status_code {
        Some(code) if code == capture_status => VerificationStatus::Confirmed,
        Some(code) if capture_status == 404 && code != 404 => VerificationStatus::Refuted,
        _ => VerificationStatus::Inconclusive,
    }
}

/// Policy record for a validated discovery outcome: reviewable evidence,
/// scoped to its context, versioned and reversible. A false positive
/// here never becomes automatic suppression elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryPolicyRecord {
    pub engine: String,
    pub url: String,
    pub privilege_context: String,
    pub execution_context: String,
    pub outcome: VerificationStatus,
    pub raw_sha256: String,
    pub policy_version: u32,
    /// Revalidation trigger: engine pin, wordlist, or target change
    /// invalidates this record.
    pub revalidate_on: String,
}

#[must_use]
pub fn discovery_policy_record(
    obs: &DiscoveryObservation,
    outcome: VerificationStatus,
) -> DiscoveryPolicyRecord {
    DiscoveryPolicyRecord {
        engine: obs.engine.clone(),
        url: obs.url.clone(),
        privilege_context: obs.privilege_context.clone(),
        execution_context: obs.execution_context.clone(),
        outcome,
        raw_sha256: obs.raw_sha256.clone(),
        policy_version: 1,
        revalidate_on: "engine pin, wordlist, or target version change".into(),
    }
}

// ---------------------------------------------------------------------------
// feroxbuster under the current adapter contract (Leo reminder,
// 2026-12-25). feroxbuster is the adopted pinned lane; this is the
// contract-shaped plan/parse beside the original LanePlan above, which
// stays for compatibility. Absence closes the lane only: mitred core
// is a standalone native binary and requires no external engine.
// ---------------------------------------------------------------------------

/// Caller-supplied feroxbuster lane configuration. `None` means the
/// lane is closed; core operation is unaffected.
#[derive(Debug, Clone, Default)]
pub struct FeroxbusterConfig {
    pub binary_path: Option<String>,
}

impl FeroxbusterConfig {
    #[must_use]
    pub fn lane_state(&self) -> LaneState {
        match &self.binary_path {
            Some(p) if !p.trim().is_empty() => LaneState::Available,
            Some(_) => LaneState::ClosedUnavailable {
                reason: "feroxbuster binary path is empty; lane closed".into(),
            },
            None => LaneState::ClosedUnavailable {
                reason: "feroxbuster binary not installed (optional lane)".into(),
            },
        }
    }
}

/// Contract-shaped feroxbuster plan: scope allowlist checked before any
/// argv exists, honest attributable UA, bounded threads/rate/timeout,
/// JSON output, no state file, wildcard filtering left on. Depth and
/// recursion keep the adopted plan's shape (depth 1, no recursion);
/// widening them is a capability decision, not an adapter default.
/// Authenticated scans are refused here: feroxbuster takes headers/
/// cookies on argv, and credentials never ride argv. An authenticated
/// lane needs a 0600 config/request-file route, separately authorised.
pub fn feroxbuster_plan_scoped(
    config: &FeroxbusterConfig,
    scope: &ScopeAllowlist,
    target: &str,
    wordlist: &str,
    wordlist_sha256: &str,
    attribution: &str,
) -> Result<LanePlan, NativeError> {
    if let LaneState::ClosedUnavailable { reason } = config.lane_state() {
        return Err(NativeError::Malformed(format!(
            "feroxbuster lane closed: {reason}"
        )));
    }
    check_sha256_hex(wordlist_sha256, "wordlist_sha256")?;
    if attribution.is_empty() || attribution.chars().any(char::is_whitespace) {
        return Err(NativeError::Malformed(
            "attribution token must be non-empty and whitespace-free".into(),
        ));
    }
    let parsed = scope.authorise(target)?;
    let mut plan = feroxbuster_plan(&parsed, wordlist)?;
    plan.argv.extend([
        "--no-state".into(),
        "-a".into(),
        format!("mitred/0.1.0 (authorized; {attribution})"),
    ]);
    Ok(plan)
}

/// Authenticated feroxbuster is a recorded closure, not an argv secret.
pub fn feroxbuster_auth_plan() -> Result<LanePlan, NativeError> {
    Err(NativeError::Malformed(
        "authenticated feroxbuster refused: headers/cookies would ride argv; \
         use a separately authorised 0600 config/request-file route"
            .into(),
    ))
}

/// Parse feroxbuster `--json` output into canonical discovery
/// observations. Raw stream hashed before normalisation; malformed
/// lines refuse the stream; out-of-scope URLs quarantine it;
/// duplicates deduplicated. Existence leads only, never findings.
pub fn parse_feroxbuster_canonical(
    raw: &str,
    scope: &ScopeAllowlist,
    observed_at: &str,
    wordlist_sha256: &str,
    privilege_context: &str,
) -> Result<DiscoverySummary, NativeError> {
    check_sha256_hex(wordlist_sha256, "wordlist_sha256")?;
    if raw.trim().is_empty() {
        // Empty output is a truncated/killed run, not a clean sweep.
        return Err(NativeError::MalformedResponse(
            "feroxbuster output is empty; truncated stream quarantined".into(),
        ));
    }
    let raw_hash = raw_sha256(raw);
    let mut observations: Vec<DiscoveryObservation> = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let value: Value = serde_json::from_str(line)
            .map_err(|e| NativeError::MalformedResponse(format!("feroxbuster JSON line: {e}")))?;
        if value.get("type").and_then(Value::as_str) == Some("error") {
            return Err(NativeError::Transport(
                "feroxbuster engine error event; stream quarantined".into(),
            ));
        }
        if value.get("type").and_then(Value::as_str) != Some("response") {
            continue;
        }
        let url = value.get("url").and_then(Value::as_str).ok_or_else(|| {
            NativeError::MalformedResponse("feroxbuster response without url".into())
        })?;
        let origin = check_url_in_scope(scope, url)?;
        let status = value
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok());
        if observations
            .iter()
            .any(|o: &DiscoveryObservation| o.url == url && o.status_code == status)
        {
            continue;
        }
        observations.push(DiscoveryObservation {
            engine: "feroxbuster".into(),
            engine_version: FEROXBUSTER_PIN.into(),
            binary_sha256: FEROXBUSTER_BINARY_SHA256.into(),
            target_origin: origin,
            url: url.to_string(),
            status_code: status,
            body_length: value.get("content_length").and_then(Value::as_i64),
            final_url: None,
            authorised_scope: scope.origins().to_vec(),
            observed_at: observed_at.to_string(),
            raw_sha256: raw_hash.clone(),
            wordlist_sha256: Some(wordlist_sha256.to_string()),
            method: "feroxbuster wordlist discovery, wildcard filtering on".into(),
            verification_status: VerificationStatus::UnverifiedAssertion,
            engine_confidence: None,
            limitations: vec![
                "existence lead only, not a vulnerability".into(),
                "wordlist-bound: absence is not proof of non-existence".into(),
                "adopted plan depth 1, no recursion, no extensions".into(),
            ],
            privilege_context: privilege_context.to_string(),
            execution_context: "functional".into(),
        });
    }
    observations.sort_by(|a, b| a.url.cmp(&b.url));
    Ok(DiscoverySummary {
        observations,
        not_found: 0,
        tested: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> LoopbackTarget {
        LoopbackTarget::parse("http://127.0.0.1:8857").expect("loopback fixture")
    }

    #[test]
    fn scope_guard_refuses_non_loopback_before_any_plan() {
        // The plan builders take LoopbackTarget, so the refusal lives
        // at target construction — pinned here so the lane boundary
        // cannot quietly widen.
        assert!(LoopbackTarget::parse("http://example.com:80").is_err());
        assert!(LoopbackTarget::parse("http://192.168.1.1:80").is_err());
        assert!(LoopbackTarget::parse("https://127.0.0.1:8857").is_err());
    }

    #[test]
    fn plans_are_constrained_and_pinned() {
        let ferox = feroxbuster_plan(&target(), "wordlist.txt").unwrap();
        assert_eq!(ferox.pin, "2.14.0");
        assert!(ferox.argv.iter().any(|a| a == "--json"));
        assert!(ferox.argv.iter().any(|a| a == "--rate-limit"));
        assert!(!ferox.argv.iter().any(|a| a == "--dont-filter"));

        let dalfox = dalfox_plan(&target(), "/heat/x?surface=mitred").unwrap();
        assert_eq!(dalfox.pin, "3.3.0");
        assert!(dalfox.argv[1].starts_with("http://127.0.0.1:8857/"));

        let plessor = plessor_plan(&target(), "templates/nuclei").unwrap();
        assert_eq!(plessor.pin, "v0.1.42");
        assert!(plessor.argv.iter().any(|a| a == "--templates"));

        assert!(feroxbuster_plan(&target(), "--evil").is_err());
        assert!(dalfox_plan(&target(), "no-slash").is_err());
        assert!(plessor_plan(&target(), "").is_err());
    }

    #[test]
    fn feroxbuster_discovery_is_info_not_vulnerability() {
        let stdout = concat!(
            "{\"type\":\"configuration\",\"url\":\"http://127.0.0.1:8857\"}\n",
            "{\"type\":\"response\",\"url\":\"http://127.0.0.1:8857/healthz\",\"status\":200}\n",
            "{\"type\":\"response\",\"url\":\"http://127.0.0.1:8857/findings\",\"status\":200}\n",
        );
        let obs = parse_feroxbuster(stdout).unwrap();
        assert_eq!(obs.len(), 2);
        assert!(obs.iter().all(|o| o.severity == Severity::Info));
        assert!(obs.iter().all(|o| o.id.starts_with("native-feroxbuster-")));
        assert!(parse_feroxbuster("not json").is_err());
    }

    #[test]
    fn dalfox_candidates_are_capped_at_medium_confidence() {
        let stdout = r#"{"findings":[{"type":"V","inject_type":"inHTML","param":"q","data":"http://127.0.0.1:8899/search?q=payload","severity":"High"}],"meta":{"findings_count":1}}"#;
        let obs = parse_dalfox(stdout).unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].confidence, Confidence::Medium);
        assert_eq!(obs[0].cwe_id.as_deref(), Some("CWE-79"));
        assert!(parse_dalfox("").unwrap().is_empty());
    }

    #[test]
    fn plessor_events_skip_progress_and_cap_confidence() {
        let stdout = concat!(
            "{\"type\":\"progress\",\"processed\":3,\"total\":121}\n",
            "{\"type\":\"finding\",\"data\":{\"template\":\"git-config\",\"name\":\"Git config exposure\",\"severity\":\"medium\",\"matched_at\":\"http://127.0.0.1:8857/.git/config\"}}\n",
            "{\"type\":\"done\",\"found\":1}\n",
        );
        let obs = parse_plessor(stdout).unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].template_id.as_deref(), Some("git-config"));
        assert_eq!(obs[0].confidence, Confidence::Medium);
        assert!(parse_plessor("").unwrap().is_empty());
    }
    fn ferox_scope() -> ScopeAllowlist {
        ScopeAllowlist::new(vec!["http://127.0.0.1:18341".into()])
    }
    const WL_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn feroxbuster_absent_closes_lane_not_core() {
        let c = FeroxbusterConfig::default();
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
        assert!(
            feroxbuster_plan_scoped(
                &c,
                &ferox_scope(),
                "http://127.0.0.1:18341",
                "wl.txt",
                WL_SHA,
                "mitred-proof"
            )
            .is_err()
        );
    }

    #[test]
    fn feroxbuster_scoped_plan_refuses_out_of_scope_before_argv() {
        let c = FeroxbusterConfig {
            binary_path: Some("/opt/feroxbuster".into()),
        };
        assert!(
            feroxbuster_plan_scoped(
                &c,
                &ferox_scope(),
                "http://127.0.0.1:18399",
                "wl.txt",
                WL_SHA,
                "mitred-proof"
            )
            .is_err()
        );
        assert!(
            feroxbuster_plan_scoped(
                &c,
                &ferox_scope(),
                "http://example.com:80",
                "wl.txt",
                WL_SHA,
                "mitred-proof"
            )
            .is_err()
        );
        let plan = feroxbuster_plan_scoped(
            &c,
            &ferox_scope(),
            "http://127.0.0.1:18341",
            "wl.txt",
            WL_SHA,
            "mitred-proof",
        )
        .unwrap();
        assert!(plan.argv.iter().any(|a| a == "--no-state"));
        assert!(plan.argv.iter().any(|a| a.contains("mitred-proof")));
        assert!(!plan.argv.iter().any(|a| a == "--dont-filter"));
    }

    #[test]
    fn feroxbuster_auth_refused_no_argv_secret() {
        assert!(feroxbuster_auth_plan().is_err());
    }

    #[test]
    fn feroxbuster_canonical_hash_scope_and_malformed() {
        let raw = concat!(
            "{\"type\":\"configuration\",\"url\":\"http://127.0.0.1:18341\"}\n",
            "{\"type\":\"response\",\"url\":\"http://127.0.0.1:18341/known\",\"status\":200,\"content_length\":122}\n",
            "{\"type\":\"response\",\"url\":\"http://127.0.0.1:18341/known\",\"status\":200,\"content_length\":122}\n",
        );
        let sum = parse_feroxbuster_canonical(
            raw,
            &ferox_scope(),
            "2026-12-25T07:45:00Z",
            WL_SHA,
            "non-admin-unauthenticated",
        )
        .unwrap();
        assert_eq!(sum.observations.len(), 1);
        let obs = &sum.observations[0];
        assert_eq!(obs.engine, "feroxbuster");
        assert_eq!(obs.raw_sha256, raw_sha256(raw));
        assert_eq!(
            obs.verification_status,
            VerificationStatus::UnverifiedAssertion
        );
        assert_eq!(
            validate_discovery_claim(obs, 200),
            VerificationStatus::Confirmed
        );
        assert_eq!(
            validate_discovery_claim(obs, 404),
            VerificationStatus::Refuted
        );
        let rec = discovery_policy_record(obs, VerificationStatus::Confirmed);
        assert_eq!(rec.policy_version, 1);
        assert!(
            parse_feroxbuster_canonical(
                "not json\n",
                &ferox_scope(),
                "2026-12-25T07:45:00Z",
                WL_SHA,
                "non-admin-unauthenticated",
            )
            .is_err()
        );
        let oos =
            "{\"type\":\"response\",\"url\":\"http://127.0.0.1:18399/evil\",\"status\":200}\n";
        assert!(
            parse_feroxbuster_canonical(
                oos,
                &ferox_scope(),
                "2026-12-25T07:45:00Z",
                WL_SHA,
                "non-admin-unauthenticated",
            )
            .is_err()
        );
    }
}
