//! Crossfyre Toolmark adapter — OPTIONAL capability lane (Leo, 2026-12-25).
//!
//! Design ruling: mitred runs standalone as a native binary. It does not
//! require a Linux/container image, Toolmark, or PostgreSQL. This lane is
//! an optional external engine behind the adapter contract
//! (`external-engines-eval-2026-12-25/ADAPTER-CONTRACT.md`): when the
//! pinned binary/daemon is absent the lane degrades **closed**
//! ([`LaneState::ClosedUnavailable`]) and core operation is unaffected.
//! Container packaging, if ever used, is optional packaging only.
//!
//! Boundary rules enforced here, in code:
//! * Scope first: target must be a loopback origin AND on the caller's
//!   authorised allowlist, checked before any argv/payload exists.
//! * Evasive defaults inverted: `evasive=false`, attribution token set,
//!   redirects not followed (a redirect target is a new scope decision),
//!   depth capped at standard, services auth checks forced off.
//! * Raw NDJSON is hashed before normalisation; malformed lines are a
//!   typed refusal, never silently dropped evidence.
//! * External severity/CVE output is an input claim only. Technology
//!   events become unverified assertions; CVE events become
//!   unconfirmed leads. Neither promotes without mitred-side
//!   independent validation ([`validate_technology_claim`]).
//! * Unknown stays unknown: a product with no version is recorded
//!   version-unknown, never version-absent.
//!
//! Pins (verified 2026-12-25, loopback fixture proof): crossfyre
//! toolchain v0.1.50 (≥0.1.47 security floor, GHSA-956v-fr77-frx4),
//! toolmark 0.0.23, release tarball and binary SHA-256 below.

use crate::NativeError;
use crate::http::{CapturedResponse, LoopbackTarget};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Pinned crossfyre toolchain release.
pub const TOOLCHAIN_PIN: &str = "v0.1.50";
/// Pinned toolmark engine version inside that release.
pub const TOOLMARK_PIN: &str = "0.0.23";
/// SHA-256 of `crossfyre-toolchain-x86_64-unknown-linux-gnu.tar.gz`
/// at v0.1.50 (verified against release `SHA256SUMS`).
pub const TARBALL_SHA256: &str = "e46935bc98badfb42ee81c1c4b3e3d1047b542db5458c3c9d971849bf63805f7";
/// SHA-256 of the extracted `toolmark` binary from that tarball.
pub const BINARY_SHA256: &str = "76f800cba0fbae40085d6a00539b9819b55d3dab44e1ea5e5e99c0398042ff77";
/// Minimum toolchain version (GHSA-956v-fr77-frx4 fixed in 0.1.47).
pub const TOOLCHAIN_FLOOR: &str = "0.1.47";

/// Whether the optional lane can run. Absence is a closed lane, never
/// a core failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneState {
    /// Pinned binary + daemon configuration supplied by the caller.
    Available,
    /// Not configured / not present: lane closed, core unaffected.
    ClosedUnavailable { reason: String },
}

/// Caller-supplied lane configuration. `None` anywhere means the lane
/// is closed; mitred core never requires these.
#[derive(Debug, Clone, Default)]
pub struct ToolmarkConfig {
    /// Path to the pinned `toolmark` binary, if installed.
    pub binary_path: Option<String>,
    /// Daemon port the caller runs it on (loopback only).
    pub daemon_port: Option<u16>,
    /// Whether the daemon token is configured (value never held here).
    pub token_configured: bool,
}

impl ToolmarkConfig {
    /// Lane state from configuration alone. A daemon without a token
    /// is refused: unauthenticated loopback daemons are not run.
    #[must_use]
    pub fn lane_state(&self) -> LaneState {
        match (&self.binary_path, self.daemon_port, self.token_configured) {
            (Some(p), Some(port), true) if !p.trim().is_empty() && port != 0 => {
                LaneState::Available
            }
            (None, _, _) => LaneState::ClosedUnavailable {
                reason: "toolmark binary not installed (optional lane)".into(),
            },
            (_, None, _) => LaneState::ClosedUnavailable {
                reason: "toolmark daemon not configured (optional lane)".into(),
            },
            (_, _, false) => LaneState::ClosedUnavailable {
                reason: "toolmark daemon token not configured; refusing unauthenticated daemon"
                    .into(),
            },
            _ => LaneState::ClosedUnavailable {
                reason: "toolmark lane configuration is empty/zero-valued; lane closed".into(),
            },
        }
    }
}

/// Authorised scope: explicit loopback origins. Anything not listed
/// is refused before egress — fail-closed, no wildcard.
#[derive(Debug, Clone, Default)]
pub struct ScopeAllowlist {
    origins: Vec<String>,
}

impl ScopeAllowlist {
    #[must_use]
    pub fn new(origins: Vec<String>) -> Self {
        Self { origins }
    }

    #[must_use]
    pub fn origins(&self) -> &[String] {
        &self.origins
    }

    /// Whether a URL lies under an authorised origin (exact origin
    /// prefix followed by end, `/`, `?`, or `#`).
    #[must_use]
    pub fn contains_origin_of(&self, url: &str) -> bool {
        self.origins.iter().any(|o| {
            url == o
                || url
                    .strip_prefix(o.as_str())
                    .is_some_and(|rest| rest.starts_with(['/', '?', '#']))
        })
    }

    /// Check a target against scope. Returns the parsed target or a
    /// typed refusal; no payload is built for refused targets.
    pub fn authorise(&self, target: &str) -> Result<LoopbackTarget, NativeError> {
        let parsed = LoopbackTarget::parse(target)?;
        if self.origins.iter().any(|o| o == parsed.origin()) {
            Ok(parsed)
        } else {
            Err(NativeError::Malformed(format!(
                "target {target:?} is outside the authorised scope allowlist; refused before egress"
            )))
        }
    }
}

/// One lane invocation as data: argv for the pinned client plus the
/// daemon payload. The caller spawns it with its own wall-clock kill;
/// engine timeout is also set in the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolmarkPlan {
    pub argv: Vec<String>,
    pub payload_json: String,
    pub target_origin: String,
}

/// Build a fingerprint plan. Refuses when the lane is closed or the
/// target is out of scope. Depth is capped at standard (2); rendered
/// and aggressive tiers are not adapter defaults.
pub fn fingerprint_plan(
    config: &ToolmarkConfig,
    scope: &ScopeAllowlist,
    target: &str,
    attribution: &str,
) -> Result<ToolmarkPlan, NativeError> {
    if let LaneState::ClosedUnavailable { reason } = config.lane_state() {
        return Err(NativeError::Malformed(format!(
            "toolmark lane closed: {reason}"
        )));
    }
    if attribution.is_empty() || attribution.chars().any(char::is_whitespace) {
        return Err(NativeError::Malformed(
            "attribution token must be non-empty and whitespace-free".into(),
        ));
    }
    let parsed = scope.authorise(target)?;
    let payload = serde_json::json!({
        "operation": "fingerprint",
        "target": format!("{}/", parsed.origin()),
        "evasive": false,
        "identify": attribution,
        "depth_tier": 2,
        "follow_redirects": false,
        "timeout_ms": 8000,
    });
    Ok(ToolmarkPlan {
        argv: vec![
            "--port".into(),
            config.daemon_port.unwrap_or_default().to_string(),
            "--no-autostart".into(),
            "--no-tui".into(),
            "exec".into(),
            payload.to_string(),
        ],
        payload_json: payload.to_string(),
        target_origin: parsed.origin().to_string(),
    })
}

/// Build a services plan with auth checks forced off. There is no
/// parameter to turn them on: credential probing is a separately
/// authorised lane, never a fingerprinting default.
pub fn services_plan(
    config: &ToolmarkConfig,
    scope: &ScopeAllowlist,
    target_origin: &str,
) -> Result<ToolmarkPlan, NativeError> {
    if let LaneState::ClosedUnavailable { reason } = config.lane_state() {
        return Err(NativeError::Malformed(format!(
            "toolmark lane closed: {reason}"
        )));
    }
    let parsed = scope.authorise(target_origin)?;
    let payload = serde_json::json!({
        "operation": "services",
        "targets": [parsed.addr().to_string()],
        "auth_checks": false,
        "timeout_ms": 5000,
    });
    Ok(ToolmarkPlan {
        argv: vec![
            "--port".into(),
            config.daemon_port.unwrap_or_default().to_string(),
            "--no-autostart".into(),
            "--no-tui".into(),
            "exec".into(),
            payload.to_string(),
        ],
        payload_json: payload.to_string(),
        target_origin: parsed.origin().to_string(),
    })
}

/// Verification status of a canonical observation. External output
/// starts unverified; only mitred-side checks move it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationStatus {
    /// Technology assertion from the engine, not yet checked.
    UnverifiedAssertion,
    /// CVE/version lead. Explicitly not a confirmed vulnerability.
    UnconfirmedLead,
    /// Independently confirmed by mitred-side evidence.
    Confirmed,
    /// Independently refuted by mitred-side evidence.
    Refuted,
    /// Evidence insufficient either way; unknown is not absent.
    Inconclusive,
}

/// Canonical observation: the one shape every external engine maps to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalObservation {
    pub engine: String,
    pub engine_version: String,
    pub binary_sha256: String,
    pub target: String,
    pub authorised_scope: Vec<String>,
    /// Caller-supplied instant (this crate reads no clock).
    pub observed_at: String,
    /// SHA-256 of the raw NDJSON stream, taken before normalisation.
    pub raw_sha256: String,
    pub method: String,
    pub verification_status: VerificationStatus,
    /// Engine-reported confidence (0-100) where present; a claim,
    /// not calibrated probability.
    pub engine_confidence: Option<u64>,
    pub limitations: Vec<String>,
    /// Privilege context of the observation.
    pub privilege_context: String,
    /// Execution context (functional vs performance).
    pub execution_context: String,
    pub product: Option<String>,
    /// `None` means version unknown, never version absent.
    pub version: Option<String>,
    pub cpe: Option<String>,
    /// CVE identifier for leads; severity is never copied into a
    /// mitred assessment.
    pub cve_lead: Option<String>,
}

/// SHA-256 hex of raw engine output, preserved before normalisation.
#[must_use]
pub fn raw_sha256(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    format!("{:x}", h.finalize())
}

/// Parse toolmark NDJSON into canonical observations. Malformed lines
/// refuse the whole stream (evidence is never silently dropped);
/// duplicate technology assertions are deduplicated; ack/done/service/
/// environment events are coverage records, not observations.
pub fn parse_ndjson(
    raw: &str,
    scope: &ScopeAllowlist,
    observed_at: &str,
) -> Result<Vec<CanonicalObservation>, NativeError> {
    let raw_hash = raw_sha256(raw);
    let mut saw_done = false;
    let mut out: Vec<CanonicalObservation> = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| {
            NativeError::MalformedResponse(format!("toolmark NDJSON line is not JSON: {e}"))
        })?;
        let kind = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
        match kind {
            "done" => saw_done = true,
            "ack" | "progress" => {}
            "error" => {
                let msg = v
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown engine error");
                return Err(NativeError::Transport(format!(
                    "toolmark engine error: {msg}"
                )));
            }
            "finding" => {
                let d = v.get("data").ok_or_else(|| {
                    NativeError::MalformedResponse("toolmark finding without data".into())
                })?;
                let dtype = d.get("type").and_then(|t| t.as_str()).unwrap_or("");
                let target = d
                    .get("target")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                // Scope re-check on output: an observation about a
                // target outside scope quarantines the stream.
                let origin = target.trim_end_matches('/');
                if !scope.origins.iter().any(|o| o == origin) {
                    return Err(NativeError::MalformedResponse(format!(
                        "toolmark observation target {target:?} outside authorised scope; stream quarantined"
                    )));
                }
                let base = CanonicalObservation {
                    engine: "crossfyre-toolmark".into(),
                    engine_version: TOOLMARK_PIN.into(),
                    binary_sha256: BINARY_SHA256.into(),
                    target: target.clone(),
                    authorised_scope: scope.origins.clone(),
                    observed_at: observed_at.to_string(),
                    raw_sha256: raw_hash.clone(),
                    method: "toolmark fingerprint depth=standard evasive=false".into(),
                    verification_status: VerificationStatus::UnverifiedAssertion,
                    engine_confidence: d.get("confidence").and_then(|c| c.as_u64()),
                    limitations: vec![
                        "engine confidence is an uncalibrated claim".into(),
                        "open-baseline UA remains browser-shaped; attribution via X-Bug-Bounty header".into(),
                    ],
                    privilege_context: "non-admin-unauthenticated".into(),
                    execution_context: "functional".into(),
                    product: d.get("name").and_then(|n| n.as_str()).map(str::to_string),
                    version: d
                        .get("version")
                        .and_then(|n| n.as_str())
                        .map(str::to_string),
                    cpe: d
                        .get("cpe")
                        .and_then(|n| n.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    cve_lead: None,
                };
                match dtype {
                    "technology" => {
                        if !out.iter().any(|o: &CanonicalObservation| {
                            o.product == base.product
                                && o.version == base.version
                                && o.target == base.target
                                && o.cve_lead.is_none()
                        }) {
                            out.push(base);
                        }
                    }
                    "vulnerability" => {
                        let mut lead = base;
                        lead.verification_status = VerificationStatus::UnconfirmedLead;
                        lead.cve_lead = d.get("cve").and_then(|n| n.as_str()).map(str::to_string);
                        lead.engine_confidence = None;
                        lead.limitations.push(
                            "version-inferred CVE lead, not a confirmed vulnerability; external severity not adopted"
                                .into(),
                        );
                        out.push(lead);
                    }
                    "service" | "environment" => {}
                    other => {
                        return Err(NativeError::MalformedResponse(format!(
                            "unknown toolmark finding type {other:?}; schema drift quarantines stream"
                        )));
                    }
                }
            }
            other => {
                return Err(NativeError::MalformedResponse(format!(
                    "unknown toolmark event type {other:?}; schema drift quarantines stream"
                )));
            }
        }
    }
    if !saw_done {
        // No terminal done: truncated/timeout-killed stream. Partial
        // evidence must not read as a complete (possibly clean) scan.
        return Err(NativeError::MalformedResponse(
            "toolmark stream has no terminal done event; truncated stream quarantined".into(),
        ));
    }
    Ok(out)
}

/// Independent mitred-side validation of a technology claim against a
/// captured response (headers + body). Confirms only on direct
/// evidence; absence of the marker in one capture is inconclusive,
/// not refutation, unless the capture is the same surface the engine
/// claimed and carries a contradicting server identity.
#[must_use]
pub fn validate_technology_claim(
    obs: &CanonicalObservation,
    capture: &CapturedResponse,
) -> VerificationStatus {
    let Some(product) = obs.product.as_deref().filter(|p| p.trim().len() >= 2) else {
        // Empty/one-char product is a substring of every capture.
        return VerificationStatus::Inconclusive;
    };
    let hay = format!(
        "{}\n{}",
        capture
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n"),
        capture.body
    )
    .to_ascii_lowercase();
    let name = product.to_ascii_lowercase();
    let version_ok = match &obs.version {
        Some(v) => hay.contains(&v.to_ascii_lowercase()),
        None => true,
    };
    if hay.contains(&name) && version_ok {
        VerificationStatus::Confirmed
    } else {
        VerificationStatus::Inconclusive
    }
}

/// Policy record for a validated outcome: reviewable evidence, scoped
/// to its context, versioned and reversible. A false positive here
/// never becomes automatic suppression elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub observation_product: Option<String>,
    pub target: String,
    pub privilege_context: String,
    pub execution_context: String,
    pub outcome: VerificationStatus,
    pub raw_sha256: String,
    pub policy_version: u32,
    /// Revalidation trigger: engine pin, signature pack, or target
    /// version change invalidates this record.
    pub revalidate_on: String,
}

#[must_use]
pub fn policy_record(obs: &CanonicalObservation, outcome: VerificationStatus) -> PolicyRecord {
    PolicyRecord {
        observation_product: obs.product.clone(),
        target: obs.target.clone(),
        privilege_context: obs.privilege_context.clone(),
        execution_context: obs.execution_context.clone(),
        outcome,
        raw_sha256: obs.raw_sha256.clone(),
        policy_version: 1,
        revalidate_on: "engine pin, signature pack, or target version change".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ToolmarkConfig {
        ToolmarkConfig {
            binary_path: Some("/opt/toolmark".into()),
            daemon_port: Some(24444),
            token_configured: true,
        }
    }
    fn scope() -> ScopeAllowlist {
        ScopeAllowlist::new(vec!["http://127.0.0.1:18081".into()])
    }
    const TP: &str = concat!(
        "{\"scan\":\"x\",\"target\":\"http://127.0.0.1:18081/\",\"type\":\"ack\"}\n",
        "{\"data\":{\"confidence\":50,\"cpe\":\"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*\",\"name\":\"Nginx\",\"target\":\"http://127.0.0.1:18081/\",\"type\":\"technology\",\"version\":\"1.24.0\"},\"type\":\"finding\"}\n",
        "{\"data\":{\"confidence\":\"version-inferred\",\"cve\":\"CVE-2023-44487\",\"name\":\"Nginx 1.24.0: CVE-2023-44487\",\"severity\":\"high\",\"target\":\"http://127.0.0.1:18081/\",\"type\":\"vulnerability\",\"version\":\"1.24.0\"},\"type\":\"finding\"}\n",
        "{\"type\":\"done\"}\n"
    );

    #[test]
    fn absent_engine_closes_lane_not_core() {
        let c = ToolmarkConfig::default();
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
        assert!(fingerprint_plan(&c, &scope(), "http://127.0.0.1:18081", "mitred").is_err());
    }

    #[test]
    fn unauthenticated_daemon_is_refused() {
        let mut c = config();
        c.token_configured = false;
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
    }

    #[test]
    fn out_of_scope_target_refused_before_payload() {
        assert!(fingerprint_plan(&config(), &scope(), "http://127.0.0.1:18099", "mitred").is_err());
        assert!(fingerprint_plan(&config(), &scope(), "http://example.com:80", "mitred").is_err());
    }

    #[test]
    fn plan_inverts_evasive_defaults() {
        let p = fingerprint_plan(
            &config(),
            &scope(),
            "http://127.0.0.1:18081",
            "mitred-proof",
        )
        .unwrap();
        assert!(p.payload_json.contains("\"evasive\":false"));
        assert!(p.payload_json.contains("\"follow_redirects\":false"));
        assert!(p.payload_json.contains("mitred-proof"));
        let s = services_plan(&config(), &scope(), "http://127.0.0.1:18081").unwrap();
        assert!(s.payload_json.contains("\"auth_checks\":false"));
    }

    #[test]
    fn ndjson_maps_technology_and_unconfirmed_lead() {
        let obs = parse_ndjson(TP, &scope(), "2026-12-25T07:15:00Z").unwrap();
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].product.as_deref(), Some("Nginx"));
        assert_eq!(obs[0].version.as_deref(), Some("1.24.0"));
        assert_eq!(
            obs[0].verification_status,
            VerificationStatus::UnverifiedAssertion
        );
        assert_eq!(obs[1].cve_lead.as_deref(), Some("CVE-2023-44487"));
        assert_eq!(
            obs[1].verification_status,
            VerificationStatus::UnconfirmedLead
        );
        assert_eq!(obs[0].raw_sha256, raw_sha256(TP));
    }

    #[test]
    fn malformed_ndjson_refused_not_dropped() {
        assert!(parse_ndjson("not json\n", &scope(), "2026-12-25T07:15:00Z").is_err());
        assert!(
            parse_ndjson(
                "{\"type\":\"error\",\"message\":\"unauthorized\"}\n",
                &scope(),
                "2026-12-25T07:15:00Z"
            )
            .is_err()
        );
    }

    #[test]
    fn duplicates_deduplicated_and_unknown_version_preserved() {
        let raw = concat!(
            "{\"data\":{\"confidence\":50,\"cpe\":\"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*\",\"name\":\"Nginx\",\"target\":\"http://127.0.0.1:18081/\",\"type\":\"technology\",\"version\":null},\"type\":\"finding\"}\n",
            "{\"data\":{\"confidence\":50,\"cpe\":\"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*\",\"name\":\"Nginx\",\"target\":\"http://127.0.0.1:18081/\",\"type\":\"technology\",\"version\":null},\"type\":\"finding\"}\n",
            "{\"type\":\"done\"}\n"
        );
        let obs = parse_ndjson(raw, &scope(), "2026-12-25T07:15:00Z").unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].version, None);
    }

    #[test]
    fn independent_validation_confirms_from_capture() {
        let obs = parse_ndjson(TP, &scope(), "2026-12-25T07:15:00Z").unwrap();
        let capture = CapturedResponse {
            status: 200,
            headers: vec![("server".into(), "nginx/1.24.0".into())],
            body: "<html></html>".into(),
            scheme: "http".into(),
            sensitive: false,
        };
        assert_eq!(
            validate_technology_claim(&obs[0], &capture),
            VerificationStatus::Confirmed
        );
        let bare = CapturedResponse {
            status: 200,
            headers: vec![("server".into(), "FixtureHTTP/1.0".into())],
            body: "hello".into(),
            scheme: "http".into(),
            sensitive: false,
        };
        assert_eq!(
            validate_technology_claim(&obs[0], &bare),
            VerificationStatus::Inconclusive
        );
    }
}
