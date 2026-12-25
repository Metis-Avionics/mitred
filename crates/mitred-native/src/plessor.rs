//! Crossfyre Plessor adapter — OPTIONAL capability lane (Leo, 2026-12-25).
//!
//! Standalone ruling: mitred core is a native binary and requires no
//! container/Linux image, Plessor, or PostgreSQL. Absent engine closes
//! only this lane. Plessor is a daemon client/subprocess, never embedded.
//!
//! Boundary: authorised loopback scope before payload construction;
//! evasive defaults inverted (`evasive=false`, announced User-Agent,
//! attribution, redirects off, write templates held back, OAST absent);
//! raw NDJSON hashed before normalisation; malformed/unknown events
//! quarantine the stream; external severity and its `confirmed`
//! confidence are input claims only. A finding cannot be scored until
//! mitred independently proves reproduction, a clean control, and the
//! minimum privilege reaching the surface. Security, engineering, and
//! version-specific labels remain separate.

use crate::NativeError;
use crate::toolmark::{ScopeAllowlist, VerificationStatus, raw_sha256};
use serde::{Deserialize, Serialize};

pub const TOOLCHAIN_PIN: &str = "v0.1.50";
pub const PLESSOR_PIN: &str = "0.0.41";
pub const TOOLCHAIN_FLOOR: &str = "0.1.47";
pub const TARBALL_SHA256: &str = "e46935bc98badfb42ee81c1c4b3e3d1047b542db5458c3c9d971849bf63805f7";
pub const BINARY_SHA256: &str = "f4a4917dfcadf2023269ae682fffb4f43469f81a3cee205cf5d362d2a73df83e";
pub const USER_AGENT: &str = "mitred-authorized-fixture/0.1 (+local-loopback)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneState {
    Available,
    ClosedUnavailable { reason: String },
}

#[derive(Debug, Clone, Default)]
pub struct PlessorConfig {
    pub binary_path: Option<String>,
    pub daemon_port: Option<u16>,
    pub token_configured: bool,
    pub templates_dir: Option<String>,
    pub template_pack_sha256: Option<String>,
}

impl PlessorConfig {
    #[must_use]
    pub fn lane_state(&self) -> LaneState {
        match (
            &self.binary_path,
            self.daemon_port,
            self.token_configured,
            &self.templates_dir,
            &self.template_pack_sha256,
        ) {
            (Some(b), Some(port), true, Some(dir), Some(sha))
                if !b.trim().is_empty()
                    && port != 0
                    && !dir.trim().is_empty()
                    && sha.len() == 64
                    && sha.chars().all(|c| c.is_ascii_hexdigit()) =>
            {
                LaneState::Available
            }
            (None, ..) => LaneState::ClosedUnavailable {
                reason: "plessor binary not installed (optional lane)".into(),
            },
            (_, None, ..) => LaneState::ClosedUnavailable {
                reason: "plessor daemon not configured (optional lane)".into(),
            },
            (_, _, false, ..) => LaneState::ClosedUnavailable {
                reason: "plessor daemon token not configured; refusing unauthenticated daemon"
                    .into(),
            },
            _ => LaneState::ClosedUnavailable {
                reason: "plessor template pack not pinned by directory and digest".into(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrivilegeContext {
    NonAdmin,
    Admin,
}

impl PrivilegeContext {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonAdmin => "non-admin",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionContext {
    Functional,
    Performance,
}

impl ExecutionContext {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Functional => "functional",
            Self::Performance => "performance",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlessorPlan {
    pub argv: Vec<String>,
    pub payload_json: String,
    pub target_origin: String,
    pub privilege_context: PrivilegeContext,
    pub execution_context: ExecutionContext,
}

/// Build a template-scan plan. `auth_cookie` is carried only in the
/// daemon payload supplied by the caller, never argv; it is refused in
/// a non-admin context so privilege labels cannot silently drift.
#[allow(clippy::too_many_arguments)]
pub fn scan_plan(
    config: &PlessorConfig,
    scope: &ScopeAllowlist,
    target: &str,
    template_ids: &[String],
    privilege: PrivilegeContext,
    execution: ExecutionContext,
    auth_cookie: Option<&str>,
    timeout_ms: u64,
) -> Result<PlessorPlan, NativeError> {
    if let LaneState::ClosedUnavailable { reason } = config.lane_state() {
        return Err(NativeError::Malformed(format!(
            "plessor lane closed: {reason}"
        )));
    }
    if template_ids.is_empty()
        || template_ids
            .iter()
            .any(|id| id.is_empty() || id.chars().any(char::is_whitespace))
    {
        return Err(NativeError::Malformed(
            "template allowlist must be non-empty whitespace-free ids".into(),
        ));
    }
    if privilege == PrivilegeContext::NonAdmin && auth_cookie.is_some() {
        return Err(NativeError::Malformed(
            "auth material refused in non-admin context".into(),
        ));
    }
    if !(100..=30_000).contains(&timeout_ms) {
        return Err(NativeError::Malformed(
            "timeout_ms outside adapter bounds 100..=30000".into(),
        ));
    }
    let parsed = scope.authorise(target)?;
    let mut payload = serde_json::json!({
        "operation": "scan",
        "response": "stream",
        "target": format!("{}/", parsed.origin()),
        "evasive": false,
        "identify": "mitred-authorized-fixture",
        "user_agent": USER_AGENT,
        "follow_redirects": false,
        "templates_dir": config.templates_dir.clone().unwrap_or_default(),
        "pack": false,
        "test_writes": false,
        "timeout_ms": timeout_ms,
        "only": template_ids,
    });
    if let Some(cookie) = auth_cookie {
        payload["auth"] = serde_json::json!({"headers": {}, "cookies": cookie});
    }
    Ok(PlessorPlan {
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
        privilege_context: privilege,
        execution_context: execution,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingLabels {
    /// `candidate`, `SECURITY_TRUE_POSITIVE`, or
    /// `SECURITY_FALSE_POSITIVE` after independent validation.
    pub security: String,
    /// `unknown`, `ENGINEERING_OBSERVATION`, or `none-observed`.
    pub engineering: String,
    /// `unknown` or `VERSION_SPECIFIC_BEHAVIOUR` with scope in evidence.
    pub version: String,
}

impl Default for FindingLabels {
    fn default() -> Self {
        Self {
            security: "candidate".into(),
            engineering: "unknown".into(),
            version: "unknown".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlessorObservation {
    pub engine: String,
    pub engine_version: String,
    pub binary_sha256: String,
    pub template_pack_sha256: String,
    pub target: String,
    pub authorised_scope: Vec<String>,
    pub observed_at: String,
    pub raw_sha256: String,
    pub method: String,
    pub verification_status: VerificationStatus,
    pub template_id: Option<String>,
    pub name: Option<String>,
    pub vuln_class: Option<String>,
    pub matched_at: Option<String>,
    /// External claim only; never copied into a mitred score.
    pub external_severity_claim: Option<String>,
    /// External claim only (`confirmed` is Plessor's word, not ours).
    pub external_confidence_claim: Option<String>,
    pub privilege_context: PrivilegeContext,
    pub execution_context: ExecutionContext,
    pub minimum_privilege_proven: bool,
    pub scoring_allowed: bool,
    pub labels: FindingLabels,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedStream {
    pub observations: Vec<PlessorObservation>,
    pub held_back_templates: Vec<String>,
    pub coverage_notes: Vec<String>,
    pub raw_sha256: String,
}

/// Parse Plessor NDJSON. Unknown/malformed events quarantine the whole
/// stream; held-back templates are coverage facts, never clean results.
pub fn parse_ndjson(
    raw: &str,
    scope: &ScopeAllowlist,
    observed_at: &str,
    template_pack_sha256: &str,
    privilege: PrivilegeContext,
    execution: ExecutionContext,
) -> Result<ParsedStream, NativeError> {
    let raw_hash = raw_sha256(raw);
    let mut saw_done = false;
    let mut observations = Vec::new();
    let mut held = Vec::new();
    let mut notes = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| {
            NativeError::MalformedResponse(format!("plessor NDJSON line is not JSON: {e}"))
        })?;
        let kind = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
        match kind {
            "done" => saw_done = true,
            "ack" | "progress" => {}
            "log" => {
                if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
                    notes.push(m.to_string());
                }
            }
            "templates_held_back" => {
                if let Some(items) = v.get("templates").and_then(|t| t.as_array()) {
                    held.extend(items.iter().filter_map(|x| x.as_str().map(str::to_string)));
                }
                if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
                    notes.push(m.to_string());
                }
            }
            "error" => {
                let msg = v
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown engine error");
                return Err(NativeError::Transport(format!(
                    "plessor engine error: {msg}"
                )));
            }
            "finding" => {
                let d = v.get("data").ok_or_else(|| {
                    NativeError::MalformedResponse("plessor finding without data".into())
                })?;
                let matched = d
                    .get("matched_at")
                    .or_else(|| d.get("url"))
                    .or_else(|| d.get("target"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if !scope.contains_origin_of(matched) {
                    return Err(NativeError::MalformedResponse(format!(
                        "plessor observation {matched:?} outside authorised scope; stream quarantined"
                    )));
                }
                let obs = PlessorObservation {
                    engine: "crossfyre-plessor".into(),
                    engine_version: PLESSOR_PIN.into(),
                    binary_sha256: BINARY_SHA256.into(),
                    template_pack_sha256: template_pack_sha256.to_string(),
                    target: matched.to_string(),
                    authorised_scope: scope.origins().to_vec(),
                    observed_at: observed_at.to_string(),
                    raw_sha256: raw_hash.clone(),
                    method: "plessor template scan evasive=false follow_redirects=false test_writes=false pack=false".into(),
                    verification_status: VerificationStatus::UnverifiedAssertion,
                    template_id: d.get("template").and_then(|x| x.as_str()).map(str::to_string),
                    name: d.get("name").and_then(|x| x.as_str()).map(str::to_string),
                    vuln_class: d.get("vuln_class").and_then(|x| x.as_str()).map(str::to_string),
                    matched_at: Some(matched.to_string()),
                    external_severity_claim: d.get("severity").and_then(|x| x.as_str()).map(str::to_string),
                    external_confidence_claim: d.get("confidence").and_then(|x| x.as_str()).map(str::to_string),
                    privilege_context: privilege,
                    execution_context: execution,
                    minimum_privilege_proven: false,
                    scoring_allowed: false,
                    labels: FindingLabels::default(),
                    limitations: vec![
                        "external severity/confidence are uncalibrated input claims".into(),
                        "minimum privilege not yet proven; scoring refused".into(),
                        "paid plessor-authz absent; authorisation coverage untested, not clean".into(),
                    ],
                };
                if !observations.iter().any(|o: &PlessorObservation| {
                    o.template_id == obs.template_id && o.matched_at == obs.matched_at
                }) {
                    observations.push(obs);
                }
            }
            other => {
                return Err(NativeError::MalformedResponse(format!(
                    "unknown plessor event type {other:?}; schema drift quarantines stream"
                )));
            }
        }
    }
    if !saw_done {
        return Err(NativeError::MalformedResponse(
            "plessor stream has no terminal done event; truncated stream quarantined".into(),
        ));
    }
    held.sort();
    held.dedup();
    Ok(ParsedStream {
        observations,
        held_back_templates: held,
        coverage_notes: notes,
        raw_sha256: raw_hash,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationEvidence {
    pub reproduced: bool,
    pub clean_control: bool,
    pub minimum_privilege: PrivilegeContext,
    pub boundary_crossed: bool,
    pub engineering_degradation: bool,
    pub version_scoped: bool,
}

/// Independent validation. Admin-only degradation with no distinct
/// boundary crossed is a security false positive plus, where measured,
/// an engineering observation — never a scored vulnerability.
#[must_use]
pub fn validate(
    obs: &PlessorObservation,
    ev: ValidationEvidence,
) -> (VerificationStatus, FindingLabels, bool) {
    let mut labels = FindingLabels {
        security: "candidate".into(),
        engineering: if ev.engineering_degradation {
            "ENGINEERING_OBSERVATION".into()
        } else {
            "none-observed".into()
        },
        version: if ev.version_scoped {
            "VERSION_SPECIFIC_BEHAVIOUR".into()
        } else {
            "unknown".into()
        },
    };
    // Policy gate parity (lane A): not reproduced / no clean control /
    // no boundary crossed is INCONCLUSIVE (candidate), never a settled
    // false positive and never a scored true positive. Evidence whose
    // privilege context disagrees with the observation, or a
    // performance observation with no server-completion evidence in
    // this record, likewise cannot settle here.
    if !ev.reproduced || !ev.clean_control || ev.minimum_privilege != obs.privilege_context {
        return (VerificationStatus::Inconclusive, labels, false);
    }
    if ev.minimum_privilege == PrivilegeContext::Admin && !ev.boundary_crossed {
        labels.security = "SECURITY_FALSE_POSITIVE".into();
        return (VerificationStatus::Refuted, labels, false);
    }
    if !ev.boundary_crossed || obs.execution_context == ExecutionContext::Performance {
        // Performance TP needs server-completion evidence this record
        // cannot carry; inconclusive, never scored (typed closure).
        return (VerificationStatus::Inconclusive, labels, false);
    }
    labels.security = "SECURITY_TRUE_POSITIVE".into();
    (VerificationStatus::Confirmed, labels, true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub template_id: Option<String>,
    pub target: String,
    pub privilege_context: PrivilegeContext,
    pub execution_context: ExecutionContext,
    pub outcome: VerificationStatus,
    pub labels: FindingLabels,
    pub raw_sha256: String,
    pub policy_version: u32,
    pub suppression_allowed: bool,
    pub revalidate_on: String,
}

#[must_use]
pub fn policy_record(
    obs: &PlessorObservation,
    outcome: VerificationStatus,
    labels: FindingLabels,
) -> PolicyRecord {
    PolicyRecord {
        template_id: obs.template_id.clone(),
        target: obs.target.clone(),
        privilege_context: obs.privilege_context,
        execution_context: obs.execution_context,
        outcome,
        labels,
        raw_sha256: obs.raw_sha256.clone(),
        policy_version: 1,
        suppression_allowed: false,
        revalidate_on: "engine pin, template pack, privilege model, or target version change"
            .into(),
    }
}

/// One labelled differential-corpus outcome. `matched: None` means
/// unsupported/held-back/error — coverage, not a clean result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpusOutcome {
    pub expected_positive: bool,
    pub matched: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confusion {
    pub tp: usize,
    pub fp: usize,
    pub fn_: usize,
    pub tn: usize,
    pub unsupported_or_held: usize,
}

#[must_use]
pub fn confusion(outcomes: &[CorpusOutcome]) -> Confusion {
    let mut c = Confusion::default();
    for o in outcomes {
        match (o.expected_positive, o.matched) {
            (_, None) => c.unsupported_or_held += 1,
            (true, Some(true)) => c.tp += 1,
            (false, Some(true)) => c.fp += 1,
            (true, Some(false)) => c.fn_ += 1,
            (false, Some(false)) => c.tn += 1,
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> PlessorConfig {
        PlessorConfig {
            binary_path: Some("/opt/plessor".into()),
            daemon_port: Some(24445),
            token_configured: true,
            templates_dir: Some("corpus".into()),
            template_pack_sha256: Some("a".repeat(64)),
        }
    }
    fn scope() -> ScopeAllowlist {
        ScopeAllowlist::new(vec!["http://127.0.0.1:18101".into()])
    }
    fn ids() -> Vec<String> {
        vec!["mitred-git-head".into()]
    }
    const RAW: &str = concat!(
        "{\"type\":\"ack\",\"target\":\"http://127.0.0.1:18101/\"}\n",
        "{\"type\":\"finding\",\"data\":{\"type\":\"vulnerability\",\"vuln_class\":\"exposure\",\"name\":\"Exposed git HEAD\",\"severity\":\"medium\",\"confidence\":\"confirmed\",\"source\":\"plessor\",\"target\":\"http://127.0.0.1:18101/.git/HEAD\",\"url\":\"http://127.0.0.1:18101/.git/HEAD\",\"matched_at\":\"http://127.0.0.1:18101/.git/HEAD\",\"template\":\"mitred-git-head\"}}\n",
        "{\"type\":\"templates_held_back\",\"count\":1,\"templates\":[\"mitred-write-mass-assignment\"],\"message\":\"held\"}\n",
        "{\"type\":\"done\"}\n"
    );

    #[test]
    fn absent_engine_closes_lane_not_core() {
        assert!(matches!(
            PlessorConfig::default().lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
    }

    #[test]
    fn unauthenticated_daemon_and_unpinned_pack_refused() {
        let mut c = config();
        c.token_configured = false;
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
        let mut c = config();
        c.template_pack_sha256 = None;
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
    }

    #[test]
    fn out_of_scope_refused_before_payload() {
        assert!(
            scan_plan(
                &config(),
                &scope(),
                "http://127.0.0.1:18199",
                &ids(),
                PrivilegeContext::NonAdmin,
                ExecutionContext::Functional,
                None,
                1000
            )
            .is_err()
        );
    }

    #[test]
    fn plan_inverts_evasive_and_holds_writes() {
        let p = scan_plan(
            &config(),
            &scope(),
            "http://127.0.0.1:18101",
            &ids(),
            PrivilegeContext::NonAdmin,
            ExecutionContext::Functional,
            None,
            1000,
        )
        .unwrap();
        for needle in [
            "\"evasive\":false",
            "\"follow_redirects\":false",
            "\"test_writes\":false",
            "\"pack\":false",
            "mitred-authorized-fixture",
        ] {
            assert!(p.payload_json.contains(needle), "{needle}");
        }
        assert!(!p.argv.iter().any(|a| a.contains("session=")));
    }

    #[test]
    fn auth_material_refused_in_non_admin_context() {
        assert!(
            scan_plan(
                &config(),
                &scope(),
                "http://127.0.0.1:18101",
                &ids(),
                PrivilegeContext::NonAdmin,
                ExecutionContext::Functional,
                Some("session=fixture"),
                1000
            )
            .is_err()
        );
    }

    #[test]
    fn ndjson_external_claims_never_score() {
        let parsed = parse_ndjson(
            RAW,
            &scope(),
            "2026-12-25T07:45:00Z",
            "abc123",
            PrivilegeContext::NonAdmin,
            ExecutionContext::Functional,
        )
        .unwrap();
        assert_eq!(parsed.observations.len(), 1);
        let o = &parsed.observations[0];
        assert_eq!(o.external_severity_claim.as_deref(), Some("medium"));
        assert_eq!(o.external_confidence_claim.as_deref(), Some("confirmed"));
        assert!(!o.scoring_allowed && !o.minimum_privilege_proven);
        assert_eq!(
            parsed.held_back_templates,
            vec!["mitred-write-mass-assignment"]
        );
        assert_eq!(parsed.raw_sha256, raw_sha256(RAW));
    }

    #[test]
    fn malformed_and_unknown_events_quarantine() {
        for raw in ["not json\n", "{\"type\":\"surprise\"}\n"] {
            assert!(
                parse_ndjson(
                    raw,
                    &scope(),
                    "2026-12-25T07:45:00Z",
                    "abc123",
                    PrivilegeContext::NonAdmin,
                    ExecutionContext::Functional
                )
                .is_err()
            );
        }
    }

    #[test]
    fn admin_only_degradation_is_security_fp_engineering_observation() {
        let parsed = parse_ndjson(
            RAW,
            &scope(),
            "2026-12-25T07:45:00Z",
            "abc123",
            PrivilegeContext::Admin,
            ExecutionContext::Performance,
        )
        .unwrap();
        let (status, labels, scoring) = validate(
            &parsed.observations[0],
            ValidationEvidence {
                reproduced: true,
                clean_control: true,
                minimum_privilege: PrivilegeContext::Admin,
                boundary_crossed: false,
                engineering_degradation: true,
                version_scoped: true,
            },
        );
        assert_eq!(status, VerificationStatus::Refuted);
        assert_eq!(labels.security, "SECURITY_FALSE_POSITIVE");
        assert_eq!(labels.engineering, "ENGINEERING_OBSERVATION");
        assert_eq!(labels.version, "VERSION_SPECIFIC_BEHAVIOUR");
        assert!(!scoring);
        let policy = policy_record(&parsed.observations[0], status, labels);
        assert!(!policy.suppression_allowed);
    }

    #[test]
    fn non_admin_reproduced_boundary_crossing_confirms() {
        let parsed = parse_ndjson(
            RAW,
            &scope(),
            "2026-12-25T07:45:00Z",
            "abc123",
            PrivilegeContext::NonAdmin,
            ExecutionContext::Functional,
        )
        .unwrap();
        let (status, labels, scoring) = validate(
            &parsed.observations[0],
            ValidationEvidence {
                reproduced: true,
                clean_control: true,
                minimum_privilege: PrivilegeContext::NonAdmin,
                boundary_crossed: true,
                engineering_degradation: false,
                version_scoped: false,
            },
        );
        assert_eq!(status, VerificationStatus::Confirmed);
        assert_eq!(labels.security, "SECURITY_TRUE_POSITIVE");
        assert!(scoring);
    }

    #[test]
    fn confusion_keeps_unsupported_out_of_clean() {
        let c = confusion(&[
            CorpusOutcome {
                expected_positive: true,
                matched: Some(true),
            },
            CorpusOutcome {
                expected_positive: false,
                matched: Some(true),
            },
            CorpusOutcome {
                expected_positive: true,
                matched: Some(false),
            },
            CorpusOutcome {
                expected_positive: false,
                matched: Some(false),
            },
            CorpusOutcome {
                expected_positive: true,
                matched: None,
            },
        ]);
        assert_eq!(
            (c.tp, c.fp, c.fn_, c.tn, c.unsupported_or_held),
            (1, 1, 1, 1, 1)
        );
    }
}
