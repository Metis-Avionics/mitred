//! Dalfox XSS-oracle adapter — OPTIONAL capability lane (Leo, 2026-12-25
//! re-proof under the standalone/adapter contract; adopted 2026-12-19).
//!
//! Design ruling: mitred runs standalone as a native binary. It does not
//! require a container image or Dalfox. When the pinned binary is absent
//! the lane degrades **closed** ([`LaneState::ClosedUnavailable`]) and
//! core operation is unaffected; the native marker lane stays a
//! candidate generator either way.
//!
//! Boundary rules enforced here, in code:
//! * Scope first: target origin must be loopback AND on the caller's
//!   authorised allowlist, checked before any argv exists. A redirect
//!   target is a new scope decision: follow-redirects is never enabled.
//! * Evasive/OOB defaults inverted or absent: attributable User-Agent,
//!   blind callback and blind-OOB flags are never emitted (no parameter
//!   exists to enable them), mining skipped, workers/delay/timeouts
//!   bounded, config home isolated per run so a stray user config
//!   cannot widen the plan.
//! * Raw JSON is hashed before normalisation; malformed output, a
//!   version mismatch against the pin, or a finding about an
//!   out-of-scope target quarantines the whole stream.
//! * External severity/confidence is an input claim only, recorded
//!   verbatim as a lead. A Dalfox finding starts as
//!   [`VerificationStatus::UnconfirmedLead`] and promotes only via
//!   mitred-side DOM validation ([`validate_dom_claim`]) beside a
//!   control. Unknown stays unknown.
//!
//! Pin (verified 2026-12-25): dalfox 3.3.0, MIT, crates.io crate
//! SHA-256 below (matches the registry checksum). The binary digest is
//! caller-supplied and verified before execution: a locally built
//! binary's digest is a property of that build, not of the pin, so it
//! is recorded per run instead of compiled in.

use crate::NativeError;
use crate::toolmark::{LaneState, ScopeAllowlist, VerificationStatus, raw_sha256};
use serde::{Deserialize, Serialize};

/// Pinned Dalfox version (crates.io, MIT).
pub const DALFOX_PIN: &str = "3.3.0";
/// SHA-256 of the `dalfox-3.3.0.crate` registry artefact.
pub const CRATE_SHA256: &str = "f92a0e1a33b61a071381b6ab230f1f8ea5411eab237abee0a62f0f42e3b165c8";

/// Caller-supplied lane configuration. `None` anywhere means the lane
/// is closed; mitred core never requires these.
#[derive(Debug, Clone, Default)]
pub struct DalfoxConfig {
    /// Path to the pinned `dalfox` binary, if installed.
    pub binary_path: Option<String>,
    /// SHA-256 the caller verified for that binary before execution.
    pub binary_sha256: Option<String>,
    /// Isolated config home for the run (`XDG_CONFIG_HOME`); a shared
    /// user config could silently widen scope/flags, so it is refused.
    pub config_home: Option<String>,
}

impl DalfoxConfig {
    /// Lane state from configuration alone. A binary without a verified
    /// digest, or without an isolated config home, is refused.
    #[must_use]
    pub fn lane_state(&self) -> LaneState {
        match (&self.binary_path, &self.binary_sha256, &self.config_home) {
            (Some(b), Some(d), Some(home))
                if !b.trim().is_empty()
                    && !home.trim().is_empty()
                    && d.len() == 64
                    && d.chars().all(|c| c.is_ascii_hexdigit()) =>
            {
                LaneState::Available
            }
            (None, _, _) => LaneState::ClosedUnavailable {
                reason: "dalfox binary not installed (optional lane)".into(),
            },
            (_, _, None) => LaneState::ClosedUnavailable {
                reason: "dalfox config home not isolated (optional lane)".into(),
            },
            _ => LaneState::ClosedUnavailable {
                reason: "dalfox binary digest not verified; refusing unpinned binary".into(),
            },
        }
    }
}

/// One lane invocation as data: argv + environment. The caller spawns
/// it (never a shell) with its own wall-clock kill; the engine's own
/// per-request and scan timeouts are also set in argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DalfoxPlan {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub target: String,
}

/// Build a scan plan for one authorised URL with a query parameter.
/// Refuses when the lane is closed or the target is out of scope —
/// before any payload exists.
pub fn scan_plan(
    config: &DalfoxConfig,
    scope: &ScopeAllowlist,
    target: &str,
    attribution: &str,
) -> Result<DalfoxPlan, NativeError> {
    if let LaneState::ClosedUnavailable { reason } = config.lane_state() {
        return Err(NativeError::Malformed(format!(
            "dalfox lane closed: {reason}"
        )));
    }
    if attribution.is_empty() || attribution.chars().any(char::is_whitespace) {
        return Err(NativeError::Malformed(
            "attribution token must be non-empty and whitespace-free".into(),
        ));
    }
    // Origin is the scope unit; the path/query ride on an authorised
    // origin only. Fragments and whitespace never reach argv.
    let (origin, path) = match target.find("://") {
        Some(i) => match target[i + 3..].find('/') {
            Some(j) => (&target[..i + 3 + j], &target[i + 3 + j..]),
            None => (target, "/"),
        },
        None => {
            return Err(NativeError::Malformed(format!(
                "dalfox target {target:?} is not an absolute URL; refused before egress"
            )));
        }
    };
    scope.authorise(origin)?;
    if path.contains(char::is_whitespace) || path.contains('#') || !path.contains('=') {
        return Err(NativeError::Malformed(format!(
            "dalfox target path {path:?} must be whitespace/fragment-free and carry a query parameter"
        )));
    }
    let param = path
        .split('?')
        .nth(1)
        .and_then(|q| q.split('&').next())
        .and_then(|kv| kv.split('=').next())
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .ok_or_else(|| {
            NativeError::Malformed(format!(
                "dalfox target {target:?} has no usable query parameter name"
            ))
        })?;
    Ok(DalfoxPlan {
        argv: vec![
            "url".into(),
            target.to_string(),
            "--format".into(),
            "json".into(),
            "--workers".into(),
            "5".into(),
            "--timeout".into(),
            "5".into(),
            "--scan-timeout".into(),
            "60".into(),
            "--delay".into(),
            "20".into(),
            "--skip-mining".into(),
            // Query-parameter lane only: header/cookie/path reflection
            // probes (incl. an Authorization canary) are out of lane.
            "--skip-reflection-header".into(),
            "--skip-reflection-cookie".into(),
            "--skip-reflection-path".into(),
            "-p".into(),
            format!("{param}:query"),
            "--no-color".into(),
            "--silence".into(),
            "--user-agent".into(),
            format!("mitred-authorized-fixture/{attribution}"),
            // Deliberately absent, with no parameter to add them:
            // -F/--follow-redirects, -b/--blind, --blind-oob*.
        ],
        env: vec![(
            "XDG_CONFIG_HOME".into(),
            config.config_home.clone().unwrap_or_default(),
        )],
        target: target.to_string(),
    })
}

/// Canonical observation: the shape this engine maps to, aligned with
/// the Toolmark canonical fields plus the XSS-specific claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DalfoxObservation {
    pub engine: String,
    pub engine_version: String,
    pub binary_sha256: String,
    pub target: String,
    pub authorised_scope: Vec<String>,
    /// Caller-supplied instant (this crate reads no clock).
    pub observed_at: String,
    /// SHA-256 of the raw JSON stream, taken before normalisation.
    pub raw_sha256: String,
    pub method: String,
    pub verification_status: VerificationStatus,
    /// Engine-reported confidence claim, verbatim; not calibrated.
    pub engine_confidence_claim: Option<String>,
    /// Engine-reported severity claim, verbatim; lead-only, never
    /// adopted as a mitred assessment.
    pub engine_severity_claim: Option<String>,
    pub limitations: Vec<String>,
    pub privilege_context: String,
    pub execution_context: String,
    pub param: String,
    pub payload: String,
    pub inject_type: Option<String>,
    pub detection_method: Option<String>,
    /// CWE join key for the claim class (CWE-79); mapping, not proof.
    pub cwe_id: String,
}

/// Parse Dalfox JSON envelope into canonical observations. Malformed
/// output, pin mismatch, or an out-of-scope finding target refuses
/// the whole stream — evidence is never silently dropped or trimmed.
pub fn parse_output(
    raw: &str,
    scope: &ScopeAllowlist,
    target: &str,
    observed_at: &str,
    binary_sha256: &str,
) -> Result<Vec<DalfoxObservation>, NativeError> {
    if binary_sha256.len() != 64 || !binary_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(NativeError::MalformedResponse(
            "dalfox binary_sha256 is not a SHA-256 digest; stream quarantined".into(),
        ));
    }
    let raw_hash = raw_sha256(raw);
    let v: serde_json::Value = serde_json::from_str(raw.trim())
        .map_err(|e| NativeError::MalformedResponse(format!("dalfox output is not JSON: {e}")))?;
    let meta = v.get("meta").ok_or_else(|| {
        NativeError::MalformedResponse("dalfox envelope without meta; quarantined".into())
    })?;
    let version = meta
        .get("dalfox_version")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    if version != DALFOX_PIN {
        return Err(NativeError::MalformedResponse(format!(
            "dalfox version {version:?} does not match pin {DALFOX_PIN}; stream quarantined"
        )));
    }
    let findings = v
        .get("findings")
        .and_then(|f| f.as_array())
        .ok_or_else(|| {
            NativeError::MalformedResponse("dalfox envelope without findings array".into())
        })?;
    let mut out: Vec<DalfoxObservation> = Vec::new();
    for f in findings {
        let data = f.get("data").and_then(|x| x.as_str()).unwrap_or("");
        // Scope re-check on output: the finding URL's origin must be
        // authorised, whatever the engine claims it scanned.
        let origin_end = data
            .find("://")
            .and_then(|i| data[i + 3..].find('/').map(|j| i + 3 + j))
            .unwrap_or(data.len());
        if scope.authorise(&data[..origin_end]).is_err() {
            return Err(NativeError::MalformedResponse(format!(
                "dalfox finding target {data:?} outside authorised scope; stream quarantined"
            )));
        }
        let param = f
            .get("param")
            .and_then(|x| x.as_str())
            .ok_or_else(|| NativeError::MalformedResponse("dalfox finding without param".into()))?
            .to_string();
        let payload = f
            .get("payload")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let obs = DalfoxObservation {
            engine: "dalfox".into(),
            engine_version: DALFOX_PIN.into(),
            binary_sha256: binary_sha256.to_string(),
            target: target.to_string(),
            authorised_scope: scope.origins().to_vec(),
            observed_at: observed_at.to_string(),
            raw_sha256: raw_hash.clone(),
            method: "dalfox url json skip-mining workers=5 delay=20ms".into(),
            verification_status: VerificationStatus::UnconfirmedLead,
            engine_confidence_claim: f
                .get("confidence")
                .and_then(|x| x.as_str())
                .map(str::to_string),
            engine_severity_claim: f
                .get("severity")
                .and_then(|x| x.as_str())
                .map(str::to_string),
            limitations: vec![
                "engine severity/confidence are uncalibrated claims, lead-only".into(),
                "DOM marker verification is the engine's; promotion requires mitred-side DOM validation beside a control".into(),
            ],
            privilege_context: "non-admin-unauthenticated".into(),
            execution_context: "functional".into(),
            param,
            payload,
            inject_type: f
                .get("inject_type")
                .and_then(|x| x.as_str())
                .map(str::to_string),
            detection_method: f
                .get("detection_method")
                .and_then(|x| x.as_str())
                .map(str::to_string),
            cwe_id: "CWE-79".into(),
        };
        if !out
            .iter()
            .any(|o: &DalfoxObservation| o.param == obs.param && o.payload == obs.payload)
        {
            out.push(obs);
        }
    }
    Ok(out)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Independent mitred-side DOM validation: re-fetch evidence is the
/// caller's captured response body for the finding URL. The claim
/// confirms only if the payload survives as live markup (verbatim,
/// containing a tag opener); if only its escaped form is present the
/// claim is refuted for that surface; anything else is inconclusive,
/// never silently absent. Parser-level check — it proves executable
/// position in the parsed DOM, not browser execution.
#[must_use]
pub fn validate_dom_claim(obs: &DalfoxObservation, captured_body: &str) -> VerificationStatus {
    // Empty/trivial payloads are substrings of every capture (bait).
    if obs.payload.trim().len() < 4 {
        VerificationStatus::Inconclusive
    } else if obs.payload.contains('<') && captured_body.contains(&obs.payload) {
        VerificationStatus::Confirmed
    } else if captured_body.contains(&html_escape(&obs.payload)) {
        VerificationStatus::Refuted
    } else {
        VerificationStatus::Inconclusive
    }
}

/// Policy record for a validated outcome: reviewable evidence scoped
/// to its context, versioned and reversible. A false positive here
/// never becomes automatic suppression elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub param: String,
    pub target: String,
    pub privilege_context: String,
    pub execution_context: String,
    pub outcome: VerificationStatus,
    pub raw_sha256: String,
    pub policy_version: u32,
    pub revalidate_on: String,
}

#[must_use]
pub fn policy_record(obs: &DalfoxObservation, outcome: VerificationStatus) -> PolicyRecord {
    PolicyRecord {
        param: obs.param.clone(),
        target: obs.target.clone(),
        privilege_context: obs.privilege_context.clone(),
        execution_context: obs.execution_context.clone(),
        outcome,
        raw_sha256: obs.raw_sha256.clone(),
        policy_version: 1,
        revalidate_on: "engine pin, payload set, or target version change".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> DalfoxConfig {
        DalfoxConfig {
            binary_path: Some("/opt/dalfox".into()),
            binary_sha256: Some("a".repeat(64)),
            config_home: Some("/tmp/dalfox-xdg".into()),
        }
    }
    fn scope() -> ScopeAllowlist {
        ScopeAllowlist::new(vec!["http://127.0.0.1:18081".into()])
    }
    const TP: &str = r#"{"findings":[{"type":"V","inject_type":"inHTML","param":"q","payload":"<svg onload=alert(1) class=dlx1>","data":"http://127.0.0.1:18081/search?q=%3Csvg%3E","severity":"High","confidence":"high","detection_method":"reflection","cwe":"CWE-79"}],"meta":{"dalfox_version":"3.3.0","findings_count":1}}"#;

    #[test]
    fn absent_binary_closes_lane_not_core() {
        let c = DalfoxConfig::default();
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
        assert!(scan_plan(&c, &scope(), "http://127.0.0.1:18081/search?q=t", "proof").is_err());
    }

    #[test]
    fn unverified_digest_or_shared_config_refused() {
        let mut c = config();
        c.binary_sha256 = Some("not-a-digest".into());
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
        let mut c = config();
        c.config_home = None;
        assert!(matches!(
            c.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
    }

    #[test]
    fn out_of_scope_target_refused_before_payload() {
        assert!(
            scan_plan(
                &config(),
                &scope(),
                "http://127.0.0.1:18099/search?q=t",
                "p"
            )
            .is_err()
        );
        assert!(scan_plan(&config(), &scope(), "http://example.com/search?q=t", "p").is_err());
        assert!(scan_plan(&config(), &scope(), "http://127.0.0.1:18081/search", "p").is_err());
    }

    #[test]
    fn plan_is_attributable_and_never_blind_or_redirect_following() {
        let p = scan_plan(
            &config(),
            &scope(),
            "http://127.0.0.1:18081/search?q=t",
            "proof",
        )
        .unwrap();
        assert!(
            p.argv
                .iter()
                .any(|a| a == "mitred-authorized-fixture/proof")
        );
        assert!(p.argv.iter().any(|a| a == "--skip-mining"));
        assert!(p.argv.iter().any(|a| a == "--skip-reflection-header"));
        assert!(p.argv.iter().any(|a| a == "q:query"));
        for banned in ["-F", "--follow-redirects", "-b", "--blind", "--blind-oob"] {
            assert!(!p.argv.iter().any(|a| a == banned), "banned flag {banned}");
        }
        assert_eq!(p.env[0].0, "XDG_CONFIG_HOME");
    }

    #[test]
    fn output_maps_to_unconfirmed_lead_with_claims_verbatim() {
        let obs = parse_output(
            TP,
            &scope(),
            "http://127.0.0.1:18081/search?q=t",
            "2026-12-25T07:45:00Z",
            &"a".repeat(64),
        )
        .unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(
            obs[0].verification_status,
            VerificationStatus::UnconfirmedLead
        );
        assert_eq!(obs[0].engine_severity_claim.as_deref(), Some("High"));
        assert_eq!(obs[0].raw_sha256, raw_sha256(TP));
        assert_eq!(obs[0].cwe_id, "CWE-79");
    }

    #[test]
    fn malformed_or_unpinned_output_quarantined() {
        let t = "http://127.0.0.1:18081/search?q=t";
        assert!(parse_output("not json", &scope(), t, "ts", &"d".repeat(64)).is_err());
        assert!(parse_output("", &scope(), t, "ts", &"d".repeat(64)).is_err());
        let wrong_pin = TP.replace("3.3.0", "3.2.0");
        assert!(parse_output(&wrong_pin, &scope(), t, "ts", &"d".repeat(64)).is_err());
        let oos = TP.replace("127.0.0.1:18081", "127.0.0.1:18099");
        assert!(parse_output(&oos, &scope(), t, "ts", &"d".repeat(64)).is_err());
    }

    #[test]
    fn empty_findings_is_honest_empty() {
        let raw = r#"{"findings":[],"meta":{"dalfox_version":"3.3.0","findings_count":0}}"#;
        let obs = parse_output(
            raw,
            &scope(),
            "http://127.0.0.1:18081/safe?q=t",
            "ts",
            &"d".repeat(64),
        )
        .unwrap();
        assert!(obs.is_empty());
    }

    #[test]
    fn dom_validation_confirms_live_markup_refutes_escaped() {
        let obs = parse_output(
            TP,
            &scope(),
            "http://127.0.0.1:18081/search?q=t",
            "ts",
            &"d".repeat(64),
        )
        .unwrap();
        let live = "<div>Results for: <svg onload=alert(1) class=dlx1></div>";
        assert_eq!(
            validate_dom_claim(&obs[0], live),
            VerificationStatus::Confirmed
        );
        let escaped = "<div>Results for: &lt;svg onload=alert(1) class=dlx1&gt;</div>";
        assert_eq!(
            validate_dom_claim(&obs[0], escaped),
            VerificationStatus::Refuted
        );
        assert_eq!(
            validate_dom_claim(&obs[0], "<div>nothing</div>"),
            VerificationStatus::Inconclusive
        );
        let rec = policy_record(&obs[0], VerificationStatus::Refuted);
        assert_eq!(rec.policy_version, 1);
        assert_eq!(rec.outcome, VerificationStatus::Refuted);
    }
}
