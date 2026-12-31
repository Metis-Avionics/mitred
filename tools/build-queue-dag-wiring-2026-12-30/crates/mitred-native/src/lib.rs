//! PROVENANCE (2026-12-30): lifted by copy (source not moved) from
//! `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/mitred-native`
//! into canonical mitred `~/workspace/metis/mitred/crates/mitred-native`.
//! Deviations from the source copy, if any, are recorded in
//! `~/workspace/metis/finish/build-queue-dag-wiring-2026-12-30/LIFT-LOG.md`.
//!
//! mitred-native — the native Rust scanner subset.
//!
//! Leo's direction (2026-12-18): port sqlmap, Nuclei templates and OWASP
//! ZAP (passive/active) to Rust, dependency-free, cut external
//! orchestration — "its a bad idea but its worth it" — and integrate
//! feroxbuster so content-discovery logic is not reimplemented.
//!
//! The worth-it version implemented here is a **scoped subset**, not a
//! wholesale port (see `docs/native-scanners.md` for the feasibility
//! record, licence evidence and closures):
//!
//! * [`passive`] — ZAP-class passive checks (CSP/HSTS/XCTO/frame/cookie
//!   flags/banner/cache) as a pure function over a captured response.
//! * [`nuclei`] — a Nuclei template-subset executor over pinned upstream
//!   YAML (templates stay data). Word/status/header/regex matchers;
//!   DSL/flow/payload/extractor templates are recorded
//!   `Unsupported`-with-reason, never silently passed.
//! * [`sqli`] — sqlmap-class *detection* heuristics (error-based +
//!   boolean-differential) for fixture-class targets. Detection only:
//!   no extraction, no dump, no takeover — proof, not harm.
//! * [`active`] — bounded active probes: reflected-marker and
//!   open-redirect parameter checks. A reflection is not an XSS claim.
//! * [`differential`] — oracle-differential harness shape: native vs
//!   recorded oracle findings → TP/FP/FN/TN + divergence register. The
//!   real tools remain the oracle; agreement is measured, not assumed.
//! * [`http`] — std-only loopback HTTP client (the mitred-verify
//!   pattern): loopback IP literals only, typed refusal otherwise.
//!
//! Guardrails, wholesale: loopback only, fail-closed, deterministic
//! (no clock, no RNG — tokens/timestamps are caller-supplied), bounded
//! request counts and response sizes, named tests per check.
//!
//! Output shape: [`Observation`] mirrors the `mitred.findings/v1`
//! observation field-for-field (see `crates/mitred-scanners::findings`),
//! and [`FindingsArtifact`] wraps observations in a claimable v1
//! artifact. Producer attribution was settled 2026-12-18 under Leo's
//! outstanding-work directive: `tool: "native"` is the documented
//! v1-compatible extension (the `atlas_ids` precedent) — this crate
//! never impersonates an oracle tool to fit the enum, observation ids
//! carry the `native-` producer prefix, and every artifact pins
//! `scan_meta.producer`. Consumers reject a native artifact without
//! the pin, fail-closed.

#![forbid(unsafe_code)]

pub mod active;
pub mod connect_scan;
pub mod dalfox;
pub mod differential;
pub mod external;
pub mod http;
pub mod nuclei;
pub mod passive;
pub mod plessor;
pub mod sqli;
pub mod toolmark;
pub mod voyage;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// The findings contract this crate's observations are shaped for.
pub const FINDINGS_SCHEMA: &str = "mitred.findings/v1";

/// The producer tool value this crate emits — the documented
/// v1-compatible extension, never an oracle tool name.
pub const FINDINGS_TOOL: &str = "native";

/// The `scan_meta.producer` pin every native artifact carries.
pub const PRODUCER_PIN: &str = concat!("mitred-native ", env!("CARGO_PKG_VERSION"));

/// Normalized severity — the v1 enum, verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Unknown,
}

impl Severity {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a Nuclei/ZAP severity word; unknown words stay `Unknown`,
    /// never coerced to a graded level.
    #[must_use]
    pub fn parse(word: &str) -> Self {
        match word.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            "low" => Self::Low,
            "info" | "informational" => Self::Info,
            _ => Self::Unknown,
        }
    }
}

/// Normalized confidence — the v1 enum, verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
    #[serde(rename = "false-positive")]
    FalsePositive,
}

impl Confidence {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
            Self::FalsePositive => "false-positive",
        }
    }
}

/// One finding, field-for-field the `mitred.findings/v1` observation.
/// Optional fields are absent (not null) when unset, per the contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub title: String,
    pub tool_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capec_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub atlas_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_ref: Option<String>,
}

/// Scan posture (`scan_kind` enum) — passive grades a captured
/// response, active probes the loopback fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanKind {
    Passive,
    Active,
}

/// A claimable `mitred.findings/v1` artifact from the native subset:
/// `tool` is always `"native"` and `scan_meta.producer` is always
/// pinned ([`PRODUCER_PIN`]) — the two facts that keep native output
/// from ever reading as oracle output. Caller supplies the instant
/// and target (no clock reads in this crate); both are shape-checked
/// fail-closed at construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingsArtifact {
    pub schema: String,
    pub generated_at: String,
    pub tool: String,
    pub scan_kind: ScanKind,
    pub target_ref: String,
    pub scan_meta: BTreeMap<String, String>,
    pub observations: Vec<Observation>,
}

impl FindingsArtifact {
    /// Wrap observations in a native findings artifact. Extra
    /// `scan_meta` provenance (corpus pins, workflow) is merged in;
    /// a caller-supplied `producer` record is overwritten by the pin
    /// — the pin is not negotiable. `generated_at` must be a UTC
    /// RFC3339 instant (`YYYY-MM-DDTHH:MM:SSZ`) and `target_ref` a
    /// loopback origin (`http://127.…:<port>`), matching the consumer
    /// trust boundary; anything else is a typed refusal.
    pub fn new(
        generated_at: &str,
        scan_kind: ScanKind,
        target_ref: &str,
        extra_scan_meta: BTreeMap<String, String>,
        observations: Vec<Observation>,
    ) -> Result<Self, NativeError> {
        if !is_rfc3339_utc_seconds(generated_at) {
            return Err(NativeError::Malformed(format!(
                "generated_at {generated_at:?} is not a UTC RFC3339 instant (YYYY-MM-DDTHH:MM:SSZ)"
            )));
        }
        if !is_loopback_origin(target_ref) {
            return Err(NativeError::Malformed(format!(
                "target_ref {target_ref:?} is not a loopback origin (http://127.<octets>:<port>)"
            )));
        }
        let mut scan_meta = extra_scan_meta;
        scan_meta.insert("producer".to_string(), PRODUCER_PIN.to_string());
        Ok(Self {
            schema: FINDINGS_SCHEMA.to_string(),
            generated_at: generated_at.to_string(),
            tool: FINDINGS_TOOL.to_string(),
            scan_kind,
            target_ref: target_ref.to_string(),
            scan_meta,
            observations,
        })
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` positional shape (the consumer's rule).
fn is_rfc3339_utc_seconds(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && [0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

/// `http://127.<n>.<n>.<n>:<port>` — findings never name a
/// shared/production instance.
fn is_loopback_origin(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("http://127.") else {
        return false;
    };
    let Some((host, port)) = rest.rsplit_once(':') else {
        return false;
    };
    let octets: Vec<&str> = host.split('.').collect();
    octets.len() == 3
        && octets
            .iter()
            .all(|o| !o.is_empty() && o.bytes().all(|b| b.is_ascii_digit()))
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|n| (1..=65_535).contains(&n))
}

/// Typed failures. Refusals are values, never panics and never coerced
/// into a clean result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeError {
    /// Target is not a loopback IP literal (hostname, public IP, …).
    NonLoopbackHost(String),
    /// Scheme other than `http` (TLS is a recorded closure: no TLS
    /// stack in the dependency-free subset).
    UnsupportedScheme(String),
    /// Target/probe shape is malformed (path in origin, header
    /// injection characters, missing `{value}` placeholder, …).
    Malformed(String),
    /// Transport failure talking to the loopback fixture.
    Transport(String),
    /// Response could not be parsed or exceeded the size cap.
    MalformedResponse(String),
    /// Template YAML did not parse.
    TemplateParse(String),
}

impl fmt::Display for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackHost(h) => {
                write!(f, "refused: {h:?} is not a loopback IP literal")
            }
            Self::UnsupportedScheme(s) => {
                write!(f, "refused: scheme {s:?} unsupported (http loopback only)")
            }
            Self::Malformed(m) => write!(f, "malformed input: {m}"),
            Self::Transport(m) => write!(f, "transport: {m}"),
            Self::MalformedResponse(m) => write!(f, "malformed response: {m}"),
            Self::TemplateParse(m) => write!(f, "template parse: {m}"),
        }
    }
}

impl std::error::Error for NativeError {}

/// Kebab-case transform matching the findings-v1 id rule (lowercase,
/// `.`/`_`/space → `-`, runs collapsed, edges trimmed). Deterministic.
#[must_use]
pub fn kebab(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_dash = true;
    for ch in s.chars() {
        let mapped = if ch == '.' || ch == '_' || ch == ' ' {
            '-'
        } else {
            ch.to_ascii_lowercase()
        };
        if mapped == '-' && last_dash {
            continue;
        }
        last_dash = mapped == '-';
        out.push(mapped);
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Percent-encode a probe value for a query string. Only unreserved
/// characters pass through; everything else is `%XX` — payloads can
/// never break out of their parameter or inject headers.
#[must_use]
pub fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kebab_matches_findings_v1_id_rule() {
        assert_eq!(kebab("CVE_2021.3413 x"), "cve-2021-3413-x");
        assert_eq!(kebab("--a--b--"), "a-b");
    }

    #[test]
    fn url_encode_neutralises_payload_metacharacters() {
        assert_eq!(url_encode("1' AND 1=1--"), "1%27%20AND%201%3D1--");
        assert_eq!(url_encode("a\r\nb"), "a%0D%0Ab");
    }

    #[test]
    fn severity_parse_never_coerces_unknown_words() {
        assert_eq!(Severity::parse("HIGH"), Severity::High);
        assert_eq!(Severity::parse("severe"), Severity::Unknown);
    }

    #[test]
    fn findings_artifact_emits_native_tool_and_producer_pin() {
        let mut extra = BTreeMap::new();
        extra.insert("producer".to_string(), "spoofed".to_string());
        extra.insert("templates_commit".to_string(), "c57c4bb2".to_string());
        let artifact = FindingsArtifact::new(
            "2026-12-18T07:00:00Z",
            ScanKind::Passive,
            "http://127.0.0.1:8857",
            extra,
            vec![],
        )
        .unwrap();
        let json = serde_json::to_value(&artifact).unwrap();
        assert_eq!(json["schema"], "mitred.findings/v1");
        assert_eq!(json["tool"], "native");
        assert_eq!(json["scan_kind"], "passive");
        assert_eq!(json["scan_meta"]["producer"], PRODUCER_PIN);
        assert_eq!(json["scan_meta"]["templates_commit"], "c57c4bb2");
        assert_eq!(json["observations"], serde_json::json!([]));
    }

    #[test]
    fn findings_artifact_refuses_bad_instant_and_non_loopback_target() {
        for (at, target) in [
            ("2026-12-18", "http://127.0.0.1:8857"),
            ("2026-12-18T07:00:00Z", "http://192.168.1.10:8857"),
            ("2026-12-18T07:00:00Z", "https://127.0.0.1:8857"),
            ("2026-12-18T07:00:00Z", "http://localhost:8857"),
        ] {
            assert!(
                FindingsArtifact::new(at, ScanKind::Active, target, BTreeMap::new(), vec![])
                    .is_err(),
                "{at} {target} must fail closed"
            );
        }
    }

    #[test]
    fn observation_serialises_v1_shaped_with_absent_optionals() {
        let obs = Observation {
            id: "native-csp-missing".into(),
            title: "Content Security Policy (CSP) Header Not Set".into(),
            tool_id: "10038".into(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            cwe_id: Some("CWE-693".into()),
            capec_id: Some("CAPEC-63".into()),
            attack_ids: vec!["T1059.007".into()],
            atlas_ids: Vec::new(),
            template_id: None,
            request_excerpt: None,
            remediation_ref: None,
        };
        let json = serde_json::to_value(&obs).unwrap();
        assert_eq!(json["severity"], "medium");
        assert!(json.get("template_id").is_none(), "absent, not null");
        assert!(json.get("atlas_ids").is_none(), "empty vec omitted");
    }
}
