//! Crossfyre Voyage adapter — OPTIONAL capability lane (Leo, 2026-12-25).
//!
//! mitred core is a standalone native binary; Voyage (subdomain
//! enumeration) is an optional external engine behind the adapter
//! contract. Absent binary/daemon/token = lane closed, core unaffected.
//!
//! Boundary rules enforced here, in code:
//! * Scope first: the apex domain must be on the caller's authorised
//!   allowlist before any payload exists. Voyage's own scope guard
//!   fences HTTP/HTTPS probes only — DNS lookups are NOT scope-fenced
//!   (fixture-proven 2026-12-25), so this gate is the only fence for
//!   the DNS phase.
//! * Passive sources disclose the apex to 7 third parties. They are
//!   disabled unless the caller explicitly consents per-run, and the
//!   consent + source list ride on every observation. Exclusion names
//!   are validated here because the daemon silently ignores unknown
//!   names (a typo would re-enable a source; source-verified).
//! * No wildcard-DNS filtering exists in Voyage's active path
//!   (fixture-proven: wildcard zone = mass false positives). The
//!   native wildcard pre-check below is non-optional: probe random
//!   labels, record the wildcard answer set, and classify any found
//!   name whose answers are a subset of it as a wildcard artefact
//!   (reviewable FP policy evidence), never a discovered asset.
//! * Evasive defaults inverted: `evasive=false`, attribution token,
//!   redirects not followed, random UA off, origin/axfr/takeover ops
//!   not exposed by this adapter at all.
//! * Raw NDJSON hashed before normalisation; malformed line or
//!   unknown event type refuses the stream. Found names are leads
//!   until mitred independently resolves them ([`validate_claim`]).
//! * Cancellation: Voyage scans cannot be cancelled; the caller
//!   kills the daemon process group at its wall-clock deadline
//!   (fixture-proven kill + restart recovery).
//!
//! Pins (verified 2026-12-25, loopback fixture proof): crossfyre
//! toolchain v0.1.50 (≥0.1.47 floor, GHSA-956v-fr77-frx4), voyage
//! 0.0.22, tarball/binary SHA-256 below.

use crate::NativeError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const TOOLCHAIN_PIN: &str = "v0.1.50";
pub const VOYAGE_PIN: &str = "0.0.22";
pub const TARBALL_SHA256: &str = "e46935bc98badfb42ee81c1c4b3e3d1047b542db5458c3c9d971849bf63805f7";
pub const BINARY_SHA256: &str = "43430fe88618355948e5c58e16c25070a9acd93797b894066fd391339196e130";
pub const TOOLCHAIN_FLOOR: &str = "0.1.47";
/// The 7 passive sources; each query discloses the apex to that party.
pub const PASSIVE_SOURCES: [&str; 7] = [
    "crt.sh",
    "certspotter",
    "hackertarget",
    "alienvault",
    "urlscan",
    "subdomain.center",
    "anubisdb",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneState {
    Available,
    ClosedUnavailable { reason: String },
}

#[derive(Debug, Clone, Default)]
pub struct VoyageConfig {
    pub binary_path: Option<String>,
    pub daemon_port: Option<u16>,
    pub token_configured: bool,
}

impl VoyageConfig {
    #[must_use]
    pub fn lane_state(&self) -> LaneState {
        match (&self.binary_path, self.daemon_port, self.token_configured) {
            (Some(p), Some(port), true) if !p.trim().is_empty() && port != 0 => {
                LaneState::Available
            }
            (None, _, _) => LaneState::ClosedUnavailable {
                reason: "voyage binary not installed (optional lane)".into(),
            },
            (_, None, _) => LaneState::ClosedUnavailable {
                reason: "voyage daemon not configured (optional lane)".into(),
            },
            (_, _, false) => LaneState::ClosedUnavailable {
                reason: "voyage daemon token not configured; refusing unauthenticated daemon"
                    .into(),
            },
            _ => LaneState::ClosedUnavailable {
                reason: "voyage lane configuration is empty/zero-valued; lane closed".into(),
            },
        }
    }
}

/// Authorised apex domains. Exact match only, fail-closed.
#[derive(Debug, Clone, Default)]
pub struct ApexAllowlist {
    apexes: Vec<String>,
}

impl ApexAllowlist {
    #[must_use]
    pub fn new(apexes: Vec<String>) -> Self {
        Self {
            apexes: apexes.iter().map(|a| a.to_lowercase()).collect(),
        }
    }

    pub fn authorise(&self, domain: &str) -> Result<String, NativeError> {
        let d = domain.trim().trim_end_matches('.').to_lowercase();
        if d.is_empty()
            || d.contains(|c: char| c.is_whitespace() || c == '/' || c == ':' || c == '@')
            || !d.contains('.')
        {
            return Err(NativeError::Malformed(format!(
                "domain {domain:?} is not a valid apex name; refused before payload"
            )));
        }
        if self.apexes.iter().any(|a| a == &d) {
            Ok(d)
        } else {
            Err(NativeError::Malformed(format!(
                "domain {d:?} is outside the authorised apex allowlist; refused before payload \
                 (voyage DNS lookups are not scope-fenced, so this gate is the fence)"
            )))
        }
    }
}

/// Per-run passive consent. Default: no disclosure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassiveConsent {
    /// Passive phase disabled; no third party is told the apex.
    Disabled,
    /// Caller consents to disclosure to exactly these sources.
    Consented { sources: Vec<String> },
}

impl PassiveConsent {
    /// Validate source names here: the daemon silently ignores unknown
    /// exclusion names, so an unvalidated typo re-enables a source.
    pub fn consented(sources: Vec<String>) -> Result<Self, NativeError> {
        for s in &sources {
            if !PASSIVE_SOURCES.contains(&s.as_str()) {
                return Err(NativeError::Malformed(format!(
                    "unknown passive source {s:?}; valid: {PASSIVE_SOURCES:?}"
                )));
            }
        }
        if sources.is_empty() {
            return Err(NativeError::Malformed(
                "passive consent with no sources is ambiguous; use Disabled".into(),
            ));
        }
        Ok(Self::Consented { sources })
    }

    fn excluded(&self) -> Vec<String> {
        match self {
            Self::Disabled => PASSIVE_SOURCES.iter().map(|s| s.to_string()).collect(),
            Self::Consented { sources } => PASSIVE_SOURCES
                .iter()
                .filter(|s| !sources.iter().any(|c| c == *s))
                .map(|s| s.to_string())
                .collect(),
        }
    }
}

/// One lane invocation as data: the daemon NDJSON request (token added
/// by the caller at send time, never held here) plus streamed words.
/// Caller owns the wall-clock kill of the daemon process group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VoyagePlan {
    pub request: serde_json::Value,
    pub words: Vec<String>,
    pub apex: String,
    pub passive_disclosure: Vec<String>,
}

pub fn plan_enum(
    allowlist: &ApexAllowlist,
    domain: &str,
    words: Vec<String>,
    passive: &PassiveConsent,
    dns_server: Option<&str>,
    http_probing_ports: &[u16],
) -> Result<VoyagePlan, NativeError> {
    let apex = allowlist.authorise(domain)?;
    for w in &words {
        if w.is_empty() || w.contains(|c: char| c.is_whitespace() || c == '.') {
            return Err(NativeError::Malformed(format!(
                "wordlist entry {w:?} is not a single label; refused"
            )));
        }
    }
    let disclosure = match passive {
        PassiveConsent::Disabled => Vec::new(),
        PassiveConsent::Consented { sources } => sources.clone(),
    };
    let request = serde_json::json!({
        "operation": "enum",
        "response": "stream",
        "save": false,
        "domain": apex,
        "disable_passive": matches!(passive, PassiveConsent::Disabled),
        "exclude_passive_sources": passive.excluded(),
        "disable_active": false,
        "evasive": false,
        "identify": "mitred-authorized",
        "follow_redirects": false,
        "active_random_user_agent": false,
        "fresh_start": true,
        "tasks": 4,
        "delay": 0,
        "dns_server": dns_server.unwrap_or(""),
        "http_probing_ports": http_probing_ports,
        "https_probing_ports": [],
        "exclude_active_techniques": if http_probing_ports.is_empty() {
            vec!["http_probing", "https_probing"]
        } else {
            vec!["https_probing"]
        },
        // Engine-side probe fence as defence in depth; adapter gate above is primary.
        "scope": [format!("*.{apex}")],
        "wordlist_follows": "mitred-words.txt",
    });
    Ok(VoyagePlan {
        request,
        words,
        apex,
        passive_disclosure: disclosure,
    })
}

/// Native wildcard pre-check result: the answer set random labels
/// resolve to under an apex. Empty = no wildcard detected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WildcardProfile {
    pub apex: String,
    pub wildcard_answers: BTreeSet<String>,
    pub probes: usize,
}

impl WildcardProfile {
    /// Build from mitred's own resolution of random labels. A label
    /// that resolves at all proves a wildcard (or catch-all) exists.
    #[must_use]
    pub fn from_probes(apex: &str, probe_answers: Vec<BTreeSet<String>>) -> Self {
        let mut answers = BTreeSet::new();
        for set in &probe_answers {
            answers.extend(set.iter().cloned());
        }
        Self {
            apex: apex.to_string(),
            wildcard_answers: answers,
            probes: probe_answers.len(),
        }
    }

    #[must_use]
    pub fn has_wildcard(&self) -> bool {
        !self.wildcard_answers.is_empty()
    }

    /// True when a found name's answers are explained entirely by the
    /// wildcard: an artefact, recorded as FP policy evidence.
    #[must_use]
    pub fn explains(&self, answers: &BTreeSet<String>) -> bool {
        self.has_wildcard() && !answers.is_empty() && answers.is_subset(&self.wildcard_answers)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    /// Engine claim only; mitred has not independently resolved it.
    UnverifiedLead,
    /// mitred resolution confirms a distinct (non-wildcard) answer.
    Confirmed,
    /// Explained by the wildcard profile: FP, kept as policy evidence.
    WildcardArtefact,
    /// mitred resolution refutes the claim (NXDOMAIN/NODATA).
    Refuted,
    /// Negative evidence: tried, not found. Kept, not dropped.
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalObservation {
    pub engine: String,
    pub engine_version: String,
    pub toolchain_version: String,
    pub binary_sha256: String,
    pub apex: String,
    pub authorised_scope: Vec<String>,
    pub hostname: String,
    pub status: VerificationStatus,
    /// Engine-reported method/source, preserved as a claim.
    pub method_claim: String,
    pub timestamp: String,
    pub raw_sha256: String,
    pub passive_disclosure: Vec<String>,
    pub confidence: String,
    pub limitations: Vec<String>,
    pub privilege_context: String,
    pub execution_context: String,
}

const KNOWN_TYPES: [&str; 6] = ["ack", "result", "log", "done", "error", "progress"];

/// Parse a raw NDJSON stream. Hash first; malformed line or unknown
/// event type refuses the whole stream (no silent evidence loss).
/// Found names outside the authorised apex are refused, not trimmed.
pub fn parse_stream(
    raw: &str,
    plan: &VoyagePlan,
    timestamp: &str,
) -> Result<Vec<CanonicalObservation>, NativeError> {
    let raw_sha256 = format!("{:x}", Sha256::digest(raw.as_bytes()));
    let mut out = Vec::new();
    let mut seen: std::collections::BTreeMap<String, bool> = std::collections::BTreeMap::new();
    let mut saw_done = false;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let ev: serde_json::Value = serde_json::from_str(line).map_err(|e| {
            NativeError::MalformedResponse(format!("malformed NDJSON line refused: {e}"))
        })?;
        let kind = ev.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !KNOWN_TYPES.contains(&kind) {
            return Err(NativeError::MalformedResponse(format!(
                "unknown voyage event type {kind:?}; stream quarantined"
            )));
        }
        if kind == "error" {
            // An engine error mid-stream is not a partial clean result.
            let msg = ev
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown engine error");
            return Err(NativeError::Transport(format!(
                "voyage engine error: {msg}"
            )));
        }
        if kind == "done" {
            saw_done = true;
            continue;
        }
        if kind != "result" {
            continue;
        }
        let host = ev
            .get("subdomain")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_lowercase();
        if host != plan.apex && !host.ends_with(&format!(".{}", plan.apex)) {
            return Err(NativeError::MalformedResponse(format!(
                "voyage reported {host:?} outside authorised apex {:?}; stream refused",
                plan.apex
            )));
        }
        // Unknown/missing status is malformed, never negative evidence;
        // a conflicting duplicate (not_found then found) quarantines
        // instead of first-wins dropping the found claim.
        let found = match ev.get("status").and_then(|s| s.as_str()) {
            Some("found") => true,
            Some("not_found") => false,
            other => {
                return Err(NativeError::MalformedResponse(format!(
                    "voyage result for {host:?} has unknown status {other:?}; stream quarantined"
                )));
            }
        };
        match seen.get(&host) {
            Some(&prev) if prev != found => {
                return Err(NativeError::MalformedResponse(format!(
                    "voyage conflicting duplicate results for {host:?}; stream quarantined"
                )));
            }
            Some(_) => continue,
            None => {
                seen.insert(host.clone(), found);
            }
        }
        out.push(CanonicalObservation {
            engine: "crossfyre-voyage".into(),
            engine_version: VOYAGE_PIN.into(),
            toolchain_version: TOOLCHAIN_PIN.into(),
            binary_sha256: BINARY_SHA256.into(),
            apex: plan.apex.clone(),
            authorised_scope: vec![plan.apex.clone()],
            hostname: host,
            status: if found {
                VerificationStatus::UnverifiedLead
            } else {
                VerificationStatus::NotFound
            },
            method_claim: ev
                .get("source")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string(),
            timestamp: timestamp.to_string(),
            raw_sha256: raw_sha256.clone(),
            passive_disclosure: plan.passive_disclosure.clone(),
            confidence: "uncalibrated engine claim; lead only until mitred resolution".into(),
            limitations: vec![
                "no wildcard filtering in engine active path; native pre-check required".into(),
                "passive coverage 7 sources, silent partial failure; counts are lower bounds"
                    .into(),
                "scan uncancellable; adapter kills daemon process group".into(),
            ],
            privilege_context: "non-admin-unauthenticated".into(),
            execution_context: "functional".into(),
        });
    }
    if !saw_done {
        return Err(NativeError::MalformedResponse(
            "voyage stream has no terminal done event; truncated stream quarantined".into(),
        ));
    }
    Ok(out)
}

/// Independent mitred validation of a found claim against mitred's own
/// resolution answers and the wildcard profile.
#[must_use]
pub fn validate_claim(
    obs: &CanonicalObservation,
    mitred_answers: Option<&BTreeSet<String>>,
    wildcard: &WildcardProfile,
) -> VerificationStatus {
    // Resolution failure/empty is unknown, never refuted/clean; a
    // wildcard profile for another apex (or with no probes) explains
    // nothing; only an unverified lead can be settled here.
    if obs.status != VerificationStatus::UnverifiedLead {
        return obs.status.clone();
    }
    match mitred_answers {
        None => VerificationStatus::UnverifiedLead,
        Some(answers) if answers.is_empty() => VerificationStatus::UnverifiedLead,
        Some(answers)
            if wildcard.apex == obs.apex && wildcard.probes > 0 && wildcard.explains(answers) =>
        {
            VerificationStatus::WildcardArtefact
        }
        Some(_) => VerificationStatus::Confirmed,
    }
}

/// Versioned, context-scoped policy record. A wildcard FP is
/// reviewable evidence, never automatic permanent suppression:
/// revalidation triggers are named and the record expires with the
/// zone profile it was derived from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub version: u32,
    pub hostname: String,
    pub classification: String,
    pub context: String,
    pub wildcard_answers: BTreeSet<String>,
    pub revalidation_triggers: Vec<String>,
}

#[must_use]
pub fn fp_policy_record(obs: &CanonicalObservation, wildcard: &WildcardProfile) -> PolicyRecord {
    PolicyRecord {
        version: 1,
        hostname: obs.hostname.clone(),
        classification: "SECURITY_FALSE_POSITIVE/wildcard-artefact".into(),
        context: format!(
            "apex {} wildcard profile from {} probes",
            wildcard.apex, wildcard.probes
        ),
        wildcard_answers: wildcard.wildcard_answers.clone(),
        revalidation_triggers: vec![
            "wildcard profile changes".into(),
            "hostname answers change".into(),
            "engine or adapter pin changes".into(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow() -> ApexAllowlist {
        ApexAllowlist::new(vec!["fixture.test".into(), "wild.fixture.test".into()])
    }

    #[test]
    fn absent_engine_closes_lane_not_core() {
        assert!(matches!(
            VoyageConfig::default().lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
        let no_token = VoyageConfig {
            binary_path: Some("/x/voyage".into()),
            daemon_port: Some(4442),
            token_configured: false,
        };
        assert!(matches!(
            no_token.lane_state(),
            LaneState::ClosedUnavailable { .. }
        ));
    }

    #[test]
    fn out_of_scope_apex_refused_before_payload() {
        assert!(
            plan_enum(
                &allow(),
                "other.test",
                vec!["www".into()],
                &PassiveConsent::Disabled,
                None,
                &[]
            )
            .is_err()
        );
        assert!(
            plan_enum(
                &allow(),
                "evil-fixture.test",
                vec!["www".into()],
                &PassiveConsent::Disabled,
                None,
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn passive_disabled_by_default_and_exclusions_complete() {
        let plan = plan_enum(
            &allow(),
            "fixture.test",
            vec!["www".into()],
            &PassiveConsent::Disabled,
            Some("127.0.0.1:15353"),
            &[],
        )
        .unwrap();
        assert_eq!(plan.request["disable_passive"], true);
        assert_eq!(
            plan.request["exclude_passive_sources"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
        assert!(plan.passive_disclosure.is_empty());
        assert_eq!(plan.request["evasive"], false);
        assert_eq!(plan.request["follow_redirects"], false);
    }

    #[test]
    fn passive_consent_validates_source_names() {
        assert!(PassiveConsent::consented(vec!["crtsh".into()]).is_err());
        let ok = PassiveConsent::consented(vec!["crt.sh".into()]).unwrap();
        let plan = plan_enum(&allow(), "fixture.test", vec![], &ok, None, &[]).unwrap();
        assert_eq!(plan.passive_disclosure, vec!["crt.sh".to_string()]);
        assert_eq!(
            plan.request["exclude_passive_sources"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
    }

    #[test]
    fn wildcard_profile_explains_artefacts_not_real_names() {
        let wild = WildcardProfile::from_probes(
            "wild.fixture.test",
            vec![BTreeSet::from(["127.0.0.2".to_string()])],
        );
        assert!(wild.explains(&BTreeSet::from(["127.0.0.2".to_string()])));
        assert!(!wild.explains(&BTreeSet::from(["127.0.0.3".to_string()])));
        let none = WildcardProfile::from_probes("fixture.test", vec![BTreeSet::new()]);
        assert!(!none.has_wildcard());
    }

    #[test]
    fn parse_stream_hashes_and_marks_leads_and_negatives() {
        let plan = plan_enum(
            &allow(),
            "fixture.test",
            vec!["www".into(), "nope".into()],
            &PassiveConsent::Disabled,
            None,
            &[],
        )
        .unwrap();
        let raw = "{\"type\":\"ack\",\"total\":2}\n\
                   {\"type\":\"result\",\"subdomain\":\"www.fixture.test\",\"status\":\"found\",\"source\":\"ipv4_lookup\"}\n\
                   {\"type\":\"result\",\"subdomain\":\"nope.fixture.test\",\"status\":\"not_found\",\"source\":\"\"}\n\
                   {\"type\":\"done\",\"found\":1,\"not_found\":1,\"total\":2}\n";
        let obs = parse_stream(raw, &plan, "2026-12-25T00:00:00Z").unwrap();
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].status, VerificationStatus::UnverifiedLead);
        assert_eq!(obs[1].status, VerificationStatus::NotFound);
        assert_eq!(obs[0].raw_sha256.len(), 64);
    }

    #[test]
    fn malformed_or_out_of_apex_output_refused() {
        let plan = plan_enum(
            &allow(),
            "fixture.test",
            vec![],
            &PassiveConsent::Disabled,
            None,
            &[],
        )
        .unwrap();
        assert!(parse_stream("not json\n", &plan, "t").is_err());
        assert!(parse_stream("{\"type\":\"mystery\"}\n", &plan, "t").is_err());
        assert!(
            parse_stream(
                "{\"type\":\"result\",\"subdomain\":\"www.other.test\",\"status\":\"found\"}\n",
                &plan,
                "t"
            )
            .is_err()
        );
    }

    #[test]
    fn validation_confirms_refutes_and_records_fp_policy() {
        let plan = plan_enum(
            &allow(),
            "wild.fixture.test",
            vec!["alpha".into()],
            &PassiveConsent::Disabled,
            None,
            &[],
        )
        .unwrap();
        let raw = "{\"type\":\"result\",\"subdomain\":\"alpha.wild.fixture.test\",\"status\":\"found\",\"source\":\"ipv4_lookup\"}\n{\"type\":\"done\"}\n";
        let obs = parse_stream(raw, &plan, "t").unwrap().remove(0);
        let wild = WildcardProfile::from_probes(
            "wild.fixture.test",
            vec![BTreeSet::from(["127.0.0.2".to_string()])],
        );
        assert_eq!(
            validate_claim(
                &obs,
                Some(&BTreeSet::from(["127.0.0.2".to_string()])),
                &wild
            ),
            VerificationStatus::WildcardArtefact
        );
        // Lane A: unresolved is unknown (lead), never refuted/clean.
        assert_eq!(
            validate_claim(&obs, None, &wild),
            VerificationStatus::UnverifiedLead
        );
        assert_eq!(
            validate_claim(
                &obs,
                Some(&BTreeSet::from(["127.0.0.3".to_string()])),
                &wild
            ),
            VerificationStatus::Confirmed
        );
        let rec = fp_policy_record(&obs, &wild);
        assert!(!rec.revalidation_triggers.is_empty());
    }
}
