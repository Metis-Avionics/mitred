//! ZAP-class passive checks — pure function over a captured response.
//!
//! No I/O: the caller captures (loopback fixture, recorded oracle
//! traffic, mitred-serve boot) and this module grades the headers.
//! Check ids carry the ZAP pluginid they correspond to as `tool_id`
//! (the join key into ZAP's corpus for oracle-differential agreement),
//! while the observation `id` is `native-<check>` — producer honesty:
//! this crate does not claim ZAP produced the finding.
//!
//! Mapping table (CWE / CAPEC / ATT&CK) is documented per check in
//! `docs/native-scanners.md` and encoded in [`CHECKS`]. ATT&CK ids are
//! the nearest technique the weakness enables, labelled as such in the
//! doc — a missing header is a posture observation, not an observed
//! technique execution.
//!
//! Posture honesty (the `.zap/baseline-rules.conf` lesson): checks that
//! only make sense in a context the capture does not exhibit are not
//! graded — HSTS/`Secure` only on `https` captures, cache-control only
//! when the caller asserts the response is sensitive, frame/CSP only
//! on HTML-ish content types. Grading a JSON loopback fixture for
//! browser posture it cannot exhibit manufactures noise; ZAP demotes
//! those classes to INFO for exactly this surface, and the
//! differential harness records the divergence instead of hiding it.

use crate::http::CapturedResponse;
use crate::{Confidence, Observation, Severity};

/// Static catalogue row: one passive check and its mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckSpec {
    /// Stable native check name (`native-<name>` observation id).
    pub name: &'static str,
    /// ZAP pluginid this check corresponds to (oracle join key).
    pub zap_plugin_id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe_id: &'static str,
    pub capec_id: &'static str,
    pub attack_ids: &'static [&'static str],
}

/// The passive catalogue. Severity/confidence follow ZAP's default
/// risk/confidence for the class, not the mitred serve-seam demotions
/// (demotion is a per-surface posture decision, applied by the lane,
/// not baked into the check).
pub const CHECKS: &[CheckSpec] = &[
    CheckSpec {
        name: "csp-missing",
        zap_plugin_id: "10038",
        title: "Content Security Policy (CSP) Header Not Set",
        severity: Severity::Medium,
        confidence: Confidence::High,
        cwe_id: "CWE-693",
        capec_id: "CAPEC-63",
        attack_ids: &["T1059.007"],
    },
    CheckSpec {
        name: "csp-weak",
        zap_plugin_id: "10055",
        title: "CSP: Wildcard Directive / unsafe-inline / unsafe-eval",
        severity: Severity::Medium,
        confidence: Confidence::High,
        cwe_id: "CWE-693",
        capec_id: "CAPEC-63",
        attack_ids: &["T1059.007"],
    },
    CheckSpec {
        name: "hsts-missing-or-weak",
        zap_plugin_id: "10035",
        title: "Strict-Transport-Security Header Not Set / Weak",
        severity: Severity::Low,
        confidence: Confidence::High,
        cwe_id: "CWE-319",
        capec_id: "CAPEC-102",
        attack_ids: &["T1557"],
    },
    CheckSpec {
        name: "x-content-type-options-missing",
        zap_plugin_id: "10021",
        title: "X-Content-Type-Options Header Missing",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        cwe_id: "CWE-693",
        capec_id: "CAPEC-63",
        attack_ids: &["T1059.007"],
    },
    CheckSpec {
        name: "frame-protection-missing",
        zap_plugin_id: "10020",
        title: "Missing Anti-clickjacking Header",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        cwe_id: "CWE-1021",
        capec_id: "CAPEC-103",
        attack_ids: &["T1204.001"],
    },
    CheckSpec {
        name: "cookie-secure-missing",
        zap_plugin_id: "10011",
        title: "Cookie Without Secure Flag",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        cwe_id: "CWE-614",
        capec_id: "CAPEC-102",
        attack_ids: &["T1539"],
    },
    CheckSpec {
        name: "cookie-httponly-missing",
        zap_plugin_id: "10010",
        title: "Cookie No HttpOnly Flag",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        cwe_id: "CWE-1004",
        capec_id: "CAPEC-63",
        attack_ids: &["T1539"],
    },
    CheckSpec {
        name: "cookie-samesite-missing",
        zap_plugin_id: "10054",
        title: "Cookie Without SameSite Attribute",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        cwe_id: "CWE-1275",
        capec_id: "CAPEC-62",
        attack_ids: &["T1204.001"],
    },
    CheckSpec {
        name: "server-banner-disclosure",
        zap_plugin_id: "10036",
        title: "Server Leaks Version Information via \"Server\" Header",
        severity: Severity::Low,
        confidence: Confidence::High,
        cwe_id: "CWE-200",
        capec_id: "CAPEC-169",
        attack_ids: &["T1595.002"],
    },
    CheckSpec {
        name: "cache-control-sensitive",
        zap_plugin_id: "10015",
        title: "Incomplete or No Cache-Control Header Set (sensitive response)",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        cwe_id: "CWE-525",
        capec_id: "CAPEC-37",
        attack_ids: &["T1552"],
    },
];

fn spec(name: &str) -> &'static CheckSpec {
    CHECKS
        .iter()
        .find(|c| c.name == name)
        .expect("catalogue name is a compile-time constant")
}

fn finding(name: &str, evidence: String) -> Observation {
    let s = spec(name);
    Observation {
        id: format!("native-{}", s.name),
        title: s.title.to_owned(),
        tool_id: s.zap_plugin_id.to_owned(),
        severity: s.severity,
        confidence: s.confidence,
        cwe_id: Some(s.cwe_id.to_owned()),
        capec_id: Some(s.capec_id.to_owned()),
        attack_ids: s.attack_ids.iter().map(|a| (*a).to_owned()).collect(),
        atlas_ids: Vec::new(),
        template_id: None,
        // Evidence excerpt, bounded like the v1 contract (~2000 chars).
        request_excerpt: Some(evidence.chars().take(2000).collect()),
        remediation_ref: None,
    }
}

fn is_html(resp: &CapturedResponse) -> bool {
    resp.header("content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"))
}

/// Grade one captured response. Deterministic order: catalogue order,
/// cookies in header order. Empty vec = no passive finding on this
/// capture (a clean capture, never an absent result).
#[must_use]
pub fn check_response(resp: &CapturedResponse) -> Vec<Observation> {
    let mut out = Vec::new();
    let html = is_html(resp);
    let https = resp.scheme.eq_ignore_ascii_case("https");

    // ── CSP (HTML only: a JSON body has no script-execution surface) ──
    if html {
        match resp.header("content-security-policy") {
            None => out.push(finding(
                "csp-missing",
                format!(
                    "status {} text/html without Content-Security-Policy",
                    resp.status
                ),
            )),
            Some(csp) => {
                let weak = csp_weaknesses(csp);
                if !weak.is_empty() {
                    out.push(finding(
                        "csp-weak",
                        format!("Content-Security-Policy: {csp} — weak: {}", weak.join(", ")),
                    ));
                }
            }
        }
        // ── Frame protection: XFO or CSP frame-ancestors ──
        let csp_frame = resp
            .header("content-security-policy")
            .is_some_and(|csp| csp.to_ascii_lowercase().contains("frame-ancestors"));
        if resp.header("x-frame-options").is_none() && !csp_frame {
            out.push(finding(
                "frame-protection-missing",
                format!(
                    "status {} text/html without X-Frame-Options or CSP frame-ancestors",
                    resp.status
                ),
            ));
        }
    }

    // ── HSTS (https captures only) ──
    if https {
        match resp.header("strict-transport-security") {
            None => out.push(finding(
                "hsts-missing-or-weak",
                "https response without Strict-Transport-Security".into(),
            )),
            Some(hsts) => {
                let max_age = hsts
                    .split(';')
                    .filter_map(|part| part.trim().strip_prefix("max-age="))
                    .filter_map(|v| v.trim().parse::<u64>().ok())
                    .next();
                if max_age.is_none_or(|age| age < 31_536_000) {
                    out.push(finding(
                        "hsts-missing-or-weak",
                        format!(
                            "Strict-Transport-Security: {hsts} — max-age missing or < 31536000"
                        ),
                    ));
                }
            }
        }
    }

    // ── X-Content-Type-Options ──
    let xcto_ok = resp
        .header("x-content-type-options")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"));
    if !xcto_ok {
        out.push(finding(
            "x-content-type-options-missing",
            format!(
                "X-Content-Type-Options: {}",
                resp.header("x-content-type-options").unwrap_or("<absent>")
            ),
        ));
    }

    // ── Cookie flags, per Set-Cookie ──
    for cookie in resp.header_values("set-cookie") {
        let name = cookie.split('=').next().unwrap_or("").trim();
        let attrs: Vec<String> = cookie
            .split(';')
            .skip(1)
            .map(|a| a.trim().to_ascii_lowercase())
            .collect();
        let has = |attr: &str| {
            attrs
                .iter()
                .any(|a| a == attr || a.starts_with(&format!("{attr}=")))
        };
        if https && !has("secure") {
            out.push(finding(
                "cookie-secure-missing",
                format!("Set-Cookie {name}=… without Secure (https capture)"),
            ));
        }
        if !has("httponly") {
            out.push(finding(
                "cookie-httponly-missing",
                format!("Set-Cookie {name}=… without HttpOnly"),
            ));
        }
        if !has("samesite") {
            out.push(finding(
                "cookie-samesite-missing",
                format!("Set-Cookie {name}=… without SameSite"),
            ));
        }
    }

    // ── Server banner: version-bearing Server / X-Powered-By ──
    for header in ["server", "x-powered-by"] {
        if let Some(value) = resp.header(header)
            && value.bytes().any(|b| b.is_ascii_digit())
        {
            out.push(finding(
                "server-banner-disclosure",
                format!("{header}: {value}"),
            ));
        }
    }

    // ── Cache-control on caller-asserted sensitive responses ──
    if resp.sensitive {
        let cc = resp
            .header("cache-control")
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(cc.contains("no-store") || cc.contains("no-cache") || cc.contains("private")) {
            out.push(finding(
                "cache-control-sensitive",
                format!(
                    "sensitive response with Cache-Control: {}",
                    resp.header("cache-control").unwrap_or("<absent>")
                ),
            ));
        }
    }

    out
}

/// Weak-CSP signals in the subset: `unsafe-inline`/`unsafe-eval` in an
/// effective script directive, wildcard `*` source, or no
/// `default-src`/`script-src` at all. Full CSP semantics (nonce/hash
/// interaction, report-only, inheritance) are a recorded closure —
/// ZAP's CSP rule family remains the oracle for those.
fn csp_weaknesses(csp: &str) -> Vec<String> {
    let mut weak = Vec::new();
    let mut has_script_policy = false;
    for directive in csp.split(';') {
        let mut parts = directive.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let name = name.to_ascii_lowercase();
        let sources: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
        if name == "default-src" || name == "script-src" {
            has_script_policy = true;
            for source in &sources {
                if source == "'unsafe-inline'" || source == "'unsafe-eval'" || source == "*" {
                    weak.push(format!("{name} {source}"));
                }
            }
        }
    }
    if !has_script_policy {
        weak.push("no default-src/script-src directive".into());
    }
    weak
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(scheme: &str, headers: Vec<(&str, &str)>) -> CapturedResponse {
        CapturedResponse {
            status: 200,
            headers: headers
                .into_iter()
                .map(|(n, v)| (n.to_owned(), v.to_owned()))
                .collect(),
            body: String::new(),
            scheme: scheme.into(),
            sensitive: false,
        }
    }

    fn ids(findings: &[Observation]) -> Vec<&str> {
        findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn bare_html_response_trips_csp_frame_and_xcto() {
        let findings = check_response(&resp("http", vec![("Content-Type", "text/html")]));
        assert_eq!(
            ids(&findings),
            [
                "native-csp-missing",
                "native-frame-protection-missing",
                "native-x-content-type-options-missing"
            ]
        );
        // Oracle join key + mappings ride along.
        assert_eq!(findings[0].tool_id, "10038");
        assert_eq!(findings[0].cwe_id.as_deref(), Some("CWE-693"));
    }

    #[test]
    fn hardened_html_response_is_clean() {
        let findings = check_response(&resp(
            "https",
            vec![
                ("Content-Type", "text/html"),
                (
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                (
                    "Strict-Transport-Security",
                    "max-age=63072000; includeSubDomains",
                ),
                ("X-Content-Type-Options", "nosniff"),
                ("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax"),
            ],
        ));
        assert!(findings.is_empty(), "got {findings:?}");
    }

    #[test]
    fn weak_csp_variants_flagged_strong_csp_not() {
        for csp in [
            "default-src *",
            "script-src 'unsafe-inline'",
            "default-src 'self'; script-src 'unsafe-eval'",
            "img-src 'self'",
        ] {
            let findings = check_response(&resp(
                "http",
                vec![
                    ("Content-Type", "text/html"),
                    ("Content-Security-Policy", csp),
                    ("X-Frame-Options", "DENY"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
            ));
            assert_eq!(ids(&findings), ["native-csp-weak"], "csp: {csp}");
        }
    }

    #[test]
    fn json_loopback_fixture_not_graded_for_browser_posture() {
        // The mitred-serve posture: JSON, http loopback, no cookies.
        // Only XCTO (graded on any response) may fire — CSP/frame/HSTS
        // must not manufacture noise on a surface that cannot exhibit it.
        let findings = check_response(&resp("http", vec![("Content-Type", "application/json")]));
        assert_eq!(ids(&findings), ["native-x-content-type-options-missing"]);
    }

    #[test]
    fn cookie_flags_graded_per_cookie_secure_only_on_https() {
        let http = check_response(&resp(
            "http",
            vec![
                ("Content-Type", "application/json"),
                ("X-Content-Type-Options", "nosniff"),
                ("Set-Cookie", "sid=abc; Path=/"),
            ],
        ));
        assert_eq!(
            ids(&http),
            [
                "native-cookie-httponly-missing",
                "native-cookie-samesite-missing"
            ]
        );
        let https = check_response(&resp(
            "https",
            vec![
                ("Content-Type", "application/json"),
                ("X-Content-Type-Options", "nosniff"),
                ("Strict-Transport-Security", "max-age=63072000"),
                ("Set-Cookie", "sid=abc; Path=/"),
            ],
        ));
        assert!(ids(&https).contains(&"native-cookie-secure-missing"));
    }

    #[test]
    fn hsts_weak_max_age_flagged() {
        let findings = check_response(&resp(
            "https",
            vec![
                ("Content-Type", "application/json"),
                ("X-Content-Type-Options", "nosniff"),
                ("Strict-Transport-Security", "max-age=300"),
            ],
        ));
        assert_eq!(ids(&findings), ["native-hsts-missing-or-weak"]);
    }

    #[test]
    fn server_banner_with_version_flagged_bare_name_not() {
        let versioned = check_response(&resp(
            "http",
            vec![
                ("Content-Type", "application/json"),
                ("X-Content-Type-Options", "nosniff"),
                ("Server", "Apache/2.4.49"),
            ],
        ));
        assert_eq!(ids(&versioned), ["native-server-banner-disclosure"]);
        let bare = check_response(&resp(
            "http",
            vec![
                ("Content-Type", "application/json"),
                ("X-Content-Type-Options", "nosniff"),
                ("Server", "mitred-serve"),
            ],
        ));
        assert!(bare.is_empty());
    }

    #[test]
    fn cache_control_only_on_caller_asserted_sensitive() {
        let mut sensitive = resp(
            "http",
            vec![
                ("Content-Type", "application/json"),
                ("X-Content-Type-Options", "nosniff"),
            ],
        );
        assert!(check_response(&sensitive).is_empty());
        sensitive.sensitive = true;
        assert_eq!(
            ids(&check_response(&sensitive)),
            ["native-cache-control-sensitive"]
        );
        sensitive
            .headers
            .push(("Cache-Control".into(), "no-store".into()));
        assert!(check_response(&sensitive).is_empty());
    }
}
