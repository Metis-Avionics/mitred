//! Bounded active probes: reflected marker + open redirect.
//!
//! Both are *candidate* generators for the verification layer, in the
//! ZAP active-scan classes 40012 (reflected XSS) and the open-redirect
//! family — with the claim kept honest:
//! * A reflected unique token proves reflection, **not** script
//!   execution. DOM/context analysis and browser verification (the
//!   Dalfox-class lane, see `docs/native-scanners.md`) settle XSS.
//! * An open-redirect hit is a `Location` header naming the supplied
//!   external marker. The redirect is never followed; the marker host
//!   is `.invalid` and is never requested.
//!
//! Tokens are caller-supplied (deterministic; no RNG in this crate).

use crate::http::{LoopbackTarget, Request, send};
use crate::{Confidence, NativeError, Observation, Severity, url_encode};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeVerdict {
    Observed,
    NotObserved,
    Inconclusive,
}

impl ProbeVerdict {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::NotObserved => "not-observed",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub verdict: ProbeVerdict,
    pub detail: String,
    pub observation: Option<Observation>,
}

fn fill_template(path_template: &str) -> Result<(), NativeError> {
    if path_template.matches("{value}").count() != 1 || !path_template.starts_with('/') {
        return Err(NativeError::Malformed(format!(
            "path template {path_template:?} must be origin-form with exactly one {{value}}"
        )));
    }
    Ok(())
}

/// Reflected-marker check: send `token` (plus HTML metacharacters, to
/// distinguish encoded from raw reflection) as the parameter value.
///
/// * raw token + unencoded `<>` reflected → `Observed` (raw reflection)
/// * token reflected only HTML-encoded → `NotObserved` with the
///   encoding recorded (encoded reflection is the safe behaviour)
/// * token absent → `NotObserved`
pub fn reflected_marker(
    target: &LoopbackTarget,
    path_template: &str,
    token: &str,
    timeout: Duration,
) -> Result<ProbeReport, NativeError> {
    fill_template(path_template)?;
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(NativeError::Malformed(format!(
            "marker token {token:?} must be non-empty [A-Za-z0-9_-]"
        )));
    }
    let payload = format!("{token}<>\"'");
    let path = path_template.replace("{value}", &url_encode(&payload));
    let resp = send(target, &Request::get(path), timeout)?;
    let raw = resp.body.contains(&payload);
    let encoded =
        resp.body.contains(token) && (resp.body.contains("&lt;") || resp.body.contains("&#"));
    if raw {
        Ok(ProbeReport {
            verdict: ProbeVerdict::Observed,
            detail: format!(
                "marker {token:?} reflected unencoded (with <>\"') in status {} body; \
                 reflection only — script execution NOT claimed",
                resp.status
            ),
            observation: Some(Observation {
                id: "native-reflected-marker".into(),
                title: "Reflected marker (unencoded) — XSS candidate, unverified".into(),
                tool_id: "40012".into(),
                severity: Severity::Medium,
                confidence: Confidence::Low,
                cwe_id: Some("CWE-79".into()),
                capec_id: Some("CAPEC-63".into()),
                attack_ids: vec!["T1059.007".into()],
                atlas_ids: Vec::new(),
                template_id: None,
                request_excerpt: Some(format!("GET {path_template} value={payload:?}")),
                remediation_ref: None,
            }),
        })
    } else if encoded {
        Ok(ProbeReport {
            verdict: ProbeVerdict::NotObserved,
            detail: format!("marker {token:?} reflected HTML-encoded only"),
            observation: None,
        })
    } else {
        Ok(ProbeReport {
            verdict: ProbeVerdict::NotObserved,
            detail: format!("marker {token:?} not reflected (status {})", resp.status),
            observation: None,
        })
    }
}

/// Open-redirect parameter check: supply an external marker URL as the
/// parameter value and inspect `Location`. Never follows the redirect;
/// the marker (`.invalid`) is never requested.
pub fn open_redirect(
    target: &LoopbackTarget,
    path_template: &str,
    timeout: Duration,
) -> Result<ProbeReport, NativeError> {
    fill_template(path_template)?;
    let marker = "https://mitred-native-marker.invalid/landing";
    let path = path_template.replace("{value}", &url_encode(marker));
    let resp = send(target, &Request::get(path), timeout)?;
    let location = resp.header("location").unwrap_or("");
    if (300..400).contains(&resp.status) && location == marker {
        Ok(ProbeReport {
            verdict: ProbeVerdict::Observed,
            detail: format!(
                "status {} with Location naming the supplied external marker; \
                 redirect not followed",
                resp.status
            ),
            observation: Some(Observation {
                id: "native-open-redirect".into(),
                title: "Open redirect via parameter (external Location)".into(),
                tool_id: "20019".into(),
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                cwe_id: Some("CWE-601".into()),
                capec_id: Some("CAPEC-194".into()),
                attack_ids: vec!["T1204.001".into()],
                atlas_ids: Vec::new(),
                template_id: None,
                request_excerpt: Some(format!(
                    "GET {path_template} value={marker:?} -> {} Location: {location}",
                    resp.status
                )),
                remediation_ref: None,
            }),
        })
    } else {
        Ok(ProbeReport {
            verdict: ProbeVerdict::NotObserved,
            detail: format!(
                "status {} Location: {} — external marker not honoured",
                resp.status,
                if location.is_empty() {
                    "<absent>"
                } else {
                    location
                }
            ),
            observation: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::DEFAULT_TIMEOUT;
    use crate::http::test_support::{response, spawn};

    fn decode(s: &str) -> String {
        s.replace("%3C", "<")
            .replace("%3E", ">")
            .replace("%22", "\"")
            .replace("%27", "'")
            .replace("%3A", ":")
            .replace("%2F", "/")
    }

    #[test]
    fn raw_reflection_observed_without_xss_execution_claim() {
        let origin = spawn(|req| {
            let value = decode(
                req.split("q=")
                    .nth(1)
                    .unwrap_or("")
                    .split(' ')
                    .next()
                    .unwrap_or(""),
            );
            response(
                200,
                &[("Content-Type", "text/html")],
                &format!("<p>{value}</p>"),
            )
        });
        let target = LoopbackTarget::parse(&origin).unwrap();
        let report =
            reflected_marker(&target, "/search?q={value}", "mitredtok42", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, ProbeVerdict::Observed);
        assert!(report.detail.contains("NOT claimed"));
        assert_eq!(report.observation.unwrap().confidence, Confidence::Low);
    }

    #[test]
    fn encoded_reflection_is_not_observed() {
        let origin = spawn(|req| {
            let value = decode(
                req.split("q=")
                    .nth(1)
                    .unwrap_or("")
                    .split(' ')
                    .next()
                    .unwrap_or(""),
            )
            .replace('<', "&lt;")
            .replace('>', "&gt;");
            response(
                200,
                &[("Content-Type", "text/html")],
                &format!("<p>{value}</p>"),
            )
        });
        let target = LoopbackTarget::parse(&origin).unwrap();
        let report =
            reflected_marker(&target, "/search?q={value}", "mitredtok42", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, ProbeVerdict::NotObserved);
        assert!(report.observation.is_none());
    }

    #[test]
    fn open_redirect_observed_and_never_followed() {
        let origin = spawn(|req| {
            let value = decode(
                req.split("next=")
                    .nth(1)
                    .unwrap_or("")
                    .split(' ')
                    .next()
                    .unwrap_or(""),
            );
            response(302, &[("Location", &value)], "")
        });
        let target = LoopbackTarget::parse(&origin).unwrap();
        let report = open_redirect(&target, "/go?next={value}", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, ProbeVerdict::Observed);
        assert_eq!(
            report.observation.unwrap().cwe_id.as_deref(),
            Some("CWE-601")
        );
    }

    #[test]
    fn relative_only_redirect_is_not_observed() {
        let origin = spawn(|_req| response(302, &[("Location", "/home")], ""));
        let target = LoopbackTarget::parse(&origin).unwrap();
        let report = open_redirect(&target, "/go?next={value}", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, ProbeVerdict::NotObserved);
    }
}
