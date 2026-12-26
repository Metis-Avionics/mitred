//! sqlmap-class SQL-injection *detection* heuristics.
//!
//! Detection only, proof-not-harm: bounded payload set, no extraction,
//! no dump, no stacked queries, no time-delay payloads (timing in a
//! shared CI sandbox is noise, and a sleeping fixture proves little),
//! no UNION column enumeration. A positive verdict is
//! `InjectedLikely` — a hypothesis for the verification layer / sqlmap
//! oracle to settle, never a verified finding on its own.
//!
//! Two techniques, mirroring the findings-v1 sqlmap vocabulary
//! (`error-blind`, `boolean-blind`):
//! * **Error-based**: a quote-break payload elicits a DBMS error
//!   signature absent from the baseline response.
//! * **Boolean-differential**: `AND 1=1` reproduces the baseline while
//!   `AND 1=2` diverges (status or normalised body), in numeric and
//!   string contexts.
//!
//! Clean-room note: payloads are the textbook detection probes every
//! scanner sends; error signatures are short generic DBMS error
//! substrings. No sqlmap code, payload database or fingerprint corpus
//! is copied — sqlmap is GPLv2-or-later and stays the external oracle
//! (see `docs/native-scanners.md`). DBMS dialect coverage beyond these
//! signatures, WAF evasion/tamper scripts, second-order and blind
//! extraction are recorded closures.

use crate::http::{LoopbackTarget, Request, send};
use crate::{Confidence, NativeError, Observation, Severity, url_encode};
use std::time::Duration;

/// Bounded detection payloads. Error probes break a quoted/numeric
/// context; boolean pairs are (true, false) per context. This list is
/// the whole arsenal — extending it is a reviewed change.
pub const ERROR_PAYLOADS: &[&str] = &["'", "\"", "')", "\")"];
pub const BOOLEAN_PAIRS: &[(&str, &str, &str)] = &[
    // (context, true-payload suffix, false-payload suffix) appended to
    // the caller-supplied baseline value.
    ("numeric", " AND 1=1", " AND 1=2"),
    ("string", "' AND '1'='1", "' AND '1'='2"),
    ("string-paren", "') AND ('1'='1", "') AND ('1'='2"),
];

/// Generic DBMS error substrings (lowercase-compared). Deliberately
/// short and high-signal; the long tail of dialect fingerprints is
/// sqlmap's corpus and a recorded closure here.
pub const ERROR_SIGNATURES: &[&str] = &[
    "sql syntax",
    "syntax error at or near",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlite3.operationalerror",
    "sqlite error",
    "ora-0",
    "sqlstate[",
    "postgresql",
    "mysql",
    "odbc",
    "jdbc",
    "unterminated quoted string",
    "invalid input syntax",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliVerdict {
    InjectedLikely,
    NotObserved,
    Inconclusive,
}

impl SqliVerdict {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InjectedLikely => "injected-likely",
            Self::NotObserved => "not-observed",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// One probe's evidence. Bodies are not retained — status, length and
/// the matched signature are the record (minimal evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeEvidence {
    pub technique: &'static str,
    pub payload: String,
    pub status: u16,
    pub body_len: usize,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliReport {
    pub verdict: SqliVerdict,
    /// `error-blind` / `boolean-blind` (findings-v1 vocabulary) when
    /// a technique fired.
    pub technique: Option<&'static str>,
    pub probes: Vec<ProbeEvidence>,
    pub detail: String,
}

impl SqliReport {
    /// Findings-v1-shaped observation for a likely injection, or
    /// `None` — a non-observation is not a finding and is never
    /// emitted as one. `target_param` is the kebab suffix source
    /// (e.g. `items-id`), matching the `sqlmap-<technique>-<suffix>`
    /// id rule's shape with a `native-` producer prefix.
    #[must_use]
    pub fn observation(&self, target_param: &str) -> Option<Observation> {
        if self.verdict != SqliVerdict::InjectedLikely {
            return None;
        }
        let technique = self.technique.unwrap_or("unknown");
        Some(Observation {
            id: format!("native-sqli-{technique}-{}", crate::kebab(target_param)),
            title: format!("SQL injection likely ({technique} detection heuristic)"),
            tool_id: technique.to_owned(),
            severity: Severity::High,
            // Heuristic detection, unconfirmed by oracle: medium.
            confidence: Confidence::Medium,
            cwe_id: Some("CWE-89".into()),
            capec_id: Some("CAPEC-66".into()),
            attack_ids: vec!["T1190".into()],
            atlas_ids: Vec::new(),
            template_id: None,
            request_excerpt: Some(self.detail.chars().take(2000).collect()),
            remediation_ref: None,
        })
    }
}

fn signature_in(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    ERROR_SIGNATURES
        .iter()
        .find(|sig| lower.contains(**sig))
        .copied()
}

/// Normalise a body for boolean comparison: collapse whitespace runs.
/// (Dynamic tokens — CSRF nonces, timestamps — will make baselines
/// unstable, which the double-baseline check turns into Inconclusive
/// rather than a false positive.)
fn normalise(body: &str) -> String {
    body.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn similar(a_status: u16, a_body: &str, b_status: u16, b_body: &str) -> bool {
    a_status == b_status && normalise(a_body) == normalise(b_body)
}

/// Run detection against one parameter of a loopback fixture.
///
/// `path_template` must contain exactly one `{value}` placeholder,
/// e.g. `/item?id={value}`; `baseline_value` is a known-good value
/// (e.g. `1`). At most `2 + 4 + 6 = 12` requests are issued.
pub fn detect(
    target: &LoopbackTarget,
    path_template: &str,
    baseline_value: &str,
    timeout: Duration,
) -> Result<SqliReport, NativeError> {
    if path_template.matches("{value}").count() != 1 || !path_template.starts_with('/') {
        return Err(NativeError::Malformed(format!(
            "path template {path_template:?} must be origin-form with exactly one {{value}}"
        )));
    }
    let mut probes: Vec<ProbeEvidence> = Vec::new();
    let fetch = |technique: &'static str,
                 payload: &str,
                 probes: &mut Vec<ProbeEvidence>|
     -> Result<(u16, String), NativeError> {
        let path = path_template.replace("{value}", &url_encode(payload));
        let resp = send(target, &Request::get(path), timeout)?;
        probes.push(ProbeEvidence {
            technique,
            payload: payload.to_owned(),
            status: resp.status,
            body_len: resp.body.len(),
            signature: signature_in(&resp.body).map(str::to_owned),
        });
        Ok((resp.status, resp.body))
    };

    // Double baseline: an unstable fixture cannot support a boolean
    // differential, and an error signature already in the baseline
    // cannot support error-based detection.
    let (base_status, base_body) = fetch("baseline", baseline_value, &mut probes)?;
    let (base2_status, base2_body) = fetch("baseline", baseline_value, &mut probes)?;
    let baseline_stable = similar(base_status, &base_body, base2_status, &base2_body);
    let baseline_signature = signature_in(&base_body);

    // ── Error-based ──
    for payload in ERROR_PAYLOADS {
        let value = format!("{baseline_value}{payload}");
        let (_status, body) = fetch("error-blind", &value, &mut probes)?;
        if let Some(sig) = signature_in(&body)
            && baseline_signature != Some(sig)
        {
            return Ok(SqliReport {
                verdict: SqliVerdict::InjectedLikely,
                technique: Some("error-blind"),
                detail: format!(
                    "payload {value:?} elicited DBMS error signature {sig:?} absent from baseline"
                ),
                probes,
            });
        }
    }

    // ── Boolean-differential ──
    if !baseline_stable {
        return Ok(SqliReport {
            verdict: SqliVerdict::Inconclusive,
            technique: None,
            detail: "baseline responses differ between identical requests; \
                     boolean differential cannot be judged on an unstable fixture"
                .into(),
            probes,
        });
    }
    for (context, true_suffix, false_suffix) in BOOLEAN_PAIRS {
        let true_value = format!("{baseline_value}{true_suffix}");
        let false_value = format!("{baseline_value}{false_suffix}");
        let (t_status, t_body) = fetch("boolean-blind", &true_value, &mut probes)?;
        let (f_status, f_body) = fetch("boolean-blind", &false_value, &mut probes)?;
        let true_like_baseline = similar(base_status, &base_body, t_status, &t_body);
        let false_diverges = !similar(base_status, &base_body, f_status, &f_body);
        if true_like_baseline && false_diverges {
            return Ok(SqliReport {
                verdict: SqliVerdict::InjectedLikely,
                technique: Some("boolean-blind"),
                detail: format!(
                    "{context} context: {true_value:?} reproduces baseline, \
                     {false_value:?} diverges"
                ),
                probes,
            });
        }
    }

    Ok(SqliReport {
        verdict: SqliVerdict::NotObserved,
        technique: None,
        detail: "no error signature and no boolean differential observed \
                 within the bounded payload set (absence of observation, \
                 not proof of safety)"
            .into(),
        probes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::DEFAULT_TIMEOUT;
    use crate::http::test_support::{response, spawn};

    /// Vulnerable fixture: string-concatenated "query" over an in-test
    /// table. A quote breaks it (DBMS-style error), `AND 1=2` empties
    /// the result. This models fixture-class behaviour only.
    fn vulnerable_origin() -> String {
        spawn(|req| {
            let value = req
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .split("id=")
                .nth(1)
                .unwrap_or("")
                .to_owned();
            let decoded = value
                .replace("%20", " ")
                .replace("%27", "'")
                .replace("%3D", "=");
            if decoded.matches('\'').count() % 2 == 1 {
                return response(
                    500,
                    &[("Content-Type", "text/plain")],
                    "sqlite3.OperationalError: unrecognized token",
                );
            }
            if decoded.contains("AND 1=2") || decoded.contains("AND '1'='2") {
                return response(
                    200,
                    &[("Content-Type", "application/json")],
                    "{\"items\":[]}",
                );
            }
            response(
                200,
                &[("Content-Type", "application/json")],
                "{\"items\":[{\"id\":1,\"name\":\"widget\"}]}",
            )
        })
    }

    /// Safe fixture: parameterised lookup; every value is just a key.
    fn safe_origin() -> String {
        spawn(|req| {
            if req.contains("id=1 ") || req.contains("id=1 HTTP") {
                response(
                    200,
                    &[("Content-Type", "application/json")],
                    "{\"items\":[{\"id\":1,\"name\":\"widget\"}]}",
                )
            } else {
                response(
                    200,
                    &[("Content-Type", "application/json")],
                    "{\"items\":[]}",
                )
            }
        })
    }

    #[test]
    fn error_based_detection_fires_on_vulnerable_fixture() {
        let target = LoopbackTarget::parse(&vulnerable_origin()).unwrap();
        let report = detect(&target, "/item?id={value}", "1", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, SqliVerdict::InjectedLikely);
        assert_eq!(report.technique, Some("error-blind"));
        let obs = report.observation("item-id").unwrap();
        assert_eq!(obs.cwe_id.as_deref(), Some("CWE-89"));
        assert_eq!(obs.tool_id, "error-blind");
    }

    #[test]
    fn boolean_differential_fires_when_errors_are_suppressed() {
        // Vulnerable but error-swallowing: quote yields the empty set,
        // boolean pair still differentials.
        let origin = spawn(|req| {
            let decoded = req
                .replace("%20", " ")
                .replace("%27", "'")
                .replace("%3D", "=");
            if decoded.contains("AND 1=2") || decoded.contains("AND '1'='2") {
                response(200, &[], "{\"items\":[]}")
            } else if decoded.contains("id=1") {
                response(200, &[], "{\"items\":[{\"id\":1}]}")
            } else {
                response(200, &[], "{\"items\":[]}")
            }
        });
        let target = LoopbackTarget::parse(&origin).unwrap();
        let report = detect(&target, "/item?id={value}", "1", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, SqliVerdict::InjectedLikely);
        assert_eq!(report.technique, Some("boolean-blind"));
    }

    #[test]
    fn safe_fixture_is_not_observed_and_emits_no_finding() {
        let target = LoopbackTarget::parse(&safe_origin()).unwrap();
        let report = detect(&target, "/item?id={value}", "1", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, SqliVerdict::NotObserved);
        assert!(report.observation("item-id").is_none());
        assert!(report.probes.len() <= 12, "bounded payload set");
    }

    #[test]
    fn unstable_baseline_is_inconclusive_not_a_false_positive() {
        let counter = std::sync::atomic::AtomicUsize::new(0);
        let origin = spawn(move |_req| {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            response(200, &[], &format!("{{\"nonce\":{n}}}"))
        });
        let target = LoopbackTarget::parse(&origin).unwrap();
        let report = detect(&target, "/item?id={value}", "1", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(report.verdict, SqliVerdict::Inconclusive);
    }

    #[test]
    fn malformed_path_template_refused() {
        let target = LoopbackTarget::parse("http://127.0.0.1:9").unwrap();
        assert!(matches!(
            detect(&target, "/item?id=1", "1", DEFAULT_TIMEOUT),
            Err(NativeError::Malformed(_))
        ));
    }
}
