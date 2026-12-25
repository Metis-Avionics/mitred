//! Nuclei template-subset executor over pinned upstream YAML.
//!
//! Templates stay **data**: the curated corpus (`templates/nuclei`,
//! pinned to `nuclei-templates @ c57c4bb2…`) is executed natively for
//! the documented subset, and everything outside it is recorded
//! [`TemplateOutcome::Unsupported`] with reasons — never silently
//! passed, never approximated. That honesty is the whole design: a
//! regex/DSL/flow template this executor cannot run must read as
//! "not run", not as "no finding".
//!
//! Supported subset:
//! * top level: `id`, `info` (`name`, `severity`, `tags`,
//!   `classification.cwe-id`/`capec-id`), `http` request list.
//! * request: `method` (GET/POST/PUT/DELETE/HEAD/PATCH), `path` list
//!   with `{{BaseURL}}` substitution only, `headers` map, `body`,
//!   `matchers`, `matchers-condition` (and/or), `stop-at-first-match`.
//! * matchers: `word` (part body/header/all, condition and/or,
//!   negative, case-insensitive), `regex` (same part/condition/
//!   negative/case-insensitive shape), `status`, and header matchers
//!   expressed as `word`/`regex` with `part: header`.
//!
//! Unsupported-with-reason (non-exhaustive, detected structurally):
//! dsl/binary/size matchers, extractors, `raw` requests,
//! `payloads`/fuzzing, `flow`, non-HTTP protocols (dns/ssl/tcp/code/
//! headless/file/network/websocket), variables/helpers (`{{rand…}}`,
//! `{{Hostname}}`, …), redirect following (`host-redirects`,
//! `max-redirects`), req-condition, race/attack modes, and regex
//! patterns the adopted engine cannot compile (Go-RE2 features with
//! no Rust-`regex` equivalent — recorded, never approximated).
//!
//! Regex dependency (adopted 2026-12-18, Leo's outstanding-work
//! directive; evaluation in `docs/native-scanners.md` §2.3):
//! `regex =1.13.2` exact-pinned — MIT OR Apache-2.0, maintained
//! (BurntSushi), linear-time finite-automata matching (no
//! backtracking, so no ReDoS surface on template/response pairs),
//! and already resolved in the workspace lockfile via `spareval`, so
//! the direct pin adds no new supply-chain node. Patterns compile at
//! parse time under explicit size bounds; a pattern that does not
//! compile makes the template `Unsupported`-with-reason and issues
//! zero requests. `serde_yaml =0.9.34` (deprecated upstream) parses
//! the YAML; the subset walk is over `serde_yaml::Value` so unknown
//! structure is *seen* and recorded, not dropped by a strict struct.

use crate::http::{CapturedResponse, LoopbackTarget, Request, send};
use crate::{Confidence, NativeError, Observation, Severity, kebab};
use serde_yaml::Value;
use std::time::Duration;

/// Hard bound on requests one template may issue (paths × requests).
pub const MAX_TEMPLATE_REQUESTS: usize = 64;

/// Hard bound on regex patterns in one matcher.
pub const MAX_REGEX_PATTERNS: usize = 64;

/// Hard bound on one regex pattern's length (chars).
pub const MAX_REGEX_PATTERN_LEN: usize = 4096;

/// Compiled-regex size bound (bytes) — a template pattern that needs
/// more is `Unsupported`-with-reason, never a memory lever.
pub const MAX_REGEX_COMPILED_SIZE: usize = 1 << 20;

/// A parsed template: identity + either an executable subset plan or
/// the recorded reasons it is unsupported.
#[derive(Debug, Clone, PartialEq)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub tags: Vec<String>,
    pub cwe_id: Option<String>,
    pub capec_id: Option<String>,
    pub plan: Result<Vec<TemplateRequest>, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TemplateRequest {
    pub method: String,
    /// Paths with `{{BaseURL}}` already stripped to origin-form.
    pub paths: Vec<String>,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub matchers: Vec<Matcher>,
    pub matchers_and: bool,
    pub stop_at_first_match: bool,
}

#[derive(Debug, Clone)]
pub enum Matcher {
    Word {
        part: Part,
        words: Vec<String>,
        and: bool,
        negative: bool,
        case_insensitive: bool,
    },
    Regex {
        part: Part,
        /// Compiled at parse time under [`MAX_REGEX_COMPILED_SIZE`];
        /// an uncompilable pattern never reaches execution.
        patterns: Vec<regex::Regex>,
        and: bool,
        negative: bool,
    },
    Status {
        codes: Vec<u16>,
        negative: bool,
    },
}

/// Equality by value: compiled regexes compare by pattern text
/// (`regex::Regex` itself is not `PartialEq`).
impl PartialEq for Matcher {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Word {
                    part: p1,
                    words: w1,
                    and: a1,
                    negative: n1,
                    case_insensitive: c1,
                },
                Self::Word {
                    part: p2,
                    words: w2,
                    and: a2,
                    negative: n2,
                    case_insensitive: c2,
                },
            ) => p1 == p2 && w1 == w2 && a1 == a2 && n1 == n2 && c1 == c2,
            (
                Self::Regex {
                    part: p1,
                    patterns: r1,
                    and: a1,
                    negative: n1,
                },
                Self::Regex {
                    part: p2,
                    patterns: r2,
                    and: a2,
                    negative: n2,
                },
            ) => {
                p1 == p2
                    && a1 == a2
                    && n1 == n2
                    && r1.len() == r2.len()
                    && r1.iter().zip(r2).all(|(x, y)| x.as_str() == y.as_str())
            }
            (
                Self::Status {
                    codes: c1,
                    negative: n1,
                },
                Self::Status {
                    codes: c2,
                    negative: n2,
                },
            ) => c1 == c2 && n1 == n2,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Body,
    Header,
    All,
}

/// Execution outcome. `Unsupported` and `Error` are first-class
/// results, distinct from `NotMatched` — conflating them would
/// fabricate a clean scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateOutcome {
    Matched {
        observation: Box<Observation>,
        /// `METHOD path -> status` of the matching request.
        evidence: String,
        requests_sent: usize,
    },
    NotMatched {
        template_id: String,
        requests_sent: usize,
    },
    Unsupported {
        template_id: String,
        reasons: Vec<String>,
    },
    Error {
        template_id: String,
        detail: String,
    },
}

fn as_str(v: &Value) -> Option<&str> {
    v.as_str()
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_mapping().and_then(|m| m.get(Value::from(key)))
}

fn keys(v: &Value) -> Vec<String> {
    v.as_mapping()
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Parse one template YAML document into identity + subset plan.
/// YAML syntax errors are typed; structural unsupportedness is data
/// in `plan: Err(reasons)`, sorted and deduplicated for determinism.
pub fn parse_template(yaml: &str) -> Result<Template, NativeError> {
    let doc: Value =
        serde_yaml::from_str(yaml).map_err(|e| NativeError::TemplateParse(e.to_string()))?;
    let id = get(&doc, "id")
        .and_then(as_str)
        .ok_or_else(|| NativeError::TemplateParse("template has no string `id`".into()))?
        .to_owned();
    let info = get(&doc, "info").cloned().unwrap_or(Value::Null);
    let name = get(&info, "name")
        .and_then(as_str)
        .unwrap_or(&id)
        .to_owned();
    let severity = get(&info, "severity")
        .and_then(as_str)
        .map_or(Severity::Unknown, Severity::parse);
    let tags = get(&info, "tags")
        .and_then(as_str)
        .map(|t| {
            t.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let classification = get(&info, "classification").cloned().unwrap_or(Value::Null);
    let cwe_id = classification_id(&classification, "cwe-id", "CWE");
    let capec_id = classification_id(&classification, "capec-id", "CAPEC");

    let mut reasons: Vec<String> = Vec::new();
    for key in keys(&doc) {
        match key.as_str() {
            "id" | "info" | "http" => {}
            // `requests:` is the pre-v3 alias; the pinned corpus uses http.
            other => reasons.push(format!("top-level `{other}` is outside the subset")),
        }
    }
    let plan = match get(&doc, "http") {
        None => {
            reasons.push("no `http` request list (non-HTTP template)".into());
            Err(reasons)
        }
        Some(http) => match http.as_sequence() {
            None => {
                reasons.push("`http` is not a request list".into());
                Err(reasons)
            }
            Some(requests) => {
                let mut plan = Vec::new();
                for (i, req) in requests.iter().enumerate() {
                    match parse_request(req) {
                        Ok(parsed) => plan.push(parsed),
                        Err(mut r) => {
                            reasons.append(
                                &mut r.iter_mut().map(|s| format!("http[{i}]: {s}")).collect(),
                            );
                        }
                    }
                }
                if requests.is_empty() {
                    reasons.push(
                        "`http` request list is empty: a template that issues \
                                  zero requests cannot return NotMatched"
                            .into(),
                    );
                }
                let total: usize = plan.iter().map(|r| r.paths.len()).sum();
                if total > MAX_TEMPLATE_REQUESTS {
                    reasons.push(format!(
                        "template would issue {total} requests > bound {MAX_TEMPLATE_REQUESTS}"
                    ));
                }
                if reasons.is_empty() {
                    Ok(plan)
                } else {
                    Err(reasons)
                }
            }
        },
    };
    let plan = plan.map_err(|mut reasons| {
        reasons.sort();
        reasons.dedup();
        reasons
    });
    Ok(Template {
        id,
        name,
        severity,
        tags,
        cwe_id,
        capec_id,
        plan,
    })
}

/// `cwe-id: CWE-89` or `cwe-id: CWE-346,CWE-942` (first id wins, the
/// findings-v1 observation carries one) or a YAML sequence.
fn classification_id(classification: &Value, key: &str, prefix: &str) -> Option<String> {
    let raw = get(classification, key)?;
    let first = match raw {
        Value::String(s) => s.split(',').next().unwrap_or("").trim().to_owned(),
        Value::Sequence(seq) => seq.first().and_then(as_str).unwrap_or("").trim().to_owned(),
        _ => return None,
    };
    // Strict shape: `CWE-89` or bare `89`. Digit-scavenging a
    // malformed value would invent an id (`CWE-89x123` -> CWE-89123).
    let digits = first.strip_prefix(&format!("{prefix}-")).unwrap_or(&first);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        None
    } else {
        Some(format!("{prefix}-{digits}"))
    }
}

fn parse_request(req: &Value) -> Result<TemplateRequest, Vec<String>> {
    let mut reasons = Vec::new();
    for key in keys(req) {
        match key.as_str() {
            "method"
            | "path"
            | "headers"
            | "body"
            | "matchers"
            | "matchers-condition"
            | "stop-at-first-match" => {}
            other => reasons.push(format!("`{other}` is outside the subset")),
        }
    }
    let method = match get(req, "method") {
        None => "GET".to_string(),
        Some(v) => match as_str(v) {
            Some(m) => m.to_ascii_uppercase(),
            None => {
                reasons.push("`method` is not a string".into());
                String::new()
            }
        },
    };
    if !matches!(
        method.as_str(),
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "PATCH"
    ) {
        reasons.push(format!("method {method:?} is outside the subset"));
    }
    if matches!(method.as_str(), "PUT" | "PATCH" | "DELETE") {
        // Write-template hold-back parity with Plessor test_writes=false:
        // state-changing templates are unsupported here, never sent on
        // every run (CAP lane, 2026-12-25). POST remains for search/
        // probe shapes in the curated corpus.
        reasons.push(format!(
            "method {method:?} is a write method held back (unsupported, zero requests)"
        ));
    }
    let mut paths = Vec::new();
    match get(req, "path").and_then(Value::as_sequence) {
        None => reasons.push("no `path` list".into()),
        Some(list) => {
            for entry in list {
                match entry.as_str() {
                    None => reasons.push("non-string path entry".into()),
                    Some(raw) => match strip_base_url(raw) {
                        Ok(path) => paths.push(path),
                        Err(r) => reasons.push(r),
                    },
                }
            }
        }
    }
    if paths.is_empty() && reasons.is_empty() {
        reasons.push("`path` list is empty".into());
    }
    let mut headers = Vec::new();
    if get(req, "headers").is_some() && get(req, "headers").and_then(Value::as_mapping).is_none() {
        reasons.push("`headers` is not a mapping".into());
    }
    if let Some(map) = get(req, "headers").and_then(Value::as_mapping) {
        for (k, v) in map {
            match (k.as_str(), v.as_str()) {
                (Some(name), Some(value)) => {
                    if value.contains("{{") {
                        reasons.push(format!(
                            "header {name:?} uses a template variable (outside the subset)"
                        ));
                    } else {
                        headers.push((name.to_owned(), value.to_owned()));
                    }
                }
                _ => reasons.push("non-string header name/value".into()),
            }
        }
    }
    // Deterministic header order regardless of YAML mapping order.
    headers.sort();
    if get(req, "body").is_some() && get(req, "body").and_then(as_str).is_none() {
        reasons.push("`body` is not a string".into());
    }
    let body = get(req, "body").and_then(as_str).map(str::to_owned);
    if body.as_deref().is_some_and(|b| b.contains("{{")) {
        reasons.push("body uses a template variable (outside the subset)".into());
    }
    let matchers_and = match get(req, "matchers-condition") {
        None => false,
        Some(v) => match as_str(v) {
            Some("or") => false,
            Some("and") => true,
            Some(other) => {
                reasons.push(format!(
                    "matchers-condition {other:?} is outside the subset"
                ));
                false
            }
            None => {
                reasons.push("`matchers-condition` is not a string".into());
                false
            }
        },
    };
    let stop_at_first_match = match get(req, "stop-at-first-match") {
        None => false,
        Some(v) => match v.as_bool() {
            Some(b) => b,
            None => {
                reasons.push("`stop-at-first-match` is not a bool".into());
                false
            }
        },
    };
    let mut matchers = Vec::new();
    match get(req, "matchers").and_then(Value::as_sequence) {
        None => reasons.push("no `matchers` list".into()),
        Some(list) => {
            if list.is_empty() {
                // Empty matchers under `and` would vacuously match
                // every response; under `or` they match nothing.
                // Either way the template is malformed.
                reasons.push("`matchers` list is empty".into());
            }
            for (i, m) in list.iter().enumerate() {
                match parse_matcher(m) {
                    Ok(matcher) => matchers.push(matcher),
                    Err(r) => reasons.push(format!("matchers[{i}]: {r}")),
                }
            }
        }
    }
    if reasons.is_empty() {
        Ok(TemplateRequest {
            method,
            paths,
            headers,
            body,
            matchers,
            matchers_and,
            stop_at_first_match,
        })
    } else {
        Err(reasons)
    }
}

/// `{{BaseURL}}/healthz` → `/healthz`; bare `{{BaseURL}}` → `/`.
/// Any other `{{…}}` variable is unsupported-with-reason.
fn strip_base_url(raw: &str) -> Result<String, String> {
    let Some(rest) = raw.strip_prefix("{{BaseURL}}") else {
        return Err(format!(
            "path {raw:?} does not start with {{{{BaseURL}}}} (outside the subset)"
        ));
    };
    if rest.contains("{{") {
        return Err(format!(
            "path {raw:?} uses a template variable beyond {{{{BaseURL}}}}"
        ));
    }
    if rest.is_empty() {
        Ok("/".into())
    } else if rest.starts_with('/') {
        Ok(rest.to_owned())
    } else {
        Err(format!(
            "path {raw:?} is not origin-form after {{{{BaseURL}}}}"
        ))
    }
}

fn matcher_part(m: &Value) -> Result<Part, String> {
    match get(m, "part") {
        None => Ok(Part::Body),
        Some(v) => match as_str(v) {
            Some("body") => Ok(Part::Body),
            Some("header") => Ok(Part::Header),
            Some("all") => Ok(Part::All),
            Some(other) => Err(format!("matcher part {other:?} outside the subset")),
            None => Err("matcher `part` is not a string".into()),
        },
    }
}

fn matcher_condition(m: &Value) -> Result<bool, String> {
    match get(m, "condition") {
        None => Ok(false),
        Some(v) => match as_str(v) {
            Some("or") => Ok(false),
            Some("and") => Ok(true),
            Some(other) => Err(format!("matcher condition {other:?} outside subset")),
            None => Err("matcher `condition` is not a string".into()),
        },
    }
}

fn matcher_bool(m: &Value, key: &str) -> Result<bool, String> {
    match get(m, key) {
        None => Ok(false),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("matcher `{key}` is not a bool")),
    }
}

fn matcher_strings(m: &Value, key: &str) -> Result<Vec<String>, String> {
    let seq = get(m, key)
        .and_then(Value::as_sequence)
        .ok_or_else(|| format!("matcher `{key}` is not a list"))?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let text = item
            .as_str()
            .ok_or_else(|| format!("matcher `{key}` entry is not a string"))?;
        if text.is_empty() {
            return Err(format!(
                "matcher `{key}` entry is empty (an empty word matches everything)"
            ));
        }
        out.push(text.to_owned());
    }
    Ok(out)
}

fn parse_matcher(m: &Value) -> Result<Matcher, String> {
    let kind = get(m, "type").and_then(as_str).unwrap_or("");
    let negative = matcher_bool(m, "negative")?;
    match kind {
        "word" => {
            for key in keys(m) {
                match key.as_str() {
                    "type" | "part" | "words" | "condition" | "negative" | "case-insensitive"
                    | "name" => {}
                    other => return Err(format!("word matcher key `{other}` outside the subset")),
                }
            }
            let part = matcher_part(m)?;
            let words: Vec<String> = matcher_strings(m, "words")?;
            if words.is_empty() {
                return Err("word matcher with no words".into());
            }
            let and = matcher_condition(m)?;
            Ok(Matcher::Word {
                part,
                words,
                and,
                negative,
                case_insensitive: matcher_bool(m, "case-insensitive")?,
            })
        }
        "regex" => {
            for key in keys(m) {
                match key.as_str() {
                    "type" | "part" | "regex" | "condition" | "negative" | "case-insensitive"
                    | "name" => {}
                    other => return Err(format!("regex matcher key `{other}` outside the subset")),
                }
            }
            let part = matcher_part(m)?;
            let raw_patterns: Vec<String> = matcher_strings(m, "regex")?;
            if raw_patterns.is_empty() {
                return Err("regex matcher with no patterns".into());
            }
            if raw_patterns.len() > MAX_REGEX_PATTERNS {
                return Err(format!(
                    "regex matcher carries {} patterns > bound {MAX_REGEX_PATTERNS}",
                    raw_patterns.len()
                ));
            }
            let case_insensitive = matcher_bool(m, "case-insensitive")?;
            let mut patterns = Vec::with_capacity(raw_patterns.len());
            for raw in &raw_patterns {
                if raw.chars().count() > MAX_REGEX_PATTERN_LEN {
                    return Err(format!(
                        "regex pattern exceeds {MAX_REGEX_PATTERN_LEN} chars (outside the subset bounds)"
                    ));
                }
                let pattern = if case_insensitive {
                    format!("(?i){raw}")
                } else {
                    raw.clone()
                };
                // Compile at parse time, size-bounded: a pattern the
                // adopted engine cannot compile (or that needs more
                // than the bound) is Unsupported-with-reason and the
                // template issues zero requests — never approximated.
                let compiled = regex::RegexBuilder::new(&pattern)
                    .size_limit(MAX_REGEX_COMPILED_SIZE)
                    .dfa_size_limit(MAX_REGEX_COMPILED_SIZE)
                    .build()
                    .map_err(|e| {
                        format!("regex pattern {raw:?} does not compile in the subset engine: {e}")
                    })?;
                patterns.push(compiled);
            }
            Ok(Matcher::Regex {
                part,
                patterns,
                and: matcher_condition(m)?,
                negative,
            })
        }
        "status" => {
            for key in keys(m) {
                match key.as_str() {
                    "type" | "status" | "negative" | "name" => {}
                    other => {
                        return Err(format!("status matcher key `{other}` outside the subset"));
                    }
                }
            }
            let seq = get(m, "status")
                .and_then(Value::as_sequence)
                .ok_or("status matcher `status` is not a list")?;
            let mut codes: Vec<u16> = Vec::with_capacity(seq.len());
            for entry in seq {
                let code = entry
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|c| (100..=599).contains(c))
                    .ok_or("status matcher code is not an HTTP status (100..=599)")?;
                codes.push(code);
            }
            if codes.is_empty() {
                return Err("status matcher with no codes".into());
            }
            Ok(Matcher::Status { codes, negative })
        }
        other => Err(format!(
            "matcher type {other:?} is outside the subset (word/regex/status only)"
        )),
    }
}

fn part_text(part: Part, resp: &CapturedResponse) -> String {
    match part {
        Part::Body => resp.body.clone(),
        Part::Header => resp.header_block(),
        Part::All => format!("{}\n{}", resp.header_block(), resp.body),
    }
}

fn matcher_hits(matcher: &Matcher, resp: &CapturedResponse) -> bool {
    let hit = match matcher {
        Matcher::Status { codes, .. } => codes.contains(&resp.status),
        Matcher::Regex {
            part,
            patterns,
            and,
            ..
        } => {
            let haystack = part_text(*part, resp);
            if *and {
                patterns.iter().all(|p| p.is_match(&haystack))
            } else {
                patterns.iter().any(|p| p.is_match(&haystack))
            }
        }
        Matcher::Word {
            part,
            words,
            and,
            case_insensitive,
            ..
        } => {
            let haystack = part_text(*part, resp);
            let (haystack, words): (String, Vec<String>) = if *case_insensitive {
                (
                    haystack.to_ascii_lowercase(),
                    words.iter().map(|w| w.to_ascii_lowercase()).collect(),
                )
            } else {
                (haystack, words.clone())
            };
            if *and {
                words.iter().all(|w| haystack.contains(w.as_str()))
            } else {
                words.iter().any(|w| haystack.contains(w.as_str()))
            }
        }
    };
    let negative = match matcher {
        Matcher::Word { negative, .. }
        | Matcher::Regex { negative, .. }
        | Matcher::Status { negative, .. } => *negative,
    };
    hit != negative
}

/// Execute a parsed template against a loopback target. Unsupported
/// templates issue **zero** requests. Transport failure is `Error`,
/// never `NotMatched`.
pub fn execute(template: &Template, target: &LoopbackTarget, timeout: Duration) -> TemplateOutcome {
    let plan = match &template.plan {
        Ok(plan) => plan,
        Err(reasons) => {
            return TemplateOutcome::Unsupported {
                template_id: template.id.clone(),
                reasons: reasons.clone(),
            };
        }
    };
    let mut requests_sent = 0usize;
    for req in plan {
        for path in &req.paths {
            let request = Request {
                method: req.method.clone(),
                path: path.clone(),
                headers: req.headers.clone(),
                body: req.body.clone(),
            };
            requests_sent += 1;
            let resp = match send(target, &request, timeout) {
                Ok(resp) => resp,
                Err(e) => {
                    return TemplateOutcome::Error {
                        template_id: template.id.clone(),
                        detail: e.to_string(),
                    };
                }
            };
            let matched = if req.matchers_and {
                req.matchers.iter().all(|m| matcher_hits(m, &resp))
            } else {
                req.matchers.iter().any(|m| matcher_hits(m, &resp))
            };
            if matched {
                let evidence = format!("{} {} -> {}", req.method, path, resp.status);
                return TemplateOutcome::Matched {
                    observation: Box::new(Observation {
                        id: format!("native-nuclei-{}", kebab(&template.id)),
                        title: template.name.clone(),
                        tool_id: template.id.clone(),
                        severity: template.severity,
                        // Template match = the corpus's claim, graded
                        // medium until oracle agreement is measured.
                        confidence: Confidence::Medium,
                        cwe_id: template.cwe_id.clone(),
                        capec_id: template.capec_id.clone(),
                        attack_ids: Vec::new(),
                        atlas_ids: Vec::new(),
                        template_id: Some(template.id.clone()),
                        request_excerpt: Some(evidence.clone()),
                        remediation_ref: None,
                    }),
                    evidence,
                    requests_sent,
                };
            }
            if req.stop_at_first_match {
                // Nuclei semantics: stop after first match only; a
                // non-match continues to the next path. Nothing to do.
            }
        }
    }
    TemplateOutcome::NotMatched {
        template_id: template.id.clone(),
        requests_sent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::DEFAULT_TIMEOUT;
    use crate::http::test_support::{response, spawn};

    const CONTRACT: &str = r#"
id: mitred-serve-contract
info:
  name: mitred-serve health contract
  author: mitred
  severity: info
  tags: mitred,contract,health
http:
  - method: GET
    path:
      - "{{BaseURL}}/healthz"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - '"status":"ok"'
          - '"service":"mitred-serve"'
        condition: and
"#;

    #[test]
    fn authored_contract_template_matches_loopback_fixture() {
        let origin = spawn(|req| {
            assert!(req.starts_with("GET /healthz "));
            response(
                200,
                &[("Content-Type", "application/json")],
                r#"{"status":"ok","service":"mitred-serve"}"#,
            )
        });
        let template = parse_template(CONTRACT).unwrap();
        assert!(template.plan.is_ok(), "{:?}", template.plan);
        let target = LoopbackTarget::parse(&origin).unwrap();
        match execute(&template, &target, DEFAULT_TIMEOUT) {
            TemplateOutcome::Matched {
                observation,
                requests_sent,
                ..
            } => {
                assert_eq!(observation.id, "native-nuclei-mitred-serve-contract");
                assert_eq!(
                    observation.template_id.as_deref(),
                    Some("mitred-serve-contract")
                );
                assert_eq!(requests_sent, 1);
            }
            other => panic!("expected Matched, got {other:?}"),
        }
    }

    #[test]
    fn non_matching_fixture_is_not_matched_not_clean_claim() {
        let origin = spawn(|_req| response(404, &[], "nope"));
        let template = parse_template(CONTRACT).unwrap();
        let target = LoopbackTarget::parse(&origin).unwrap();
        assert!(matches!(
            execute(&template, &target, DEFAULT_TIMEOUT),
            TemplateOutcome::NotMatched {
                requests_sent: 1,
                ..
            }
        ));
    }

    #[test]
    fn regex_matcher_template_matches_and_negative_regex_holds() {
        // Shape of the pinned basic-auth-detect matcher lane (regex
        // header + status, and-condition) without its extractor.
        let yaml = r#"
id: basic-auth-detect
info:
  name: Basic Auth Detection
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}"]
    matchers-condition: and
    matchers:
      - type: regex
        part: header
        regex: ["(?i)www-authenticate: basic"]
      - type: status
        status: [401]
"#;
        let origin =
            spawn(|_req| response(401, &[("WWW-Authenticate", "Basic realm=\"x\"")], "auth"));
        let template = parse_template(yaml).unwrap();
        assert!(template.plan.is_ok(), "{:?}", template.plan);
        let target = LoopbackTarget::parse(&origin).unwrap();
        match execute(&template, &target, DEFAULT_TIMEOUT) {
            TemplateOutcome::Matched { observation, .. } => {
                assert_eq!(observation.id, "native-nuclei-basic-auth-detect");
                assert_eq!(
                    observation.template_id.as_deref(),
                    Some("basic-auth-detect")
                );
            }
            other => panic!("expected Matched, got {other:?}"),
        }
        // Negative regex: absence of the pattern is the match.
        let yaml = yaml.replace(
            "regex: [\"(?i)www-authenticate: basic\"]",
            "regex: [\"(?i)www-authenticate: bearer\"]\n        negative: true",
        );
        let origin =
            spawn(|_req| response(401, &[("WWW-Authenticate", "Basic realm=\"x\"")], "auth"));
        let template = parse_template(&yaml).unwrap();
        let target = LoopbackTarget::parse(&origin).unwrap();
        assert!(matches!(
            execute(&template, &target, DEFAULT_TIMEOUT),
            TemplateOutcome::Matched { .. }
        ));
    }

    #[test]
    fn uncompilable_regex_recorded_unsupported_and_issues_no_requests() {
        // A pattern the adopted engine cannot compile (backreference:
        // Go RE2 rejects it too; lookahead likewise) is
        // Unsupported-with-reason, never approximated, zero requests.
        let yaml = r#"
id: bad-regex
info: {name: x, severity: low}
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: regex
        part: body
        regex: ["(a)\\1"]
"#;
        let template = parse_template(yaml).unwrap();
        let reasons = template.plan.as_ref().unwrap_err();
        assert!(
            reasons.iter().any(|r| r.contains("does not compile")),
            "reasons: {reasons:?}"
        );
        let target = LoopbackTarget::parse("http://127.0.0.1:9").unwrap();
        assert!(matches!(
            execute(&template, &target, DEFAULT_TIMEOUT),
            TemplateOutcome::Unsupported { .. }
        ));
    }

    #[test]
    fn extractor_template_still_unsupported_and_issues_no_requests() {
        // Shape of the pinned basic-auth-detect / error-based-sqli class:
        // the regex matcher is in-subset now, the extractor is not.
        let yaml = r#"
id: basic-auth-detect
info:
  name: Basic Auth Detection
  severity: info
  tags: tech,basic,auth,discovery
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers-condition: and
    matchers:
      - type: regex
        part: header
        regex:
          - "(?i)www-authenticate: basic"
      - type: status
        status: [401]
    extractors:
      - type: regex
        part: header
        regex: ['(?i)www-authenticate: (basic.*)']
"#;
        let template = parse_template(yaml).unwrap();
        let reasons = template.plan.as_ref().unwrap_err();
        assert!(
            reasons.iter().any(|r| r.contains("extractors")),
            "reasons: {reasons:?}"
        );
        assert!(
            !reasons.iter().any(|r| r.contains("matcher type")),
            "the regex matcher itself is in-subset: {reasons:?}"
        );
        // Unsupported executes zero requests: point at a dead port and
        // still get Unsupported, not a transport Error.
        let target = LoopbackTarget::parse("http://127.0.0.1:9").unwrap();
        assert!(matches!(
            execute(&template, &target, DEFAULT_TIMEOUT),
            TemplateOutcome::Unsupported { .. }
        ));
    }

    #[test]
    fn flow_payloads_and_dsl_templates_unsupported_with_reasons() {
        for yaml in [
            // directory-listing shape: flow + dsl + xpath extractor
            "id: directory-listing\ninfo: {name: x, severity: low}\nflow: |\n  http(1);\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}']\n    matchers:\n      - type: dsl\n        dsl: ['status_code == 200']\n",
            // generic-env shape: payloads + regex
            "id: generic-env\ninfo: {name: x, severity: high, classification: {cwe-id: CWE-552}}\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}{{paths}}']\n    payloads: {paths: ['/.env']}\n    matchers:\n      - type: regex\n        part: body\n        regex: ['KEY=']\n",
            // cors-misconfig shape: raw + payloads + dsl
            "id: cors-misconfig\ninfo: {name: x, severity: info}\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n    matchers:\n      - type: dsl\n        dsl: ['contains(header, \"x\")']\n",
        ] {
            let template = parse_template(yaml).unwrap();
            assert!(template.plan.is_err(), "expected unsupported: {yaml}");
        }
    }

    #[test]
    fn classification_and_severity_carried_into_observation() {
        let yaml = r#"
id: git-config-like
info:
  name: Git Configuration - Detect
  severity: medium
  classification:
    cwe-id: CWE-200
  tags: config,git,exposure
http:
  - method: GET
    path: ["{{BaseURL}}/.git/config"]
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words: ["[core]"]
      - type: status
        status: [200]
"#;
        let origin = spawn(|_req| response(200, &[], "[core]\nrepositoryformatversion = 0\n"));
        let template = parse_template(yaml).unwrap();
        let target = LoopbackTarget::parse(&origin).unwrap();
        match execute(&template, &target, DEFAULT_TIMEOUT) {
            TemplateOutcome::Matched { observation, .. } => {
                assert_eq!(observation.severity, Severity::Medium);
                assert_eq!(observation.cwe_id.as_deref(), Some("CWE-200"));
            }
            other => panic!("expected Matched, got {other:?}"),
        }
    }

    #[test]
    fn header_word_matcher_and_negative_word_matcher() {
        let yaml = r#"
id: header-check
info: {name: x, severity: low}
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers-condition: and
    matchers:
      - type: word
        part: header
        words: ["x-frame-options"]
        case-insensitive: true
        negative: true
      - type: status
        status: [200]
"#;
        let origin = spawn(|_req| response(200, &[("Content-Type", "text/html")], "<html>"));
        let template = parse_template(yaml).unwrap();
        let target = LoopbackTarget::parse(&origin).unwrap();
        assert!(matches!(
            execute(&template, &target, DEFAULT_TIMEOUT),
            TemplateOutcome::Matched { .. }
        ));
    }

    #[test]
    fn pinned_curated_corpus_subset_coverage_is_three_of_nine() {
        // The honest coverage number for docs/native-scanners.md:
        // of the 9 pinned templates in templates/nuclei, 3 are
        // in-subset — the two authored word-matcher contract probes
        // plus crlf-injection-generic, whose only matcher is regex
        // (adopted 2026-12-18). The other 6 upstream templates also
        // need dsl/flow/payloads/extractors/raw and must record
        // Unsupported-with-reason, never pass silently.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/nuclei");
        let mut supported = Vec::new();
        let mut unsupported = Vec::new();
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .expect("curated corpus present in repo")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 9, "curated corpus size changed: {entries:?}");
        for path in entries {
            let yaml = std::fs::read_to_string(&path).unwrap();
            let template =
                parse_template(&yaml).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            match &template.plan {
                Ok(_) => supported.push(template.id.clone()),
                Err(reasons) => {
                    assert!(
                        !reasons.is_empty(),
                        "{} unsupported without reason",
                        template.id
                    );
                    unsupported.push((template.id.clone(), reasons.clone()));
                }
            }
        }
        assert_eq!(
            supported,
            [
                "crlf-injection-generic",
                "mitred-serve-contract",
                "mitred-serve-heat-surface"
            ]
        );
        assert_eq!(unsupported.len(), 6);
        // The remaining six stay unsupported for named non-regex
        // reasons (dsl/flow/payloads/extractors/raw) — regex alone
        // was never their only blocker.
        for (id, reasons) in &unsupported {
            assert!(
                reasons
                    .iter()
                    .all(|r| !r.contains("matcher type \"regex\"")),
                "{id} still blocked on regex: {reasons:?}"
            );
        }
    }

    #[test]
    fn malformed_yaml_and_missing_id_are_typed_errors() {
        assert!(matches!(
            parse_template("id: [unclosed"),
            Err(NativeError::TemplateParse(_))
        ));
        assert!(matches!(
            parse_template("info: {name: x}\n"),
            Err(NativeError::TemplateParse(_))
        ));
    }
    #[test]
    fn failopen_empty_matchers_never_vacuously_match() {
        let yaml = "id: t\ninfo: {name: t, severity: info}\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers-condition: and\n    matchers: []\n";
        let template = parse_template(yaml).unwrap();
        assert!(template.plan.is_err(), "{:?}", template.plan);
    }

    #[test]
    fn failopen_empty_http_and_empty_word_and_string_negative_refused() {
        for yaml in [
            "id: t\ninfo: {name: t}\nhttp: []\n",
            "id: t\ninfo: {name: t}\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers: [{type: word, words: ['']}]\n",
            "id: t\ninfo: {name: t}\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers: [{type: word, words: [x], negative: 'true'}]\n",
            "id: t\ninfo: {name: t}\nhttp:\n  - path: []\n    matchers: [{type: status, status: [200]}]\n",
            "id: t\ninfo: {name: t}\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers: [{type: status, status: [0]}]\n",
        ] {
            let template = parse_template(yaml).unwrap();
            assert!(template.plan.is_err(), "{yaml} -> {:?}", template.plan);
        }
    }
}
