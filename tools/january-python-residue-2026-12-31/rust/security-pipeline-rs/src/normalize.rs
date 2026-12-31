//! Port of normalize_findings.py — raw nuclei/ZAP/sqlmap output →
//! mitred.findings/v1. Reproduces the Python mapping rules (the contract in
//! .scanning/findings-schema.json x-mitred-mapping), including Python
//! truthiness, `list(...)` coercion quirks and the fail-on gate.

use pyjson::{Json, dumps_pretty, parse, py_str};
use regex::Regex;
use std::sync::OnceLock;

use crate::argparse::{Opt, Spec, parse as parse_args};
use crate::help::{NORMALIZE_HELP, NORMALIZE_USAGE};
use crate::util::{now_utc, py_isdigit, py_splitlines, py_strip, read_text};

const SCHEMA_NAME: &str = "mitred.findings/v1";
const EXCERPT_MAX: usize = 2000;

const SPEC: Spec = Spec {
    prog: "normalize_findings.py",
    usage: NORMALIZE_USAGE,
    help: NORMALIZE_HELP,
    opts: &[
        Opt { name: "--tool", choices: Some(&["nuclei", "zap", "sqlmap"]), required: true, is_flag: false, default: None },
        Opt { name: "--input", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--output", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--scan-kind", choices: Some(&["passive", "active"]), required: true, is_flag: false, default: None },
        Opt { name: "--scan-meta", choices: None, required: false, is_flag: false, default: Some("{}") },
        Opt { name: "--target", choices: None, required: false, is_flag: false, default: Some("http://127.0.0.1:8057") },
        Opt { name: "--fail-on", choices: Some(&["high", "critical"]), required: false, is_flag: false, default: None },
    ],
    positional: None,
};

fn attack_url() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"https://attack\.mitre\.org/techniques/(T\d{4}(?:\.\d{3})?)/?")
            .expect("static pattern compiles")
    })
}

fn whitespace_runs() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").expect("static pattern compiles"))
}

pub fn kebab(text: &str) -> String {
    static NON_ALNUM: OnceLock<Regex> = OnceLock::new();
    static DASH_RUNS: OnceLock<Regex> = OnceLock::new();
    let non_alnum = NON_ALNUM.get_or_init(|| Regex::new(r"[^a-z0-9]+").expect("static"));
    let dash_runs = DASH_RUNS.get_or_init(|| Regex::new(r"-{2,}").expect("static"));
    let lowered = text.to_lowercase();
    let dashed = non_alnum.replace_all(&lowered, "-");
    let trimmed = dashed.trim_matches('-');
    let collapsed = dash_runs.replace_all(trimmed, "-");
    if collapsed.is_empty() {
        "observation".to_string()
    } else {
        collapsed.into_owned()
    }
}

pub fn truncate_excerpt(text: &str) -> String {
    let collapsed = whitespace_runs().replace_all(text, " ");
    let stripped = py_strip(&collapsed);
    stripped.chars().take(EXCERPT_MAX).collect()
}

/// Python `int(digits)` rendering for a digit string (arbitrary precision):
/// strip leading zeros, keep at least one digit.
fn int_render(digits: &str) -> String {
    let stripped = digits.trim_start_matches('0');
    if stripped.is_empty() {
        "0".to_string()
    } else {
        stripped.to_string()
    }
}

pub fn normalize_cwe(raw: &Json) -> Option<String> {
    static NON_DIGIT: OnceLock<Regex> = OnceLock::new();
    let re = NON_DIGIT.get_or_init(|| Regex::new(r"[^0-9]").expect("static"));
    let text = py_str(raw);
    let digits = re.replace_all(&text, "");
    if digits.is_empty() {
        None
    } else {
        Some(format!("CWE-{}", int_render(&digits)))
    }
}

pub fn normalize_capec(raw: &Json) -> Option<String> {
    static NON_DIGIT: OnceLock<Regex> = OnceLock::new();
    let re = NON_DIGIT.get_or_init(|| Regex::new(r"[^0-9]").expect("static"));
    let text = py_str(raw);
    let digits = re.replace_all(&text, "");
    if digits.is_empty() {
        None
    } else {
        Some(format!("CAPEC-{}", int_render(&digits)))
    }
}

/// Python `x or default`: the value when truthy, else the fallback.
fn or<'a>(value: Option<&'a Json>, fallback: &'a Json) -> &'a Json {
    match value {
        Some(v) if v.truthy() => v,
        _ => fallback,
    }
}

/// Python iteration over a value used with `for x in value` / `list(value)`:
/// arrays yield elements, strings yield one-char strings, objects yield
/// keys. Anything else is a TypeError in Python.
fn py_iter(value: &Json) -> Result<Vec<Json>, String> {
    match value {
        Json::Arr(items) => Ok(items.clone()),
        Json::Str(s) => Ok(s.chars().map(|c| Json::Str(c.to_string())).collect()),
        Json::Obj(entries) => Ok(entries.iter().map(|(k, _)| Json::Str(k.clone())).collect()),
        other => Err(format!("'{}' object is not iterable", other.type_name())),
    }
}

fn get_or_empty<'a>(obj: &'a Json, key: &str) -> Result<&'a Json, String> {
    static EMPTY_OBJ: Json = Json::Obj(Vec::new());
    static EMPTY_ARR: Json = Json::Arr(Vec::new());
    let _ = EMPTY_ARR;
    match obj {
        Json::Obj(_) => Ok(or(obj.get(key), &EMPTY_OBJ)),
        other => Err(format!("'{}' object has no attribute 'get'", other.type_name())),
    }
}

fn obj_get<'a>(obj: &'a Json, key: &str) -> Result<Option<&'a Json>, String> {
    match obj {
        Json::Obj(_) => Ok(obj.get(key)),
        other => Err(format!("'{}' object has no attribute 'get'", other.type_name())),
    }
}

// ---------------------------------------------------------------------------
// nuclei
// ---------------------------------------------------------------------------

fn normalize_nuclei(
    raw: &str,
    scan_kind: &str,
    meta: &Json,
    target: &str,
) -> Result<Json, String> {
    let mut observations: Vec<Json> = Vec::new();
    let mut skipped: u64 = 0;
    for line in py_splitlines(raw) {
        let line = py_strip(&line);
        if line.is_empty() {
            continue;
        }
        let event = match parse(line) {
            Ok(event) => event,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let empty = Json::Obj(vec![]);
        let info = get_or_empty(&event, "info")?.clone();
        let info = if info.truthy() { info } else { empty.clone() };

        let unknown = Json::Str("unknown".to_string());
        let tool_id = or(
            obj_get(&event, "template-id")?,
            or(obj_get(&event, "template_id")?, &unknown),
        )
        .clone();

        let severity_raw = or(obj_get(&info, "severity")?, &unknown);
        let severity_lower = py_str(severity_raw).to_lowercase();
        let severity = if ["critical", "high", "medium", "low", "info", "unknown"]
            .contains(&severity_lower.as_str())
        {
            severity_lower
        } else {
            "unknown".to_string()
        };

        let classification = get_or_empty(&info, "classification")?.clone();
        let classification =
            if classification.truthy() { classification } else { Json::Obj(vec![]) };

        let mut cwe = Json::Null;
        if let Some(list) = classification.get("cwe-id") {
            if list.truthy() {
                for candidate in py_iter(list)? {
                    if candidate.truthy() {
                        cwe = normalize_cwe(&candidate).map(Json::Str).unwrap_or(Json::Null);
                        break;
                    }
                }
            }
        }
        let mut capec = Json::Null;
        if let Some(list) = classification.get("capec-id") {
            if list.truthy() {
                for candidate in py_iter(list)? {
                    if candidate.truthy() {
                        capec = normalize_capec(&candidate).map(Json::Str).unwrap_or(Json::Null);
                        break;
                    }
                }
            }
        }

        let mut references: Vec<Json> = Vec::new();
        if let Some(r) = classification.get("reference") {
            if r.truthy() {
                references.extend(py_iter(r)?);
            }
        }
        if let Some(r) = info.get("reference") {
            if r.truthy() {
                references.extend(py_iter(r)?);
            }
        }
        let mut attack_ids: Vec<String> = Vec::new();
        for reference in &references {
            let text = match reference {
                Json::Str(s) => s,
                other => {
                    return Err(format!(
                        "expected string or bytes-like object, got '{}'",
                        other.type_name()
                    ))
                }
            };
            for cap in attack_url().captures_iter(text) {
                attack_ids.push(cap[1].to_string());
            }
        }
        attack_ids.sort();
        attack_ids.dedup();

        let target_json = Json::Str(target.to_string());
        let empty_string = Json::Str(String::new());
        let matched = or(
            obj_get(&event, "matched-at")?,
            or(obj_get(&event, "host")?, &target_json),
        )
        .clone();
        let curl = or(obj_get(&event, "curl-command")?, &empty_string).clone();
        let excerpt = truncate_excerpt(&format!(
            "matched-at: {} curl: {}",
            py_str(&matched),
            py_str(&curl)
        ));
        let title = or(obj_get(&info, "name")?, &tool_id).clone();
        let remediation_text = truncate_excerpt(&py_str(or(
            obj_get(&info, "remediation")?,
            &Json::Str(String::new()),
        )));
        let remediation = if remediation_text.is_empty() {
            Json::Null
        } else {
            Json::Str(remediation_text)
        };

        let id_full = format!("nuclei-{}", kebab(&py_str(&tool_id)));
        let id: String = id_full.chars().take(128).collect();
        observations.push(Json::Obj(vec![
            ("id".into(), Json::Str(id)),
            ("title".into(), title),
            ("tool_id".into(), tool_id),
            ("severity".into(), Json::Str(severity)),
            ("confidence".into(), Json::Str("high".into())),
            ("cwe_id".into(), cwe),
            ("capec_id".into(), capec),
            (
                "attack_ids".into(),
                Json::Arr(attack_ids.into_iter().map(Json::Str).collect()),
            ),
            ("template_id".into(), or(obj_get(&event, "template-id")?, &unknown).clone()),
            ("request_excerpt".into(), Json::Str(excerpt)),
            ("remediation_ref".into(), remediation),
        ]));
        // Python sets template_id = tool_id (the resolved value), not a
        // second lookup — fix the slot to the resolved tool_id value.
        if let Some(Json::Obj(entries)) = observations.last_mut() {
            let resolved = entries[2].1.clone();
            entries[8].1 = resolved;
        }
    }
    let mut findings = base_document("nuclei", scan_kind, meta, target, observations)?;
    if skipped > 0 {
        if let Some(meta_obj) = findings.get_mut_scan_meta() {
            meta_obj.set("skipped_broken_lines", Json::Str(skipped.to_string()));
        }
    }
    Ok(findings)
}

// ---------------------------------------------------------------------------
// zap
// ---------------------------------------------------------------------------

fn normalize_zap(raw: &str, scan_kind: &str, meta: &Json, target: &str) -> Result<Json, String> {
    let report = parse(raw).map_err(|e| e.display())?;
    let mut observations: Vec<Json> = Vec::new();
    let empty_arr = Json::Arr(vec![]);
    let sites = or(report.get("site"), &empty_arr);
    for site in py_iter(sites)? {
        let alerts = or(site.get("alerts"), &empty_arr);
        for alert in py_iter(alerts)? {
            let risk = py_str(alert.get_or("riskcode", &Json::Str(String::new())));
            let severity = match risk.as_str() {
                "3" => "high",
                "2" => "medium",
                "1" => "low",
                "0" => "info",
                _ => "unknown",
            }
            .to_string();

            let raw_confidence = py_str(alert.get_or("confidence", &Json::Str(String::new())));
            let confidence = match raw_confidence.as_str() {
                "3" => "high".to_string(),
                "2" => "medium".to_string(),
                "1" => "low".to_string(),
                other => match py_strip(other).to_lowercase().as_str() {
                    "high" => "high".to_string(),
                    "medium" => "medium".to_string(),
                    "low" => "low".to_string(),
                    "false positive" => "false-positive".to_string(),
                    _ => "unknown".to_string(),
                },
            };

            let cwe = match alert.get("cweid") {
                Some(value) => {
                    let text = py_str(value);
                    if py_isdigit(py_strip(&text)) {
                        normalize_cwe(value).map(Json::Str).unwrap_or(Json::Null)
                    } else {
                        Json::Null
                    }
                }
                None => Json::Null,
            };

            let empty_obj = Json::Obj(vec![]);
            let instances = or(alert.get("instances"), &empty_arr);
            let first = match instances {
                Json::Arr(items) if !items.is_empty() => &items[0],
                _ => &empty_obj,
            };
            let mut parts: Vec<String> = Vec::new();
            for part in ["uri", "method", "param"] {
                if let Some(value) = first.get(part) {
                    if value.truthy() {
                        parts.push(py_str(value));
                    }
                }
            }
            let mut excerpt_src = parts.join(" ");
            if let Some(evidence) = first.get("evidence") {
                if evidence.truthy() {
                    excerpt_src.push_str(&format!(" evidence: {}", py_str(evidence)));
                }
            }
            let excerpt = truncate_excerpt(&excerpt_src);

            let solution = alert
                .get("solution")
                .cloned()
                .unwrap_or(Json::Str(String::new()));
            let solution_text = if solution.truthy() { py_str(&solution) } else { String::new() };
            let remediation_full = truncate_excerpt(&solution_text);
            let remediation_short: String = remediation_full.chars().take(200).collect();
            let remediation = if remediation_short.is_empty() {
                Json::Null
            } else {
                Json::Str(remediation_short)
            };

            let unknown = Json::Str("unknown".to_string());
            let pluginid = alert.get_or("pluginid", &unknown);
            let title = or(
                alert.get("name"),
                or(alert.get("pluginid"), &Json::Str("unnamed alert".to_string())),
            )
            .clone();
            observations.push(Json::Obj(vec![
                ("id".into(), Json::Str(format!("zap-{}", py_str(pluginid)))),
                ("title".into(), title),
                ("tool_id".into(), Json::Str(py_str(pluginid))),
                ("severity".into(), Json::Str(severity)),
                ("confidence".into(), Json::Str(confidence)),
                ("cwe_id".into(), cwe),
                ("capec_id".into(), Json::Null),
                ("attack_ids".into(), Json::Arr(vec![])),
                ("template_id".into(), Json::Null),
                ("request_excerpt".into(), Json::Str(excerpt)),
                ("remediation_ref".into(), remediation),
            ]));
        }
    }
    base_document("zap", scan_kind, meta, target, observations)
}

// ---------------------------------------------------------------------------
// sqlmap
// ---------------------------------------------------------------------------

fn normalize_sqlmap(raw: &str, scan_kind: &str, meta: &Json, target: &str) -> Result<Json, String> {
    static SPLIT: OnceLock<Regex> = OnceLock::new();
    static TARGET_RE: OnceLock<Regex> = OnceLock::new();
    static PARAM_RE: OnceLock<Regex> = OnceLock::new();
    static TYPE_RE: OnceLock<Regex> = OnceLock::new();
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    static PAYLOAD_RE: OnceLock<Regex> = OnceLock::new();
    let split_re = SPLIT.get_or_init(|| Regex::new(r"(?m)^---\s*$").expect("static"));
    let target_re = TARGET_RE.get_or_init(|| Regex::new(r"target URL: (\S+)").expect("static"));
    let param_re = PARAM_RE.get_or_init(|| Regex::new(r"Parameter: (.+?) ").expect("static"));
    let type_re = TYPE_RE.get_or_init(|| Regex::new(r"Type: (.+)").expect("static"));
    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"Title: (.+)").expect("static"));
    let payload_re = PAYLOAD_RE.get_or_init(|| Regex::new(r"Payload: (.+)").expect("static"));

    const TECHNIQUES: [(&str, &str); 5] = [
        ("boolean-based", "boolean-blind"),
        ("error-based", "error-blind"),
        ("union", "union"),
        ("time-based", "time-blind"),
        ("stacked", "stacked"),
    ];

    let mut current_target = target.to_string();
    if let Some(cap) = target_re.captures(raw) {
        current_target = cap[1].to_string();
    }

    let mut observations: Vec<Json> = Vec::new();
    for block in split_re.split(raw) {
        if !block.contains("Parameter:") || !block.contains("Type:") {
            continue;
        }
        let (param, type_, title) = match (
            param_re.captures(block),
            type_re.captures(block),
            title_re.captures(block),
        ) {
            (Some(p), Some(t), Some(ti)) => (p[1].to_string(), t[1].to_string(), ti[1].to_string()),
            _ => continue,
        };
        let payload = payload_re.captures(block).map(|c| c[1].to_string());

        let technique_raw = py_strip(&type_).to_lowercase();
        let mut technique = "unknown";
        for (marker, mapped) in TECHNIQUES {
            if technique_raw.contains(marker) {
                technique = mapped;
                break;
            }
        }
        let title = py_strip(&title).to_string();
        let excerpt = truncate_excerpt(&format!(
            "target: {} parameter: {} payload: {}",
            current_target,
            py_strip(&param),
            payload.as_deref().map(py_strip).unwrap_or("")
        ));
        let id_full = format!("sqlmap-{}-{}", kebab(technique), kebab(&param));
        let id: String = id_full.chars().take(128).collect();
        observations.push(Json::Obj(vec![
            ("id".into(), Json::Str(id)),
            ("title".into(), Json::Str(title)),
            ("tool_id".into(), Json::Str(technique.to_string())),
            ("severity".into(), Json::Str("high".into())),
            ("confidence".into(), Json::Str("high".into())),
            (
                "cwe_id".into(),
                if technique != "unknown" {
                    Json::Str("CWE-89".into())
                } else {
                    Json::Null
                },
            ),
            ("capec_id".into(), Json::Null),
            ("attack_ids".into(), Json::Arr(vec![])),
            ("template_id".into(), Json::Null),
            ("request_excerpt".into(), Json::Str(excerpt)),
            ("remediation_ref".into(), Json::Null),
        ]));
    }
    base_document("sqlmap", scan_kind, meta, target, observations)
}

// ---------------------------------------------------------------------------
// document assembly + driver
// ---------------------------------------------------------------------------

fn base_document(
    tool: &str,
    scan_kind: &str,
    meta: &Json,
    target: &str,
    observations: Vec<Json>,
) -> Result<Json, String> {
    let meta_entries = match meta {
        Json::Obj(entries) => entries.clone(),
        other => {
            return Err(format!(
                "'{}' object is not iterable",
                other.type_name()
            ))
        }
    };
    let cleaned: Vec<Json> = observations
        .into_iter()
        .map(|observation| match observation {
            Json::Obj(entries) => Json::Obj(
                entries
                    .into_iter()
                    .filter(|(_, value)| !matches!(value, Json::Null))
                    .collect(),
            ),
            other => other,
        })
        .collect();
    Ok(Json::Obj(vec![
        ("schema".into(), Json::Str(SCHEMA_NAME.into())),
        ("generated_at".into(), Json::Str(now_utc())),
        ("tool".into(), Json::Str(tool.to_string())),
        ("scan_kind".into(), Json::Str(scan_kind.to_string())),
        ("target_ref".into(), Json::Str(target.to_string())),
        ("scan_meta".into(), Json::Obj(meta_entries)),
        ("observations".into(), Json::Arr(cleaned)),
    ]))
}

/// Helper used by normalize_nuclei to attach `skipped_broken_lines`.
trait ScanMetaMut {
    fn get_mut_scan_meta(&mut self) -> Option<&mut Json>;
}

impl ScanMetaMut for Json {
    fn get_mut_scan_meta(&mut self) -> Option<&mut Json> {
        match self {
            Json::Obj(entries) => entries
                .iter_mut()
                .find(|(k, _)| k == "scan_meta")
                .map(|(_, v)| v),
            _ => None,
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let parsed = parse_args(&SPEC, args);
    let tool = parsed.get("--tool").expect("required").to_string();
    let input = parsed.get("--input").expect("required").to_string();
    let output = parsed.get("--output").expect("required").to_string();
    let scan_kind = parsed.get("--scan-kind").expect("required").to_string();
    let scan_meta_raw = parsed.get("--scan-meta").expect("defaulted").to_string();
    let target = parsed.get("--target").expect("defaulted").to_string();
    let fail_on = parsed.get("--fail-on").map(|s| s.to_string());

    // Python: meta parse and input read share one try (ValueError, OSError).
    let meta = match parse(&scan_meta_raw) {
        Ok(meta) => meta,
        Err(error) => {
            eprintln!("normalize_findings: {}", error.display());
            return 1;
        }
    };
    let raw = match read_text(&input) {
        Ok(raw) => raw,
        Err(error) => {
            eprintln!("normalize_findings: {}", error);
            return 1;
        }
    };

    let findings = match tool.as_str() {
        "nuclei" => normalize_nuclei(&raw, &scan_kind, &meta, &target),
        "zap" => normalize_zap(&raw, &scan_kind, &meta, &target),
        "sqlmap" => normalize_sqlmap(&raw, &scan_kind, &meta, &target),
        _ => unreachable!("argparse choices"),
    };
    let findings = match findings {
        Ok(findings) => findings,
        Err(error) => {
            eprintln!("normalize_findings: {}", error);
            return 1;
        }
    };

    let out_path = std::path::Path::new(&output);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let text = format!("{}\n", dumps_pretty(&findings, 2));
    if let Err(error) = std::fs::write(out_path, text) {
        eprintln!(
            "normalize_findings: {}",
            crate::util::os_error_display(&error, &output)
        );
        return 1;
    }

    let observations = findings.get("observations").cloned().unwrap_or(Json::Arr(vec![]));
    let observations = match observations {
        Json::Arr(items) => items,
        _ => vec![],
    };
    let mut counted: Vec<(String, usize)> = Vec::new();
    for observation in &observations {
        let severity = observation
            .get("severity")
            .map(py_str)
            .unwrap_or_else(|| "None".into());
        if let Some(slot) = counted.iter_mut().find(|(k, _)| *k == severity) {
            slot.1 += 1;
        } else {
            counted.push((severity, 1));
        }
    }
    let mut sorted = counted.clone();
    sorted.sort();
    let histogram = if sorted.is_empty() {
        "clean".to_string()
    } else {
        sorted
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!(
        "normalize_findings: {} {}: {} observations ({}) -> {}",
        tool,
        scan_kind,
        observations.len(),
        histogram,
        output
    );

    if let Some(fail_on) = fail_on {
        let blocked: &[&str] = if fail_on == "high" {
            &["critical", "high"]
        } else {
            &["critical"]
        };
        let hit = !observations.is_empty()
            && observations.iter().any(|observation| {
                observation
                    .get("severity")
                    .and_then(|s| s.as_str())
                    .map(|s| blocked.contains(&s))
                    .unwrap_or(false)
            });
        if hit {
            eprintln!(
                "normalize_findings: STRICT GATE — observations at/above {} against the strict weekly policy (see living.toml [scanning])",
                fail_on
            );
            return 2;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kebab_rules() {
        assert_eq!(kebab("CVE-2024-1234"), "cve-2024-1234");
        assert_eq!(kebab("Git Config"), "git-config");
        assert_eq!(kebab("___"), "observation");
        assert_eq!(kebab("a--b"), "a-b");
    }

    #[test]
    fn cwe_normalization() {
        assert_eq!(
            normalize_cwe(&Json::Str("cwe-0079".into())).as_deref(),
            Some("CWE-79")
        );
        assert_eq!(normalize_cwe(&Json::Int(89)).as_deref(), Some("CWE-89"));
        assert_eq!(normalize_cwe(&Json::Str("none".into())), None);
    }

    #[test]
    fn truncate_rules() {
        assert_eq!(truncate_excerpt("  a \n\t b  "), "a b");
        let long = "x".repeat(2500);
        assert_eq!(truncate_excerpt(&long).chars().count(), 2000);
    }

    #[test]
    fn sqlmap_fixture_shape() {
        let raw = "header\n---\nParameter: id (GET)\n Type: boolean-based blind\n Title: AND boolean-based blind\n Payload: id=1 AND 1=1\n---\n";
        let doc = normalize_sqlmap(raw, "active", &Json::Obj(vec![]), "http://127.0.0.1:8057")
            .unwrap();
        let observations = doc.get("observations").unwrap();
        match observations {
            Json::Arr(items) => {
                assert_eq!(items.len(), 1);
                assert_eq!(
                    items[0].get("tool_id").and_then(|v| v.as_str()),
                    Some("boolean-blind")
                );
            }
            _ => panic!("observations must be an array"),
        }
    }
}
