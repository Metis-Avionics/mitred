//! Port of validate_findings.py — the JSON-Schema-subset validator for
//! mitred.findings/v1 documents. Follows the Python control flow exactly,
//! including its quirks (object checks only run when the schema declares
//! `"type": "object"`, array checks only for `"type": "array"`, string
//! checks for any string node).

use pyjson::{Json, parse, py_repr};
use regex::Regex;

use crate::argparse::{Opt, Spec, parse as parse_args};
use crate::help::{VALIDATE_HELP, VALIDATE_USAGE};
use crate::util::read_text;

pub const SCHEMA_CONST: &str = "mitred.findings/v1";

const SPEC: Spec = Spec {
    prog: "validate_findings.py",
    usage: VALIDATE_USAGE,
    help: VALIDATE_HELP,
    opts: &[Opt { name: "--schema", choices: None, required: true, is_flag: false, default: None }],
    positional: Some(("findings", true, true)),
};

/// `load_json` + its ValueError messages.
pub fn load_json(path: &str) -> Result<Json, String> {
    match read_text(path) {
        Ok(text) => parse(&text).map_err(|e| format!("{} is not valid JSON: {}", path, e.display())),
        Err(message) => Err(format!("cannot read {}: {}", path, message)),
    }
}

fn resolve_ref<'a>(root: &'a Json, ref_: &str) -> Result<&'a Json, String> {
    if !ref_.starts_with("#/$defs/") {
        return Err(format!("schema uses an unsupported non-local $ref: {}", ref_));
    }
    let mut node = root;
    for part in ref_[2..].split('/') {
        match node.get(part) {
            Some(next) => node = next,
            None => return Err(format!("schema $ref resolution failed at {:?}", part)),
        }
    }
    Ok(node)
}

fn check_type(value: &Json, expected: &str) -> Result<bool, String> {
    let ok = match expected {
        "object" => matches!(value, Json::Obj(_)),
        "array" => matches!(value, Json::Arr(_)),
        "string" => matches!(value, Json::Str(_)),
        "integer" => matches!(value, Json::Int(_) | Json::UInt(_) | Json::Big(_)),
        "number" => matches!(
            value,
            Json::Int(_) | Json::UInt(_) | Json::Big(_) | Json::Float(_)
        ),
        "boolean" => matches!(value, Json::Bool(_)),
        _ => return Err(format!("schema declares an unsupported type {:?}", expected)),
    };
    Ok(ok)
}

/// Python `re.search(pattern, value)`, with CPython `$` semantics (matches
/// at end of string or just before a trailing newline).
fn py_search(pattern: &str, value: &str) -> Result<bool, String> {
    let re = Regex::new(pattern).map_err(|e| format!("schema pattern error: {}", e))?;
    if re.is_match(value) {
        return Ok(true);
    }
    if let Some(stripped) = value.strip_suffix('\n') {
        return Ok(re.is_match(stripped));
    }
    Ok(false)
}

pub fn validate(
    node: &Json,
    schema: &Json,
    path: &str,
    violations: &mut Vec<String>,
    root: Option<&Json>,
) -> Result<(), String> {
    if let Some(ref_) = schema.get("$ref") {
        let root = root.ok_or("$ref encountered without a root schema context")?;
        let ref_str = ref_.as_str().ok_or("$ref is not a string")?;
        let resolved = resolve_ref(root, ref_str)?.clone();
        return validate(node, &resolved, path, violations, Some(root));
    }

    let expected_type = schema.get("type");
    if let Some(expected) = expected_type {
        if matches!(expected, Json::Arr(_)) {
            return Err("schema declares a list type — unsupported subset".to_string());
        }
        let expected = expected.as_str().ok_or("schema type is not a string")?;
        if !check_type(node, expected)? {
            violations.push(format!(
                "{}: expected type {}, got {}",
                path,
                expected,
                node.type_name()
            ));
            return Ok(());
        }
    }
    let expected_is = |name: &str| matches!(expected_type, Some(Json::Str(s)) if s == name);

    if let Some(constant) = schema.get("const") {
        if !node.py_eq(constant) {
            violations.push(format!(
                "{}: must be {}, got {}",
                path,
                py_repr(constant),
                py_repr(node)
            ));
        }
    }

    if let Some(Json::Arr(options)) = schema.get("enum") {
        if !options.iter().any(|option| node.py_eq(option)) {
            violations.push(format!(
                "{}: {} not in enum {}",
                path,
                py_repr(node),
                py_repr(&Json::Arr(options.clone()))
            ));
        }
    }

    if let Json::Str(text) = node {
        if let Some(pattern) = schema.get("pattern").and_then(|p| p.as_str()) {
            if !py_search(pattern, text)? {
                violations.push(format!(
                    "{}: {} does not match pattern {}",
                    path,
                    py_repr(node),
                    py_repr(&Json::Str(pattern.to_string()))
                ));
            }
        }
        if let Some(min) = schema.get("minLength").and_then(|m| m.to_f64()) {
            if (text.chars().count() as f64) < min {
                violations.push(format!(
                    "{}: string shorter than {}: {}",
                    path,
                    min as i64,
                    py_repr(node)
                ));
            }
        }
    }

    if let Json::Obj(entries) = node {
        if expected_is("object") {
            if let Some(Json::Arr(required)) = schema.get("required") {
                for req in required {
                    if let Json::Str(name) = req {
                        if node.get(name).is_none() {
                            violations.push(format!(
                                "{}: missing required property {}",
                                path,
                                py_repr(req)
                            ));
                        }
                    }
                }
            }
            let empty = Json::Obj(vec![]);
            let properties = schema.get("properties").unwrap_or(&empty);
            match schema.get("additionalProperties") {
                Some(Json::Bool(false)) => {
                    let mut extras: Vec<&String> = entries
                        .iter()
                        .map(|(k, _)| k)
                        .filter(|k| properties.get(k).is_none())
                        .collect();
                    extras.sort();
                    for extra in extras {
                        violations.push(format!(
                            "{}: unknown property {} (additionalProperties=false)",
                            path,
                            py_repr(&Json::Str(extra.clone()))
                        ));
                    }
                }
                Some(additional @ Json::Obj(_)) => {
                    let mut extras: Vec<(&String, &Json)> = entries
                        .iter()
                        .filter(|(k, _)| properties.get(k).is_none())
                        .map(|(k, v)| (k, v))
                        .collect();
                    extras.sort_by(|a, b| a.0.cmp(b.0));
                    for (extra, value) in extras {
                        validate(
                            value,
                            additional,
                            &format!("{}.{}", path, extra),
                            violations,
                            root,
                        )?;
                    }
                }
                _ => {}
            }
            for (key, value) in entries {
                if let Some(sub) = properties.get(key) {
                    validate(value, sub, &format!("{}.{}", path, key), violations, root)?;
                }
            }
        }
    }

    if let Json::Arr(items) = node {
        if expected_is("array") {
            if let Some(min) = schema.get("minItems").and_then(|m| m.to_f64()) {
                if (items.len() as f64) < min {
                    violations.push(format!("{}: fewer than {} items", path, min as i64));
                }
            }
            if let Some(items_schema) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    validate(item, items_schema, &format!("{}[{}]", path, index), violations, root)?;
                }
            }
        }
    }
    Ok(())
}

pub fn load_and_check_schema(path: &str) -> Result<Json, String> {
    let schema = load_json(path)?;
    if !schema.is_dict() {
        return Err(format!("{}: schema root must be an object", path));
    }
    let const_value = schema
        .get("properties")
        .and_then(|p| p.get("schema"))
        .and_then(|s| s.get("const"));
    if !matches!(const_value, Some(c) if c.py_eq(&Json::Str(SCHEMA_CONST.to_string()))) {
        return Err(format!(
            "{}: schema does not pin the findings const {} (this validator serves exactly one contract; refusing to validate against a foreign schema)",
            path,
            py_repr(&Json::Str(SCHEMA_CONST.to_string()))
        ));
    }
    if !matches!(schema.get("title"), Some(t) if t.py_eq(&Json::Str(SCHEMA_CONST.to_string()))) {
        return Err(format!(
            "{}: schema title must be {}",
            path,
            py_repr(&Json::Str(SCHEMA_CONST.to_string()))
        ));
    }
    Ok(schema)
}

pub fn run(args: &[String]) -> i32 {
    let parsed = parse_args(&SPEC, args);
    let schema_path = parsed.get("--schema").expect("required").to_string();

    let schema = match load_and_check_schema(&schema_path) {
        Ok(schema) => schema,
        Err(error) => {
            eprintln!("validate_findings: SCHEMA INVALID: {}", error);
            return 1;
        }
    };

    let mut failed = false;
    for findings_path in &parsed.positional {
        match load_json(findings_path) {
            Ok(document) => {
                let mut violations: Vec<String> = Vec::new();
                match validate(&document, &schema, "$", &mut violations, Some(&schema)) {
                    Ok(()) => {}
                    Err(error) => {
                        // Python raises (traceback, exit 1). The port prints
                        // the same failure shape; see README divergences.
                        eprintln!("validate_findings: {}: FAILED — {}", findings_path, error);
                        return 1;
                    }
                }
                if !violations.is_empty() {
                    failed = true;
                    println!("validate_findings: {}: FAILED", findings_path);
                    for violation in &violations {
                        eprintln!("  - {}", violation);
                    }
                } else {
                    let kind = document.get("scan_kind").map(pyjson::py_str).unwrap_or_else(|| "None".into());
                    let count = document
                        .get("observations")
                        .map(|o| match o {
                            Json::Arr(items) => items.len(),
                            _ => 0,
                        })
                        .unwrap_or(0);
                    let tool = document.get("tool").map(pyjson::py_str).unwrap_or_else(|| "None".into());
                    println!(
                        "validate_findings: {}: OK (tool={}, scan_kind={}, observations={})",
                        findings_path, tool, kind, count
                    );
                }
            }
            Err(error) => {
                failed = true;
                eprintln!("validate_findings: {}: FAILED — {}", findings_path, error);
            }
        }
    }
    if failed { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Json {
        parse(
            r#"{"title": "mitred.findings/v1", "type": "object",
                "required": ["schema"],
                "properties": {"schema": {"const": "mitred.findings/v1"},
                               "n": {"type": "integer"}},
                "additionalProperties": false}"#,
        )
        .unwrap()
    }

    #[test]
    fn valid_and_invalid() {
        let s = schema();
        let mut v = Vec::new();
        validate(&parse(r#"{"schema": "mitred.findings/v1", "n": 3}"#).unwrap(), &s, "$", &mut v, Some(&s)).unwrap();
        assert!(v.is_empty());
        let mut v = Vec::new();
        validate(&parse(r#"{"schema": "x", "extra": 1}"#).unwrap(), &s, "$", &mut v, Some(&s)).unwrap();
        // Python order: additionalProperties extras are reported before the
        // per-property recursion that finds the const violation.
        assert_eq!(
            v,
            vec![
                "$: unknown property 'extra' (additionalProperties=false)".to_string(),
                "$.schema: must be 'mitred.findings/v1', got 'x'".to_string(),
            ]
        );
    }

    #[test]
    fn wrong_type_short_circuits() {
        let s = schema();
        let mut v = Vec::new();
        validate(&parse(r#"[1, 2]"#).unwrap(), &s, "$", &mut v, Some(&s)).unwrap();
        assert_eq!(v, vec!["$: expected type object, got list".to_string()]);
    }
}
