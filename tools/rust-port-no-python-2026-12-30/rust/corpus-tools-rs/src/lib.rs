//! Rust port of the lane-3 corpus v8.1 tooling (no Python):
//! - `build_v81`  <- src/build_v81.py  (v8 jsonl -> v8.1 jsonl + stats)
//! - `validate`   <- src/validate_corpus.py (9-rule validator, R1..R9)
//!
//! Serialisation reproduces CPython `json.dumps` byte-for-byte for the value
//! shapes in this corpus: `sort_keys=True` or insertion order, default
//! separators (", " / ": "), `ensure_ascii=True` escaping, and Python float
//! repr. Pretty mode reproduces `json.dumps(..., indent=1)`.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

// ---------------------------------------------------------------------------
// JSON value with insertion-ordered objects (Python dict order).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Python `dict[key] = value`: replace in place (keeping position) or append.
    pub fn set(&mut self, key: &str, value: Json) {
        if let Json::Obj(entries) = self {
            if let Some(slot) = entries.iter_mut().find(|(k, _)| k == key) {
                slot.1 = value;
            } else {
                entries.push((key.to_string(), value));
            }
        }
    }

    /// Python `dict.setdefault(key, value)`: set only if the key is absent
    /// (a present key keeps its value, even null).
    pub fn set_default(&mut self, key: &str, value: Json) {
        if let Json::Obj(entries) = self {
            if !entries.iter().any(|(k, _)| k == key) {
                entries.push((key.to_string(), value));
            }
        }
    }

    pub fn is_dict(&self) -> bool {
        matches!(self, Json::Obj(_))
    }

    /// Python truthiness, for the `rid or f"<row{i}>"` fallback in R1.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(i) => *i != 0,
            Json::UInt(u) => *u != 0,
            Json::Float(f) => *f != 0.0,
            Json::Str(s) => !s.is_empty(),
            Json::Arr(a) => !a.is_empty(),
            Json::Obj(o) => !o.is_empty(),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
}

impl From<serde_json::Value> for Json {
    fn from(v: serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Json::Null,
            serde_json::Value::Bool(b) => Json::Bool(b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Json::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Json::UInt(u)
                } else {
                    Json::Float(n.as_f64().expect("number is i64/u64/f64"))
                }
            }
            serde_json::Value::String(s) => Json::Str(s),
            serde_json::Value::Array(a) => Json::Arr(a.into_iter().map(Json::from).collect()),
            // serde_json's default Map is a BTreeMap: iteration is key-sorted,
            // and duplicate keys keep the last value — both match the Python
            // originals (json.loads keeps the last duplicate; build output is
            // sort_keys=True anyway, and the validator only reads fields).
            serde_json::Value::Object(m) => {
                Json::Obj(m.into_iter().map(|(k, v)| (k, Json::from(v))).collect())
            }
        }
    }
}

pub fn parse_jsonl(text: &str) -> Result<Vec<Json>, String> {
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue; // Python: `if l.strip()`
        }
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("json parse: {e}"))?;
        rows.push(Json::from(v));
    }
    Ok(rows)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// CPython-compatible json.dumps
// ---------------------------------------------------------------------------

/// Python float repr (what `json.dumps` emits): shortest round-trip digits,
/// fixed notation iff -4 < decpt <= 16, else scientific with a signed,
/// at-least-two-digit exponent; integral values keep ".0".
pub fn py_float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
    }
    // Rust's LowerExp yields the shortest round-trip digit string as
    // "d[.ddd]e<exp>"; Python repr is derived from the same shortest digits.
    let s = format!("{:e}", f.abs());
    let (mant, exp) = s.split_once('e').expect("LowerExp always has e");
    let exp: i32 = exp.parse().expect("exponent is an integer");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let decpt = exp + 1; // value = 0.<digits> * 10^decpt
    let mut out = String::new();
    if f < 0.0 {
        out.push('-');
    }
    if decpt <= -4 || decpt > 16 {
        // Scientific: d[.ddd]e±XX
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.abs()));
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..-decpt {
            out.push('0');
        }
        out.push_str(&digits);
    } else if (decpt as usize) >= digits.len() {
        out.push_str(&digits);
        for _ in 0..(decpt as usize - digits.len()) {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        let d = decpt as usize;
        out.push_str(&digits[..d]);
        out.push('.');
        out.push_str(&digits[d..]);
    }
    out
}

fn write_py_string(s: &str, out: &mut String) {
    // Python json.dumps ensure_ascii=True escaping.
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn write_json(v: &Json, out: &mut String, sort_keys: bool, indent: Option<usize>, level: usize) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(i) => out.push_str(&i.to_string()),
        Json::UInt(u) => out.push_str(&u.to_string()),
        Json::Float(f) => out.push_str(&py_float_repr(*f)),
        Json::Str(s) => write_py_string(s, out),
        Json::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Some(n) = indent {
                    out.push('\n');
                    out.push_str(&" ".repeat(n * (level + 1)));
                } else {
                    // Default separators without indent: item separator ", ".
                    if i > 0 {
                        out.push(' ');
                    }
                }
                write_json(item, out, sort_keys, indent, level + 1);
            }
            if let Some(n) = indent {
                out.push('\n');
                out.push_str(&" ".repeat(n * level));
            }
            out.push(']');
        }
        Json::Obj(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            let ordered: Vec<&(String, Json)> = if sort_keys {
                let mut idx: Vec<&(String, Json)> = entries.iter().collect();
                // Python sorts str keys by code point; UTF-8 byte order agrees.
                idx.sort_by(|a, b| a.0.cmp(&b.0));
                idx
            } else {
                entries.iter().collect()
            };
            out.push('{');
            for (i, (k, val)) in ordered.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Some(n) = indent {
                    out.push('\n');
                    out.push_str(&" ".repeat(n * (level + 1)));
                } else if i > 0 {
                    out.push(' ');
                }
                write_py_string(k, out);
                out.push_str(": ");
                write_json(val, out, sort_keys, indent, level + 1);
            }
            if let Some(n) = indent {
                out.push('\n');
                out.push_str(&" ".repeat(n * level));
            }
            out.push('}');
        }
    }
}

/// `json.dumps(v, sort_keys=True)` with default separators, ensure_ascii=True.
pub fn py_dumps_sorted(v: &Json) -> String {
    let mut s = String::new();
    write_json(v, &mut s, true, None, 0);
    s
}

/// `json.dumps(v, indent=1)` — insertion order preserved, ensure_ascii=True.
pub fn py_dumps_pretty1(v: &Json) -> String {
    let mut s = String::new();
    write_json(v, &mut s, false, Some(1), 0);
    s
}

fn obj(entries: Vec<(&str, Json)>) -> Json {
    Json::Obj(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn s(v: &str) -> Json {
    Json::Str(v.to_string())
}

// ---------------------------------------------------------------------------
// build_v81.py port
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BuildCounts {
    pub provenance_normalised: usize,
    pub eligible_backfilled: usize,
    pub training_dict_created: usize,
    pub eligible_true_preserved: usize,
    pub eligible_false_preserved: usize,
}

/// Transform v8 rows into v8.1 rows, exactly as build_v81.py does.
pub fn build_v81(rows: &[Json]) -> (Vec<Json>, BuildCounts) {
    let mut counts = BuildCounts::default();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let mut r = r.clone();
        if let Some(prov) = r.get("provenance").cloned() {
            if let Json::Str(prov_str) = prov {
                r.set(
                    "provenance",
                    obj(vec![
                        ("source", s(&prov_str)),
                        ("source_refs", Json::Arr(vec![])),
                        ("stratum", Json::Null),
                        ("normalised", Json::Bool(true)),
                        ("original_shape", s("bare_string")),
                        ("original_value", s(&prov_str)),
                    ]),
                );
                counts.provenance_normalised += 1;
            }
        }
        let tr = r.get("training").cloned();
        match tr {
            Some(Json::Obj(_)) => {
                let eligible = r.get("training").and_then(|t| t.get("eligible")).cloned();
                match eligible {
                    Some(Json::Bool(true)) => counts.eligible_true_preserved += 1,
                    Some(Json::Bool(false)) => counts.eligible_false_preserved += 1,
                    _ => {
                        let mut tr = r.get("training").cloned().unwrap();
                        tr.set("eligible", Json::Bool(false));
                        tr.set("eligible_backfilled", Json::Bool(true));
                        tr.set_default("reason", s("training.eligible absent in corpus v8; backfilled false in v8.1 (no documented eligibility criteria in the v8 pack; only the original 8 True rows are eligible)"));
                        r.set("training", tr);
                        counts.eligible_backfilled += 1;
                    }
                }
            }
            _ => {
                r.set(
                    "training",
                    obj(vec![
                        ("eligible", Json::Bool(false)),
                        ("eligible_backfilled", Json::Bool(true)),
                        ("reason", s("training was null/absent in corpus v8; backfilled ineligible in v8.1 hygiene fix")),
                    ]),
                );
                counts.training_dict_created += 1;
                counts.eligible_backfilled += 1;
            }
        }
        out.push(r);
    }
    (out, counts)
}

/// The stats object build_v81.py prints (insertion order as in the Python dict).
pub fn build_stats_json(rows: usize, c: &BuildCounts, v81_sha256: &str, v8_sha256: &str) -> Json {
    obj(vec![
        ("rows", Json::UInt(rows as u64)),
        ("provenance_normalised", Json::UInt(c.provenance_normalised as u64)),
        ("eligible_backfilled", Json::UInt(c.eligible_backfilled as u64)),
        ("training_dict_created", Json::UInt(c.training_dict_created as u64)),
        ("eligible_true_preserved", Json::UInt(c.eligible_true_preserved as u64)),
        ("eligible_false_preserved", Json::UInt(c.eligible_false_preserved as u64)),
        ("v81_sha256", s(v81_sha256)),
        ("v8_sha256", s(v8_sha256)),
    ])
}

// ---------------------------------------------------------------------------
// validate_corpus.py port (rules R1..R9)
// ---------------------------------------------------------------------------

pub const ALL_RULES: [&str; 9] = [
    "R1_id",
    "R2_id_unique",
    "R3_primary_label",
    "R4_provenance_dict",
    "R5_provenance_source",
    "R6_provenance_shape",
    "R7_training_dict",
    "R8_training_eligible",
    "R9_suppression",
];

fn non_empty_str(v: Option<&Json>) -> bool {
    matches!(v, Some(Json::Str(t)) if !t.is_empty())
}

fn entries_get<'a>(entries: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Validate rows and build the report object in the Python report's exact
/// key order (top level and inside `rules`: failing rules sorted first,
/// then zero-failure rules appended in all_rules order via setdefault).
pub fn validate(rows: &[Json], corpus_path: &str) -> Json {
    let mut fails: BTreeMap<&str, Vec<Json>> = BTreeMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    // Python `seen` is a dict keyed by the id value itself; ids in this
    // corpus are strings or null. We key by the value's compact dumps, which
    // preserves Python equality for those shapes (str vs null distinct).
    let fail = |rule: &'static str, id: Json, fails: &mut BTreeMap<&str, Vec<Json>>| {
        fails.entry(rule).or_default().push(id);
    };
    for (i, r) in rows.iter().enumerate() {
        let rid = r.get("id").cloned().unwrap_or(Json::Null);
        if !non_empty_str(r.get("id")) {
            let entry = if rid.truthy() { rid.clone() } else { s(&format!("<row{i}>")) };
            fail("R1_id", entry, &mut fails);
        }
        let key = py_dumps_sorted(&rid);
        if seen.contains(&key) {
            fail("R2_id_unique", rid.clone(), &mut fails);
        }
        seen.insert(key);
        if !non_empty_str(r.get("primary_label")) {
            fail("R3_primary_label", rid.clone(), &mut fails);
        }
        let prov = r.get("provenance");
        match prov {
            Some(Json::Obj(_)) => {
                let p = prov.unwrap();
                if !non_empty_str(p.get("source")) {
                    fail("R5_provenance_source", rid.clone(), &mut fails);
                }
                let shape_ok = matches!(p.get("source_refs"), Some(Json::Arr(_)))
                    && p.get("stratum").is_some()
                    && matches!(p.get("stratum"), Some(Json::Null) | Some(Json::Str(_)));
                if !shape_ok {
                    fail("R6_provenance_shape", rid.clone(), &mut fails);
                }
            }
            _ => {
                fail("R4_provenance_dict", rid.clone(), &mut fails);
                fail("R5_provenance_source", rid.clone(), &mut fails);
                fail("R6_provenance_shape", rid.clone(), &mut fails);
            }
        }
        match r.get("training") {
            Some(Json::Obj(t)) => {
                if !matches!(entries_get(t, "eligible"), Some(Json::Bool(_))) {
                    fail("R8_training_eligible", rid.clone(), &mut fails);
                }
            }
            _ => {
                fail("R7_training_dict", rid.clone(), &mut fails);
                fail("R8_training_eligible", rid.clone(), &mut fails);
            }
        }
        let suppression_ok = matches!(
            r.get("policy"),
            Some(Json::Obj(p)) if matches!(entries_get(p, "suppression_allowed"), Some(Json::Bool(false)))
        );
        if !suppression_ok {
            fail("R9_suppression", rid.clone(), &mut fails);
        }
    }
    let mut failing_rows: HashSet<String> = HashSet::new();
    for ids in fails.values() {
        for id in ids {
            failing_rows.insert(py_dumps_sorted(id));
        }
    }
    // rules object: sorted(fails.items()) first, then setdefault in
    // all_rules order for rules with no failures.
    let mut rules_entries: Vec<(String, Json)> = Vec::new();
    for (rule, ids) in &fails {
        rules_entries.push((
            rule.to_string(),
            obj(vec![
                ("failures", Json::UInt(ids.len() as u64)),
                (
                    "example_ids",
                    Json::Arr(ids.iter().take(5).cloned().collect()),
                ),
            ]),
        ));
    }
    for rule in ALL_RULES {
        if !rules_entries.iter().any(|(k, _)| k == rule) {
            rules_entries.push((
                rule.to_string(),
                obj(vec![
                    ("failures", Json::UInt(0)),
                    ("example_ids", Json::Arr(vec![])),
                ]),
            ));
        }
    }
    obj(vec![
        ("corpus", s(corpus_path)),
        ("scope_rows", Json::UInt(rows.len() as u64)),
        ("rules", Json::Obj(rules_entries)),
        (
            "all_rules",
            Json::Arr(ALL_RULES.iter().map(|r| s(r)).collect()),
        ),
        (
            "rows_passing_all_rules",
            Json::UInt((rows.len() - failing_rows.len()) as u64),
        ),
        (
            "rows_failing_any_rule",
            Json::UInt(failing_rows.len() as u64),
        ),
    ])
}
