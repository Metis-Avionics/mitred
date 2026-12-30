//! policy-check-rs — Rust port of policy_check.py (Metis Avionics policy /
//! complexity / Power-of-Ten mechanical enforcement checker).
//!
//! Port discipline: rule-for-rule, string-for-string. Report JSON field set and
//! detail strings match the Python prototype so a differential run over the
//! same inputs produces identical verdicts, blocking sets, rule statuses and
//! details. Timestamps (ledger `ts`, certificate `issued_utc`) and the hashes
//! derived from them are run-time values in both implementations and are the
//! only sanctioned divergence.
//!
//! v1.1 adds the bounty-enforcement group (be-1..be-3): the known-CVE
//! prerequisite and Gates D/C as mechanical rules over a `submission_candidate`
//! record in the evidence manifest (see spec/SCHEMA.md).

use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const CHECKER_VERSION: &str = "0.1.0-prototype";
const PROTO_KEY: &[u8] = b"metis-prototype-signer-NOT-PRODUCTION"; // prototype only, labelled

type HmacSha256 = Hmac<Sha256>;

pub fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

/// Python `json.dumps(value, sort_keys=True)` compatible serialisation:
/// separators ", " / ": ", ensure_ascii escaping, Python float repr.
pub fn py_json_dumps(v: &Value) -> String {
    let mut s = String::new();
    write_py_json(v, &mut s);
    s
}

fn write_py_json(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&py_float_repr(f));
            }
        }
        Value::String(s) => write_py_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py_json(item, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py_string(k, out);
                out.push_str(": ");
                write_py_json(&m[*k], out);
            }
            out.push('}');
        }
    }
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

/// Python float formatting as used by f-strings / json repr for the values
/// this checker handles: integral floats keep ".0", others shortest repr.
pub fn py_float_repr(f: f64) -> String {
    if f == f.trunc() && f.abs() < 1e16 {
        format!("{f:.1}")
    } else {
        // serde_json (ryu) shortest round-trip matches Python repr for the
        // magnitudes this checker formats (densities, per-kloc rates).
        let s = serde_json::to_string(&f).unwrap_or_else(|_| f.to_string());
        s
    }
}

/// Format with fixed decimals like Python's f"{x:.2f}" (round-half-even on the
/// binary double, via Rust's float formatting which is also round-half-even).
pub fn fmt_fixed(f: f64, places: usize) -> String {
    format!("{f:.places$}")
}

// ---------- dates (no chrono dependency; civil-date math on UTC) ----------

/// Days since Unix epoch for a civil date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as i64;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse an ISO `YYYY-MM-DD` date into days since epoch; None if malformed.
pub fn parse_iso_date(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let (y, m, d) = (
        parts[0].parse::<i64>().ok()?,
        parts[1].parse::<u32>().ok()?,
        parts[2].parse::<u32>().ok()?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || parts[0].len() != 4 {
        return None;
    }
    // Reject overflow dates like 2026-02-31 by round-trip.
    let days = days_from_civil(y, m, d);
    if civil_from_days(days) != (y, m, d) {
        return None;
    }
    Some(days)
}

pub fn today_days() -> i64 {
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0))
        / 86_400
}

pub fn today_iso() -> String {
    let (y, m, d) = civil_from_days(today_days());
    format!("{y:04}-{m:02}-{d:02}")
}

/// Python `datetime.now(timezone.utc).isoformat()` equivalent.
pub fn now_iso_utc() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let tod = secs.rem_euclid(86_400);
    let micros = dur.subsec_micros();
    if micros > 0 {
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}+00:00",
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        )
    } else {
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        )
    }
}

// ---------- repository scan (RepoScan / function_bodies port) ----------

const SKIP_DIRS: [&str; 5] = ["target", ".git", "node_modules", ".venv", "vendor"];

fn fn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(pub\s+)?(pub\([^)]*\)\s+)?(async\s+)?(unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap()
    })
}
fn assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(debug_assert_eq!|debug_assert_ne!|debug_assert!|assert_eq!|assert_ne!|assert!)",
        )
        .unwrap()
    })
}
fn unsafe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bunsafe\s*\{").unwrap())
}
fn raw_ptr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\(\s*\*[^)]*\)\s*\.").unwrap())
}
fn bare_loop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"loop\s*\{").unwrap())
}
fn alloc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"Box::leak|mem::forget|Box::into_raw").unwrap())
}
fn semver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$").unwrap())
}

/// Count ASSERT_RE matches with Python's `(?<![\w])` lookbehind applied
/// (Rust regex has no look-around; check the preceding char manually).
fn count_asserts(line: &str) -> usize {
    let bytes = line.as_bytes();
    assert_re()
        .find_iter(line)
        .filter(|m| {
            m.start() == 0 || {
                let prev = bytes[m.start() - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_')
            }
        })
        .count()
}

/// Python `re.search(rf"(?<![\w.]){name}\s*\(", text)` emulation.
fn self_call_present(name: &str, text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(pos) = text[start..].find(name) {
        let at = start + pos;
        let before_ok = at == 0 || {
            let prev = bytes[at - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.')
        };
        if before_ok {
            let rest = &text[at + name.len()..];
            let trimmed = rest.trim_start_matches(|c: char| c.is_whitespace());
            if trimmed.starts_with('(') {
                return true;
            }
        }
        start = at + name.len();
    }
    false
}

/// Yield (name, body, n_lines) — naive brace matching, ported line-for-line.
fn function_bodies(text: &str) -> Vec<(String, String, usize)> {
    let lines: Vec<&str> = text.split('\n').collect();
    // Python splitlines() drops a trailing empty element; mirror by trimming
    // one trailing empty line produced by a final newline.
    let lines: Vec<&str> = if lines.last() == Some(&"") {
        lines[..lines.len() - 1].to_vec()
    } else {
        lines
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let m = fn_re().captures(lines[i]);
        let Some(m) = m else {
            i += 1;
            continue;
        };
        let name = m.get(5).unwrap().as_str().to_string();
        let mut depth: i64 = 0;
        let mut started = false;
        let mut body: Vec<&str> = Vec::new();
        let mut j = i;
        while j < lines.len() {
            let line = lines[j];
            body.push(line);
            depth += line.chars().filter(|&c| c == '{').count() as i64
                - line.chars().filter(|&c| c == '}').count() as i64;
            if line.contains('{') {
                started = true;
            }
            j += 1;
            if started && depth <= 0 {
                break;
            }
            if !started && j - i > 6 {
                body = Vec::new();
                break;
            }
        }
        if !body.is_empty() {
            let n = body.len();
            out.push((name, body.join("\n"), n));
        }
        i = std::cmp::max(j, i + 1);
    }
    out
}

fn is_test_path(p: &Path) -> bool {
    let s = p.to_string_lossy().to_lowercase();
    s.contains("/tests/")
        || s.ends_with("_test.rs")
        || s.ends_with("_tests.rs")
        || s.contains("/benches/")
}

fn is_ffi_path(p: &Path) -> bool {
    p.to_string_lossy().to_lowercase().contains("ffi")
}

fn iter_rs(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    out.retain(|p| {
        !p.components().any(|c| {
            let s = c.as_os_str().to_string_lossy();
            SKIP_DIRS.contains(&s.as_ref())
        })
    });
    out.sort();
    out
}

pub struct RepoScan {
    pub rs_files: usize,
    pub loc: usize,
    pub functions: usize,
    pub assertions: usize,
    pub long_functions: Vec<(String, String, usize)>,
    pub unsafe_outside_ffi: usize,
    pub raw_ptr_deref_outside_ffi: usize,
    pub bare_loops: usize,
    pub alloc_patterns: usize,
    pub unwrap_non_test: usize,
    pub non_test_loc: usize,
    pub macro_rules: usize,
    pub recursion_suspects: usize,
    pub deny_warnings_files: usize,
    pub crate_roots: usize,
}

impl RepoScan {
    pub fn scan(root: &Path) -> RepoScan {
        let files = iter_rs(root);
        let mut sc = RepoScan {
            rs_files: files.len(),
            loc: 0,
            functions: 0,
            assertions: 0,
            long_functions: Vec::new(),
            unsafe_outside_ffi: 0,
            raw_ptr_deref_outside_ffi: 0,
            bare_loops: 0,
            alloc_patterns: 0,
            unwrap_non_test: 0,
            non_test_loc: 0,
            macro_rules: 0,
            recursion_suspects: 0,
            deny_warnings_files: 0,
            crate_roots: 0,
        };
        for p in &files {
            let Ok(raw) = std::fs::read(p) else { continue };
            let text = String::from_utf8_lossy(&raw).into_owned();
            let lines: Vec<&str> = text.split('\n').collect();
            let lines: Vec<&str> = if lines.last() == Some(&"") {
                lines[..lines.len() - 1].to_vec()
            } else {
                lines
            };
            sc.loc += lines.len();
            let test = is_test_path(p);
            let ffi = is_ffi_path(p);
            if !test {
                sc.non_test_loc += lines.len();
            }
            let fname = p
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default();
            if fname == "lib.rs" || fname == "main.rs" {
                sc.crate_roots += 1;
                if text.contains("#![deny(warnings)]") || text.contains("#![forbid(unsafe_code)]") {
                    sc.deny_warnings_files += 1;
                }
            }
            for line in &lines {
                let s = line.trim();
                if s.starts_with("//") {
                    continue;
                }
                if !ffi && unsafe_re().is_match(line) {
                    sc.unsafe_outside_ffi += 1;
                }
                if !ffi && raw_ptr_re().is_match(line) {
                    sc.raw_ptr_deref_outside_ffi += 1;
                }
                // Python re.match: anchored at the start of the stripped line.
                if bare_loop_re().find(s).is_some_and(|m| m.start() == 0) {
                    sc.bare_loops += 1;
                }
                if !ffi && alloc_re().is_match(line) {
                    sc.alloc_patterns += 1;
                }
                if !test && (line.contains(".unwrap()") || line.contains(".expect(")) {
                    sc.unwrap_non_test +=
                        count_sub(line, ".unwrap()") + count_sub(line, ".expect(");
                }
                if line.contains("macro_rules!") {
                    sc.macro_rules += 1;
                }
                sc.assertions += count_asserts(line);
            }
            for (name, body, nlines) in function_bodies(&text) {
                sc.functions += 1;
                if nlines > 60 {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .into_owned();
                    sc.long_functions.push((rel, name.clone(), nlines));
                }
                let first_line_len = body.split('\n').next().map(|l| l.len()).unwrap_or(0);
                let rest = if body.len() > first_line_len {
                    &body[first_line_len..]
                } else {
                    ""
                };
                if self_call_present(&name, rest) {
                    sc.recursion_suspects += 1;
                }
            }
        }
        sc
    }
}

fn count_sub(hay: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    hay.matches(needle).count()
}

// ---------- spec / evidence access helpers ----------

pub fn toml_to_json(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => json!(i),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => {
            let mut m = Map::new();
            for (k, val) in t {
                m.insert(k.clone(), toml_to_json(val));
            }
            Value::Object(m)
        }
    }
}

pub fn load_spec(pack: &Path, repo_path: Option<&Path>, repo_name: &str) -> Result<Value, String> {
    let spec_text = std::fs::read_to_string(pack.join("spec").join("org-baseline.spec.toml"))
        .map_err(|e| format!("spec read: {e}"))?;
    let tv: toml::Value = toml::from_str(&spec_text).map_err(|e| format!("spec parse: {e}"))?;
    let mut spec = toml_to_json(&tv);
    if let Some(rp) = repo_path {
        let rs_path = rp.join(format!("{repo_name}.spec.toml"));
        if rs_path.exists() {
            let rs_text =
                std::fs::read_to_string(&rs_path).map_err(|e| format!("repo spec read: {e}"))?;
            let rtv: toml::Value =
                toml::from_str(&rs_text).map_err(|e| format!("repo spec parse: {e}"))?;
            let rs = toml_to_json(&rtv);
            if let (Some(spec_rules), Some(rs_rules)) = (
                spec.get_mut("rules").and_then(|r| r.as_object_mut()),
                rs.get("rules").and_then(|r| r.as_object()),
            ) {
                for (k, v) in rs_rules {
                    spec_rules.insert(k.clone(), v.clone());
                }
            }
            if let Some(w) = rs.get("waivers") {
                spec["waivers"] = w.clone();
            }
        }
    }
    Ok(spec)
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(key))
}
fn get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    get(v, key).and_then(|x| x.as_str())
}
fn get_bool(v: &Value, key: &str) -> Option<bool> {
    get(v, key).and_then(|x| x.as_bool())
}
/// Python truthiness for JSON values.
pub fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
fn threshold_f(spec: &Value, key: &str) -> f64 {
    get(spec, "thresholds")
        .and_then(|t| get(t, key))
        .and_then(|x| x.as_f64())
        .unwrap_or(0.0)
}
fn threshold_i(spec: &Value, key: &str) -> i64 {
    get(spec, "thresholds")
        .and_then(|t| get(t, key))
        .and_then(|x| x.as_i64())
        .unwrap_or(0)
}
fn rule_spec<'a>(spec: &'a Value, rid: &str) -> Option<&'a Value> {
    get(spec, "rules").and_then(|r| get(r, rid))
}
fn decidability(spec: &Value, rid: &str) -> String {
    rule_spec(spec, rid)
        .and_then(|r| get_str(r, "decidability"))
        .unwrap_or("?")
        .to_string()
}

pub fn git_head(root: &Path) -> String {
    std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Port of cargo_version(): first version found in workspace/Cargo.toml chain.
fn cargo_version(root: &Path) -> (Option<String>, Option<String>) {
    let cand = root.join("Cargo.toml");
    if cand.exists() {
        if let Ok(text) = std::fs::read_to_string(&cand) {
            if let Ok(tv) = toml::from_str::<toml::Value>(&text) {
                let data = toml_to_json(&tv);
                let ws_pkg = get(&data, "workspace")
                    .and_then(|w| get(w, "package"))
                    .cloned()
                    .unwrap_or(Value::Null);
                if let Some(v) = get_str(&ws_pkg, "version") {
                    return (Some(v.to_string()), Some("workspace.package".to_string()));
                }
                let pkg = get(&data, "package").cloned().unwrap_or(Value::Null);
                if let Some(v) = get_str(&pkg, "version") {
                    return (Some(v.to_string()), Some("package".to_string()));
                }
                let members: Vec<String> = get(&data, "workspace")
                    .and_then(|w| get(w, "members"))
                    .and_then(|m| m.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut versions: Vec<String> = Vec::new();
                for m in &members {
                    let mt = root.join(m).join("Cargo.toml");
                    if mt.exists() {
                        if let Ok(mtext) = std::fs::read_to_string(&mt) {
                            if let Ok(mtv) = toml::from_str::<toml::Value>(&mtext) {
                                let md = toml_to_json(&mtv);
                                if let Some(v) =
                                    get(&md, "package").and_then(|p| get_str(p, "version"))
                                {
                                    if !versions.contains(&v.to_string()) {
                                        versions.push(v.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                if !versions.is_empty() {
                    versions.sort();
                    return (
                        Some(versions.join(",")),
                        Some(format!("workspace members ({} crates)", members.len())),
                    );
                }
            }
        }
    }
    (None, None)
}

// ---------- maintenance ledger ----------

pub fn last_ledger_entry(ledger_path: &Path, repo: &str) -> Option<Value> {
    let text = std::fs::read_to_string(ledger_path).ok()?;
    let mut last = None;
    for line in text.lines() {
        if let Ok(e) = serde_json::from_str::<Value>(line) {
            if get_str(&e, "repo") == Some(repo) {
                last = Some(e);
            }
        }
    }
    last
}

pub fn append_ledger(ledger_path: &Path, report: &Value, spec: &Value) -> Value {
    let prev = match std::fs::read(ledger_path) {
        Ok(bytes) if !String::from_utf8_lossy(&bytes).trim().is_empty() => sha256_hex(&bytes),
        _ => String::new(),
    };
    let cost_centre = get(spec, "maintenance")
        .and_then(|m| get_str(m, "cost_centre"))
        .unwrap_or("leo-self-funded");
    let mut entry = json!({
        "ts": now_iso_utc(),
        "repo": report["repo"],
        "commit": report["commit"],
        "checker_version": CHECKER_VERSION,
        "verdict": report["verdict"],
        "blocking": report["blocking"],
        "cost_centre": cost_centre,
        "prev_ledger_hash": prev,
    });
    let entry_hash = sha256_hex(py_json_dumps(&entry).as_bytes());
    entry["entry_hash"] = json!(entry_hash);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger_path)
    {
        use std::io::Write;
        let _ = writeln!(f, "{}", py_json_dumps_sorted(&entry));
    }
    entry
}

/// serde_json sorted-key compact serialisation (the ledger file line format,
/// matching Python `json.dumps(entry, sort_keys=True)` on write — Python uses
/// default separators; the file lines in the Python pack are written with the
/// same default-separator dumps).
pub fn py_json_dumps_sorted(v: &Value) -> String {
    py_json_dumps(v)
}

// ---------- certificate ----------

pub fn issue_certificate(report: &Value, spec_bytes: &[u8], cert_dir: &Path) -> Value {
    let cert_path = cert_dir.join(format!(
        "{}.certificate.json",
        report["repo"].as_str().unwrap_or("")
    ));
    let mut prev_hash = String::new();
    if let Ok(text) = std::fs::read_to_string(&cert_path) {
        if let Ok(prev) = serde_json::from_str::<Value>(&text) {
            prev_hash = get_str(&prev, "cert_hash").unwrap_or("").to_string();
        }
    }
    let mut base = json!({
        "repo": report["repo"],
        "commit": report["commit"],
        "version": report["version"],
        "spec_version": report["spec_version"],
        "spec_hash": sha256_hex(spec_bytes),
        "checker_version": CHECKER_VERSION,
        "evidence_hash": report["evidence_hash"],
        "issued_utc": now_iso_utc(),
        "prev_cert_hash": prev_hash,
        "signer": "HMAC-SHA256 PROTOTYPE (not production; ML-DSA-65 owed)",
    });
    if report["verdict"].as_str() != Some("CERTIFIABLE") {
        base["certificate"] = json!("REFUSED");
        base["refusal_reasons"] = report["blocking"].clone();
    } else {
        base["certificate"] = json!("ISSUED");
        let waived: Vec<Value> = report["rules"]
            .as_object()
            .map(|rules| {
                rules
                    .iter()
                    .filter(|(_, v)| get_str(v, "status") == Some("WAIVED"))
                    .map(|(k, _)| json!(k))
                    .collect()
            })
            .unwrap_or_default();
        base["waived_rules"] = Value::Array(waived);
    }
    let payload = py_json_dumps(&base);
    let mut mac = HmacSha256::new_from_slice(PROTO_KEY).expect("hmac key");
    mac.update(payload.as_bytes());
    let sig: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    base["signature"] = json!(sig);
    let cert_hash = sha256_hex(py_json_dumps(&base).as_bytes());
    base["cert_hash"] = json!(cert_hash);
    let _ = std::fs::create_dir_all(cert_dir);
    let pretty = serde_json::to_string_pretty(&sort_value(&base)).unwrap_or_default();
    let _ = std::fs::write(&cert_path, format!("{pretty}\n"));
    base
}

/// Recursively sort object keys (serde_json Map preserves insertion order;
/// Python writes with sort_keys=True + indent=2).
pub fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), sort_value(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

// ---------- evaluation (evaluate() port + be-* bounty enforcement) ----------

struct Results {
    map: BTreeMap<String, Value>,
}
impl Results {
    fn put(&mut self, rid: &str, status: &str, decidability: &str, detail: String) {
        self.map.insert(
            rid.to_string(),
            json!({"status": status, "decidability": decidability, "detail": detail}),
        );
    }
}

pub fn evaluate(
    repo_name: &str,
    root: Option<&Path>,
    spec: &Value,
    evidence: &Value,
    ledger_path: &Path,
) -> Value {
    let mut results = Results {
        map: BTreeMap::new(),
    };
    let put = |results: &mut Results, rid: &str, status: &str, detail: String| {
        let dec = decidability(spec, rid);
        results.put(rid, status, &dec, detail);
    };

    let scan = root.map(RepoScan::scan);
    let head = root.map(git_head).unwrap_or_default();
    let ev_commit = get_str(evidence, "commit").unwrap_or("").to_string();
    let ev_current = !head.is_empty() && ev_commit.len() >= 7 && head.starts_with(&ev_commit);

    let pot4_max = threshold_i(spec, "pot4_max_function_lines");
    let pot5_min = threshold_f(spec, "pot5_min_assert_density");
    let pot7_max = threshold_f(spec, "pot7_max_unwrap_per_kloc");
    let pot8_max = threshold_i(spec, "pot8_max_macro_rules");

    match &scan {
        None => {
            for i in 1..=10 {
                put(
                    &mut results,
                    &format!("pot-{i}"),
                    "UNPROVABLE",
                    "no local clone in scope; source not mechanically evaluated".to_string(),
                );
            }
        }
        Some(scan) => {
            put(
                &mut results,
                "pot-1",
                if scan.unsafe_outside_ffi > 0 || scan.recursion_suspects > 0 {
                    "FAIL"
                } else {
                    "PASS"
                },
                format!(
                    "unsafe blocks outside ffi: {}; direct-recursion suspects (heuristic): {}",
                    scan.unsafe_outside_ffi, scan.recursion_suspects
                ),
            );
            put(
                &mut results,
                "pot-2",
                if scan.bare_loops > 0 { "FAIL" } else { "PASS" },
                format!(
                    "bare `loop {{` blocks (bound not mechanically provable for each): {}",
                    scan.bare_loops
                ),
            );
            put(
                &mut results,
                "pot-3",
                if scan.alloc_patterns > 0 {
                    "FAIL"
                } else {
                    "PASS"
                },
                format!(
                    "Box::leak/mem::forget/Box::into_raw outside ffi: {} (named patterns only; general post-init allocation is attestation)",
                    scan.alloc_patterns
                ),
            );
            // Python max() returns the FIRST maximal element; match that.
            let worst = scan
                .long_functions
                .iter()
                .fold(None::<&(String, String, usize)>, |acc, x| match acc {
                    Some(a) if a.2 >= x.2 => Some(a),
                    _ => Some(x),
                })
                .cloned();
            put(
                &mut results,
                "pot-4",
                if scan.long_functions.is_empty() {
                    "PASS"
                } else {
                    "FAIL"
                },
                format!(
                    "functions > {} lines: {}",
                    pot4_max,
                    scan.long_functions.len()
                ) + &match worst {
                    Some((f, n, l)) => format!("; worst: ('{f}', '{n}', {l})"),
                    None => String::new(),
                },
            );
            let density = if scan.functions > 0 {
                scan.assertions as f64 / scan.functions as f64
            } else {
                0.0
            };
            put(
                &mut results,
                "pot-5",
                if density >= pot5_min { "PASS" } else { "FAIL" },
                format!(
                    "assertion density {}/function over {} functions (threshold {})",
                    fmt_fixed(density, 2),
                    scan.functions,
                    py_float_repr(pot5_min)
                ),
            );
            put(
                &mut results,
                "pot-6",
                "UNPROVABLE",
                "smallest-scope is ATTESTATION-ONLY in the spec; no signed attestation in evidence"
                    .to_string(),
            );
            let unwrap_per_kloc = if scan.non_test_loc > 0 {
                scan.unwrap_non_test as f64 / (scan.non_test_loc as f64 / 1000.0)
            } else {
                0.0
            };
            put(
                &mut results,
                "pot-7",
                if unwrap_per_kloc > pot7_max {
                    "FAIL"
                } else {
                    "PASS"
                },
                format!(
                    "unwrap/expect in non-test code: {} ({}/kloc, threshold {})",
                    scan.unwrap_non_test,
                    fmt_fixed(unwrap_per_kloc, 1),
                    py_float_repr(pot7_max)
                ),
            );
            put(
                &mut results,
                "pot-8",
                if scan.macro_rules as i64 > pot8_max {
                    "FAIL"
                } else {
                    "PASS"
                },
                format!(
                    "macro_rules! definitions: {} (threshold {})",
                    scan.macro_rules, pot8_max
                ),
            );
            put(
                &mut results,
                "pot-9",
                if scan.raw_ptr_deref_outside_ffi > 0 {
                    "FAIL"
                } else {
                    "PASS"
                },
                format!(
                    "raw-pointer deref patterns outside ffi: {} (heuristic)",
                    scan.raw_ptr_deref_outside_ffi
                ),
            );
            let gates = get(evidence, "gates")
                .and_then(|g| g.as_array())
                .cloned()
                .unwrap_or_default();
            let clean_gate = gates
                .iter()
                .any(|g| get_str(g, "conclusion") == Some("pass") && ev_current);
            if scan.deny_warnings_files > 0 && clean_gate {
                put(
                    &mut results,
                    "pot-10",
                    "PASS",
                    format!(
                        "deny(warnings)/forbid present in {}/{} crate roots; clean gate on checked commit in evidence",
                        scan.deny_warnings_files, scan.crate_roots
                    ),
                );
            } else if !ev_current {
                put(
                    &mut results,
                    "pot-10",
                    "UNPROVABLE",
                    format!(
                        "deny(warnings) in {}/{} roots; no clean gate bound to the checked commit in evidence (evidence commit {} vs head {})",
                        scan.deny_warnings_files,
                        scan.crate_roots,
                        if ev_commit.is_empty() {
                            "none".to_string()
                        } else {
                            ev_commit.clone()
                        },
                        if head.len() >= 10 {
                            head[..10].to_string()
                        } else if head.is_empty() {
                            "unknown".to_string()
                        } else {
                            head.clone()
                        }
                    ),
                );
            } else {
                put(
                    &mut results,
                    "pot-10",
                    "FAIL",
                    format!(
                        "deny(warnings) in {}/{} crate roots; gate on commit not clean",
                        scan.deny_warnings_files, scan.crate_roots
                    ),
                );
            }
        }
    }

    // Policy/complexity evidence rules
    let gates = get(evidence, "gates")
        .and_then(|g| g.as_array())
        .cloned()
        .unwrap_or_default();
    let scoped_count = gates
        .iter()
        .filter(|g| get(g, "scope").is_some_and(py_truthy))
        .count();
    if !gates.is_empty() && scoped_count == gates.len() && ev_current {
        put(
            &mut results,
            "pe-1",
            "PASS",
            format!(
                "{} gate(s), all scope-labelled, bound to checked commit",
                gates.len()
            ),
        );
    } else if !gates.is_empty() && !ev_current {
        put(
            &mut results,
            "pe-1",
            "UNPROVABLE",
            format!(
                "{} gate(s) recorded but bound to {}, not the checked commit {} — stale evidence",
                gates.len(),
                if ev_commit.is_empty() {
                    "unknown".to_string()
                } else {
                    ev_commit.clone()
                },
                if head.len() >= 10 {
                    head[..10].to_string()
                } else if head.is_empty() {
                    "unknown".to_string()
                } else {
                    head.clone()
                }
            ),
        );
    } else {
        put(
            &mut results,
            "pe-1",
            "UNPROVABLE",
            if gates.is_empty() {
                "no gate evidence in manifest".to_string()
            } else {
                "gate evidence missing scope labels".to_string()
            },
        );
    }
    let pol = get(evidence, "policy_records").cloned();
    for rid in ["pe-2", "pe-4", "pe-5"] {
        let applies = rule_spec(spec, rid)
            .and_then(|r| get_bool(r, "applies"))
            .unwrap_or(false);
        if !applies && get_bool(evidence, "policy_applies") != Some(true) {
            let reason = rule_spec(spec, rid)
                .and_then(|r| get_str(r, "reason"))
                .unwrap_or("not applicable per baseline")
                .to_string();
            results.map.insert(
                rid.to_string(),
                json!({"status": "NOT-APPLICABLE", "decidability": "MECHANICAL", "detail": reason}),
            );
        } else if let Some(pol) = &pol {
            let consistent = get_bool(pol, "consistent") == Some(true);
            put(
                &mut results,
                rid,
                if consistent { "PASS" } else { "FAIL" },
                get_str(pol, "summary")
                    .unwrap_or("policy records present")
                    .to_string(),
            );
        } else {
            put(
                &mut results,
                rid,
                "UNPROVABLE",
                "repo carries a policy surface but no policy records in evidence".to_string(),
            );
        }
    }
    if let Some(pol) = &pol {
        let is_false = get(pol, "suppression_allowed") == Some(&Value::Bool(false));
        put(
            &mut results,
            "pe-3",
            if is_false { "PASS" } else { "FAIL" },
            if is_false {
                "suppression_allowed=false in policy records".to_string()
            } else {
                "suppression_allowed not false in policy records".to_string()
            },
        );
    } else if get_bool(evidence, "fail_closed_attested") == Some(true) {
        put(&mut results, "pe-3", "PASS", "no finding-policy records; fail-closed behaviour attested by gate/DAG evidence in manifest".to_string());
    } else {
        put(
            &mut results,
            "pe-3",
            "UNPROVABLE",
            "no policy records and no fail-closed attestation in evidence".to_string(),
        );
    }

    // Bounty enforcement (be-1..be-3) — only when a candidate record exists.
    evaluate_bounty(spec, evidence, &mut results);

    // Maintenance & versioning
    let (version, vsrc) = match root {
        Some(r) => cargo_version(r),
        None => (None, None),
    };
    let semver_ok = version
        .as_ref()
        .is_some_and(|v| v.split(',').all(|part| semver_re().is_match(part)));
    if root.is_none() {
        put(
            &mut results,
            "mv-1",
            "UNPROVABLE",
            "no local clone; Cargo.toml version not mechanically read".to_string(),
        );
    } else if semver_ok {
        put(
            &mut results,
            "mv-1",
            "PASS",
            format!(
                "version {} from {}",
                version.clone().unwrap_or_default(),
                vsrc.clone().unwrap_or_default()
            ),
        );
    } else {
        put(
            &mut results,
            "mv-1",
            "FAIL",
            format!(
                "no semver version found at repo root (found: {})",
                version.clone().unwrap_or_else(|| "None".to_string())
            ),
        );
    }
    put(&mut results, "mv-2", "PASS", "certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal".to_string());
    let last = last_ledger_entry(ledger_path, repo_name);
    let last_matches = last.as_ref().is_some_and(|l| {
        let c = get_str(l, "commit").unwrap_or("");
        !head.is_empty() && c.len() >= 10 && head.len() >= 10 && c[..10] == head[..10]
    });
    if last_matches {
        let ts = last.as_ref().and_then(|l| get_str(l, "ts")).unwrap_or("");
        put(
            &mut results,
            "mv-3",
            "PASS",
            format!("re-verification for this commit in ledger at {ts}"),
        );
    } else {
        put(&mut results, "mv-3", "FAIL", "no prior re-verification of this commit in the maintenance ledger (first certification run establishes the baseline; cadence clock starts now)".to_string());
    }
    put(&mut results, "mv-4", "PASS", "this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded".to_string());

    // Waivers
    let waivers = get(spec, "waivers")
        .and_then(|w| w.as_array())
        .cloned()
        .unwrap_or_default();
    let today = today_iso();
    for w in &waivers {
        let Some(rid) = get_str(w, "rule") else {
            continue;
        };
        let status = results
            .map
            .get(rid)
            .and_then(|r| get_str(r, "status"))
            .map(|s| s.to_string());
        if let Some(status) = status {
            if status == "FAIL" || status == "UNPROVABLE" {
                if get(w, "suppression_allowed") != Some(&Value::Bool(false)) {
                    results.map.insert("SPEC-INTEGRITY".to_string(), json!({
                        "status": "FAIL", "decidability": "MECHANICAL",
                        "detail": format!("waiver for {rid} lacks literal suppression_allowed=false"),
                    }));
                } else if get_str(w, "expires").unwrap_or("") >= today.as_str()
                    && get_str(w, "reason").is_some_and(|r| !r.is_empty())
                {
                    let expires = get_str(w, "expires").unwrap_or("").to_string();
                    let reason = get_str(w, "reason").unwrap_or("").to_string();
                    if let Some(r) = results.map.get_mut(rid) {
                        let old = get_str(r, "detail").unwrap_or("").to_string();
                        r["status"] = json!("WAIVED");
                        r["detail"] = json!(format!("{old} | WAIVED until {expires}: {reason}"));
                    }
                } else {
                    let expires = get_str(w, "expires").unwrap_or("").to_string();
                    if let Some(r) = results.map.get_mut(rid) {
                        let old = get_str(r, "detail").unwrap_or("").to_string();
                        r["detail"] = json!(format!(
                            "{old} | waiver expired/absent reason (expires {expires})"
                        ));
                    }
                }
            }
        }
    }

    let blocking: Vec<String> = results
        .map
        .iter()
        .filter(|(_, v)| matches!(get_str(v, "status"), Some("FAIL") | Some("UNPROVABLE")))
        .map(|(k, _)| k.clone())
        .collect();
    let verdict = if blocking.is_empty() {
        "CERTIFIABLE"
    } else {
        "REFUSED"
    };
    let rules_obj: Map<String, Value> = results.map.into_iter().collect();
    json!({
        "repo": repo_name,
        "commit": head,
        "version": version,
        "checker_version": CHECKER_VERSION,
        "spec_version": get_str(spec, "spec_version"),
        "scan": match &scan {
            None => Value::Null,
            Some(s) => json!({"rs_files": s.rs_files, "loc": s.loc, "functions": s.functions}),
        },
        "evidence_hash": sha256_hex(py_json_dumps(evidence).as_bytes()),
        "rules": rules_obj,
        "blocking": blocking,
        "verdict": verdict,
    })
}

// ---------- bounty enforcement: be-1..be-3 (spec v1.1) ----------
//
// Mechanical enforcement of the known-CVE prerequisite and Gates D/C over a
// `submission_candidate` record in the evidence manifest. Fail-closed:
// missing or expired evidence is UNPROVABLE (blocking); a recorded adverse
// result (CVE match, DUPLICATE verdict, non-security classification) is FAIL
// (blocking). Refusal names the rule, exactly like a certificate refusal.

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}
fn non_empty_list(v: Option<&Value>) -> bool {
    v.and_then(|x| x.as_array()).is_some_and(|a| !a.is_empty())
}
fn fresh(date_str: Option<&str>, max_age_days: i64) -> Option<bool> {
    let days = parse_iso_date(date_str?)?;
    let age = today_days() - days;
    Some((0..=max_age_days).contains(&age))
}

fn evaluate_bounty(spec: &Value, evidence: &Value, results: &mut Results) {
    let cand = get(evidence, "submission_candidate");
    let Some(cand) = cand.filter(|c| c.is_object()) else {
        for rid in ["be-1", "be-2", "be-3"] {
            results.map.insert(
                rid.to_string(),
                json!({"status": "NOT-APPLICABLE", "decidability": "MECHANICAL",
                       "detail": "no submission candidate in evidence; bounty-enforcement rules govern submission candidates only"}),
            );
        }
        return;
    };
    let cve_max_age = threshold_i(spec, "be_cve_max_age_days");
    let gate_max_age = threshold_i(spec, "be_gate_max_age_days");
    let dec = |rid: &str| decidability(spec, rid);

    // be-1 — known-CVE corpus pull (Directus playbook prerequisite).
    {
        let rid = "be-1";
        match get(cand, "known_cve_corpus").filter(|c| c.is_object()) {
            None => results.put(rid, "UNPROVABLE", &dec(rid),
                "be-1 REFUSED: no known_cve_corpus pull record on the candidate — the target's known-CVE corpus must be pulled before any attack (prerequisite)".to_string()),
            Some(kc) => {
                let sources_ok = non_empty_list(get(kc, "sources"));
                let snapshot = non_empty_str(get(kc, "snapshot_date"));
                let records = get(kc, "records_pulled").and_then(|x| x.as_i64());
                let match_result = non_empty_str(get(kc, "match_result"));
                let matched = get(kc, "matched_ids").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                if match_result.as_deref() == Some("MATCH") || !matched.is_empty() {
                    let ids: Vec<String> = matched.iter().map(|m| match m {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    }).collect();
                    results.put(rid, "FAIL", &dec(rid),
                        format!("be-1 REFUSED: candidate matches the target's known-CVE corpus (match_result={} matched_ids=[{}]) — a known CVE is a Gate D duplicate, not a finding",
                            match_result.clone().unwrap_or_else(|| "MATCH".to_string()), ids.join(", ")));
                } else if !sources_ok || snapshot.is_none() || records.is_none_or(|n| n <= 0) || match_result.is_none() {
                    let mut missing: Vec<&str> = Vec::new();
                    if !sources_ok { missing.push("sources"); }
                    if snapshot.is_none() { missing.push("snapshot_date"); }
                    if records.is_none_or(|n| n <= 0) { missing.push("records_pulled>0"); }
                    if match_result.is_none() { missing.push("match_result"); }
                    results.put(rid, "UNPROVABLE", &dec(rid),
                        format!("be-1 REFUSED: known-CVE corpus pull record incomplete (missing/invalid: {}) — fail-closed", missing.join(", ")));
                } else if fresh(snapshot.as_deref(), cve_max_age) != Some(true) {
                    results.put(rid, "UNPROVABLE", &dec(rid),
                        format!("be-1 REFUSED: known-CVE corpus snapshot {} is stale or malformed (max age {} days) — re-pull before submission",
                            snapshot.clone().unwrap_or_default(), cve_max_age));
                } else {
                    results.put(rid, "PASS", &dec(rid),
                        format!("known-CVE corpus pulled {} from {} source(s), {} records, candidate NO_MATCH",
                            snapshot.clone().unwrap_or_default(),
                            get(kc, "sources").and_then(|s| s.as_array()).map(|a| a.len()).unwrap_or(0),
                            records.unwrap_or(0)));
                }
            }
        }
    }

    // be-2 — Gate D: NON-DUPLICATE verdict with search evidence, ahead of time.
    {
        let rid = "be-2";
        match get(cand, "gate_d").filter(|g| g.is_object()) {
            None => results.put(rid, "UNPROVABLE", &dec(rid),
                "be-2 REFUSED: no gate_d record on the candidate — Gate D (AOT duplicate check) has not run".to_string()),
            Some(gd) => {
                let verdict = non_empty_str(get(gd, "verdict"));
                let checked = non_empty_str(get(gd, "checked_at"));
                let sev = get(gd, "search_evidence").filter(|s| s.is_object());
                let sev_ok = sev.is_some_and(|s| {
                    non_empty_list(get(s, "sources"))
                        && non_empty_list(get(s, "queries"))
                        && non_empty_str(get(s, "nearest_prior")).is_some()
                        && non_empty_str(get(s, "difference")).is_some()
                });
                if let Some(v) = &verdict {
                    if v != "NON-DUPLICATE" {
                        results.put(rid, "FAIL", &dec(rid),
                            format!("be-2 REFUSED: Gate D verdict is {v}, not NON-DUPLICATE — duplicates are checked ahead of time, never submitted"));
                    } else if !sev_ok {
                        results.put(rid, "UNPROVABLE", &dec(rid),
                            "be-2 REFUSED: Gate D NON-DUPLICATE verdict carries no complete search evidence (sources, queries, nearest_prior, difference required) — no evidence, no submission".to_string());
                    } else if fresh(checked.as_deref(), gate_max_age) != Some(true) {
                        results.put(rid, "UNPROVABLE", &dec(rid),
                            format!("be-2 REFUSED: Gate D check dated {} is stale or malformed (max age {} days)", checked.clone().unwrap_or_default(), gate_max_age));
                    } else {
                        results.put(rid, "PASS", &dec(rid),
                            format!("Gate D NON-DUPLICATE on {} with search evidence (nearest prior: {})",
                                checked.clone().unwrap_or_default(),
                                sev.and_then(|s| non_empty_str(get(s, "nearest_prior"))).unwrap_or_default()));
                    }
                } else {
                    results.put(rid, "UNPROVABLE", &dec(rid),
                        "be-2 REFUSED: gate_d record carries no verdict — an unresolved duplicate verdict is not submittable".to_string());
                }
            }
        }
    }

    // be-3 — Gate C: classification exactly CONFIRMED_SECURITY.
    {
        let rid = "be-3";
        match get(cand, "gate_c").filter(|g| g.is_object()) {
            None => results.put(rid, "UNPROVABLE", &dec(rid),
                "be-3 REFUSED: no gate_c record on the candidate — Gate C (classification) has not run".to_string()),
            Some(gc) => {
                let class = non_empty_str(get(gc, "classification"));
                let classified = non_empty_str(get(gc, "classified_at"));
                match class.as_deref() {
                    Some("CONFIRMED_SECURITY") => {
                        if fresh(classified.as_deref(), gate_max_age) != Some(true) {
                            results.put(rid, "UNPROVABLE", &dec(rid),
                                format!("be-3 REFUSED: Gate C classification dated {} is stale or malformed (max age {} days)", classified.clone().unwrap_or_default(), gate_max_age));
                        } else {
                            results.put(rid, "PASS", &dec(rid),
                                format!("Gate C classification CONFIRMED_SECURITY on {}", classified.clone().unwrap_or_default()));
                        }
                    }
                    Some(other) => {
                        results.put(rid, "FAIL", &dec(rid),
                            format!("be-3 REFUSED: Gate C classification is {other}, not CONFIRMED_SECURITY — only a confirmed security issue may be submitted as one"));
                    }
                    None => {
                        results.put(rid, "UNPROVABLE", &dec(rid),
                            "be-3 REFUSED: gate_c record carries no classification — unclassified candidates are not submittable".to_string());
                    }
                }
            }
        }
    }
}
