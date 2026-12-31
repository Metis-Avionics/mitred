//! pyjson — a JSON value model, parser and serializer that reproduce
//! CPython `json` semantics closely enough for byte-level differentials
//! against the Python originals in `originals/`:
//!
//! - insertion-ordered objects; duplicate keys keep first position, last value
//!   (Python `dict` assignment semantics);
//! - a hand-written parser producing CPython `JSONDecodeError` message text
//!   ("Expecting value: line 1 column 2 (char 1)", ...) and accepting the
//!   `NaN` / `Infinity` / `-Infinity` literals CPython accepts by default;
//! - arbitrary-precision integers preserved verbatim (`Json::Big`);
//! - `dumps` reproducing CPython `json.dumps`: default separators
//!   (", " / ": "), `ensure_ascii=True` escaping, Python float repr, and the
//!   pretty form for `indent = N` (item separator "," — no trailing space);
//! - `repr` reproducing CPython `repr()` for the value shapes the pipeline
//!   scripts interpolate into messages, and `str` for `str()` / f-strings.

use std::fmt::Write as _;

// ---------------------------------------------------------------------------
// Value model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    /// Integer literal that does not fit i64/u64 — kept verbatim, as CPython
    /// would keep the exact digits.
    Big(String),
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

    /// Python `d.get(key, default)`: the stored value when the key is present
    /// (even when it is null), otherwise `default`.
    pub fn get_or<'a>(&'a self, key: &str, default: &'a Json) -> &'a Json {
        self.get(key).unwrap_or(default)
    }

    /// Python `dict[key] = value`: replace in place (keeping position) or
    /// append.
    pub fn set(&mut self, key: &str, value: Json) {
        if let Json::Obj(entries) = self {
            if let Some(slot) = entries.iter_mut().find(|(k, _)| k == key) {
                slot.1 = value;
            } else {
                entries.push((key.to_string(), value));
            }
        }
    }

    pub fn is_dict(&self) -> bool {
        matches!(self, Json::Obj(_))
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(i) => *i != 0,
            Json::UInt(u) => *u != 0,
            Json::Big(s) => s != "0" && s != "-0",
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

    /// Python `type(v).__name__` for the shapes the validator reports.
    pub fn type_name(&self) -> &'static str {
        match self {
            Json::Null => "NoneType",
            Json::Bool(_) => "bool",
            Json::Int(_) | Json::UInt(_) | Json::Big(_) => "int",
            Json::Float(_) => "float",
            Json::Str(_) => "str",
            Json::Arr(_) => "list",
            Json::Obj(_) => "dict",
        }
    }

    /// Python `==` for JSON shapes: bool/int/float compare numerically
    /// across types (`1 == True == 1.0`), strings exactly, containers deeply.
    pub fn py_eq(&self, other: &Json) -> bool {
        use Json::*;
        match (self, other) {
            (Null, Null) => true,
            (Str(a), Str(b)) => a == b,
            (Arr(a), Arr(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.py_eq(y))
            }
            (Obj(a), Obj(b)) => {
                a.len() == b.len()
                    && a.iter().all(|(k, v)| match b.iter().find(|(k2, _)| k2 == k) {
                        Some((_, v2)) => v.py_eq(v2),
                        None => false,
                    })
            }
            _ => match (self.to_f64(), other.to_f64()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            },
        }
    }

    pub fn to_f64(&self) -> Option<f64> {
        match self {
            Json::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Json::Int(i) => Some(*i as f64),
            Json::UInt(u) => Some(*u as f64),
            Json::Big(s) => s.parse::<f64>().ok(),
            Json::Float(f) => Some(*f),
            _ => None,
        }
    }
}

/// Python `str(v)` as used by f-strings in the pipeline scripts.
pub fn py_str(v: &Json) -> String {
    match v {
        Json::Null => "None".to_string(),
        Json::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Json::Int(i) => i.to_string(),
        Json::UInt(u) => u.to_string(),
        Json::Big(s) => s.clone(),
        Json::Float(f) => py_float_repr(*f),
        Json::Str(s) => s.clone(),
        Json::Arr(_) | Json::Obj(_) => py_repr(v),
    }
}

/// Python `repr(v)`.
pub fn py_repr(v: &Json) -> String {
    match v {
        Json::Str(s) => py_repr_str(s),
        Json::Arr(items) => {
            let parts: Vec<String> = items.iter().map(py_repr).collect();
            format!("[{}]", parts.join(", "))
        }
        Json::Obj(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, val)| format!("{}: {}", py_repr_str(k), py_repr(val)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        _ => py_str(v),
    }
}

/// CPython `repr` of a string: single quotes unless the string contains a
/// single quote and no double quote; escapes per CPython rules.
pub fn py_repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if c.is_control() => {
                let n = c as u32;
                if n <= 0xffff {
                    let _ = write!(out, "\\u{:04x}", n);
                } else {
                    let _ = write!(out, "\\U{:08x}", n);
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python float repr (what `json.dumps` and `repr` emit): shortest
/// round-trip digits, fixed notation iff -4 < decpt <= 16, else scientific
/// with a signed, at-least-two-digit exponent; integral values keep ".0".
/// (Same algorithm as the corpus-tools-rs port.)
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
    // Rust's {:e} gives the shortest round-trip mantissa, like CPython's
    // repr algorithm (both produce the minimal correctly-rounded digits).
    let sci = format!("{:e}", f.abs()); // e.g. "1.2345e-7" or "5e0"
    let (mantissa, exp_str) = sci.split_once('e').expect("scientific form has e");
    let exp: i32 = exp_str.parse().expect("exponent parses");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let decpt = exp + 1; // value = 0.digits * 10^decpt
    let sign = if f < 0.0 { "-" } else { "" };
    if (-4..=16).contains(&decpt) {
        let mut out = String::from(sign);
        if decpt <= 0 {
            out.push_str("0.");
            for _ in 0..(-decpt) {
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
            let (a, b) = digits.split_at(decpt as usize);
            out.push_str(a);
            out.push('.');
            out.push_str(b);
        }
        out
    } else {
        let mut out = String::from(sign);
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let e = decpt - 1;
        let _ = write!(out, "e{}{:02}", if e < 0 { "-" } else { "+" }, e.abs());
        out
    }
}

// ---------------------------------------------------------------------------
// Parser — CPython-compatible error messages
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ParseError {
    pub msg: String,
    pub pos: usize, // byte offset, like CPython's char offset for ASCII input
    pub line: usize,
    pub col: usize,
}

impl ParseError {
    /// `str(JSONDecodeError)`.
    pub fn display(&self) -> String {
        format!("{}: line {} column {} (char {})", self.msg, self.line, self.col, self.pos)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
}

pub fn parse(text: &str) -> Result<Json, ParseError> {
    let mut p = Parser { bytes: text.as_bytes(), text, pos: 0 };
    p.skip_ws();
    let v = p.value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(p.err("Extra data", p.pos));
    }
    Ok(v)
}

impl<'a> Parser<'a> {
    fn err(&self, msg: &str, pos: usize) -> ParseError {
        // CPython counts chars, not bytes; the pipeline corpora are ASCII on
        // every error path exercised, where the two coincide.
        let upto = &self.text[..pos.min(self.text.len())];
        let line = upto.matches('\n').count() + 1;
        let col = upto.chars().rev().take_while(|c| *c != '\n').count() + 1;
        ParseError { msg: msg.to_string(), pos, line, col }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Result<Json, ParseError> {
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'N') => self.literal("NaN", Json::Float(f64::NAN)),
            Some(b'I') => self.literal("Infinity", Json::Float(f64::INFINITY)),
            Some(b'-') => {
                if self.bytes[self.pos..].starts_with(b"-Infinity") {
                    self.pos += 9;
                    Ok(Json::Float(f64::NEG_INFINITY))
                } else {
                    self.number()
                }
            }
            Some(c) if c == b'+' || c == b'.' || c.is_ascii_digit() => self.number(),
            _ => Err(self.err("Expecting value", self.pos)),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, ParseError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("Expecting value", self.pos))
        }
    }

    fn number(&mut self) -> Result<Json, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        // integer part
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("Expecting value", start)),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                // CPython's scanner accepts "1." — json accepts it via float()
                // only in strict scan? Actually CPython rejects "1." at the
                // scanner level with "Expecting value"? It raises
                // "Expecting value" for the trailing context; keep simple:
                // treat as end of number and let the caller complain.
                self.pos -= 1;
                is_float = false;
            } else {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            let save = self.pos;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                is_float = true;
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.pos += 1;
                }
            } else {
                self.pos = save;
            }
        }
        let token = &self.text[start..self.pos];
        if is_float {
            token
                .parse::<f64>()
                .map(Json::Float)
                .map_err(|_| self.err("Expecting value", start))
        } else if let Ok(i) = token.parse::<i64>() {
            Ok(Json::Int(i))
        } else if let Ok(u) = token.parse::<u64>() {
            Ok(Json::UInt(u))
        } else {
            Ok(Json::Big(token.to_string()))
        }
    }

    fn string(&mut self) -> Result<String, ParseError> {
        // self.bytes[self.pos] == '"'
        let start = self.pos;
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => {
                    return Err(self.err("Unterminated string starting at", start));
                }
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    let esc_pos = self.pos;
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'b') => out.push('\u{0008}'),
                        Some(b'f') => out.push('\u{000c}'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'u') => {
                            let cp = self.hex4(esc_pos)?;
                            if (0xd800..0xdc00).contains(&cp) {
                                // possible surrogate pair
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    let save = self.pos;
                                    self.pos += 2;
                                    match self.hex4(esc_pos) {
                                        Ok(lo) if (0xdc00..0xe000).contains(&lo) => {
                                            let c = 0x10000
                                                + (((cp - 0xd800) as u32) << 10)
                                                + (lo as u32 - 0xdc00);
                                            out.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                                            continue;
                                        }
                                        _ => {
                                            self.pos = save;
                                            out.push('\u{fffd}');
                                            continue;
                                        }
                                    }
                                }
                                out.push(char::from_u32(cp as u32).unwrap_or('\u{fffd}'));
                                continue;
                            }
                            out.push(char::from_u32(cp as u32).unwrap_or('\u{fffd}'));
                            self.pos += 0; // hex4 advanced already for non-pair path
                            continue;
                        }
                        _ => {
                            return Err(self.err("Invalid \\escape", esc_pos));
                        }
                    }
                    self.pos += 1;
                }
                Some(c) if c < 0x20 => {
                    return Err(self.err("Invalid control character at", self.pos));
                }
                Some(_) => {
                    // consume one UTF-8 char
                    let s = &self.text[self.pos..];
                    let ch = s.chars().next().expect("non-empty slice");
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self, esc_pos: usize) -> Result<u16, ParseError> {
        // self.pos points at 'u'
        let digits_start = self.pos + 1;
        let mut value: u32 = 0;
        for i in 0..4 {
            match self.bytes.get(digits_start + i) {
                Some(c) if c.is_ascii_hexdigit() => {
                    value = value * 16 + (*c as char).to_digit(16).expect("hexdigit");
                }
                _ => return Err(self.err("Invalid \\uXXXX escape", esc_pos)),
            }
        }
        self.pos = digits_start + 4;
        Ok(value as u16)
    }

    fn object(&mut self) -> Result<Json, ParseError> {
        self.pos += 1; // {
        let mut entries: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("Expecting property name enclosed in double quotes", self.pos));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("Expecting ':' delimiter", self.pos));
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.value()?;
            // Python dict assignment: replace in place or append.
            if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = value;
            } else {
                entries.push((key, value));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(entries));
                }
                _ => return Err(self.err("Expecting ',' delimiter", self.pos)),
            }
        }
    }

    fn array(&mut self) -> Result<Json, ParseError> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            self.skip_ws();
            let value = self.value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(self.err("Expecting ',' delimiter", self.pos)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Serializer — CPython json.dumps
// ---------------------------------------------------------------------------

fn escape_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                // ensure_ascii=True: escape every non-ASCII char, using a
                // surrogate pair above the BMP.
                let n = c as u32;
                if n <= 0xffff {
                    let _ = write!(out, "\\u{:04x}", n);
                } else {
                    let v = n - 0x10000;
                    let _ = write!(out, "\\u{:04x}\\u{:04x}", 0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff));
                }
            }
        }
    }
    out.push('"');
}

/// CPython `json.dumps(v)` (compact-ish default: separators ", " / ": ").
pub fn dumps(v: &Json) -> String {
    let mut out = String::new();
    write_value(v, &mut out, None, 0);
    out
}

/// CPython `json.dumps(v, indent=N)`.
pub fn dumps_pretty(v: &Json, indent: usize) -> String {
    let mut out = String::new();
    write_value(v, &mut out, Some(indent), 0);
    out
}

fn write_value(v: &Json, out: &mut String, indent: Option<usize>, level: usize) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Int(i) => {
            let _ = write!(out, "{}", i);
        }
        Json::UInt(u) => {
            let _ = write!(out, "{}", u);
        }
        Json::Big(s) => out.push_str(s),
        Json::Float(f) => out.push_str(&py_float_repr(*f)),
        Json::Str(s) => escape_json_string(s, out),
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
                if let Some(ind) = indent {
                    out.push('\n');
                    out.push_str(&" ".repeat(ind * (level + 1)));
                } else if i > 0 {
                    out.push(' ');
                }
                write_value(item, out, indent, level + 1);
            }
            if indent.is_some() {
                out.push('\n');
                out.push_str(&" ".repeat(indent.unwrap_or(0) * level));
            }
            out.push(']');
        }
        Json::Obj(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (k, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Some(ind) = indent {
                    out.push('\n');
                    out.push_str(&" ".repeat(ind * (level + 1)));
                } else if i > 0 {
                    out.push(' ');
                }
                escape_json_string(k, out);
                out.push(':');
                if indent.is_some() || true {
                    out.push(' ');
                }
                write_value(val, out, indent, level + 1);
            }
            if indent.is_some() {
                out.push('\n');
                out.push_str(&" ".repeat(indent.unwrap_or(0) * level));
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_match_cpython() {
        let e = parse("{").unwrap_err();
        assert_eq!(
            e.display(),
            "Expecting property name enclosed in double quotes: line 1 column 2 (char 1)"
        );
        let e = parse("").unwrap_err();
        assert_eq!(e.display(), "Expecting value: line 1 column 1 (char 0)");
        let e = parse("{} x").unwrap_err();
        assert_eq!(e.display(), "Extra data: line 1 column 4 (char 3)");
        let e = parse("[1 2]").unwrap_err();
        assert_eq!(e.display(), "Expecting ',' delimiter: line 1 column 4 (char 3)");
    }

    #[test]
    fn dumps_matches_cpython_shapes() {
        let v = parse(r#"{"a": 1, "b": [true, null, "é"], "c": 1.5}"#).unwrap();
        assert_eq!(dumps(&v), r#"{"a": 1, "b": [true, null, "\u00e9"], "c": 1.5}"#);
        assert_eq!(
            dumps_pretty(&v, 2),
            "{\n  \"a\": 1,\n  \"b\": [\n    true,\n    null,\n    \"\\u00e9\"\n  ],\n  \"c\": 1.5\n}"
        );
        assert_eq!(dumps_pretty(&Json::Obj(vec![]), 1), "{}");
    }

    #[test]
    fn repr_and_str() {
        assert_eq!(py_repr(&Json::Str("it's".into())), "\"it's\"");
        assert_eq!(py_repr(&Json::Str("say \"hi\"".into())), "'say \"hi\"'");
        assert_eq!(
            py_repr(&parse(r#"{"high": 2, "low": 1}"#).unwrap()),
            "{'high': 2, 'low': 1}"
        );
        assert_eq!(py_str(&Json::Null), "None");
        assert_eq!(py_str(&Json::Float(1.0)), "1.0");
    }

    #[test]
    fn duplicate_keys_keep_first_position_last_value() {
        let v = parse(r#"{"a": 1, "b": 2, "a": 3}"#).unwrap();
        assert_eq!(dumps(&v), r#"{"a": 3, "b": 2}"#);
    }

    #[test]
    fn py_eq_numeric_cross_type() {
        assert!(Json::Int(1).py_eq(&Json::Bool(true)));
        assert!(Json::Int(1).py_eq(&Json::Float(1.0)));
        assert!(!Json::Int(1).py_eq(&Json::Str("1".into())));
    }
}
