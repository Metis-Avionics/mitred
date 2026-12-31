//! install-dist-profile — idempotent installer for the fat-LTO
//! speed-first publishing profile (Leo's ruling, fixture-verified
//! 2026-12-26 in `finish/fat-lto-speed-2026-12-26/`).
//!
//! Applies the exact fixture `[profile.dist]` to a Rust workspace's
//! root Cargo.toml:
//!
//! ```toml
//! [profile.dist]
//! inherits = "release"
//! lto = "fat"
//! codegen-units = 1
//! strip = "symbols"
//! opt-level = 3
//! debug = false
//! incremental = false
//! ```
//!
//! Behaviour:
//! * No `[profile.dist]` section: the canonical block (with an
//!   explanatory header comment) is appended.
//! * Existing `[profile.dist]`: its key/value body is replaced with
//!   the canonical keys. Comments *above* the section header are
//!   preserved; this deliberately supersedes hand-maintained
//!   variants (e.g. theSix's manual exception, which omitted
//!   `strip`/`opt-level`/`incremental` and wrote `debug = 0`).
//!   `panic` is never touched: panic=abort is a behaviour change,
//!   measured separately in the fixture, never smuggled in.
//! * `[profile.release]` is never modified: thin LTO stays the
//!   day-to-day default; `dist` inherits from it.
//! * Already canonical: the file is left byte-identical and the
//!   tool reports `no-op` (idempotence).
//!
//! Usage: install-dist-profile [--check] <path/to/Cargo.toml> [...]
//! Exit codes: 0 = all files canonical after the run (or already
//! were); 1 = a file would change under --check, or an I/O error;
//! 2 = usage error.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::process::ExitCode;

/// Canonical (key, value) pairs, in fixture order.
const CANONICAL: &[(&str, &str)] = &[
    ("inherits", "\"release\""),
    ("lto", "\"fat\""),
    ("codegen-units", "1"),
    ("strip", "\"symbols\""),
    ("opt-level", "3"),
    ("debug", "false"),
    ("incremental", "false"),
];

const HEADER_COMMENT: &str = "\
# Published binaries: fat LTO optimised for speed (Leo, 2026-12-26).
# Thin LTO stays the day-to-day release default; publish builds use
# --profile dist only. panic stays unwind (abort is a behaviour
# change, measured separately, never smuggled in).
# Installed by install-dist-profile; safe to re-run (idempotent).
";

fn canonical_body() -> String {
    let mut s = String::new();
    for (k, v) in CANONICAL {
        s.push_str(&format!("{k} = {v}\n"));
    }
    s
}

/// Value normalisation for equivalence checks: `debug = 0` and
/// `debug = false` are the same setting to Cargo.
fn normalize(key: &str, value: &str) -> String {
    let v = value.trim();
    if key == "debug" && v == "0" {
        return "false".to_string();
    }
    v.to_string()
}

/// Parse the key/value body of the `[profile.dist]` section, if the
/// section exists. Returns (section_start_line, body_end_line, map)
/// as line indices into `lines` (body is the half-open range after
/// the header line).
fn find_dist_section(lines: &[&str]) -> Option<(usize, usize, BTreeMap<String, String>)> {
    let mut start = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t == "[profile.dist]" {
            start = Some(i);
            break;
        }
        // A dotted sub-table of another profile does not count, and
        // `[profile.dist.*]` before a bare header is not expected;
        // keep scanning for the exact header.
    }
    let start = start?;
    let mut end = lines.len();
    let mut map = BTreeMap::new();
    for (i, line) in lines.iter().enumerate().skip(start + 1) {
        let t = line.trim();
        if t.starts_with('[') {
            end = i;
            break;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim().to_string();
            // Strip any trailing inline comment crudely: profile
            // values here never contain '#'.
            let val = v.split('#').next().unwrap_or("").trim().to_string();
            map.insert(key.clone(), normalize(&key, &val));
        }
    }
    Some((start, end, map))
}

fn canonical_map() -> BTreeMap<String, String> {
    CANONICAL
        .iter()
        .map(|(k, v)| (k.to_string(), normalize(k, v)))
        .collect()
}

/// Compute the new file contents, or None if already canonical.
fn transform(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    match find_dist_section(&lines) {
        None => {
            let mut out = text.to_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
            out.push_str(HEADER_COMMENT);
            out.push_str("[profile.dist]\n");
            out.push_str(&canonical_body());
            Some(out)
        }
        Some((start, end, map)) => {
            if map == canonical_map() {
                return None; // already canonical -> no-op
            }
            // Replace the section body, preserving everything outside
            // it (including the comment block above the header) and
            // any trailing content after the section.
            let mut out = String::new();
            for line in &lines[..=start] {
                out.push_str(line);
                out.push('\n');
            }
            out.push_str(&canonical_body());
            // Preserve a blank separator line if the original body
            // was followed by more content.
            if end < lines.len() {
                out.push('\n');
            }
            for line in &lines[end..] {
                out.push_str(line);
                out.push('\n');
            }
            // Preserve a missing trailing newline only when the
            // original lacked one AND the section was last; simpler:
            // always end with exactly one newline.
            while out.ends_with("\n\n") && text.ends_with('\n') && !text.ends_with("\n\n") {
                out.pop();
            }
            if out == text {
                None
            } else {
                Some(out)
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let check = args.iter().any(|a| a == "--check");
    let paths: Vec<&String> = args.iter().filter(|a| *a != "--check").collect();
    if paths.is_empty() {
        eprintln!("usage: install-dist-profile [--check] <Cargo.toml> [...]");
        return ExitCode::from(2);
    }
    let mut rc = 0u8;
    for p in paths {
        let text = match fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{p}: error reading: {e}");
                rc = 1;
                continue;
            }
        };
        match transform(&text) {
            None => println!("{p}: already canonical [profile.dist] — no-op"),
            Some(new) => {
                if check {
                    println!("{p}: WOULD CHANGE [profile.dist] to canonical fat-LTO speed profile");
                    rc = 1;
                } else {
                    match fs::write(p, &new) {
                        Ok(()) => println!(
                            "{p}: installed canonical [profile.dist] (fat LTO, speed-first)"
                        ),
                        Err(e) => {
                            eprintln!("{p}: error writing: {e}");
                            rc = 1;
                        }
                    }
                }
            }
        }
    }
    ExitCode::from(rc)
}
