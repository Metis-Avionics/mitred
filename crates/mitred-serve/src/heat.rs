//! `/heat/{surface}` — the parameterized HTTP surface the scanners
//! exercise, rendered deterministically.
//!
//! The heat is a pure function of the surface token:
//! `fnv1a-32(token) mod 101`, banded to low/medium/high. No clock, no
//! database, no randomness — the same token renders the same bytes
//! across boots (the determinism gate).
//!
//! The token grammar is bounded and loud: lowercase ASCII alphanumerics
//! plus `.`/`_`/`-`, 1–[`SURFACE_MAX_CHARS`] chars, `.`/`..` excluded.
//! Anything else — including injection-shaped strings — is the
//! documented `400 surface-shape` rejection: ZAP and sqlmap probe the
//! parameter and the run records the honest outcome (rejection, not a
//! fabricated vulnerability).

use crate::Rejection;
use axum::http::StatusCode;

/// The deterministic derivation, stated (documented, not hidden).
pub const DERIVATION: &str = "fnv1a-32 mod 101";

/// Upper bound (chars) on a surface token.
pub const SURFACE_MAX_CHARS: usize = 96;

/// The token grammar: `[a-z0-9._-]+`, 1..[`SURFACE_MAX_CHARS`] chars,
/// `.` and `..` excluded (loud `400 surface-shape` otherwise — the
/// scanner lane records the rejection).
pub fn parse_surface(raw: &str) -> Result<String, Rejection> {
    let chars = raw.chars().count();
    if chars == 0 || chars > SURFACE_MAX_CHARS {
        return Err(rejected(format!(
            "surface: 1..{SURFACE_MAX_CHARS} chars (got {chars})"
        )));
    }
    if raw == "." || raw == ".." {
        return Err(rejected(format!("surface {raw:?} is a reserved path segment")));
    }
    if raw
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-'))
    {
        return Ok(raw.to_string());
    }
    Err(rejected(format!(
        "surface {raw:?}: only [a-z0-9._-] are in the token grammar (a token that fails it is recorded, never rendered)"
    )))
}

/// The deterministic heat of a validated token: `fnv1a-32 mod 101`
/// (0..=100). The FNV-1a constants are the public 32-bit parameters.
#[must_use]
pub fn heat(token: &str) -> u32 {
    let mut hash: u32 = 0x_0100_0193;
    for byte in token.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x_0100_0193);
    }
    hash % 101
}

/// The deterministic band a heat renders into (the documented ladder:
/// < 34 low, < 67 medium, else high).
#[must_use]
pub fn band(heat_value: u32) -> &'static str {
    if heat_value < 34 {
        "low"
    } else if heat_value < 67 {
        "medium"
    } else {
        "high"
    }
}

fn rejected(detail: String) -> Rejection {
    Rejection {
        status: StatusCode::BAD_REQUEST,
        code: "surface-shape".to_string(),
        detail,
    }
}
