//! Small CPython-behaviour helpers shared by the ports: file reading with
//! CPython `OSError`/`UnicodeDecodeError` message shapes, and the current
//! UTC instant in the pipeline's `%Y-%m-%dT%H:%M:%SZ` format.

use std::time::{SystemTime, UNIX_EPOCH};

/// `str(OSError)` for the errnos these scripts can plausibly hit:
/// "[Errno 2] No such file or directory: '<path>'".
pub fn os_error_display(error: &std::io::Error, path: &str) -> String {
    let errno = error.raw_os_error().unwrap_or(1);
    let text = match errno {
        1 => "Operation not permitted",
        2 => "No such file or directory",
        13 => "Permission denied",
        20 => "Not a directory",
        21 => "Is a directory",
        36 => "File name too long",
        40 => "Too many levels of symbolic links",
        _ => "I/O error",
    };
    format!("[Errno {}] {}: '{}'", errno, text, path)
}

/// CPython `UnicodeDecodeError` message for the first invalid UTF-8 byte,
/// in the shape `str()` renders it:
/// "'utf-8' codec can't decode byte 0xNN in position P: <reason>".
pub fn utf8_error_display(bytes: &[u8]) -> Option<String> {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            i += 1;
            continue;
        }
        let (len, reason) = if (0xc2..0xe0).contains(&b) {
            (2, None)
        } else if (0xe0..0xf0).contains(&b) {
            (3, None)
        } else if (0xf0..0xf5).contains(&b) {
            (4, None)
        } else {
            (0, Some("invalid start byte"))
        };
        if let Some(reason) = reason {
            return Some(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: {}",
                b, i, reason
            ));
        }
        if i + len > bytes.len() {
            return Some(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: unexpected end of data",
                b, i
            ));
        }
        for j in 1..len {
            let cb = bytes[i + j];
            if !(0x80..0xc0).contains(&cb) {
                return Some(format!(
                    "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid continuation byte",
                    b, i
                ));
            }
        }
        // Overlong / surrogate / > U+10FFFF encodings: CPython reports the
        // lead byte as an invalid start byte.
        let cp = match len {
            2 => ((b as u32 & 0x1f) << 6) | (bytes[i + 1] as u32 & 0x3f),
            3 => {
                ((b as u32 & 0x0f) << 12)
                    | ((bytes[i + 1] as u32 & 0x3f) << 6)
                    | (bytes[i + 2] as u32 & 0x3f)
            }
            _ => {
                ((b as u32 & 0x07) << 18)
                    | ((bytes[i + 1] as u32 & 0x3f) << 12)
                    | ((bytes[i + 2] as u32 & 0x3f) << 6)
                    | (bytes[i + 3] as u32 & 0x3f)
            }
        };
        let min = match len {
            2 => 0x80,
            3 => 0x800,
            _ => 0x10000,
        };
        if cp < min || (0xd800..0xe000).contains(&cp) || cp > 0x10ffff {
            return Some(format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid start byte",
                b, i
            ));
        }
        i += len;
    }
    None
}

/// Read a file the way `Path.read_text(encoding="utf-8")` does.
/// On failure returns the CPython-shaped message (`str` of the exception).
pub fn read_text(path: &str) -> Result<String, String> {
    match std::fs::read(path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => Ok(text),
            Err(error) => {
                let bytes = error.into_bytes();
                Err(utf8_error_display(&bytes)
                    .unwrap_or_else(|| "'utf-8' codec can't decode input".to_string()))
            }
        },
        Err(error) => Err(os_error_display(&error, path)),
    }
}

/// CPython `str.isspace` for a char: Unicode whitespace plus the
/// \x1c–\x1f separators CPython also treats as whitespace.
pub fn py_is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// CPython `str.strip()` (both ends, whitespace per `py_is_space`).
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_is_space)
}

/// CPython `str.splitlines()`: splits on \n, \r, \r\n, \v, \f, \x1c–\x1e,
/// \x85, \u2028, \u2029; a trailing boundary produces no final empty piece.
pub fn py_splitlines(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => {
                out.push(std::mem::take(&mut current));
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(std::mem::take(&mut current));
            }
            '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => {
                out.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// CPython `str.isdigit()` approximation: ASCII digits, the superscript
/// digits, and the Unicode decimal-digit blocks.
pub fn py_isdigit(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.chars().all(|c| {
        let n = c as u32;
        c.is_ascii_digit()
            || matches!(n, 0xB2 | 0xB3 | 0xB9)
            || (0x660..=0x669).contains(&n)
            || (0x6F0..=0x6F9).contains(&n)
            || (0x7C0..=0x7C9).contains(&n)
            || (0x966..=0x96F).contains(&n)
            || (0x9E6..=0x9EF).contains(&n)
            || (0xA66..=0xA6F).contains(&n)
            || (0xAE6..=0xAEF).contains(&n)
            || (0xB66..=0xB6F).contains(&n)
            || (0xBE6..=0xBEF).contains(&n)
            || (0xC66..=0xC6F).contains(&n)
            || (0xCE6..=0xCEF).contains(&n)
            || (0xD66..=0xD6F).contains(&n)
            || (0xDE6..=0xDEF).contains(&n)
            || (0xE50..=0xE59).contains(&n)
            || (0xED0..=0xED9).contains(&n)
            || (0xF20..=0xF29).contains(&n)
            || (0x1040..=0x1049).contains(&n)
            || (0x1090..=0x1099).contains(&n)
            || (0x17E0..=0x17E9).contains(&n)
            || (0x1810..=0x1819).contains(&n)
            || (0x1946..=0x194F).contains(&n)
            || (0x19D0..=0x19D9).contains(&n)
            || (0x1A80..=0x1A89).contains(&n)
            || (0x1A90..=0x1A99).contains(&n)
            || (0x1B50..=0x1B59).contains(&n)
            || (0x1BB0..=0x1BB9).contains(&n)
            || (0x1C40..=0x1C49).contains(&n)
            || (0x1C50..=0x1C59).contains(&n)
            || (0xA620..=0xA629).contains(&n)
            || (0xA8D0..=0xA8D9).contains(&n)
            || (0xA900..=0xA909).contains(&n)
            || (0xA9D0..=0xA9D9).contains(&n)
            || (0xA9F0..=0xA9F9).contains(&n)
            || (0xAA50..=0xAA59).contains(&n)
            || (0xABF0..=0xABF9).contains(&n)
            || (0xFF10..=0xFF19).contains(&n)
    })
}

/// `datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")`.
pub fn now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_error_shape() {
        let e = std::fs::read("/nonexistent/definitely-missing.json").unwrap_err();
        assert_eq!(
            os_error_display(&e, "/nonexistent/definitely-missing.json"),
            "[Errno 2] No such file or directory: '/nonexistent/definitely-missing.json'"
        );
    }

    #[test]
    fn utf8_error_shape() {
        assert_eq!(
            utf8_error_display(&[0x61, 0xff, 0x62]).as_deref(),
            Some("'utf-8' codec can't decode byte 0xff in position 1: invalid start byte")
        );
        assert!(utf8_error_display("héllo".as_bytes()).is_none());
    }

    #[test]
    fn now_utc_shape() {
        let s = now_utc();
        assert_eq!(s.len(), 20);
        assert!(s.ends_with('Z'));
        assert_eq!(&s[4..5], "-");
    }
}
