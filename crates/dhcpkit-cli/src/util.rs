//! Small formatting helpers shared by the renderers.

use std::fmt::Write;

/// Append one formatted line to a `String`. Writing to a `String` cannot fail.
macro_rules! line {
    ($out:expr, $($arg:tt)*) => {{
        use std::fmt::Write as _;
        let _ = writeln!($out, $($arg)*);
    }};
}
pub(crate) use line;

/// Lowercase hex with no separators; `-` for empty input.
pub fn hex(data: &[u8]) -> String {
    if data.is_empty() {
        return "-".to_string();
    }
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Colon-separated lowercase hex; `-` for empty input.
pub fn colon_hex(data: &[u8]) -> String {
    if data.is_empty() {
        return "-".to_string();
    }
    let mut s = String::with_capacity(data.len() * 3);
    for (i, b) in data.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A quoted string with every non-printable octet, `"` and `\` escaped.
pub fn escape(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() + 2);
    s.push('"');
    for &b in data {
        match b {
            b'"' => s.push_str("\\\""),
            b'\\' => s.push_str("\\\\"),
            0x20..=0x7e => s.push(char::from(b)),
            _ => {
                let _ = write!(s, "\\x{b:02x}");
            }
        }
    }
    s.push('"');
    s
}
