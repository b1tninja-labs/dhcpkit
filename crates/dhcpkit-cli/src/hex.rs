//! Hex input parsing.

use std::fmt;

/// Why a hex string was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum HexError {
    /// A character that is not a hex digit, whitespace, `:` or a leading `0x`.
    BadChar(char, usize),
    /// An odd number of hex digits, so the last octet is incomplete.
    OddDigits(usize),
    /// More than the allowed number of decoded octets.
    TooLarge(usize),
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadChar(c, at) => write!(f, "invalid character {c:?} in hex at position {at}"),
            Self::OddDigits(n) => write!(
                f,
                "odd number of hex digits ({n}): every octet needs two digits"
            ),
            Self::TooLarge(max) => write!(f, "input is larger than {max} octets"),
        }
    }
}

/// Decode a hex string. Whitespace and `:` separate octets and a `0x` or `0X`
/// at the start of a group is skipped. At most `max` octets are accepted.
///
/// # Errors
/// [`HexError`] for a bad character, an odd digit count or too much data.
pub fn decode(text: &str, max: usize) -> Result<Vec<u8>, HexError> {
    let mut out = Vec::new();
    let mut high: Option<u8> = None;
    let mut digits = 0usize;
    let mut group_start = true;
    let mut chars = text.chars().enumerate().peekable();
    while let Some((at, c)) = chars.next() {
        if c.is_whitespace() || c == ':' {
            group_start = true;
            continue;
        }
        if group_start && c == '0' && matches!(chars.peek(), Some((_, 'x' | 'X'))) {
            chars.next();
            group_start = false;
            continue;
        }
        group_start = false;
        let d = c.to_digit(16).ok_or(HexError::BadChar(c, at))?;
        let d = u8::try_from(d).map_err(|_| HexError::BadChar(c, at))?;
        digits += 1;
        match high.take() {
            None => high = Some(d),
            Some(h) => {
                if out.len() >= max {
                    return Err(HexError::TooLarge(max));
                }
                out.push(h << 4 | d);
            }
        }
    }
    if digits % 2 == 1 {
        return Err(HexError::OddDigits(digits));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separators_and_prefixes() {
        assert_eq!(decode("0x01 0X02:03\n04", 16), Ok(vec![1, 2, 3, 4]));
        assert_eq!(decode("", 16), Ok(vec![]));
    }

    #[test]
    fn odd_and_bad() {
        assert_eq!(decode("abc", 16), Err(HexError::OddDigits(3)));
        assert_eq!(decode("zz", 16), Err(HexError::BadChar('z', 0)));
        assert_eq!(decode("0a0x0b", 16), Err(HexError::BadChar('x', 3)));
    }

    #[test]
    fn bounded() {
        assert_eq!(decode("00000000", 3), Err(HexError::TooLarge(3)));
        assert_eq!(decode("000000", 3), Ok(vec![0, 0, 0]));
    }
}
