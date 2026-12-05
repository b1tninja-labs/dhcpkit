//! Microsoft `DHCPv4` long-option continuation ([MS-DHCPE] 2.2.9).
//!
//! Microsoft does not follow RFC 3396 section 5 for an option over 255 octets.
//! The option is sent with 255 octets and option 250 repeats immediately after
//! it, as often as needed, to carry the rest ("if the option data for a given
//! Option Code X is 600 bytes, ... Option X with 255 bytes of data, immediately
//! followed by Option 250 with another 255 bytes of data, and then again Option
//! 250 with the remaining 90").
//!
//! The functions work on a sequence of `(code, data)` items in wire order. Use
//! [`parse_items`] to get such a sequence: [`super::options::parse_area`]
//! concatenates repeated codes into one entry, which would erase the position
//! of every 250 piece.
//!
//! Where [MS-DHCPE] is silent this module takes the conservative reading and
//! says so: the text does not say what a 250 after a piece shorter than 255
//! octets means, nor what the largest rebuilt option may be. Both are errors
//! here. The size cap is a parameter; [`DEFAULT_MAX_LEN`] is a dhcpkit choice.

use std::fmt;

use crate::error::DecodeError;

/// Option code of the continuation option ([MS-DHCPE] 2.2.9: "This MUST be
/// 250 (0xFA)").
pub const CONTINUATION: u8 = 250;

/// Octets of option data in one piece (the one-octet length field).
pub const PIECE_LEN: usize = 255;

/// Default cap on a rebuilt option. Not from the specification: a dhcpkit
/// choice, just under the largest UDP payload.
pub const DEFAULT_MAX_LEN: usize = 65_000;

/// A `(code, data)` option item in wire order.
pub type Item = (u8, Vec<u8>);

/// Why folding or splitting failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuationError {
    /// Option 250 with no earlier option to continue (item index).
    Orphan(usize),
    /// Option 250 follows a piece shorter than 255 octets, so the earlier
    /// option was already complete (item index). [MS-DHCPE] does not say; this
    /// is the conservative reading.
    ShortPredecessor(usize),
    /// The rebuilt option would exceed the cap (code).
    TooLong(u8),
    /// An input item to split uses code 250, which is reserved for
    /// continuations, or code 0 or 255 which are framing.
    ReservedCode(u8),
}

impl fmt::Display for ContinuationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Orphan(i) => write!(f, "option 250 at item {i} continues nothing"),
            Self::ShortPredecessor(i) => {
                write!(f, "option 250 at item {i} follows a piece under 255 octets")
            }
            Self::TooLong(c) => write!(f, "option {c} exceeds the length cap"),
            Self::ReservedCode(c) => write!(f, "option code {c} cannot carry data here"),
        }
    }
}

impl std::error::Error for ContinuationError {}

/// Parse an option area into items in wire order, without concatenating
/// repeats. PAD is skipped and END stops the scan, as in `parse_area`.
///
/// # Errors
/// [`DecodeError::OptionTruncated`] when a length runs past the buffer.
pub fn parse_items(buf: &[u8]) -> Result<Vec<Item>, DecodeError> {
    let mut items = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let c = buf[i];
        i += 1;
        match c {
            0 => {}
            255 => break,
            _ => {
                let len = usize::from(*buf.get(i).ok_or(DecodeError::OptionTruncated(c.into()))?);
                i += 1;
                let data = buf
                    .get(i..i + len)
                    .ok_or(DecodeError::OptionTruncated(c.into()))?;
                items.push((c, data.to_vec()));
                i += len;
            }
        }
    }
    Ok(items)
}

/// Fold each option 250 into the item immediately before it.
///
/// A 250 continues the item (or chain) directly before it, as the text says
/// "immediately after the option being encoded"; another code in between ends
/// the chain, so `X, Y, 250` continues `Y`. A piece that is not exactly 255
/// octets ends its chain: a 250 after it is [`ContinuationError::ShortPredecessor`].
/// A rebuilt option longer than `max_len` is [`ContinuationError::TooLong`].
///
/// # Errors
/// See [`ContinuationError`].
pub fn fold(items: &[Item], max_len: usize) -> Result<Vec<Item>, ContinuationError> {
    let mut out: Vec<Item> = Vec::with_capacity(items.len());
    // Length of the last piece appended to the last output item.
    let mut last_piece = 0usize;
    for (idx, (c, data)) in items.iter().enumerate() {
        if *c == CONTINUATION {
            let Some((oc, odata)) = out.last_mut() else {
                return Err(ContinuationError::Orphan(idx));
            };
            if last_piece != PIECE_LEN {
                return Err(ContinuationError::ShortPredecessor(idx));
            }
            if odata.len().saturating_add(data.len()) > max_len {
                return Err(ContinuationError::TooLong(*oc));
            }
            odata.extend_from_slice(data);
            last_piece = data.len();
        } else {
            if data.len() > max_len {
                return Err(ContinuationError::TooLong(*c));
            }
            out.push((*c, data.clone()));
            last_piece = data.len();
        }
    }
    Ok(out)
}

/// The inverse of [`fold`]: an item over 255 octets becomes 255 octets plus
/// option 250 pieces of at most 255 octets each. Items of 255 octets or fewer
/// are copied.
///
/// # Errors
/// [`ContinuationError::ReservedCode`] for codes 0, 250 or 255, and
/// [`ContinuationError::TooLong`] over `max_len`.
pub fn split(items: &[Item], max_len: usize) -> Result<Vec<Item>, ContinuationError> {
    let mut out = Vec::with_capacity(items.len());
    for (c, data) in items {
        if matches!(*c, 0 | CONTINUATION | 255) {
            return Err(ContinuationError::ReservedCode(*c));
        }
        if data.len() > max_len {
            return Err(ContinuationError::TooLong(*c));
        }
        let mut chunks = data.chunks(PIECE_LEN);
        out.push((*c, chunks.next().unwrap_or_default().to_vec()));
        out.extend(chunks.map(|p| (CONTINUATION, p.to_vec())));
    }
    Ok(out)
}
