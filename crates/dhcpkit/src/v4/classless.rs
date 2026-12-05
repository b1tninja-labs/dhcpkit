//! Classless Static Route option (RFC 3442 "Classless Route Option Format").
//!
//! The option is a list of routes. Each route is a destination descriptor (one
//! octet giving the mask width, then only the significant octets of the
//! destination, `ceil(width / 8)` of them) followed by a 4-octet router. The
//! RFC gives the code as 121 and the minimum length as 5. Microsoft's option
//! 249 has the identical wire format ([MS-DHCPE] 2.2.8).

use std::fmt;
use std::net::Ipv4Addr;

use super::options::{Options, code};

/// Option code of the Classless Static Route option (RFC 3442, "Classless
/// Route Option Format": "The code for this option is 121").
pub const CLASSLESS_STATIC_ROUTE: u8 = 121;

/// Option code of Microsoft's Classless Static Route option ([MS-DHCPE] 2.2.8:
/// "Option Code 249 SHOULD be used instead of or in addition to Option Code
/// 121"; "This MUST be 249 (0xF9)"). The data format is the same as 121.
pub const MS_CLASSLESS_STATIC_ROUTE: u8 = 249;

/// Option code of the (classful) Static Routes option, which RFC 3442 obsoletes
/// ("Static Routes option (option 33)").
pub const STATIC_ROUTES: u8 = 33;

/// Minimum option length: a zero-width descriptor (1 octet) and a router (4).
pub const MIN_LEN: usize = 5;

/// Why a Classless Static Route option failed to decode or encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClasslessError {
    /// The option data is empty (the minimum length is 5, RFC 3442).
    Empty,
    /// A mask width above 32.
    BadWidth(u8),
    /// The data ends inside a destination descriptor.
    TruncatedDescriptor,
    /// The data ends before the 4 router octets of a route.
    MissingRouter,
}

impl fmt::Display for ClasslessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("classless static route option is empty"),
            Self::BadWidth(w) => write!(f, "classless static route mask width {w} exceeds 32"),
            Self::TruncatedDescriptor => f.write_str("classless static route descriptor truncated"),
            Self::MissingRouter => f.write_str("classless static route is missing router octets"),
        }
    }
}

impl std::error::Error for ClasslessError {}

/// One classless route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// Mask width, the number of one bits (0 to 32).
    pub width: u8,
    /// Destination subnet number. Bits outside the mask are zero after decode
    /// (RFC 3442: the client "MUST zero any bits in the subnet number where
    /// the corresponding bit in the mask is zero") and are masked on encode.
    pub destination: Ipv4Addr,
    /// Next-hop router. 0.0.0.0 marks a route on the local link (RFC 3442,
    /// "Local Subnet Routes").
    pub router: Ipv4Addr,
}

/// The number of significant octets for a mask width (RFC 3442 table).
const fn significant(width: u8) -> usize {
    (width as usize).div_ceil(8)
}

/// The network mask for a width of at most 32.
const fn mask(width: u8) -> u32 {
    if width == 0 {
        0
    } else {
        u32::MAX << (32 - width as u32)
    }
}

/// Decode the data of a Classless Static Route option (code 121 or 249).
///
/// # Errors
/// [`ClasslessError`] for empty data, a width above 32, a truncated
/// descriptor or a missing router.
pub fn decode(data: &[u8]) -> Result<Vec<Route>, ClasslessError> {
    if data.is_empty() {
        return Err(ClasslessError::Empty);
    }
    let mut list = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let width = data[i];
        if width > 32 {
            return Err(ClasslessError::BadWidth(width));
        }
        i += 1;
        let n = significant(width);
        let sig = data
            .get(i..i + n)
            .ok_or(ClasslessError::TruncatedDescriptor)?;
        i += n;
        let router: [u8; 4] = data
            .get(i..i + 4)
            .ok_or(ClasslessError::MissingRouter)?
            .try_into()
            .map_err(|_| ClasslessError::MissingRouter)?;
        i += 4;
        let mut dest = [0u8; 4];
        dest[..n].copy_from_slice(sig);
        let destination = Ipv4Addr::from(u32::from(Ipv4Addr::from(dest)) & mask(width));
        list.push(Route {
            width,
            destination,
            router: Ipv4Addr::from(router),
        });
    }
    Ok(list)
}

/// Encode routes as option data. Only the significant octets of each
/// destination are written, with bits outside the mask cleared.
///
/// # Errors
/// [`ClasslessError::BadWidth`] for a width above 32 and
/// [`ClasslessError::Empty`] for an empty list (the option cannot be shorter
/// than 5 octets).
pub fn encode(routes: &[Route]) -> Result<Vec<u8>, ClasslessError> {
    if routes.is_empty() {
        return Err(ClasslessError::Empty);
    }
    let mut out = Vec::new();
    for r in routes {
        if r.width > 32 {
            return Err(ClasslessError::BadWidth(r.width));
        }
        out.push(r.width);
        let d = (u32::from(r.destination) & mask(r.width)).to_be_bytes();
        out.extend_from_slice(&d[..significant(r.width)]);
        out.extend_from_slice(&r.router.octets());
    }
    Ok(out)
}

/// Read option `option_code` (121 or 249) from `opts`; `None` when absent.
#[must_use]
pub fn get(opts: &Options, option_code: u8) -> Option<Result<Vec<Route>, ClasslessError>> {
    opts.get(option_code).map(decode)
}

/// Whether a server that is sending the Classless Static Route option
/// `csr_code` should leave out the Router and Static Routes options.
///
/// RFC 3442, "DHCP Server Administrator Responsibilities": when the client
/// requests this option and also the Router or Static Routes option, and the
/// server is sending Classless Static Routes to it, "the server SHOULD NOT
/// include the Router or Static Routes options". `requested` is the client's
/// parameter request list. The result is `true` only when the server is
/// sending the option and the client asked for it. (The RFC's wording is a
/// SHOULD NOT; an administrator may still choose to send both for older
/// clients, which is why this is a pure answer and not an enforcement.)
#[must_use]
pub fn omit_router_options(requested: &[u8], csr_code: u8, sending_csr: bool) -> bool {
    sending_csr && requested.contains(&csr_code)
}

/// Remove Router (3) and Static Routes (33) from `opts` when
/// [`omit_router_options`] says so. Returns whether anything was removed.
pub fn apply_router_suppression(opts: &mut Options, requested: &[u8], csr_code: u8) -> bool {
    if !omit_router_options(requested, csr_code, opts.contains(csr_code)) {
        return false;
    }
    let a = opts.remove(code::ROUTER).is_some();
    let b = opts.remove(STATIC_ROUTES).is_some();
    a || b
}
