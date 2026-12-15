//! Typed `DHCPv6` options over the raw [`Opt`] values of a [`Message`].
//!
//! * Option Request (RFC 9915 section 21.7) and the reply selection of section 18.3.
//! * DNS Recursive Name Server and Domain Search List (RFC 3646 sections 3 to 5), with names in the representation of RFC 9915 section 10.
//! * User Class, Vendor Class and Vendor-specific Information (RFC 9915 sections 21.15 to 21.17).
//! * The network boot options (RFC 5970 sections 3 and 4).
//! * [`ports`]: UDP ports and multicast addresses (RFC 9915 sections 7.1 and 7.2).
//!
//! Every parser is strict about lengths and allocates no more than the input holds. Values that are well sized but not valid are [`DecodeError::InvalidValue`]; builders report the same errors for input they refuse to encode.
//!
//! The [`MessageOptions`] accessors return `Ok(None)` for an absent option and read the first instance of a singleton option.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use crate::error::DecodeError;
use crate::v6::message::{
    Message, MessageType, Nii, Opt, code, parse_arch_types, parse_bootfile_params,
};

/// `OPTION_USER_CLASS` (RFC 9915 section 21.15).
pub const OPTION_USER_CLASS: u16 = 15;
/// `OPTION_VENDOR_CLASS` (RFC 9915 section 21.16).
pub const OPTION_VENDOR_CLASS: u16 = 16;
/// `OPTION_VENDOR_OPTS` (RFC 9915 section 21.17).
pub const OPTION_VENDOR_OPTS: u16 = 17;
/// `OPTION_DNS_SERVERS` (RFC 3646 section 3).
pub const OPTION_DNS_SERVERS: u16 = 23;
/// `OPTION_DOMAIN_LIST` (RFC 3646 section 4).
pub const OPTION_DOMAIN_LIST: u16 = 24;

/// UDP ports and multicast addresses, as data only: the library never binds or sends.
///
/// The requirements of RFC 9915 section 7.2 bind senders and listeners, which are the caller's. The retransmission parameters of section 7.6 are a client's and are not here. The Relay Source Port option (RFC 8357), which changes some port rules for servers and relay agents, is not implemented.
pub mod ports {
    use std::net::Ipv6Addr;

    /// The port clients listen on (RFC 9915 section 7.2).
    pub const CLIENT_PORT: u16 = 546;
    /// The port servers and relay agents listen on (RFC 9915 section 7.2).
    pub const SERVER_PORT: u16 = 547;
    /// `All_DHCP_Relay_Agents_and_Servers`, link scoped (RFC 9915 section 7.1).
    pub const ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Addr =
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
    /// `All_DHCP_Servers`, site scoped, used by relay agents (RFC 9915 section 7.1).
    pub const ALL_DHCP_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 1, 3);
}

/// An option value is at most this long (`option-len` is 16 bits).
const MAX_VALUE: usize = u16::MAX as usize;

fn bounded(what: &'static str, len: usize) -> Result<(), DecodeError> {
    if len > MAX_VALUE {
        return Err(DecodeError::BadLength { what, len });
    }
    Ok(())
}

// ---------------------------------------------------------------- Option Request

/// Option codes an Option Request option must not list (RFC 9915 section 21.7): Client and Server Identifier, `IA_NA`, `IA_TA`, `IA_PD`, IA Address, IA Prefix, Option Request, Elapsed Time, Preference, Relay Message, Authentication, Server Unicast, Status Code, Rapid Commit, User Class, Vendor Class, Interface-Id, Reconfigure Message and Reconfigure Accept.
///
/// The IANA registry, which section 21.7 names as authoritative, forbids further codes defined by other documents; those are not listed here.
pub const ORO_FORBIDDEN: [u16; 20] = [
    1, 2, 3, 4, 25, 5, 26, 6, 8, 7, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20,
];

/// Whether a client must include an Option Request option in a message of this type (RFC 9915 section 21.7).
#[must_use]
pub fn oro_required(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::Solicit
            | MessageType::Request
            | MessageType::Renew
            | MessageType::Rebind
            | MessageType::InformationRequest
    )
}

/// Parse an Option Request option value: a list of 16-bit option codes. Codes are kept as received, in order.
///
/// # Errors
/// [`DecodeError::BadLength`] when the length is odd or over 65535.
pub fn parse_oro(v: &[u8]) -> Result<Vec<u16>, DecodeError> {
    bounded("option request", v.len())?;
    if v.len() % 2 != 0 {
        return Err(DecodeError::BadLength {
            what: "option request",
            len: v.len(),
        });
    }
    Ok(v.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

/// Encode the Option Request option value a client sends.
///
/// # Errors
/// [`DecodeError::InvalidValue`] for a code in [`ORO_FORBIDDEN`]; [`DecodeError::BadLength`] when the list does not fit an option.
pub fn encode_oro(codes: &[u16]) -> Result<Vec<u8>, DecodeError> {
    bounded("option request", codes.len().saturating_mul(2))?;
    if codes.iter().any(|c| ORO_FORBIDDEN.contains(c)) {
        return Err(DecodeError::InvalidValue("requested option code"));
    }
    Ok(codes.iter().flat_map(|c| c.to_be_bytes()).collect())
}

/// Whether an option may be sent by a server only when the client asked for it: Vendor-specific Information (RFC 9915 section 21.17) and Information Refresh Time (section 21.23).
#[must_use]
pub fn returned_only_if_requested(option: u16) -> bool {
    option == OPTION_VENDOR_OPTS || option == code::INFORMATION_REFRESH_TIME
}

/// The options of `configured` a server may put in a response to a client that requested `requested` (RFC 9915 section 18.3).
///
/// An Option Request is a request, not a restriction: every configured option is returned, in the configured order, except those of [`returned_only_if_requested`] that were not requested. Whether an option belongs in the type of message being built is the caller's decision.
#[must_use]
pub fn select_reply_options(configured: &[Opt], requested: &[u16]) -> Vec<Opt> {
    configured
        .iter()
        .filter(|o| !returned_only_if_requested(o.code) || requested.contains(&o.code))
        .cloned()
        .collect()
}

// ---------------------------------------------------------------- DNS

/// Whether the DNS options may appear in a message of this type (RFC 3646 section 5).
#[must_use]
pub fn dns_options_allowed(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::Solicit
            | MessageType::Advertise
            | MessageType::Request
            | MessageType::Renew
            | MessageType::Rebind
            | MessageType::InformationRequest
            | MessageType::Reply
    )
}

/// Parse a DNS Recursive Name Server option value: one or more IPv6 addresses in order of preference (RFC 3646 section 3).
///
/// # Errors
/// [`DecodeError::BadLength`] when the length is zero, not a multiple of 16 or over 65535.
pub fn parse_dns_servers(v: &[u8]) -> Result<Vec<Ipv6Addr>, DecodeError> {
    bounded("DNS servers", v.len())?;
    if v.is_empty() || v.len() % 16 != 0 {
        return Err(DecodeError::BadLength {
            what: "DNS servers",
            len: v.len(),
        });
    }
    Ok(v.chunks_exact(16)
        .map(|c| {
            let mut a = [0u8; 16];
            a.copy_from_slice(c);
            Ipv6Addr::from(a)
        })
        .collect())
}

/// Encode a DNS Recursive Name Server option value.
///
/// # Errors
/// [`DecodeError::BadLength`] when the list is empty or does not fit an option.
pub fn encode_dns_servers(servers: &[Ipv6Addr]) -> Result<Vec<u8>, DecodeError> {
    let len = servers.len().saturating_mul(16);
    bounded("DNS servers", len)?;
    if servers.is_empty() {
        return Err(DecodeError::BadLength {
            what: "DNS servers",
            len,
        });
    }
    Ok(servers.iter().flat_map(Ipv6Addr::octets).collect())
}

/// Longest label (RFC 1035 section 3.1).
const MAX_LABEL: usize = 63;
/// Longest name, length octets included (RFC 1035 section 3.1).
const MAX_NAME: usize = 255;

/// A domain name in the representation of RFC 9915 section 10: the labels of RFC 1035 section 3.1, ending with the zero-length root label, never compressed.
///
/// Equality compares the octets; it does not fold ASCII case as DNS name comparison does.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainName {
    wire: Vec<u8>,
}

impl DomainName {
    /// Parse one name from the front of `buf`, returning it and the octets after it.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`] when `buf` ends before the root label; [`DecodeError::InvalidValue`] when a length octet has either high bit set (which includes compression pointers); [`DecodeError::BadLength`] when the name is over 255 octets.
    pub fn parse(buf: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let mut at = 0;
        loop {
            let len = usize::from(*buf.get(at).ok_or(DecodeError::Truncated("domain name"))?);
            if len > MAX_LABEL {
                return Err(DecodeError::InvalidValue("domain name label length"));
            }
            at += 1 + len;
            if at > MAX_NAME {
                return Err(DecodeError::BadLength {
                    what: "domain name",
                    len: at,
                });
            }
            if len == 0 {
                break;
            }
        }
        let (name, rest) = buf.split_at(at);
        Ok((
            Self {
                wire: name.to_vec(),
            },
            rest,
        ))
    }

    /// Build a name from its labels, without the root label; no labels is the root.
    ///
    /// # Errors
    /// For an empty label, a label over 63 octets or a name over 255 octets.
    pub fn from_labels<L: AsRef<[u8]>>(labels: &[L]) -> Result<Self, DecodeError> {
        let mut wire = Vec::new();
        for label in labels {
            let label = label.as_ref();
            let len = u8::try_from(label.len())
                .ok()
                .filter(|n| (1..=MAX_LABEL).contains(&usize::from(*n)))
                .ok_or(DecodeError::BadLength {
                    what: "domain name label",
                    len: label.len(),
                })?;
            // One octet is still needed for the root label.
            if wire.len() + 1 + label.len() >= MAX_NAME {
                return Err(DecodeError::BadLength {
                    what: "domain name",
                    len: wire.len() + label.len() + 2,
                });
            }
            wire.push(len);
            wire.extend_from_slice(label);
        }
        wire.push(0);
        Ok(Self { wire })
    }

    /// Build a name from dotted text such as `example.com`; one trailing dot is allowed and `.` is the root. There is no escape syntax: use [`DomainName::from_labels`] for a label containing a dot.
    ///
    /// # Errors
    /// For an empty string, and as [`DomainName::from_labels`].
    pub fn from_dotted(name: &str) -> Result<Self, DecodeError> {
        if name == "." {
            return Self::from_labels::<&[u8]>(&[]);
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
        Self::from_labels(&labels)
    }

    /// The encoded name, root label included.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// The labels, without the root label.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.wire.as_slice();
        std::iter::from_fn(move || {
            let (&len, tail) = rest.split_first()?;
            if len == 0 {
                return None;
            }
            let (label, tail) = tail.split_at(usize::from(len));
            rest = tail;
            Some(label)
        })
    }
}

/// Parse a Domain Search List option value: names back to back (RFC 3646 section 4). An empty value is an empty list.
///
/// # Errors
/// [`DecodeError::BadLength`] for a value over 65535 octets, and as [`DomainName::parse`] for any name.
pub fn parse_domain_list(mut v: &[u8]) -> Result<Vec<DomainName>, DecodeError> {
    bounded("domain search list", v.len())?;
    let mut out = Vec::new();
    while !v.is_empty() {
        let (name, rest) = DomainName::parse(v)?;
        out.push(name);
        v = rest;
    }
    Ok(out)
}

/// Encode a Domain Search List option value.
///
/// # Errors
/// [`DecodeError::BadLength`] when the names do not fit an option.
pub fn encode_domain_list(names: &[DomainName]) -> Result<Vec<u8>, DecodeError> {
    let len = names.iter().map(|n| n.wire.len()).sum();
    bounded("domain search list", len)?;
    Ok(names.iter().flat_map(|n| n.wire.iter().copied()).collect())
}

// ---------------------------------------------------------------- Classes and vendor data

/// Parse items of the form `length(2) octets`.
fn parse_items(mut v: &[u8], what: &'static str) -> Result<Vec<Vec<u8>>, DecodeError> {
    bounded(what, v.len())?;
    let mut out = Vec::new();
    while !v.is_empty() {
        let h = v.get(..2).ok_or(DecodeError::Truncated(what))?;
        let end = 2 + usize::from(u16::from_be_bytes([h[0], h[1]]));
        out.push(v.get(2..end).ok_or(DecodeError::Truncated(what))?.to_vec());
        v = &v[end..];
    }
    Ok(out)
}

/// Append `length(2) octets`, keeping `out` within one option value.
fn put_item(out: &mut Vec<u8>, item: &[u8], what: &'static str) -> Result<(), DecodeError> {
    let total = out.len().saturating_add(2).saturating_add(item.len());
    bounded(what, total)?;
    let len = u16::try_from(item.len()).map_err(|_| DecodeError::BadLength {
        what,
        len: item.len(),
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(item);
    Ok(())
}

/// Parse a User Class option value: one or more opaque classes, with no enterprise number (RFC 9915 section 21.15).
///
/// # Errors
/// A [`DecodeError`] when there is no class or one runs past the value.
pub fn parse_user_classes(v: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    if v.is_empty() {
        return Err(DecodeError::BadLength {
            what: "user class",
            len: 0,
        });
    }
    parse_items(v, "user class")
}

/// Encode a User Class option value.
///
/// # Errors
/// [`DecodeError::BadLength`] when there is no class or they do not fit an option.
pub fn encode_user_classes<C: AsRef<[u8]>>(classes: &[C]) -> Result<Vec<u8>, DecodeError> {
    if classes.is_empty() {
        return Err(DecodeError::BadLength {
            what: "user class",
            len: 0,
        });
    }
    let mut out = Vec::new();
    for c in classes {
        put_item(&mut out, c.as_ref(), "user class")?;
    }
    Ok(out)
}

fn split_enterprise<'a>(v: &'a [u8], what: &'static str) -> Result<(u32, &'a [u8]), DecodeError> {
    bounded(what, v.len())?;
    let h = v.get(..4).ok_or(DecodeError::Truncated(what))?;
    Ok((u32::from_be_bytes([h[0], h[1], h[2], h[3]]), &v[4..]))
}

/// A Vendor Class option value (RFC 9915 section 21.16). The items are opaque: no string in them is interpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorClass {
    /// The vendor's IANA enterprise number.
    pub enterprise: u32,
    /// One or more opaque items.
    pub items: Vec<Vec<u8>>,
}

impl VendorClass {
    /// Decode the option value.
    ///
    /// # Errors
    /// A [`DecodeError`] when shorter than the enterprise number, when there is no item or when an item runs past the value.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let (enterprise, rest) = split_enterprise(v, "vendor class")?;
        if rest.is_empty() {
            return Err(DecodeError::BadLength {
                what: "vendor class",
                len: v.len(),
            });
        }
        Ok(Self {
            enterprise,
            items: parse_items(rest, "vendor class")?,
        })
    }

    /// Encode as an option value.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] when there is no item or the value does not fit an option.
    pub fn encode(&self) -> Result<Vec<u8>, DecodeError> {
        let mut out = self.enterprise.to_be_bytes().to_vec();
        if self.items.is_empty() {
            return Err(DecodeError::BadLength {
                what: "vendor class",
                len: out.len(),
            });
        }
        for item in &self.items {
            put_item(&mut out, item, "vendor class")?;
        }
        Ok(out)
    }
}

/// A Vendor-specific Information option value (RFC 9915 section 21.17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorOpts {
    /// The vendor's IANA enterprise number.
    pub enterprise: u32,
    /// The vendor's sub-options, in wire order; their codes are not managed by IANA.
    pub options: Vec<Opt>,
}

impl VendorOpts {
    /// Decode the option value.
    ///
    /// # Errors
    /// A [`DecodeError`] when shorter than the enterprise number or when a sub-option header or body runs past the value.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let (enterprise, mut rest) = split_enterprise(v, "vendor options")?;
        let mut options = Vec::new();
        while !rest.is_empty() {
            let h = rest
                .get(..4)
                .ok_or(DecodeError::Truncated("vendor sub-option header"))?;
            let code = u16::from_be_bytes([h[0], h[1]]);
            let end = 4 + usize::from(u16::from_be_bytes([h[2], h[3]]));
            let data = rest
                .get(4..end)
                .ok_or(DecodeError::OptionTruncated(code.into()))?;
            options.push(Opt::new(code, data));
            rest = &rest[end..];
        }
        Ok(Self {
            enterprise,
            options,
        })
    }

    /// Encode as an option value.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] when the value does not fit an option.
    pub fn encode(&self) -> Result<Vec<u8>, DecodeError> {
        let mut out = self.enterprise.to_be_bytes().to_vec();
        for o in &self.options {
            out.extend_from_slice(&o.code.to_be_bytes());
            put_item(&mut out, &o.data, "vendor options")?;
        }
        Ok(out)
    }
}

/// Every instance of `option`, decoded, refusing a second one for an enterprise number.
fn per_enterprise<T>(
    message: &Message,
    option: u16,
    decode: impl Fn(&[u8]) -> Result<T, DecodeError>,
    enterprise: impl Fn(&T) -> u32,
) -> Result<Vec<T>, DecodeError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for o in message.options.iter().filter(|o| o.code == option) {
        let value = decode(&o.data)?;
        if !seen.insert(enterprise(&value)) {
            return Err(DecodeError::InvalidValue("repeated enterprise number"));
        }
        out.push(value);
    }
    Ok(out)
}

/// Put `data`, which starts with its enterprise number, in place of every instance of `option` for the same enterprise.
fn replace_enterprise(message: &mut Message, option: u16, data: Vec<u8>) {
    let same = |o: &Opt| o.code == option && o.data.get(..4) == data.get(..4);
    let at = message.options.iter().position(same);
    message.options.retain(|o| !same(o));
    let at = at.unwrap_or(message.options.len());
    message.options.insert(at, Opt::new(option, data));
}

// ---------------------------------------------------------------- Network boot

/// Whether the RFC 5970 options may appear in a message of this type (section 4).
#[must_use]
pub fn boot_options_allowed(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::Solicit
            | MessageType::Advertise
            | MessageType::Request
            | MessageType::Renew
            | MessageType::Rebind
            | MessageType::InformationRequest
            | MessageType::Reply
    )
}

/// Whether the codes of the RFC 5970 options may be listed in an Option Request option of a message of this type (section 4).
#[must_use]
pub fn boot_codes_requestable(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::Solicit
            | MessageType::Request
            | MessageType::Renew
            | MessageType::Rebind
            | MessageType::InformationRequest
            | MessageType::Reconfigure
    )
}

fn unreserved_or_sub_delim(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b)
}

/// Whether `s` holds only unreserved characters, sub-delimiters, percent encodings and the octets of `extra`.
fn uri_chars(s: &[u8], extra: &[u8]) -> bool {
    let mut it = s.iter();
    while let Some(&b) = it.next() {
        let ok = if b == b'%' {
            it.next().is_some_and(u8::is_ascii_hexdigit)
                && it.next().is_some_and(u8::is_ascii_hexdigit)
        } else {
            unreserved_or_sub_delim(b) || extra.contains(&b)
        };
        if !ok {
            return false;
        }
    }
    true
}

/// The inside of an `IP-literal`: `IPv6address` or `IPvFuture`.
fn ip_literal(s: &str) -> bool {
    if let Some(future) = s.strip_prefix(['v', 'V']) {
        return future.split_once('.').is_some_and(|(version, address)| {
            !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_hexdigit())
                && !address.is_empty()
                && address
                    .bytes()
                    .all(|b| unreserved_or_sub_delim(b) || b == b':')
        });
    }
    s.parse::<Ipv6Addr>().is_ok()
}

/// `[ userinfo "@" ] host [ ":" port ]`.
fn authority(s: &str) -> bool {
    let host_port = match s.split_once('@') {
        Some((userinfo, rest)) if uri_chars(userinfo.as_bytes(), b":") => rest,
        Some(_) => return false,
        None => s,
    };
    let port = if let Some(literal) = host_port.strip_prefix('[') {
        match literal.split_once(']') {
            Some((inside, tail)) if ip_literal(inside) => tail,
            _ => return false,
        }
    } else {
        let colon = host_port.find(':').unwrap_or(host_port.len());
        let (host, tail) = host_port.split_at(colon);
        if !uri_chars(host.as_bytes(), b"") {
            return false;
        }
        tail
    };
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `s` matches the `URI` rule of RFC 3986 (appendix A).
fn is_uri(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return false;
    }
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (hier, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !uri_chars(fragment.as_bytes(), b":@/?") || !uri_chars(query.as_bytes(), b":@/?") {
        return false;
    }
    let path = match hier.strip_prefix("//") {
        Some(after) => {
            let (auth, path) = after.split_at(after.find('/').unwrap_or(after.len()));
            if !authority(auth) {
                return false;
            }
            path
        }
        None => hier,
    };
    uri_chars(path.as_bytes(), b":@/")
}

/// Parse a Boot File URL option value (RFC 5970 section 3.1): an RFC 3986 URI, not NUL-terminated, with an IPv6 host in brackets. A relative reference is refused.
///
/// # Errors
/// [`DecodeError::BadLength`] for an empty or oversized value, [`DecodeError::InvalidValue`] when it is not a URI.
pub fn parse_boot_file_url(v: &[u8]) -> Result<&str, DecodeError> {
    bounded("boot file URL", v.len())?;
    if v.is_empty() {
        return Err(DecodeError::BadLength {
            what: "boot file URL",
            len: 0,
        });
    }
    std::str::from_utf8(v)
        .ok()
        .filter(|s| is_uri(s))
        .ok_or(DecodeError::InvalidValue("boot file URL"))
}

/// Parse a Boot File Parameters option value (RFC 5970 section 3.2): UTF-8 strings in the order they are to be passed to the boot file.
///
/// # Errors
/// A [`DecodeError`] when a parameter runs past the value or is not UTF-8.
pub fn parse_boot_file_params(v: &[u8]) -> Result<Vec<String>, DecodeError> {
    bounded("boot file parameters", v.len())?;
    parse_bootfile_params(v)?
        .into_iter()
        .map(|p| String::from_utf8(p).map_err(|_| DecodeError::InvalidValue("boot file parameter")))
        .collect()
}

/// Encode a Boot File Parameters option value.
///
/// # Errors
/// [`DecodeError::BadLength`] when the parameters do not fit an option.
pub fn encode_boot_file_params<P: AsRef<str>>(params: &[P]) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    for p in params {
        put_item(&mut out, p.as_ref().as_bytes(), "boot file parameters")?;
    }
    Ok(out)
}

/// The architecture types a server lists in its reply (RFC 5970 section 3.3): those of `queried` that the boot file supports, in the client's order of priority, each once. `None` when there are none, since the option cannot be empty.
#[must_use]
pub fn reply_arch_types(queried: &[u16], supported: &[u16]) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    for t in queried {
        if supported.contains(t) && !out.contains(t) {
            out.push(*t);
        }
    }
    (!out.is_empty()).then_some(out)
}

// ---------------------------------------------------------------- Message accessors

fn placed(allowed: bool) -> Result<(), DecodeError> {
    if allowed {
        Ok(())
    } else {
        Err(DecodeError::InvalidValue(
            "option for this DHCPv6 message type",
        ))
    }
}

/// The value of `option`, checked against the message types it may appear in.
fn placed_value(
    message: &Message,
    option: u16,
    allowed: fn(MessageType) -> bool,
) -> Result<Option<&[u8]>, DecodeError> {
    let value = message.get(option);
    if value.is_some() {
        placed(allowed(message.msg_type))?;
    }
    Ok(value)
}

/// Typed access to the options of a [`Message`].
///
/// Readers return `Ok(None)` (or an empty list) when the option is absent and an error when it is malformed, or, for the DNS and boot options, present in a message type that must not carry it. Writers replace the option and leave the message unchanged when they return an error. The inherent `Message` methods such as `oro` and `nii` are unchanged and do not check message types.
pub trait MessageOptions {
    /// The Option Request option.
    ///
    /// # Errors
    /// As [`parse_oro`].
    fn option_request(&self) -> Result<Option<Vec<u16>>, DecodeError>;
    /// Set the Option Request option.
    ///
    /// # Errors
    /// As [`encode_oro`]; also Information Refresh Time in anything but an Information-request (RFC 9915 section 21.23).
    fn set_option_request(&mut self, codes: &[u16]) -> Result<(), DecodeError>;
    /// The DNS recursive name servers.
    ///
    /// # Errors
    /// As [`parse_dns_servers`], or a misplaced option.
    fn dns_servers(&self) -> Result<Option<Vec<Ipv6Addr>>, DecodeError>;
    /// Set the DNS recursive name servers.
    ///
    /// # Errors
    /// As [`encode_dns_servers`], or a message type that must not carry them.
    fn set_dns_servers(&mut self, servers: &[Ipv6Addr]) -> Result<(), DecodeError>;
    /// The domain search list.
    ///
    /// # Errors
    /// As [`parse_domain_list`], or a misplaced option.
    fn domain_search_list(&self) -> Result<Option<Vec<DomainName>>, DecodeError>;
    /// Set the domain search list.
    ///
    /// # Errors
    /// As [`encode_domain_list`], or a message type that must not carry it.
    fn set_domain_search_list(&mut self, names: &[DomainName]) -> Result<(), DecodeError>;
    /// The user classes.
    ///
    /// # Errors
    /// As [`parse_user_classes`].
    fn user_classes(&self) -> Result<Option<Vec<Vec<u8>>>, DecodeError>;
    /// Set the user classes.
    ///
    /// # Errors
    /// As [`encode_user_classes`].
    fn set_user_classes(&mut self, classes: &[&[u8]]) -> Result<(), DecodeError>;
    /// Every Vendor Class option.
    ///
    /// # Errors
    /// A malformed instance, or two with one enterprise number.
    fn vendor_classes(&self) -> Result<Vec<VendorClass>, DecodeError>;
    /// Add the Vendor Class of an enterprise, replacing any it already has.
    ///
    /// # Errors
    /// As [`VendorClass::encode`].
    fn set_vendor_class(&mut self, class: &VendorClass) -> Result<(), DecodeError>;
    /// Every Vendor-specific Information option.
    ///
    /// # Errors
    /// A malformed instance, or two with one enterprise number.
    fn vendor_opts(&self) -> Result<Vec<VendorOpts>, DecodeError>;
    /// Add the Vendor-specific Information of an enterprise, replacing any it already has.
    ///
    /// # Errors
    /// As [`VendorOpts::encode`].
    fn set_vendor_opts(&mut self, opts: &VendorOpts) -> Result<(), DecodeError>;
    /// The boot file URL.
    ///
    /// # Errors
    /// As [`parse_boot_file_url`], or a misplaced option.
    fn boot_file_url(&self) -> Result<Option<&str>, DecodeError>;
    /// Set the boot file URL.
    ///
    /// # Errors
    /// As [`parse_boot_file_url`], or a message type that must not carry it.
    fn set_boot_file_url(&mut self, url: &str) -> Result<(), DecodeError>;
    /// The boot file parameters, in order.
    ///
    /// # Errors
    /// As [`parse_boot_file_params`], or a misplaced option.
    fn boot_file_params(&self) -> Result<Option<Vec<String>>, DecodeError>;
    /// Set the boot file parameters.
    ///
    /// # Errors
    /// As [`encode_boot_file_params`], or a message type that must not carry them.
    fn set_boot_file_params(&mut self, params: &[&str]) -> Result<(), DecodeError>;
    /// The client architecture types, most preferred first.
    ///
    /// # Errors
    /// As [`parse_arch_types`], or a misplaced option.
    fn boot_arch_types(&self) -> Result<Option<Vec<u16>>, DecodeError>;
    /// Set the client architecture types. A server builds its list with [`reply_arch_types`].
    ///
    /// # Errors
    /// An empty or oversized list, or a message type that must not carry it.
    fn set_boot_arch_types(&mut self, types: &[u16]) -> Result<(), DecodeError>;
    /// The client network interface identifier.
    ///
    /// # Errors
    /// Unless three octets, or a misplaced option.
    fn boot_nii(&self) -> Result<Option<Nii>, DecodeError>;
    /// Set the client network interface identifier.
    ///
    /// # Errors
    /// A message type that must not carry it.
    fn set_boot_nii(&mut self, nii: Nii) -> Result<(), DecodeError>;
}

impl MessageOptions for Message {
    fn option_request(&self) -> Result<Option<Vec<u16>>, DecodeError> {
        self.get(code::ORO).map(parse_oro).transpose()
    }

    fn set_option_request(&mut self, codes: &[u16]) -> Result<(), DecodeError> {
        if self.msg_type != MessageType::InformationRequest
            && codes.contains(&code::INFORMATION_REFRESH_TIME)
        {
            return Err(DecodeError::InvalidValue("requested option code"));
        }
        let data = encode_oro(codes)?;
        self.set(code::ORO, data);
        Ok(())
    }

    fn dns_servers(&self) -> Result<Option<Vec<Ipv6Addr>>, DecodeError> {
        placed_value(self, OPTION_DNS_SERVERS, dns_options_allowed)?
            .map(parse_dns_servers)
            .transpose()
    }

    fn set_dns_servers(&mut self, servers: &[Ipv6Addr]) -> Result<(), DecodeError> {
        placed(dns_options_allowed(self.msg_type))?;
        let data = encode_dns_servers(servers)?;
        self.set(OPTION_DNS_SERVERS, data);
        Ok(())
    }

    fn domain_search_list(&self) -> Result<Option<Vec<DomainName>>, DecodeError> {
        placed_value(self, OPTION_DOMAIN_LIST, dns_options_allowed)?
            .map(parse_domain_list)
            .transpose()
    }

    fn set_domain_search_list(&mut self, names: &[DomainName]) -> Result<(), DecodeError> {
        placed(dns_options_allowed(self.msg_type))?;
        let data = encode_domain_list(names)?;
        self.set(OPTION_DOMAIN_LIST, data);
        Ok(())
    }

    fn user_classes(&self) -> Result<Option<Vec<Vec<u8>>>, DecodeError> {
        self.get(OPTION_USER_CLASS)
            .map(parse_user_classes)
            .transpose()
    }

    fn set_user_classes(&mut self, classes: &[&[u8]]) -> Result<(), DecodeError> {
        let data = encode_user_classes(classes)?;
        self.set(OPTION_USER_CLASS, data);
        Ok(())
    }

    fn vendor_classes(&self) -> Result<Vec<VendorClass>, DecodeError> {
        per_enterprise(self, OPTION_VENDOR_CLASS, VendorClass::decode, |c| {
            c.enterprise
        })
    }

    fn set_vendor_class(&mut self, class: &VendorClass) -> Result<(), DecodeError> {
        let data = class.encode()?;
        replace_enterprise(self, OPTION_VENDOR_CLASS, data);
        Ok(())
    }

    fn vendor_opts(&self) -> Result<Vec<VendorOpts>, DecodeError> {
        per_enterprise(self, OPTION_VENDOR_OPTS, VendorOpts::decode, |o| {
            o.enterprise
        })
    }

    fn set_vendor_opts(&mut self, opts: &VendorOpts) -> Result<(), DecodeError> {
        let data = opts.encode()?;
        replace_enterprise(self, OPTION_VENDOR_OPTS, data);
        Ok(())
    }

    fn boot_file_url(&self) -> Result<Option<&str>, DecodeError> {
        placed_value(self, code::BOOTFILE_URL, boot_options_allowed)?
            .map(parse_boot_file_url)
            .transpose()
    }

    fn set_boot_file_url(&mut self, url: &str) -> Result<(), DecodeError> {
        placed(boot_options_allowed(self.msg_type))?;
        let url = parse_boot_file_url(url.as_bytes())?;
        self.set(code::BOOTFILE_URL, url.as_bytes());
        Ok(())
    }

    fn boot_file_params(&self) -> Result<Option<Vec<String>>, DecodeError> {
        placed_value(self, code::BOOTFILE_PARAM, boot_options_allowed)?
            .map(parse_boot_file_params)
            .transpose()
    }

    fn set_boot_file_params(&mut self, params: &[&str]) -> Result<(), DecodeError> {
        placed(boot_options_allowed(self.msg_type))?;
        let data = encode_boot_file_params(params)?;
        self.set(code::BOOTFILE_PARAM, data);
        Ok(())
    }

    fn boot_arch_types(&self) -> Result<Option<Vec<u16>>, DecodeError> {
        placed_value(self, code::CLIENT_ARCH_TYPE, boot_options_allowed)?
            .map(parse_arch_types)
            .transpose()
    }

    fn set_boot_arch_types(&mut self, types: &[u16]) -> Result<(), DecodeError> {
        placed(boot_options_allowed(self.msg_type))?;
        let len = types.len().saturating_mul(2);
        bounded("client architecture", len)?;
        if types.is_empty() {
            return Err(DecodeError::BadLength {
                what: "client architecture",
                len,
            });
        }
        self.set_client_arch_types(types);
        Ok(())
    }

    fn boot_nii(&self) -> Result<Option<Nii>, DecodeError> {
        placed_value(self, code::NII, boot_options_allowed)?
            .map(Nii::parse)
            .transpose()
    }

    fn set_boot_nii(&mut self, nii: Nii) -> Result<(), DecodeError> {
        placed(boot_options_allowed(self.msg_type))?;
        self.set(code::NII, nii.to_bytes());
        Ok(())
    }
}
