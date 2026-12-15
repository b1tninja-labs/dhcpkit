//! Typed `DHCPv4` option accessors and builders, client identifiers, server
//! reply identity options and the generic boot fields.
//!
//! Accessors return `Ok(None)` for an absent option and an error for a value
//! whose length (or, where RFC 2132 limits it, content) is wrong; they never
//! guess. Builders apply the same rules before anything is stored. The raw
//! bytes stay readable through [`Options::get`].
//!
//! The identity that keys a lease is stated in one place,
//! [`Message::client_key`]: option 61 when the client sent it, otherwise
//! `htype` and `chaddr` (RFC 4361 sections 6.3 and 6.4).

use std::fmt;
use std::net::Ipv4Addr;

use super::message::{Message, MessageType};
use super::options::{Options, code};
use crate::error::DecodeError;
use crate::v6::duid::Duid;

pub use super::lease::Pool;

/// Smallest legal Maximum DHCP Message Size (RFC 2132 section 9.10).
pub const MIN_MAX_MESSAGE_SIZE: u16 = 576;

/// Client identifier type of the node-specific form (RFC 4361 section 6.1).
pub const CLIENT_ID_NODE_SPECIFIC: u8 = 255;

/// Longest boot file name the `file` field holds, leaving its NUL.
const FILE_CAPACITY: usize = 127;

/// A builder was given a value the option cannot carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildError(pub &'static str);

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot build option: {}", self.0)
    }
}

impl std::error::Error for BuildError {}

fn fixed<const N: usize>(
    o: &Options,
    c: u8,
    what: &'static str,
) -> Result<Option<[u8; N]>, DecodeError> {
    o.get(c)
        .map(|v| {
            v.try_into()
                .map_err(|_| DecodeError::BadLength { what, len: v.len() })
        })
        .transpose()
}

fn at_least<'a>(
    o: &'a Options,
    c: u8,
    min: usize,
    what: &'static str,
) -> Result<Option<&'a [u8]>, DecodeError> {
    match o.get(c) {
        Some(v) if v.len() < min => Err(DecodeError::BadLength { what, len: v.len() }),
        v => Ok(v),
    }
}

/// An NVT ASCII string option: trailing NULs are deleted and none is required
/// (RFC 2132 section 2); at least one octet must remain.
fn text<'a>(o: &'a Options, c: u8, what: &'static str) -> Result<Option<&'a [u8]>, DecodeError> {
    let Some(v) = o.get(c) else {
        return Ok(None);
    };
    let len = v.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    if len == 0 {
        return Err(DecodeError::BadLength { what, len });
    }
    Ok(Some(&v[..len]))
}

fn addresses(o: &Options, c: u8, what: &'static str) -> Result<Option<Vec<Ipv4Addr>>, DecodeError> {
    let Some(v) = o.get(c) else {
        return Ok(None);
    };
    if v.is_empty() || v.len() % 4 != 0 {
        return Err(DecodeError::BadLength { what, len: v.len() });
    }
    Ok(Some(
        v.chunks_exact(4)
            .map(|a| Ipv4Addr::new(a[0], a[1], a[2], a[3]))
            .collect(),
    ))
}

fn set_text(o: &mut Options, c: u8, s: &str, what: &'static str) -> Result<(), BuildError> {
    if s.is_empty() || !s.is_ascii() || s.contains('\0') {
        return Err(BuildError(what));
    }
    o.set(c, s.as_bytes());
    Ok(())
}

/// Move Router behind Subnet Mask if it is ahead of it (RFC 2132 section 3.3).
fn mask_before_router(o: &mut Options) {
    let wrong = o
        .iter()
        .map(|(c, _)| c)
        .skip_while(|&c| c != code::ROUTER)
        .any(|c| c == code::SUBNET_MASK);
    if wrong {
        if let Some(r) = o.remove(code::ROUTER) {
            o.set(code::ROUTER, r);
        }
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Options {}
}

/// Typed accessors and builders for [`Options`], with the length rules of
/// RFC 2132. Sealed: implemented for [`Options`] only.
///
/// The builders for Subnet Mask and Router keep the mask ahead of the router;
/// [`Options::set`] does not.
pub trait TypedOptions: sealed::Sealed {
    /// Option 1: 4 octets (RFC 2132 section 3.3).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless the value is 4 octets.
    fn subnet_mask(&self) -> Result<Option<Ipv4Addr>, DecodeError>;
    /// Option 3, in preference order (section 3.5).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless a non-zero multiple of 4.
    fn routers(&self) -> Result<Option<Vec<Ipv4Addr>>, DecodeError>;
    /// Option 6, in preference order (section 3.8).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless a non-zero multiple of 4.
    fn dns_servers(&self) -> Result<Option<Vec<Ipv4Addr>>, DecodeError>;
    /// Option 12 without trailing NULs (section 3.14). The character set is
    /// not checked: the bytes are returned as received.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] when nothing but NULs (or nothing) is there.
    fn host_name(&self) -> Result<Option<&[u8]>, DecodeError>;
    /// Option 15 without trailing NULs (section 3.17).
    ///
    /// # Errors
    /// As [`host_name`](Self::host_name).
    fn domain_name(&self) -> Result<Option<&[u8]>, DecodeError>;
    /// Option 50: 4 octets (section 9.1).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless the value is 4 octets.
    fn requested_address(&self) -> Result<Option<Ipv4Addr>, DecodeError>;
    /// Option 51 in seconds: 4 octets (section 9.2).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless the value is 4 octets.
    fn lease_time(&self) -> Result<Option<u32>, DecodeError>;
    /// Option 52: 1 octet, 1 to 3 (section 9.3). [`Message::decode`] consumes
    /// this option, so a decoded message does not carry it; there is no
    /// builder because the encoder writes it itself.
    ///
    /// # Errors
    /// `BadLength` unless 1 octet, `BadOverload` for another value.
    fn option_overload(&self) -> Result<Option<u8>, DecodeError>;
    /// Option 53: 1 octet, types 1 to 8 (section 9.6, erratum 486).
    ///
    /// # Errors
    /// `BadLength` unless 1 octet, `InvalidValue` for a type outside 1 to 8.
    fn dhcp_message_type(&self) -> Result<Option<MessageType>, DecodeError>;
    /// Option 54: 4 octets (section 9.7).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless the value is 4 octets.
    fn server_identifier(&self) -> Result<Option<Ipv4Addr>, DecodeError>;
    /// Option 55: at least 1 option code, in the client's order (section 9.8).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] when empty.
    fn parameter_request_list(&self) -> Result<Option<&[u8]>, DecodeError>;
    /// Option 56 without trailing NULs (section 9.9).
    ///
    /// # Errors
    /// As [`host_name`](Self::host_name).
    fn message_text(&self) -> Result<Option<&[u8]>, DecodeError>;
    /// Option 57: 2 octets, at least 576 (section 9.10).
    ///
    /// # Errors
    /// `BadLength` unless 2 octets, `InvalidValue` below 576.
    fn maximum_message_size(&self) -> Result<Option<u16>, DecodeError>;
    /// Option 58, T1 in seconds: 4 octets (section 9.11).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless the value is 4 octets.
    fn renewal_time(&self) -> Result<Option<u32>, DecodeError>;
    /// Option 59, T2 in seconds: 4 octets (section 9.12).
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless the value is 4 octets.
    fn rebinding_time(&self) -> Result<Option<u32>, DecodeError>;
    /// Option 61 as opaque bytes, at least 2 (section 9.14). See
    /// [`ClientIdentifier::parse`] for the two wire forms.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] when shorter than 2 octets.
    fn client_identifier(&self) -> Result<Option<&[u8]>, DecodeError>;

    /// Set option 1, ahead of any Router option.
    fn set_subnet_mask(&mut self, mask: Ipv4Addr);
    /// Set option 3, behind any Subnet Mask.
    ///
    /// # Errors
    /// [`BuildError`] for an empty list.
    fn set_routers(&mut self, routers: &[Ipv4Addr]) -> Result<(), BuildError>;
    /// Set option 6.
    ///
    /// # Errors
    /// [`BuildError`] for an empty list.
    fn set_dns_servers(&mut self, servers: &[Ipv4Addr]) -> Result<(), BuildError>;
    /// Set option 12, without a trailing NUL.
    ///
    /// # Errors
    /// [`BuildError`] for an empty string, a non-ASCII one or one with a NUL.
    fn set_host_name(&mut self, name: &str) -> Result<(), BuildError>;
    /// Set option 15.
    ///
    /// # Errors
    /// As [`set_host_name`](Self::set_host_name).
    fn set_domain_name(&mut self, name: &str) -> Result<(), BuildError>;
    /// Set option 50.
    fn set_requested_address(&mut self, address: Ipv4Addr);
    /// Set option 51.
    fn set_lease_time(&mut self, seconds: u32);
    /// Set option 53.
    fn set_dhcp_message_type(&mut self, kind: MessageType);
    /// Set option 54.
    fn set_server_identifier(&mut self, server: Ipv4Addr);
    /// Set option 55.
    ///
    /// # Errors
    /// [`BuildError`] for an empty list.
    fn set_parameter_request_list(&mut self, codes: &[u8]) -> Result<(), BuildError>;
    /// Set option 56.
    ///
    /// # Errors
    /// As [`set_host_name`](Self::set_host_name).
    fn set_message_text(&mut self, message: &str) -> Result<(), BuildError>;
    /// Set option 57.
    ///
    /// # Errors
    /// [`BuildError`] below 576.
    fn set_maximum_message_size(&mut self, size: u16) -> Result<(), BuildError>;
    /// Set option 58.
    fn set_renewal_time(&mut self, seconds: u32);
    /// Set option 59.
    fn set_rebinding_time(&mut self, seconds: u32);
    /// Set option 61.
    ///
    /// # Errors
    /// [`BuildError`] when shorter than 2 octets.
    fn set_client_identifier(&mut self, identifier: &[u8]) -> Result<(), BuildError>;
}

impl TypedOptions for Options {
    fn subnet_mask(&self) -> Result<Option<Ipv4Addr>, DecodeError> {
        Ok(fixed::<4>(self, code::SUBNET_MASK, "subnet mask")?.map(Ipv4Addr::from))
    }

    fn routers(&self) -> Result<Option<Vec<Ipv4Addr>>, DecodeError> {
        addresses(self, code::ROUTER, "router")
    }

    fn dns_servers(&self) -> Result<Option<Vec<Ipv4Addr>>, DecodeError> {
        addresses(self, code::DNS, "domain name server")
    }

    fn host_name(&self) -> Result<Option<&[u8]>, DecodeError> {
        text(self, code::HOST_NAME, "host name")
    }

    fn domain_name(&self) -> Result<Option<&[u8]>, DecodeError> {
        text(self, code::DOMAIN_NAME, "domain name")
    }

    fn requested_address(&self) -> Result<Option<Ipv4Addr>, DecodeError> {
        Ok(fixed::<4>(self, code::REQUESTED_IP, "requested address")?.map(Ipv4Addr::from))
    }

    fn lease_time(&self) -> Result<Option<u32>, DecodeError> {
        Ok(fixed::<4>(self, code::LEASE_TIME, "lease time")?.map(u32::from_be_bytes))
    }

    fn option_overload(&self) -> Result<Option<u8>, DecodeError> {
        match fixed::<1>(self, code::OVERLOAD, "option overload")? {
            Some([v @ 1..=3]) => Ok(Some(v)),
            Some([v]) => Err(DecodeError::BadOverload(v)),
            None => Ok(None),
        }
    }

    fn dhcp_message_type(&self) -> Result<Option<MessageType>, DecodeError> {
        fixed::<1>(self, code::MESSAGE_TYPE, "message type")?
            .map(|[v]| MessageType::from_u8(v).ok_or(DecodeError::InvalidValue("message type")))
            .transpose()
    }

    fn server_identifier(&self) -> Result<Option<Ipv4Addr>, DecodeError> {
        Ok(fixed::<4>(self, code::SERVER_ID, "server identifier")?.map(Ipv4Addr::from))
    }

    fn parameter_request_list(&self) -> Result<Option<&[u8]>, DecodeError> {
        at_least(self, code::PARAM_REQUEST_LIST, 1, "parameter request list")
    }

    fn message_text(&self) -> Result<Option<&[u8]>, DecodeError> {
        text(self, code::MESSAGE, "message")
    }

    fn maximum_message_size(&self) -> Result<Option<u16>, DecodeError> {
        let size = fixed::<2>(self, code::MAX_MESSAGE_SIZE, "maximum message size")?
            .map(u16::from_be_bytes);
        match size {
            Some(s) if s < MIN_MAX_MESSAGE_SIZE => {
                Err(DecodeError::InvalidValue("maximum message size"))
            }
            s => Ok(s),
        }
    }

    fn renewal_time(&self) -> Result<Option<u32>, DecodeError> {
        Ok(fixed::<4>(self, code::RENEWAL_TIME, "renewal time")?.map(u32::from_be_bytes))
    }

    fn rebinding_time(&self) -> Result<Option<u32>, DecodeError> {
        Ok(fixed::<4>(self, code::REBINDING_TIME, "rebinding time")?.map(u32::from_be_bytes))
    }

    fn client_identifier(&self) -> Result<Option<&[u8]>, DecodeError> {
        at_least(self, code::CLIENT_ID, 2, "client identifier")
    }

    fn set_subnet_mask(&mut self, mask: Ipv4Addr) {
        self.set_ipv4(code::SUBNET_MASK, mask);
        mask_before_router(self);
    }

    fn set_routers(&mut self, routers: &[Ipv4Addr]) -> Result<(), BuildError> {
        if routers.is_empty() {
            return Err(BuildError("router list is empty"));
        }
        self.set_ipv4_list(code::ROUTER, routers);
        mask_before_router(self);
        Ok(())
    }

    fn set_dns_servers(&mut self, servers: &[Ipv4Addr]) -> Result<(), BuildError> {
        if servers.is_empty() {
            return Err(BuildError("domain name server list is empty"));
        }
        self.set_ipv4_list(code::DNS, servers);
        Ok(())
    }

    fn set_host_name(&mut self, name: &str) -> Result<(), BuildError> {
        set_text(self, code::HOST_NAME, name, "host name")
    }

    fn set_domain_name(&mut self, name: &str) -> Result<(), BuildError> {
        set_text(self, code::DOMAIN_NAME, name, "domain name")
    }

    fn set_requested_address(&mut self, address: Ipv4Addr) {
        self.set_ipv4(code::REQUESTED_IP, address);
    }

    fn set_lease_time(&mut self, seconds: u32) {
        self.set_u32(code::LEASE_TIME, seconds);
    }

    fn set_dhcp_message_type(&mut self, kind: MessageType) {
        self.set(code::MESSAGE_TYPE, [kind.to_u8()]);
    }

    fn set_server_identifier(&mut self, server: Ipv4Addr) {
        self.set_ipv4(code::SERVER_ID, server);
    }

    fn set_parameter_request_list(&mut self, codes: &[u8]) -> Result<(), BuildError> {
        if codes.is_empty() {
            return Err(BuildError("parameter request list is empty"));
        }
        self.set(code::PARAM_REQUEST_LIST, codes);
        Ok(())
    }

    fn set_message_text(&mut self, message: &str) -> Result<(), BuildError> {
        set_text(self, code::MESSAGE, message, "message")
    }

    fn set_maximum_message_size(&mut self, size: u16) -> Result<(), BuildError> {
        if size < MIN_MAX_MESSAGE_SIZE {
            return Err(BuildError("maximum message size is below 576"));
        }
        self.set(code::MAX_MESSAGE_SIZE, size.to_be_bytes());
        Ok(())
    }

    fn set_renewal_time(&mut self, seconds: u32) {
        self.set_u32(code::RENEWAL_TIME, seconds);
    }

    fn set_rebinding_time(&mut self, seconds: u32) {
        self.set_u32(code::REBINDING_TIME, seconds);
    }

    fn set_client_identifier(&mut self, identifier: &[u8]) -> Result<(), BuildError> {
        if identifier.len() < 2 {
            return Err(BuildError("client identifier is shorter than 2 octets"));
        }
        self.set(code::CLIENT_ID, identifier);
        Ok(())
    }
}

/// A reading of the value of option 61. It never changes which bytes identify
/// the client: a server treats the whole value as opaque (RFC 2132 section
/// 9.14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientIdentifier<'a> {
    /// Type 255, a 4-octet IAID, then the DUID (RFC 4361 section 6.1).
    NodeSpecific {
        /// Identity association identifier, opaque.
        iaid: [u8; 4],
        /// The DUID that fills the rest of the value.
        duid: Duid,
    },
    /// The older type and value form (RFC 2132 section 9.14).
    Legacy {
        /// Type octet.
        kind: u8,
        /// The rest, opaque.
        value: &'a [u8],
    },
}

impl<'a> ClientIdentifier<'a> {
    /// Read an option 61 value.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] below 2 octets; for type 255, `Truncated`
    /// when the IAID or DUID type is cut short and `BadLength` for a DUID
    /// body outside 1 to 128 octets.
    pub fn parse(value: &'a [u8]) -> Result<Self, DecodeError> {
        let (&kind, rest) = match value.split_first() {
            Some(split) if value.len() >= 2 => split,
            _ => {
                return Err(DecodeError::BadLength {
                    what: "client identifier",
                    len: value.len(),
                });
            }
        };
        if kind != CLIENT_ID_NODE_SPECIFIC {
            return Ok(Self::Legacy { kind, value: rest });
        }
        let (iaid, duid) = rest
            .split_first_chunk::<4>()
            .ok_or(DecodeError::Truncated("client identifier IAID"))?;
        Ok(Self::NodeSpecific {
            iaid: *iaid,
            duid: Duid::from_bytes(duid)?,
        })
    }
}

/// The option 61 value of the node-specific form (RFC 4361 section 6.1).
#[must_use]
pub fn node_specific_client_identifier(iaid: [u8; 4], duid: &Duid) -> Vec<u8> {
    let mut v = vec![CLIENT_ID_NODE_SPECIFIC];
    v.extend_from_slice(&iaid);
    v.extend_from_slice(duid.as_bytes());
    v
}

/// Make `reply` carry exactly the client identifier of `request`: the same
/// bytes when the client sent option 61, no option 61 when it did not
/// (RFC 6842 section 3). The value is not validated: it is returned unaltered.
pub fn echo_client_identifier(reply: &mut Message, request: &Message) {
    match request.options.get(code::CLIENT_ID) {
        Some(id) => reply.options.set(code::CLIENT_ID, id),
        None => {
            reply.options.remove(code::CLIENT_ID);
        }
    }
}

/// The server replies of RFC 2131 table 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    /// DHCPOFFER.
    Offer,
    /// DHCPACK.
    Ack,
    /// DHCPNAK.
    Nak,
}

/// Start a server reply to `request`: [`Message::reply_skeleton`] with the
/// message type, the server identifier (required in all three kinds by
/// RFC 2131 table 3) and the echoed client identifier. Addresses and every
/// other option are the caller's.
#[must_use]
pub fn server_reply(request: &Message, kind: ReplyKind, server_identifier: Ipv4Addr) -> Message {
    let mut reply = request.reply_skeleton();
    reply.options.set_dhcp_message_type(match kind {
        ReplyKind::Offer => MessageType::Offer,
        ReplyKind::Ack => MessageType::Ack,
        ReplyKind::Nak => MessageType::Nak,
    });
    reply.options.set_server_identifier(server_identifier);
    echo_client_identifier(&mut reply, request);
    reply
}

/// The generic boot fields: where to boot from and which file. Choosing them
/// (by client architecture or otherwise) is the caller's business.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootProfile {
    /// Next server, for `siaddr` and option 66; unspecified for none.
    pub next_server: Ipv4Addr,
    /// Boot file name, for `file` and option 67; empty for none.
    pub boot_file: Vec<u8>,
}

impl BootProfile {
    /// Write the profile into `reply`, replacing earlier boot fields.
    ///
    /// `siaddr` is the next server and option 66 its dotted-decimal form. The
    /// name goes to option 67 and, when it fits with its NUL, to `file`. A
    /// longer name leaves `file` empty: [`Message::encode`] then places option
    /// 67 in the options field or overload areas, or fails with
    /// [`EncodeError::TooLarge`](crate::EncodeError::TooLarge). It is never
    /// cut. An absent value removes its field and option.
    ///
    /// # Errors
    /// [`BuildError`] for a name containing a NUL, which would end the `file`
    /// string early; `reply` is left unchanged.
    pub fn apply(&self, reply: &mut Message) -> Result<(), BuildError> {
        if self.boot_file.contains(&0) {
            return Err(BuildError("boot file name contains a NUL"));
        }
        reply.siaddr = self.next_server;
        if self.next_server.is_unspecified() {
            reply.options.remove(code::TFTP_SERVER_NAME);
        } else {
            reply
                .options
                .set(code::TFTP_SERVER_NAME, self.next_server.to_string());
        }
        reply.file.clear();
        if self.boot_file.is_empty() {
            reply.options.remove(code::BOOTFILE_NAME);
        } else {
            reply
                .options
                .set(code::BOOTFILE_NAME, self.boot_file.clone());
            if self.boot_file.len() <= FILE_CAPACITY {
                reply.file.clone_from(&self.boot_file);
            }
        }
        Ok(())
    }
}
