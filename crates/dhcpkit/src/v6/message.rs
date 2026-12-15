//! `DHCPv6` client/server message and option codec.
//!
//! Message formats: RFC 9915 section 8 (the same layout as RFC 8415). Option
//! codes: RFC 9915 section 21 and RFC 5970 section 6. Relay messages
//! (RELAY-FORW / RELAY-REPL) are not decoded.

use std::net::Ipv6Addr;

use crate::error::{DecodeError, EncodeError};

/// Option codes.
pub mod code {
    /// `OPTION_CLIENTID` (RFC 9915 section 21.2).
    pub const CLIENTID: u16 = 1;
    /// `OPTION_SERVERID` (21.3).
    pub const SERVERID: u16 = 2;
    /// `OPTION_IA_NA` (21.4).
    pub const IA_NA: u16 = 3;
    /// `OPTION_IA_TA` (21.5): obsolete (RFC 9915 appendix A). Ignored on
    /// receipt and never to be sent.
    pub const IA_TA: u16 = 4;
    /// `OPTION_IAADDR` (21.6).
    pub const IAADDR: u16 = 5;
    /// `OPTION_ORO` (21.7).
    pub const ORO: u16 = 6;
    /// `OPTION_PREFERENCE` (21.8).
    pub const PREFERENCE: u16 = 7;
    /// `OPTION_ELAPSED_TIME` (21.9).
    pub const ELAPSED_TIME: u16 = 8;
    /// `OPTION_UNICAST`, Server Unicast (21.12): obsolete (RFC 9915 appendix
    /// A). Ignored on receipt and never to be sent.
    pub const UNICAST: u16 = 12;
    /// `OPTION_STATUS_CODE` (21.13).
    pub const STATUS_CODE: u16 = 13;
    /// `OPTION_RAPID_COMMIT` (21.14).
    pub const RAPID_COMMIT: u16 = 14;
    /// `OPTION_IA_PD` (21.21).
    pub const IA_PD: u16 = 25;
    /// `OPTION_IAPREFIX` (21.22).
    pub const IAPREFIX: u16 = 26;
    /// `OPTION_INFORMATION_REFRESH_TIME` (21.23).
    pub const INFORMATION_REFRESH_TIME: u16 = 32;
    /// `OPT_BOOTFILE_URL` (RFC 5970 section 3.1).
    pub const BOOTFILE_URL: u16 = 59;
    /// `OPT_BOOTFILE_PARAM` (RFC 5970 section 3.2).
    pub const BOOTFILE_PARAM: u16 = 60;
    /// `OPTION_CLIENT_ARCH_TYPE` (RFC 5970 section 3.3).
    pub const CLIENT_ARCH_TYPE: u16 = 61;
    /// `OPTION_NII` (RFC 5970 section 3.4).
    pub const NII: u16 = 62;
}

/// `DHCPv6` client/server message types (RFC 9915 section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// SOLICIT (1).
    Solicit,
    /// ADVERTISE (2).
    Advertise,
    /// REQUEST (3).
    Request,
    /// CONFIRM (4).
    Confirm,
    /// RENEW (5).
    Renew,
    /// REBIND (6).
    Rebind,
    /// REPLY (7).
    Reply,
    /// RELEASE (8).
    Release,
    /// DECLINE (9).
    Decline,
    /// RECONFIGURE (10).
    Reconfigure,
    /// INFORMATION-REQUEST (11).
    InformationRequest,
}

impl MessageType {
    fn from_u8(v: u8) -> Result<Self, DecodeError> {
        Ok(match v {
            1 => Self::Solicit,
            2 => Self::Advertise,
            3 => Self::Request,
            4 => Self::Confirm,
            5 => Self::Renew,
            6 => Self::Rebind,
            7 => Self::Reply,
            8 => Self::Release,
            9 => Self::Decline,
            10 => Self::Reconfigure,
            11 => Self::InformationRequest,
            other => return Err(DecodeError::Unsupported(other)),
        })
    }

    /// The client/server message type with this wire value. `None` for the
    /// relay types 12 and 13 (see [`crate::v6::relay`]) and for values this
    /// enum does not name; [`Message::decode_raw`] keeps those as raw values.
    #[must_use]
    pub fn from_wire(v: u8) -> Option<Self> {
        Self::from_u8(v).ok()
    }

    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Solicit => 1,
            Self::Advertise => 2,
            Self::Request => 3,
            Self::Confirm => 4,
            Self::Renew => 5,
            Self::Rebind => 6,
            Self::Reply => 7,
            Self::Release => 8,
            Self::Decline => 9,
            Self::Reconfigure => 10,
            Self::InformationRequest => 11,
        }
    }
}

/// One option: code and raw value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opt {
    /// Option code.
    pub code: u16,
    /// Option value.
    pub data: Vec<u8>,
}

impl Opt {
    /// Build an option.
    #[must_use]
    pub fn new(code: u16, data: impl Into<Vec<u8>>) -> Self {
        Self {
            code,
            data: data.into(),
        }
    }

    /// Decode an option area: the options field of a message, or the options
    /// encapsulated in another option (RFC 9915 section 21.1). `buf` must be
    /// exactly that area, so a nested option is bounded by its parent.
    ///
    /// # Errors
    /// A [`DecodeError`] when an option header or value runs past `buf`.
    pub fn decode_all(buf: &[u8]) -> Result<Vec<Opt>, DecodeError> {
        parse_opts(buf)
    }

    /// Encode options back to back, with no padding, in the order given.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for an option over 65535 octets.
    pub fn encode_all(opts: &[Opt]) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        put_opts(&mut out, opts)?;
        Ok(out)
    }

    /// Whether this is an option RFC 9915 obsoleted: `IA_TA` or Server
    /// Unicast. Such an option is ignored and processing continues.
    #[must_use]
    pub fn is_obsolete(&self) -> bool {
        matches!(self.code, code::IA_TA | code::UNICAST)
    }
}

fn parse_opts(mut buf: &[u8]) -> Result<Vec<Opt>, DecodeError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let hdr = buf
            .get(..4)
            .ok_or(DecodeError::Truncated("DHCPv6 option header"))?;
        let code = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let data = buf
            .get(4..4 + len)
            .ok_or(DecodeError::OptionTruncated(code.into()))?;
        out.push(Opt::new(code, data));
        buf = &buf[4 + len..];
    }
    Ok(out)
}

fn put_opts(out: &mut Vec<u8>, opts: &[Opt]) -> Result<(), EncodeError> {
    for o in opts {
        let len =
            u16::try_from(o.data.len()).map_err(|_| EncodeError::ValueTooLong("DHCPv6 option"))?;
        out.extend_from_slice(&o.code.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&o.data);
    }
    Ok(())
}

/// An IA Address option (RFC 9915 section 21.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IaAddr {
    /// The address.
    pub addr: Ipv6Addr,
    /// Preferred lifetime.
    pub preferred: u32,
    /// Valid lifetime.
    pub valid: u32,
    /// Nested options (for example a status code).
    pub options: Vec<Opt>,
}

/// An `IA_NA` option (RFC 9915 section 21.4).
///
/// An `IA_PD` option (section 21.21) has the same layout, so this type holds
/// either one; [`Message::ia_nas`] and [`Message::ia_pds`] say which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IaNa {
    /// Identity association id.
    pub iaid: u32,
    /// T1.
    pub t1: u32,
    /// T2.
    pub t2: u32,
    /// Nested options (addresses, status code).
    pub options: Vec<Opt>,
}

impl IaNa {
    /// Decode the value of an `IA_NA` option.
    ///
    /// # Errors
    /// A [`DecodeError`] when shorter than 12 octets or the nested options
    /// are malformed.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let h = v.get(..12).ok_or(DecodeError::Truncated("IA_NA"))?;
        Ok(Self {
            iaid: u32::from_be_bytes([h[0], h[1], h[2], h[3]]),
            t1: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            t2: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
            options: parse_opts(&v[12..])?,
        })
    }

    /// Encode as an option value.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for oversized nested options.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut o = Vec::new();
        o.extend_from_slice(&self.iaid.to_be_bytes());
        o.extend_from_slice(&self.t1.to_be_bytes());
        o.extend_from_slice(&self.t2.to_be_bytes());
        put_opts(&mut o, &self.options)?;
        Ok(o)
    }

    /// The nested IA address options.
    #[must_use]
    pub fn addresses(&self) -> Vec<IaAddr> {
        self.options
            .iter()
            .filter(|o| o.code == code::IAADDR)
            .filter_map(|o| IaAddr::decode(&o.data).ok())
            .collect()
    }

    /// The value of T1, T2 or a lifetime that means "infinity" (RFC 9915
    /// section 7.7).
    pub const INFINITY: u32 = u32::MAX;

    /// An IA as a client sends it: T1 and T2 are 0 (sections 21.4 and 21.21).
    #[must_use]
    pub fn request(iaid: u32, options: Vec<Opt>) -> Self {
        Self {
            iaid,
            t1: 0,
            t2: 0,
            options,
        }
    }

    /// False when T1 is greater than T2 and both are non-zero, in which case a
    /// client discards the whole IA (sections 21.4 and 21.21). Not for a server
    /// to apply to a client's message: it ignores T1 and T2.
    #[must_use]
    pub fn timers_valid(&self) -> bool {
        self.t1 == 0 || self.t2 == 0 || self.t1 <= self.t2
    }

    /// The nested IA address options, failing on a malformed one where
    /// [`IaNa::addresses`] skips it.
    ///
    /// # Errors
    /// A [`DecodeError`] for a short IA address or bad options inside one.
    pub fn checked_addresses(&self) -> Result<Vec<IaAddr>, DecodeError> {
        self.options
            .iter()
            .filter(|o| o.code == code::IAADDR)
            .map(|o| IaAddr::decode(&o.data))
            .collect()
    }

    /// The nested IA Prefix options of an `IA_PD`, as (prefix length, prefix
    /// and lifetimes); malformed ones are skipped. See
    /// [`IaAddr::decode_prefix`].
    #[must_use]
    pub fn prefixes(&self) -> Vec<(u8, IaAddr)> {
        self.options
            .iter()
            .filter(|o| o.code == code::IAPREFIX)
            .filter_map(|o| IaAddr::decode_prefix(&o.data).ok())
            .collect()
    }

    /// The nested IA Prefix options, failing on a malformed one.
    ///
    /// # Errors
    /// A [`DecodeError`] from [`IaAddr::decode_prefix`].
    pub fn checked_prefixes(&self) -> Result<Vec<(u8, IaAddr)>, DecodeError> {
        self.options
            .iter()
            .filter(|o| o.code == code::IAPREFIX)
            .map(|o| IaAddr::decode_prefix(&o.data))
            .collect()
    }

    /// The status of this IA: its Status Code option, or Success without one.
    ///
    /// # Errors
    /// As [`StatusCode::from_options`].
    pub fn status(&self) -> Result<StatusCode, DecodeError> {
        StatusCode::from_options(&self.options)
    }
}

impl IaAddr {
    /// Decode the value of an IAADDR option.
    ///
    /// # Errors
    /// A [`DecodeError`] when shorter than 24 octets or nested options are
    /// malformed.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let h = v.get(..24).ok_or(DecodeError::Truncated("IAADDR"))?;
        let mut a = [0u8; 16];
        a.copy_from_slice(&h[..16]);
        Ok(Self {
            addr: Ipv6Addr::from(a),
            preferred: u32::from_be_bytes([h[16], h[17], h[18], h[19]]),
            valid: u32::from_be_bytes([h[20], h[21], h[22], h[23]]),
            options: parse_opts(&v[24..])?,
        })
    }

    /// Decode the value of an IA Prefix option (RFC 9915 section 21.22):
    /// lifetimes, a one-octet prefix length, 16 octets of prefix, options. The
    /// prefix is returned in [`IaAddr::addr`] with all its bits as received.
    ///
    /// # Errors
    /// A [`DecodeError`] when shorter than 25 octets, when nested options are
    /// malformed, or when the prefix length is over 128 (codec policy).
    pub fn decode_prefix(v: &[u8]) -> Result<(u8, Self), DecodeError> {
        let h = v.get(..25).ok_or(DecodeError::Truncated("IAPREFIX"))?;
        if h[8] > 128 {
            return Err(DecodeError::InvalidValue("prefix length"));
        }
        let mut a = [0u8; 16];
        a.copy_from_slice(&h[9..]);
        Ok((
            h[8],
            Self {
                addr: Ipv6Addr::from(a),
                preferred: u32::from_be_bytes([h[0], h[1], h[2], h[3]]),
                valid: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
                options: parse_opts(&v[25..])?,
            },
        ))
    }

    /// Encode as the value of an IA Prefix option, with `addr` as the prefix.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for a prefix length over 128 or oversized
    /// nested options.
    pub fn encode_prefix(&self, prefix_len: u8) -> Result<Vec<u8>, EncodeError> {
        if prefix_len > 128 {
            return Err(EncodeError::ValueTooLong("prefix length"));
        }
        let mut o = self.preferred.to_be_bytes().to_vec();
        o.extend_from_slice(&self.valid.to_be_bytes());
        o.push(prefix_len);
        o.extend_from_slice(&self.addr.octets());
        put_opts(&mut o, &self.options)?;
        Ok(o)
    }

    /// False when the preferred lifetime is greater than the valid lifetime, in
    /// which case a client discards the address or prefix (sections 21.6 and
    /// 21.22).
    #[must_use]
    pub fn lifetimes_valid(&self) -> bool {
        self.preferred <= self.valid
    }

    /// The status of this address or prefix: its Status Code option, or
    /// Success without one.
    ///
    /// # Errors
    /// As [`StatusCode::from_options`].
    pub fn status(&self) -> Result<StatusCode, DecodeError> {
        StatusCode::from_options(&self.options)
    }

    /// Encode as an option value.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for oversized nested options.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut o = self.addr.octets().to_vec();
        o.extend_from_slice(&self.preferred.to_be_bytes());
        o.extend_from_slice(&self.valid.to_be_bytes());
        put_opts(&mut o, &self.options)?;
        Ok(o)
    }
}

/// A Status Code option value (RFC 9915 section 21.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusCode {
    /// Status code, one of the associated constants or any other value a peer
    /// sent.
    pub status: u16,
    /// UTF-8 message.
    pub message: String,
}

impl StatusCode {
    /// Success (0).
    pub const SUCCESS: u16 = 0;
    /// `NoAddrsAvail` (2).
    pub const NO_ADDRS_AVAIL: u16 = 2;
    /// `UnspecFail` (1).
    pub const UNSPEC_FAIL: u16 = 1;
    /// `NoBinding` (3).
    pub const NO_BINDING: u16 = 3;
    /// `NotOnLink` (4).
    pub const NOT_ON_LINK: u16 = 4;
    /// `NoPrefixAvail` (6).
    pub const NO_PREFIX_AVAIL: u16 = 6;
    /// `UseMulticast` (5) is obsolete, so it has no public constant.
    const OBSOLETE_USE_MULTICAST: u16 = 5;

    /// A status to send. `None` for the obsolete `UseMulticast` value and for a
    /// NUL-terminated message, neither of which may be sent.
    #[must_use]
    pub fn new(status: u16, message: impl Into<String>) -> Option<Self> {
        let message = message.into();
        if status == Self::OBSOLETE_USE_MULTICAST || message.ends_with('\0') {
            return None;
        }
        Some(Self { status, message })
    }

    /// The RFC 9915 table 3 name of a live status value; `None` for obsolete
    /// and unknown values.
    #[must_use]
    pub fn name(&self) -> Option<&'static str> {
        Some(match self.status {
            Self::SUCCESS => "Success",
            Self::UNSPEC_FAIL => "UnspecFail",
            Self::NO_ADDRS_AVAIL => "NoAddrsAvail",
            Self::NO_BINDING => "NoBinding",
            Self::NOT_ON_LINK => "NotOnLink",
            Self::NO_PREFIX_AVAIL => "NoPrefixAvail",
            _ => return None,
        })
    }

    /// Whether this is the obsolete `UseMulticast` status, which a peer may
    /// still send and nothing should act on.
    #[must_use]
    pub fn is_obsolete(&self) -> bool {
        self.status == Self::OBSOLETE_USE_MULTICAST
    }

    /// The status of a message or of an option's nested options: the first
    /// Status Code option, or Success when there is none (RFC 9915 sections 7.5
    /// and 21.13).
    ///
    /// # Errors
    /// [`DecodeError::Truncated`] when the option is under two octets.
    pub fn from_options(options: &[Opt]) -> Result<Self, DecodeError> {
        match options.iter().find(|o| o.code == code::STATUS_CODE) {
            Some(o) => Self::decode(&o.data),
            None => Ok(Self {
                status: Self::SUCCESS,
                message: String::new(),
            }),
        }
    }

    /// Decode the option value; the message is lossily converted.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`] under two octets.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let h = v.get(..2).ok_or(DecodeError::Truncated("status code"))?;
        Ok(Self {
            status: u16::from_be_bytes([h[0], h[1]]),
            message: String::from_utf8_lossy(&v[2..]).into_owned(),
        })
    }

    /// Encode as an option value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut o = self.status.to_be_bytes().to_vec();
        o.extend_from_slice(self.message.as_bytes());
        o
    }
}

/// Decode `OPT_BOOTFILE_PARAM` (RFC 5970 section 3.2): repeated
/// `param-len(2) parameter`.
///
/// # Errors
/// A [`DecodeError`] when a parameter runs past the option.
pub fn parse_bootfile_params(mut v: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    let mut out = Vec::new();
    while !v.is_empty() {
        let h = v
            .get(..2)
            .ok_or(DecodeError::Truncated("boot file parameter"))?;
        let len = usize::from(u16::from_be_bytes([h[0], h[1]]));
        let p = v
            .get(2..2 + len)
            .ok_or(DecodeError::Truncated("boot file parameter"))?;
        out.push(p.to_vec());
        v = &v[2 + len..];
    }
    Ok(out)
}

/// A `DHCPv6` client/server message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Message type.
    pub msg_type: MessageType,
    /// 24-bit transaction id.
    pub xid: [u8; 3],
    /// Options in wire order.
    pub options: Vec<Opt>,
}

impl Message {
    /// A message with no options.
    #[must_use]
    pub fn new(msg_type: MessageType, xid: [u8; 3]) -> Self {
        Self {
            msg_type,
            xid,
            options: Vec::new(),
        }
    }

    /// Decode a datagram payload. Never panics; allocation is bounded by the
    /// input length.
    ///
    /// # Errors
    /// A [`DecodeError`] for short input, unsupported types (including relay
    /// messages) and malformed options.
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let h = buf
            .get(..4)
            .ok_or(DecodeError::Truncated("DHCPv6 header"))?;
        Ok(Self {
            msg_type: MessageType::from_u8(h[0])?,
            xid: [h[1], h[2], h[3]],
            options: parse_opts(&buf[4..])?,
        })
    }

    /// Decode a client/server message of any type, known or not, as
    /// (msg-type, transaction-id, options).
    ///
    /// # Errors
    /// A [`DecodeError`] for short input and malformed options, and
    /// [`DecodeError::Unsupported`] for the relay types 12 and 13, whose header
    /// differs (see [`crate::v6::relay`]).
    pub fn decode_raw(buf: &[u8]) -> Result<(u8, [u8; 3], Vec<Opt>), DecodeError> {
        let h = buf
            .get(..4)
            .ok_or(DecodeError::Truncated("DHCPv6 header"))?;
        if matches!(h[0], super::relay::RELAY_FORW | super::relay::RELAY_REPL) {
            return Err(DecodeError::Unsupported(h[0]));
        }
        Ok((h[0], [h[1], h[2], h[3]], parse_opts(&buf[4..])?))
    }

    /// Encode a client/server message with a raw type value, the inverse of
    /// [`Message::decode_raw`]. Not for the relay types.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for an option over 65535 octets.
    pub fn encode_raw(msg_type: u8, xid: [u8; 3], opts: &[Opt]) -> Result<Vec<u8>, EncodeError> {
        let mut o = vec![msg_type, xid[0], xid[1], xid[2]];
        put_opts(&mut o, opts)?;
        Ok(o)
    }

    /// Encode to a datagram payload.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for an option over 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut o = vec![self.msg_type.to_u8(), self.xid[0], self.xid[1], self.xid[2]];
        put_opts(&mut o, &self.options)?;
        Ok(o)
    }

    /// The first option with `code`.
    #[must_use]
    pub fn get(&self, code: u16) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.code == code)
            .map(|o| o.data.as_slice())
    }

    /// Replace or append an option.
    pub fn set(&mut self, code: u16, data: impl Into<Vec<u8>>) {
        let data = data.into();
        if let Some(o) = self.options.iter_mut().find(|o| o.code == code) {
            o.data = data;
        } else {
            self.options.push(Opt { code, data });
        }
    }

    /// The Client Identifier (a DUID, opaque here).
    #[must_use]
    pub fn client_id(&self) -> Option<&[u8]> {
        self.get(code::CLIENTID)
    }

    /// The Server Identifier.
    #[must_use]
    pub fn server_id(&self) -> Option<&[u8]> {
        self.get(code::SERVERID)
    }

    /// The codes in the Option Request option (a list of 16-bit codes); an
    /// odd-length option yields `None`.
    #[must_use]
    pub fn oro(&self) -> Option<Vec<u16>> {
        let v = self.get(code::ORO)?;
        if v.len() % 2 != 0 {
            return None;
        }
        Some(
            v.chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect(),
        )
    }

    /// Every `IA_NA` option, decoded; malformed ones are skipped.
    #[must_use]
    pub fn ia_nas(&self) -> Vec<IaNa> {
        self.options
            .iter()
            .filter(|o| o.code == code::IA_NA)
            .filter_map(|o| IaNa::decode(&o.data).ok())
            .collect()
    }

    /// Every `IA_PD` option, decoded; malformed ones are skipped.
    #[must_use]
    pub fn ia_pds(&self) -> Vec<IaNa> {
        self.options
            .iter()
            .filter(|o| o.code == code::IA_PD)
            .filter_map(|o| IaNa::decode(&o.data).ok())
            .collect()
    }

    /// Every `IA_NA`, failing if one, or an address inside one, is malformed.
    ///
    /// # Errors
    /// A [`DecodeError`] from the first malformed IA or nested option.
    pub fn checked_ia_nas(&self) -> Result<Vec<IaNa>, DecodeError> {
        self.options
            .iter()
            .filter(|o| o.code == code::IA_NA)
            .map(|o| {
                let ia = IaNa::decode(&o.data)?;
                ia.checked_addresses()?;
                Ok(ia)
            })
            .collect()
    }

    /// Every `IA_PD`, failing if one, or a prefix inside one, is malformed.
    ///
    /// # Errors
    /// A [`DecodeError`] from the first malformed IA or nested option.
    pub fn checked_ia_pds(&self) -> Result<Vec<IaNa>, DecodeError> {
        self.options
            .iter()
            .filter(|o| o.code == code::IA_PD)
            .map(|o| {
                let ia = IaNa::decode(&o.data)?;
                ia.checked_prefixes()?;
                Ok(ia)
            })
            .collect()
    }

    /// The `IA_NA`s of a message received from a server, with the client's
    /// discard rules applied (RFC 9915 sections 21.4 and 21.6): an IA with bad
    /// T1/T2 is dropped, as is an address with preferred above valid. Malformed
    /// entries and a misplaced IA Prefix are dropped too.
    #[must_use]
    pub fn ia_nas_from_server(&self) -> Vec<IaNa> {
        usable(self.ia_nas(), code::IAADDR)
    }

    /// The `IA_PD`s of a message received from a server, with the client's
    /// discard rules applied (RFC 9915 sections 21.21 and 21.22). Malformed
    /// entries and a misplaced IA Address are dropped too.
    #[must_use]
    pub fn ia_pds_from_server(&self) -> Vec<IaNa> {
        usable(self.ia_pds(), code::IAPREFIX)
    }

    /// The `IA_NA`s of a message received from a client. A server ignores T1,
    /// T2 and the lifetimes a client sends, so they read as 0 and nothing is
    /// discarded for their values. Malformed entries and a misplaced IA Prefix
    /// are dropped.
    #[must_use]
    pub fn ia_nas_from_client(&self) -> Vec<IaNa> {
        requested(self.ia_nas(), code::IAADDR)
    }

    /// The `IA_PD`s of a message received from a client, read as in
    /// [`Message::ia_nas_from_client`].
    #[must_use]
    pub fn ia_pds_from_client(&self) -> Vec<IaNa> {
        requested(self.ia_pds(), code::IAPREFIX)
    }

    /// The status of the message: its top-level Status Code option, or Success
    /// without one.
    ///
    /// # Errors
    /// As [`StatusCode::from_options`].
    pub fn status(&self) -> Result<StatusCode, DecodeError> {
        StatusCode::from_options(&self.options)
    }

    /// The client architecture types (RFC 5970 section 3.3).
    ///
    /// # Errors
    /// A [`DecodeError`] if the option is present but malformed.
    pub fn client_arch_types(&self) -> Result<Option<Vec<u16>>, DecodeError> {
        self.get(code::CLIENT_ARCH_TYPE)
            .map(parse_arch_types)
            .transpose()
    }

    /// The client network interface identifier (RFC 5970 section 3.4).
    ///
    /// # Errors
    /// A [`DecodeError`] if the option is present but malformed.
    pub fn nii(&self) -> Result<Option<Nii>, DecodeError> {
        self.get(code::NII).map(Nii::parse).transpose()
    }

    /// Set the architecture option.
    pub fn set_client_arch_types(&mut self, types: &[u16]) {
        self.set(code::CLIENT_ARCH_TYPE, encode_arch_types(types));
    }

    /// Set the Option Request option.
    pub fn set_oro(&mut self, codes: &[u16]) {
        self.set(
            code::ORO,
            codes
                .iter()
                .flat_map(|c| c.to_be_bytes())
                .collect::<Vec<_>>(),
        );
    }
}

/// An option nested in an IA, as the views of a received IA treat it.
enum Nested {
    /// This IA's own lease option, decoded.
    Lease(IaAddr),
    /// Any other option, kept as it is.
    Other,
    /// Malformed, or the other kind of IA's lease option.
    Drop,
}

/// Classify `o` inside an IA whose leases are `kind` options.
fn nested(o: &Opt, kind: u16) -> Nested {
    let lease = match o.code {
        code::IAADDR if kind == code::IAADDR => IaAddr::decode(&o.data).ok(),
        code::IAPREFIX if kind == code::IAPREFIX => {
            IaAddr::decode_prefix(&o.data).ok().map(|(_, a)| a)
        }
        code::IAADDR | code::IAPREFIX => None,
        _ => return Nested::Other,
    };
    lease.map_or(Nested::Drop, Nested::Lease)
}

/// The client's view of server-sent IAs.
fn usable(mut ias: Vec<IaNa>, kind: u16) -> Vec<IaNa> {
    ias.retain(IaNa::timers_valid);
    for ia in &mut ias {
        ia.options.retain(|o| match nested(o, kind) {
            Nested::Lease(a) => a.lifetimes_valid(),
            Nested::Other => true,
            Nested::Drop => false,
        });
    }
    ias
}

/// The server's view of client-sent IAs: the ignored fields are zeroed.
fn requested(mut ias: Vec<IaNa>, kind: u16) -> Vec<IaNa> {
    // Where the two 4-octet lifetimes are in the lease option.
    let lifetimes = if kind == code::IAADDR { 16..24 } else { 0..8 };
    for ia in &mut ias {
        ia.t1 = 0;
        ia.t2 = 0;
        ia.options.retain_mut(|o| match nested(o, kind) {
            Nested::Lease(_) => {
                o.data[lifetimes.clone()].fill(0);
                true
            }
            Nested::Other => true,
            Nested::Drop => false,
        });
    }
    ias
}

/// Parse the architecture-types list of RFC 5970 section 3.3: an even,
/// non-zero number of octets, each pair a 16-bit value, most preferred first.
/// The values are opaque here; their names are the IANA registry's.
///
/// # Errors
/// [`DecodeError::BadLength`] when the length is zero or odd.
pub fn parse_arch_types(v: &[u8]) -> Result<Vec<u16>, DecodeError> {
    if v.is_empty() || v.len() % 2 != 0 {
        return Err(DecodeError::BadLength {
            what: "client architecture",
            len: v.len(),
        });
    }
    Ok(v.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

/// Encode a list of architecture types (RFC 5970 section 3.3).
#[must_use]
pub fn encode_arch_types(list: &[u16]) -> Vec<u8> {
    list.iter().flat_map(|a| a.to_be_bytes()).collect()
}

/// Client Network Interface Identifier, `DHCPv6` `OPTION_NII`
/// (RFC 5970 section 3.4): interface type, major and minor revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nii {
    /// Interface type.
    pub kind: u8,
    /// Major revision.
    pub major: u8,
    /// Minor revision.
    pub minor: u8,
}

impl Nii {
    /// Parse the three-octet value.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless exactly three octets.
    pub fn parse(v: &[u8]) -> Result<Self, DecodeError> {
        match v {
            [kind, major, minor] => Ok(Self {
                kind: *kind,
                major: *major,
                minor: *minor,
            }),
            _ => Err(DecodeError::BadLength {
                what: "client NDI",
                len: v.len(),
            }),
        }
    }

    /// The three-octet encoding.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 3] {
        [self.kind, self.major, self.minor]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_built_information_request() {
        // RFC 9915 section 8: msg-type(1) transaction-id(3) options. One
        // ORO (code 6) asking for boot file URL (59) and params (60), one
        // client id (code 1).
        let b = [
            11, 0xAB, 0xCD, 0xEF, //
            0, 1, 0, 4, 0xDE, 0xAD, 0xBE, 0xEF, //
            0, 6, 0, 4, 0, 59, 0, 60,
        ];
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.msg_type, MessageType::InformationRequest);
        assert_eq!(m.xid, [0xAB, 0xCD, 0xEF]);
        assert_eq!(m.client_id(), Some(&[0xDE, 0xAD, 0xBE, 0xEF][..]));
        assert_eq!(
            m.oro(),
            Some(vec![code::BOOTFILE_URL, code::BOOTFILE_PARAM])
        );
        assert_eq!(m.encode().unwrap(), b);
    }

    #[test]
    fn rfc5970_option_numbers() {
        // RFC 5970 section 6 table.
        assert_eq!(
            (
                code::BOOTFILE_URL,
                code::BOOTFILE_PARAM,
                code::CLIENT_ARCH_TYPE,
                code::NII
            ),
            (59, 60, 61, 62)
        );
    }

    #[test]
    fn arch_and_nii_options() {
        // RFC 5970 sections 3.3 / 3.4: arch list of 16-bit types, NII of 3.
        let mut m = Message::new(MessageType::Solicit, [0, 0, 1]);
        m.set(code::CLIENT_ARCH_TYPE, [0, 7, 0, 0]);
        m.set(code::NII, [1, 3, 16]);
        assert_eq!(m.client_arch_types().unwrap(), Some(vec![7, 0]));
        let n = m.nii().unwrap().unwrap();
        assert_eq!((n.kind, n.major, n.minor), (1, 3, 16));
        m.set(code::CLIENT_ARCH_TYPE, [0, 7, 0]);
        assert!(m.client_arch_types().is_err());
        m.set(code::CLIENT_ARCH_TYPE, []);
        assert!(m.client_arch_types().is_err());
        m.set(code::NII, [1, 3]);
        assert!(m.nii().is_err());
    }

    #[test]
    fn bootfile_params_rfc5970_layout() {
        // Section 3.2: sequence of param-len(2) + UTF-8 parameter.
        let v = [0, 3, b'a', b'b', b'c', 0, 0, 0, 1, b'z'];
        assert_eq!(
            parse_bootfile_params(&v).unwrap(),
            vec![b"abc".to_vec(), vec![], b"z".to_vec()]
        );
        assert!(parse_bootfile_params(&[0]).is_err());
        assert!(parse_bootfile_params(&[0, 2, 1]).is_err());
        assert_eq!(parse_bootfile_params(&[]).unwrap(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn ia_na_round_trip_and_truncation() {
        let ia = IaNa {
            iaid: 1,
            t1: 2,
            t2: 3,
            options: vec![Opt::new(
                code::STATUS_CODE,
                StatusCode {
                    status: StatusCode::NO_ADDRS_AVAIL,
                    message: "none".into(),
                }
                .encode(),
            )],
        };
        let b = ia.encode().unwrap();
        assert_eq!(IaNa::decode(&b).unwrap(), ia);
        for cut in 0..b.len() {
            let r = IaNa::decode(&b[..cut]);
            // 12 = header only (no options): fine. Within the status option: error.
            assert_eq!(r.is_ok(), cut == 12, "cut {cut}");
        }
        let ad = IaAddr {
            addr: "2001:db8::1".parse().unwrap(),
            preferred: 10,
            valid: 20,
            options: vec![],
        };
        assert_eq!(IaAddr::decode(&ad.encode().unwrap()).unwrap(), ad);
        assert!(IaAddr::decode(&[0; 23]).is_err());
    }

    #[test]
    fn rejects_short_unsupported_and_truncated() {
        assert!(Message::decode(&[]).is_err());
        assert!(Message::decode(&[1, 0, 0]).is_err());
        // RELAY-FORW (12) and unknown types are unsupported.
        assert_eq!(
            Message::decode(&[12, 0, 0, 0]),
            Err(DecodeError::Unsupported(12))
        );
        assert_eq!(
            Message::decode(&[0, 0, 0, 0]),
            Err(DecodeError::Unsupported(0))
        );
        let full = [1u8, 0, 0, 1, 0, 1, 0, 2, 9, 9];
        for cut in 4..full.len() {
            let r = Message::decode(&full[..cut]);
            assert_eq!(r.is_ok(), cut == 4 || cut == full.len(), "cut {cut}");
        }
    }

    #[test]
    fn status_code_codec() {
        let s = StatusCode::decode(&[0, 2, b'h', b'i']).unwrap();
        assert_eq!((s.status, s.message.as_str()), (2, "hi"));
        assert!(StatusCode::decode(&[0]).is_err());
        assert_eq!(s.encode(), [0, 2, b'h', b'i']);
    }

    #[test]
    fn oro_odd_length_is_none() {
        let mut m = Message::new(MessageType::Solicit, [0; 3]);
        m.set(code::ORO, [0, 59, 0]);
        assert_eq!(m.oro(), None);
    }

    #[test]
    fn encode_rejects_huge_option() {
        let mut m = Message::new(MessageType::Reply, [0; 3]);
        m.set(code::CLIENTID, vec![0u8; 70_000]);
        assert!(m.encode().is_err());
    }
}
