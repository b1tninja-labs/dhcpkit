//! `DHCPv6` relay agent/server message framing (RFC 9915 sections 9, 19 and 21.10).
//!
//! A Relay-forward (12) or Relay-reply (13) message is a 34 octet header (`msg-type`,
//! `hop-count`, 16 octet `link-address`, 16 octet `peer-address`, section 9, figure 3)
//! followed by options. The options MUST include a Relay Message option (code 9, section
//! 21.10) that carries the encapsulated message verbatim; a relay never changes it
//! (sections 19.2 and 19.4). Relays nest, so a server receives a chain of layers around one
//! client message.
//!
//! [`decode_relay`] unwraps the chain iteratively (no recursion on untrusted depth) and
//! returns the layers, outermost first, plus the innermost message as a borrowed slice.
//! [`wrap`] and [`wrap_reply`] build the matching encapsulation. [`select_link_address`]
//! applies the link rule of section 13.1.

use std::net::Ipv6Addr;

use crate::error::{DecodeError, EncodeError};
use crate::v6::message::Opt;

/// `RELAY-FORW` (RFC 9915 section 9.1).
pub const RELAY_FORW: u8 = 12;
/// `RELAY-REPL` (RFC 9915 section 9.2).
pub const RELAY_REPL: u8 = 13;
/// `OPTION_RELAY_MSG` (RFC 9915 section 21.10).
pub const OPTION_RELAY_MSG: u16 = 9;
/// `OPTION_INTERFACE_ID` (RFC 9915 section 21.18).
pub const OPTION_INTERFACE_ID: u16 = 18;
/// Octets of relay header before the options (RFC 9915 section 9.1: "34 octets less than
/// the size of the message").
pub const HEADER_LEN: usize = 34;
/// `HOP_COUNT_LIMIT` (RFC 9915 section 7.6, table 1): a relay discards a received
/// Relay-forward whose hop-count is at least this (section 19.1.2).
pub const HOP_COUNT_LIMIT: u8 = 8;
/// Default cap on nesting accepted by [`decode_relay`]. A relay accepts hop-counts 0 to
/// `HOP_COUNT_LIMIT - 1` and adds one, so at most `HOP_COUNT_LIMIT + 1` Relay-forward
/// levels reach a server (section 19.1.2). Refusing more is codec policy, not a protocol
/// rule; pass another value to [`decode_relay_with`].
pub const MAX_RELAY_DEPTH: usize = HOP_COUNT_LIMIT as usize + 1;

/// Whether a layer is a Relay-forward or a Relay-reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayKind {
    /// RELAY-FORW (12), section 9.1.
    Forward,
    /// RELAY-REPL (13), section 9.2.
    Reply,
}

impl RelayKind {
    /// The `msg-type` octet.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Forward => RELAY_FORW,
            Self::Reply => RELAY_REPL,
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            RELAY_FORW => Some(Self::Forward),
            RELAY_REPL => Some(Self::Reply),
            _ => None,
        }
    }
}

/// One relay encapsulation level: the header fields and every option except the Relay
/// Message option, which [`RelayLayer::encode`] always writes last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayLayer {
    /// Relay-forward or Relay-reply.
    pub kind: RelayKind,
    /// `hop-count`: relays that already relayed the message (section 9.1).
    pub hop_count: u8,
    /// `link-address` (sections 9.1 and 13.1).
    pub link_address: Ipv6Addr,
    /// `peer-address`: where the relayed message came from (section 9.1).
    pub peer_address: Ipv6Addr,
    /// Options other than the Relay Message option, such as Interface-Id (section 21.18).
    pub options: Vec<Opt>,
}

impl RelayLayer {
    /// A Relay-forward layer with no extra options.
    #[must_use]
    pub fn forward(hop_count: u8, link_address: Ipv6Addr, peer_address: Ipv6Addr) -> Self {
        Self {
            kind: RelayKind::Forward,
            hop_count,
            link_address,
            peer_address,
            options: Vec::new(),
        }
    }

    /// Encode this layer around `inner`, which is copied verbatim into the Relay Message
    /// option (sections 19.2 and 19.4). The Relay Message option is written after the other
    /// options.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] when `inner` or an option exceeds 65535 octets.
    pub fn encode(&self, inner: &[u8]) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::with_capacity(HEADER_LEN + 4 + inner.len());
        out.push(self.kind.to_u8());
        out.push(self.hop_count);
        out.extend_from_slice(&self.link_address.octets());
        out.extend_from_slice(&self.peer_address.octets());
        for o in &self.options {
            put_opt(&mut out, o.code, &o.data)?;
        }
        put_opt(&mut out, OPTION_RELAY_MSG, inner)?;
        Ok(out)
    }
}

fn put_opt(out: &mut Vec<u8>, code: u16, data: &[u8]) -> Result<(), EncodeError> {
    let len = u16::try_from(data.len()).map_err(|_| EncodeError::ValueTooLong("DHCPv6 option"))?;
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// The result of unwrapping: layers outermost first, and the innermost message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwrapped<'a> {
    /// Encapsulation levels, `layers[0]` being the outermost (closest to the server).
    pub layers: Vec<RelayLayer>,
    /// The innermost message, byte-for-byte as the first relay received it. Its first octet
    /// is not a relay message type.
    pub inner: &'a [u8],
}

/// True when a relay must discard `buf`: a Relay-forward whose hop-count is at least
/// [`HOP_COUNT_LIMIT`] (section 19.1.2). Buffers too short to say, and other message types,
/// return false.
#[must_use]
pub fn must_discard_forward(buf: &[u8]) -> bool {
    matches!(buf, [RELAY_FORW, hop, ..] if *hop >= HOP_COUNT_LIMIT)
}

/// Unwrap nested relay messages with the default cap [`MAX_RELAY_DEPTH`].
///
/// # Errors
/// See [`decode_relay_with`].
pub fn decode_relay(buf: &[u8]) -> Result<Unwrapped<'_>, DecodeError> {
    decode_relay_with(buf, MAX_RELAY_DEPTH)
}

/// Unwrap nested relay messages, refusing more than `max_depth` layers.
///
/// The loop is iterative: stack use does not depend on the input. Each layer is read up to
/// its Relay Message option, whose value is the next message.
///
/// # Errors
/// [`DecodeError::Truncated`] when a header is under 34 octets or the buffer is empty;
/// [`DecodeError::Unsupported`] when the outermost message is not a relay message;
/// [`DecodeError::OptionTruncated`] when an option runs past its layer;
/// [`DecodeError::InvalidValue`] for a missing, repeated or empty Relay Message option, or
/// nesting deeper than `max_depth`.
pub fn decode_relay_with(buf: &[u8], max_depth: usize) -> Result<Unwrapped<'_>, DecodeError> {
    let first = *buf.first().ok_or(DecodeError::Truncated("relay header"))?;
    if RelayKind::from_u8(first).is_none() {
        return Err(DecodeError::Unsupported(first));
    }
    let mut layers = Vec::new();
    let mut cur = buf;
    while let Some(kind) = cur.first().copied().and_then(RelayKind::from_u8) {
        if layers.len() >= max_depth {
            return Err(DecodeError::InvalidValue("relay nesting too deep"));
        }
        let hdr = cur
            .get(..HEADER_LEN)
            .ok_or(DecodeError::Truncated("relay header"))?;
        let addr = |at: usize| {
            let mut a = [0u8; 16];
            a.copy_from_slice(&hdr[at..at + 16]);
            Ipv6Addr::from(a)
        };
        let (options, next) = split_options(&cur[HEADER_LEN..])?;
        layers.push(RelayLayer {
            kind,
            hop_count: hdr[1],
            link_address: addr(2),
            peer_address: addr(18),
            options,
        });
        cur = next;
    }
    Ok(Unwrapped { layers, inner: cur })
}

/// Parse an options area, returning the options other than the Relay Message option and
/// that option's value.
fn split_options(mut buf: &[u8]) -> Result<(Vec<Opt>, &[u8]), DecodeError> {
    let mut opts = Vec::new();
    let mut relayed: Option<&[u8]> = None;
    while !buf.is_empty() {
        let hdr = buf
            .get(..4)
            .ok_or(DecodeError::Truncated("DHCPv6 option header"))?;
        let code = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let data = buf
            .get(4..4 + len)
            .ok_or(DecodeError::OptionTruncated(code.into()))?;
        if code == OPTION_RELAY_MSG {
            if relayed.replace(data).is_some() {
                return Err(DecodeError::InvalidValue("repeated Relay Message option"));
            }
        } else {
            opts.push(Opt::new(code, data));
        }
        buf = &buf[4 + len..];
    }
    match relayed {
        None => Err(DecodeError::InvalidValue("missing Relay Message option")),
        Some([]) => Err(DecodeError::InvalidValue("empty Relay Message option")),
        Some(m) => Ok((opts, m)),
    }
}

/// Encapsulate `inner` in `layers` (outermost first), each layer written with its own
/// `kind`. This is what a relay does to a client message (section 19.1) and what
/// [`wrap_reply`] does to a server reply; `inner` is never altered.
///
/// # Errors
/// [`EncodeError::ValueTooLong`] when a level exceeds 65535 octets.
pub fn wrap(layers: &[RelayLayer], inner: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let mut msg = inner.to_vec();
    for layer in layers.iter().rev() {
        msg = layer.encode(&msg)?;
    }
    Ok(msg)
}

/// Wrap a server `reply` in Relay-reply layers matching the received Relay-forward `chain`
/// (outermost first, as [`decode_relay`] returns it): `hop-count`, `link-address` and
/// `peer-address` are copied from the Relay-forward (sections 9.2 and 19.3), and the
/// Interface-Id options are copied back, as section 21.18 requires.
///
/// # Errors
/// [`EncodeError::ValueTooLong`] when a level exceeds 65535 octets.
pub fn wrap_reply(chain: &[RelayLayer], reply: &[u8]) -> Result<Vec<u8>, EncodeError> {
    wrap_reply_with(chain, reply, |o| o.code == OPTION_INTERFACE_ID)
}

/// Like [`wrap_reply`], but `echo` chooses which of each Relay-forward layer's other options
/// are copied into the Relay-reply (section 19.4: options a relay asked to have echoed).
///
/// # Errors
/// [`EncodeError::ValueTooLong`] when a level exceeds 65535 octets.
pub fn wrap_reply_with(
    chain: &[RelayLayer],
    reply: &[u8],
    echo: impl Fn(&Opt) -> bool,
) -> Result<Vec<u8>, EncodeError> {
    let layers: Vec<RelayLayer> = chain
        .iter()
        .map(|l| RelayLayer {
            kind: RelayKind::Reply,
            hop_count: l.hop_count,
            link_address: l.link_address,
            peer_address: l.peer_address,
            options: l.options.iter().filter(|o| echo(o)).cloned().collect(),
        })
        .collect();
    wrap(&layers, reply)
}

/// Choose the link-address a server uses to identify the client's link (RFC 9915 section
/// 13.1): zero link-addresses are ignored (the section cites RFC 6221), and of the rest the
/// most encapsulated one, the closest Relay-forward to the client, is preferred. `chain` is
/// outermost first. Returns `None` when every link-address is zero.
#[must_use]
pub fn select_link_address(chain: &[RelayLayer]) -> Option<Ipv6Addr> {
    chain
        .iter()
        .rev()
        .map(|l| l.link_address)
        .find(|a| !a.is_unspecified())
}
