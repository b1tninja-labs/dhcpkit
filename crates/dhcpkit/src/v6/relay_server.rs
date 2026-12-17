//! Server-side DHCPv6 relay unwrap and reply wrapping (RFC 9915 section 19).
//!
//! This is the server's half of what [`crate::v6::relay`] frames. [`receive`] takes a datagram
//! as the server read it: a client message sent directly, or a client message inside a chain
//! of Relay-forward messages. It hands back the inner message untouched plus a
//! [`RelayContext`] recording the chain. The server answers the inner message as usual and
//! passes its encoded reply to [`RelayContext::wrap_reply`], which builds the matching
//! Relay-reply chain (sections 9.2 and 19.3): `hop-count`, `link-address` and `peer-address`
//! are copied from each Relay-forward, the Interface-Id option is copied back (section
//! 21.18), and options the relay listed in an Echo Request option are copied back (RFC 4994
//! section 5). Nothing here opens a socket or reads a clock.

use std::net::Ipv6Addr;

use crate::error::{DecodeError, EncodeError};
use crate::v6::message::Opt;
use crate::v6::relay::{
    MAX_RELAY_DEPTH, OPTION_INTERFACE_ID, RelayKind, RelayLayer, decode_relay_with,
    select_link_address, wrap,
};

/// `OPTION_ERO`, the Relay Agent Echo Request option (RFC 4994 section 3).
pub const OPTION_ERO: u16 = 43;

/// What the server must remember about the relays a client message came through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayContext {
    chain: Vec<RelayLayer>,
}

/// A received datagram split into its relay context and the client message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received<'a> {
    /// `None` when the client sent the message directly (no Relay-forward around it).
    pub context: Option<RelayContext>,
    /// The client message, byte for byte as the first relay received it (section 19.4).
    pub message: &'a [u8],
}

/// Unwrap `buf` with the default nesting cap [`MAX_RELAY_DEPTH`].
///
/// # Errors
/// See [`receive_with`].
pub fn receive(buf: &[u8]) -> Result<Received<'_>, DecodeError> {
    receive_with(buf, MAX_RELAY_DEPTH)
}

/// Unwrap `buf`, refusing more than `max_depth` relay layers. A buffer whose first octet is
/// not a relay message type is returned as is, with no context.
///
/// # Errors
/// Those of [`decode_relay_with`], and [`DecodeError::InvalidValue`] when any layer is a
/// Relay-reply: a server never receives one (section 16.14 lists it as a message to discard).
pub fn receive_with(buf: &[u8], max_depth: usize) -> Result<Received<'_>, DecodeError> {
    match decode_relay_with(buf, max_depth) {
        Ok(u) => {
            if u.layers.iter().any(|l| l.kind != RelayKind::Forward) {
                return Err(DecodeError::InvalidValue(
                    "Relay-reply received by a server",
                ));
            }
            Ok(Received {
                context: Some(RelayContext { chain: u.layers }),
                message: u.inner,
            })
        }
        Err(DecodeError::Unsupported(_)) => Ok(Received {
            context: None,
            message: buf,
        }),
        Err(e) => Err(e),
    }
}

impl RelayContext {
    /// The Relay-forward layers, outermost (closest to the server) first.
    #[must_use]
    pub fn chain(&self) -> &[RelayLayer] {
        &self.chain
    }

    /// Number of relay levels the message crossed.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.chain.len()
    }

    /// The link the client is on (section 13.1): zero link-addresses are ignored and the most
    /// encapsulated non-zero one wins. `None` when every link-address is zero.
    #[must_use]
    pub fn link_address(&self) -> Option<Ipv6Addr> {
        select_link_address(&self.chain)
    }

    /// Where the Relay-reply goes: the peer-address of the outermost layer is the relay that
    /// sent the datagram (the server sends to it on UDP 547).
    #[must_use]
    pub fn reply_to(&self) -> Ipv6Addr {
        self.chain[0].peer_address
    }

    /// The client's address as the first relay saw it: the innermost peer-address.
    #[must_use]
    pub fn client_address(&self) -> Ipv6Addr {
        self.chain[self.chain.len() - 1].peer_address
    }

    /// The Interface-Id of the most encapsulated layer that carries one, as an opaque value
    /// (section 21.18 says to compare it only for an exact match).
    #[must_use]
    pub fn interface_id(&self) -> Option<&[u8]> {
        self.chain
            .iter()
            .rev()
            .flat_map(|l| l.options.iter())
            .find(|o| o.code == OPTION_INTERFACE_ID)
            .map(|o| o.data.as_slice())
    }

    /// Wrap the encoded `reply` in Relay-reply layers matching the received chain. Each layer
    /// copies its Relay-forward's Interface-Id and every option that layer's Echo Request
    /// option asks for.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] when a level exceeds 65535 octets.
    pub fn wrap_reply(&self, reply: &[u8]) -> Result<Vec<u8>, EncodeError> {
        self.wrap_reply_with(reply, |_| true)
    }

    /// Like [`wrap_reply`](Self::wrap_reply), but `allow` is asked about each option code a
    /// relay requested through an Echo Request option; only codes it accepts are copied.
    /// Interface-Id is always copied (a MUST, section 21.18).
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] when a level exceeds 65535 octets.
    pub fn wrap_reply_with(
        &self,
        reply: &[u8],
        allow: impl Fn(u16) -> bool,
    ) -> Result<Vec<u8>, EncodeError> {
        let layers: Vec<RelayLayer> = self
            .chain
            .iter()
            .map(|l| RelayLayer {
                kind: RelayKind::Reply,
                hop_count: l.hop_count,
                link_address: l.link_address,
                peer_address: l.peer_address,
                options: echoed(l, &allow),
            })
            .collect();
        wrap(&layers, reply)
    }
}

/// Options copied into one Relay-reply layer: Interface-Id, then the ERO-requested options
/// (RFC 4994 section 5): skip one already present, skip one the Relay-forward did not carry,
/// else copy verbatim.
fn echoed(layer: &RelayLayer, allow: &impl Fn(u16) -> bool) -> Vec<Opt> {
    let mut out: Vec<Opt> = layer
        .options
        .iter()
        .filter(|o| o.code == OPTION_INTERFACE_ID)
        .cloned()
        .collect();
    for ero in layer.options.iter().filter(|o| o.code == OPTION_ERO) {
        // A trailing odd octet is not a code; ignore it.
        for pair in ero.data.chunks_exact(2) {
            let code = u16::from_be_bytes([pair[0], pair[1]]);
            if code == OPTION_ERO || !allow(code) || out.iter().any(|o| o.code == code) {
                continue;
            }
            out.extend(layer.options.iter().filter(|o| o.code == code).cloned());
        }
    }
    out
}
