//! Plain BOOTP service (RFC 951, RFC 1542, RFC 1534), row `dhcp4.bootp`.
//!
//! A request that carries no option 53 is a BOOTP request, not a DHCP one (RFC 1534 2, where
//! erratum 545 corrects the printed option number 51 to 53). [`answer`] is a pure function from
//! one decoded request, the server's BOOTP configuration and the caller's lookup result to a
//! [`Outcome`]: not BOOTP at all, silently discard, or a BOOTREPLY with its destination. It
//! opens no socket and reads no clock.
//!
//! What the sources say, each read from primarysource:
//!
//! * RFC 1534 2: support for BOOTP clients is optional; a server not configured for it "silently
//!   discards" a BOOTREQUEST; only the feature of returning *automatic* addresses must be
//!   configurable and default off; automatic addresses carry an infinite lease and are not
//!   reassigned; the reply is a BOOTREPLY with no option 53 and within the BOOTREPLY size; DHCP
//!   options "MAY" be sent. A message with an option 53 is from a DHCP client, so it is never
//!   answered here, even when the value is not a known message type.
//! * RFC 951 3 and 7.3: the `vend` area is 64 octets, so the BOOTREPLY is 300 octets; with the
//!   4-octet cookie that leaves 60 octets for options, END included. A zero `ciaddr` means the
//!   client does not know its address, so a database lookup supplies `yiaddr`, and a missing
//!   entry discards the packet. The server puts its own address in `siaddr`.
//! * RFC 1542 2.1: an `op` that is not BOOTREQUEST or BOOTREPLY, or a datagram under 300 octets,
//!   is discarded (the second check is a SHOULD, applied here); 5.1: a datagram to port 68 is
//!   silently discarded (MUST); 5.3: `ciaddr` is preserved in the reply; 5.4: delivery table.
//! * RFC 1542 3.1.1 and erratum 544: the BROADCAST flag is set in BOOTREQUEST messages (the
//!   printed "BOOTREPLY" in the first sentence is wrong), so it is read from the request and, when
//!   `giaddr` is non-zero, preserved so that the relay can act on it (5.4, MUST).
//!
//! RFC 1542 5.1 also requires the host to deliver requests whose IP source is 0.0.0.0; that is a
//! socket-layer matter and the library sees only the payload.

use std::net::Ipv4Addr;

use super::reply::{CLIENT_PORT, ReplyAddressing, SERVER_PORT};
use super::{MIN_PACKET, Message, Op, Options, code};

/// Octets available for options in a BOOTREPLY, END included: the 64-octet `vend` area (RFC 951
/// 3) less the 4-octet cookie.
pub const MAX_REPLY_OPTION_OCTETS: usize = 60;

/// Server-side BOOTP configuration. The default serves no BOOTP client at all and has automatic
/// addresses off, which is what RFC 1534 2 requires of the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootpConfig {
    /// Whether BOOTP clients are served. When false every BOOTREQUEST is silently discarded.
    pub enabled: bool,
    /// Whether [`Binding::Automatic`] results are honoured (RFC 1534 2: must default off).
    pub automatic_addresses: bool,
    /// This server's address, placed in `siaddr` (RFC 951 7.3).
    pub server_addr: Ipv4Addr,
    /// Boot file name placed in `file`; empty leaves `file` empty. At most 127 octets.
    pub boot_file: Vec<u8>,
    /// DHCP options offered to BOOTP clients (RFC 1534 2: MAY). Option 53 and option 52 are never
    /// sent. Options that do not fit in [`MAX_REPLY_OPTION_OCTETS`] are left out whole.
    pub options: Options,
}

impl Default for BootpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            automatic_addresses: false,
            server_addr: Ipv4Addr::UNSPECIFIED,
            boot_file: Vec::new(),
            options: Options::new(),
        }
    }
}

/// What the caller's database says about the client. The library has no database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// No entry for this client.
    None,
    /// An address an administrator assigned beforehand (RFC 1534 2, "static").
    Static(Ipv4Addr),
    /// An address picked from the pool; honoured only when
    /// [`BootpConfig::automatic_addresses`] is true.
    Automatic(Ipv4Addr),
}

/// Facts about the datagram that the decoded message does not carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// UDP destination port.
    pub dest_port: u16,
    /// Length of the UDP payload in octets.
    pub datagram_len: usize,
}

/// Why a request got no answer. All are silent discards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discard {
    /// Addressed to a port other than 67; port 68 is a MUST (RFC 1542 5.1).
    WrongPort(u16),
    /// `op` was not BOOTREQUEST, or the datagram was under 300 octets (RFC 1542 2.1).
    Inconsistent,
    /// BOOTP service is not configured (RFC 1534 2).
    Disabled,
    /// `ciaddr` was zero and the database has no address for the client (RFC 951 7.3).
    NoAddress,
    /// The database offered an automatic address and the feature is off.
    AutomaticOff,
    /// `server_addr` is unspecified or `boot_file` is over 127 octets.
    BadConfig,
}

/// A BOOTREPLY and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootpReply {
    /// The reply. It never has option 53 and encodes in 300 octets with no overload.
    pub message: Message,
    /// Destination from the RFC 1542 5.4 table.
    pub addressing: ReplyAddressing,
    /// True when the address is automatic: the caller must record it as bound with an infinite
    /// lease that is never reassigned (RFC 1534 2). The binding is BOUND once the reply is sent.
    pub infinite_lease: bool,
    /// Option codes from the configuration that did not fit and were left out.
    pub dropped_options: Vec<u8>,
}

/// The result of [`answer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The message carries option 53 and belongs to the DHCP path.
    NotBootp,
    /// No answer.
    Discard(Discard),
    /// Answer with this BOOTREPLY.
    Reply(Box<BootpReply>),
}

/// Whether `msg` is a BOOTP request: it has no option 53. Presence is what counts, so an option
/// 53 with an unknown or malformed value still marks a DHCP-aware client (RFC 1534 2).
#[must_use]
pub fn is_bootp(msg: &Message) -> bool {
    !msg.options.contains(code::MESSAGE_TYPE)
}

/// Where a BOOTREPLY goes, from RFC 1542 5.4's table. Unlike DHCP (RFC 2131 4.1), a non-zero
/// `ciaddr` wins over `giaddr`. The BROADCAST bit is the request's, unchanged. When unicasting
/// is impossible (`yiaddr` zero) the reply is broadcast, which 5.4 allows.
#[must_use]
pub fn reply_addressing(
    ciaddr: Ipv4Addr,
    giaddr: Ipv4Addr,
    request_broadcast: bool,
    yiaddr: Ipv4Addr,
) -> ReplyAddressing {
    let (dest_ip, dest_port) = if !ciaddr.is_unspecified() {
        (ciaddr, CLIENT_PORT)
    } else if !giaddr.is_unspecified() {
        (giaddr, SERVER_PORT)
    } else if request_broadcast || yiaddr.is_unspecified() {
        (Ipv4Addr::BROADCAST, CLIENT_PORT)
    } else {
        (yiaddr, CLIENT_PORT)
    };
    ReplyAddressing {
        dest_ip,
        dest_port,
        broadcast_bit: request_broadcast,
    }
}

/// Answer one received message as plain BOOTP.
///
/// `binding` is the caller's database result for this client (`chaddr`, `htype`, `hlen`); it is
/// only consulted when the request is BOOTP and service is enabled.
///
/// A request whose `ciaddr` is non-zero needs no lookup (RFC 951 7.3); if the database still has
/// an entry its address goes in `yiaddr`, otherwise `yiaddr` stays zero. Pass [`Binding::None`]
/// in that case when no entry exists.
#[must_use]
pub fn answer(cfg: &BootpConfig, rx: Received, req: &Message, binding: Binding) -> Outcome {
    if rx.dest_port != SERVER_PORT {
        return Outcome::Discard(Discard::WrongPort(rx.dest_port));
    }
    if req.op != Op::Request || rx.datagram_len < MIN_PACKET {
        return Outcome::Discard(Discard::Inconsistent);
    }
    if !is_bootp(req) {
        return Outcome::NotBootp;
    }
    if !cfg.enabled {
        return Outcome::Discard(Discard::Disabled);
    }
    if cfg.server_addr.is_unspecified() || cfg.boot_file.len() > 127 {
        return Outcome::Discard(Discard::BadConfig);
    }
    let (yiaddr, automatic) = match binding {
        Binding::Static(a) => (a, false),
        Binding::Automatic(_) if !cfg.automatic_addresses => {
            return Outcome::Discard(Discard::AutomaticOff);
        }
        Binding::Automatic(a) => (a, true),
        Binding::None if req.ciaddr.is_unspecified() => {
            return Outcome::Discard(Discard::NoAddress);
        }
        Binding::None => (Ipv4Addr::UNSPECIFIED, false),
    };
    let mut reply = req.reply_skeleton();
    reply.ciaddr = req.ciaddr;
    reply.yiaddr = yiaddr;
    reply.siaddr = cfg.server_addr;
    reply.file.clone_from(&cfg.boot_file);
    let mut used = 1; // END
    let mut dropped_options = Vec::new();
    for (c, v) in cfg.options.iter() {
        if c == code::MESSAGE_TYPE || c == code::OVERLOAD {
            continue;
        }
        if used + 2 + v.len() <= MAX_REPLY_OPTION_OCTETS && v.len() <= 255 {
            used += 2 + v.len();
            reply.options.set(c, v);
        } else {
            dropped_options.push(c);
        }
    }
    let addressing = reply_addressing(req.ciaddr, req.giaddr, req.broadcast(), yiaddr);
    Outcome::Reply(Box::new(BootpReply {
        message: reply,
        addressing,
        infinite_lease: automatic,
        dropped_options,
    }))
}
