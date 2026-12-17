//! Choosing the server identifier and addressing a reply that came through a relay agent
//! (row `dhcp4.relay`).
//!
//! The library has no sockets, so the address of the interface a message arrived on is data the
//! caller supplies. Everything here is a pure function of that data and the request.
//!
//! Sources, read from primarysource: RFC 2131 4.1 (paragraphs on the 'server identifier' and on
//! a non-zero 'giaddr'; erratum 7177 only corrects "recieved" and changes nothing), RFC 1542
//! 5.4 (delivery of BOOTREPLY).
//!
//! * A message with non-zero `giaddr` is answered to `giaddr` on port 67 (RFC 2131 4.1, RFC
//!   1542 5.4). Where the reply goes is [`super::reply`]'s business and is reused unchanged.
//! * The server identifier "MUST" be an address that is, to the server's knowledge, reachable
//!   from the client; for a message received through a relay it "SHOULD" be an address of the
//!   interface the message arrived on, "unless the server has other, better information"
//!   (RFC 2131 4.1). With `giaddr` zero it SHOULD be the address used on that subnet, and any
//!   address of the subnet will do.

use std::net::Ipv4Addr;

use super::reply::{ReplyAddressing, inform_ack_addressing, reply_addressing};
use super::typed::{ReplyKind, server_reply};
use super::{Message, MessageType, Op};

/// True when `addr` can be a server identifier or a relay address: not unspecified, not
/// limited broadcast, not multicast and not loopback. Such an address cannot be reached from
/// a client (RFC 2131 4.1: "MUST choose an address ... reachable from the client").
#[must_use]
pub fn is_usable_unicast(addr: Ipv4Addr) -> bool {
    !(addr.is_unspecified() || addr.is_broadcast() || addr.is_multicast() || addr.is_loopback())
}

/// Choose the server identifier for a reply.
///
/// `interface` holds the addresses of the interface the request arrived on, in the caller's
/// order of preference; the first usable one is chosen. `better` is the caller's "other, better
/// information" (a configured override, say); it is honoured only for a message that came
/// through a relay (`giaddr` non-zero), the one case where RFC 2131 4.1 names the exception,
/// and only when it is a usable unicast address.
///
/// Returns `None` when no usable address is known: the reply would carry an identifier the
/// client cannot reach, so the caller should not answer.
#[must_use]
pub fn select_server_identifier(
    giaddr: Ipv4Addr,
    interface: &[Ipv4Addr],
    better: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if !giaddr.is_unspecified() {
        if let Some(b) = better.filter(|b| is_usable_unicast(*b)) {
            return Some(b);
        }
    }
    interface.iter().copied().find(|a| is_usable_unicast(*a))
}

/// A reply built and addressed for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedReply {
    /// The reply, from [`server_reply`], with the server identifier set and the BROADCAST bit
    /// of `flags` set to `addressing.broadcast_bit`. `yiaddr` is set; other fields and options
    /// are the caller's to add.
    pub message: Message,
    /// Where to send it.
    pub addressing: ReplyAddressing,
}

/// Build the skeleton of a reply and say where it goes.
///
/// `interface` and `better` are as for [`select_server_identifier`]. `yiaddr` is the address
/// being offered or acknowledged (zero for a NAK or an INFORM acknowledgement).
///
/// Returns `None`, meaning "do not answer", when
/// * the request is not a BOOTREQUEST;
/// * `giaddr` is non-zero but is not a usable unicast address (a reply cannot be delivered to
///   it; this guard is a judgment, the RFCs do not say);
/// * no usable server identifier is known;
/// * there is no address to answer: a DHCPACK to a DHCPINFORM with zero `ciaddr`.
///
/// A DHCPACK to a DHCPINFORM is addressed by [`inform_ack_addressing`], every other reply by
/// [`reply_addressing`].
#[must_use]
pub fn plan_reply(
    request: &Message,
    kind: ReplyKind,
    interface: &[Ipv4Addr],
    better: Option<Ipv4Addr>,
    yiaddr: Ipv4Addr,
) -> Option<PlannedReply> {
    if request.op != Op::Request {
        return None;
    }
    let giaddr = request.giaddr;
    if !giaddr.is_unspecified() && !is_usable_unicast(giaddr) {
        return None;
    }
    let server_id = select_server_identifier(giaddr, interface, better)?;
    let message_type = match kind {
        ReplyKind::Offer => MessageType::Offer,
        ReplyKind::Ack => MessageType::Ack,
        ReplyKind::Nak => MessageType::Nak,
    };
    let addressing =
        if kind == ReplyKind::Ack && request.message_type() == Some(MessageType::Inform) {
            inform_ack_addressing(giaddr, request.ciaddr, request.broadcast())?
        } else {
            reply_addressing(
                message_type,
                giaddr,
                request.ciaddr,
                request.broadcast(),
                yiaddr,
            )?
        };
    let mut message = server_reply(request, kind, server_id);
    message.yiaddr = yiaddr;
    if addressing.broadcast_bit {
        message.flags |= 0x8000;
    } else {
        message.flags &= !0x8000;
    }
    Some(PlannedReply {
        message,
        addressing,
    })
}
