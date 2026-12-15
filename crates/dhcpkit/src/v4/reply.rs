//! Where a server sends a reply: a pure function, no socket (row `dhcp4.reply.addressing`).
//!
//! The inputs are the message type being sent and four fields copied from the client's request
//! (`giaddr`, `ciaddr`, the broadcast flag) or chosen by the server (`yiaddr`). The answer is
//! data: the IP destination, the UDP destination port and the value of the broadcast bit to put
//! in the reply. The link-layer destination is not part of the answer, but follows from it: a
//! unicast to `yiaddr` goes to `chaddr` (RFC 2131 4.1), a broadcast goes to the link-layer
//! broadcast address, and anything else is resolved by normal IP routing and ARP (RFC 1542 5.4).
//!
//! Sources, read from primarysource: RFC 2131 4.1 (paragraph beginning "If the 'giaddr' field in
//! a DHCP message from a client is non-zero"), 4.3.2 (DHCPNAK, relay and no relay), 4.3.5
//! (DHCPINFORM) and RFC 1542 5.4 (delivery table). Verified errata 490, 7177 and 7367 on 4.1
//! are editorial (a typo, a misspelling, a doubled word) and change nothing here.

use std::net::Ipv4Addr;

use super::MessageType;

/// The DHCP server UDP port, 67 (RFC 2131 4.1). Replies that go to a relay agent use it.
pub const SERVER_PORT: u16 = 67;
/// The DHCP client UDP port, 68 (RFC 2131 4.1). Replies that go to a client use it.
pub const CLIENT_PORT: u16 = 68;

/// Where to send one reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyAddressing {
    /// IP destination address of the datagram.
    pub dest_ip: Ipv4Addr,
    /// UDP destination port: 67 for a relay agent, 68 for a client.
    pub dest_port: u16,
    /// Value of the BROADCAST bit in the reply's `flags` field.
    pub broadcast_bit: bool,
}

impl ReplyAddressing {
    /// True when the datagram is sent to the limited broadcast address.
    #[must_use]
    pub fn is_broadcast(&self) -> bool {
        self.dest_ip == Ipv4Addr::BROADCAST
    }
}

/// Addressing for a DHCPOFFER, DHCPACK or DHCPNAK answering a client's request.
///
/// `message_type` is the type of the reply being sent. `giaddr`, `ciaddr` and
/// `request_broadcast` come from the request; `yiaddr` is the address in the reply. Returns
/// `None` for any type that a server does not send in answer to a client (DISCOVER, REQUEST,
/// DECLINE, RELEASE, INFORM).
///
/// A DHCPACK answering DHCPINFORM is addressed by [`inform_ack_addressing`], because the reply
/// type alone does not say it is one.
///
/// * `giaddr` non-zero: to `giaddr` on port 67 (RFC 2131 4.1, RFC 1542 5.4). A DHCPNAK sets the
///   broadcast bit so that the relay broadcasts it (RFC 2131 4.3.2: "MUST set the broadcast
///   bit"). Any other reply keeps the request's bit, which the relay needs unchanged (RFC 1542
///   5.4: "MUST preserve the state of the BROADCAST flag").
/// * `giaddr` zero, DHCPNAK: broadcast to 255.255.255.255 port 68 (RFC 2131 4.1, 4.3.2). The bit
///   is passed through.
/// * `giaddr` zero, DHCPOFFER or DHCPACK: `ciaddr` non-zero unicasts to `ciaddr`; otherwise
///   the broadcast bit set broadcasts; otherwise unicast to `yiaddr`. If `yiaddr` is zero a
///   unicast is impossible and the reply is broadcast, which RFC 1542 5.4 allows ("If unicasting
///   is not possible, the reply MAY be sent as a broadcast").
#[must_use]
pub fn reply_addressing(
    message_type: MessageType,
    giaddr: Ipv4Addr,
    ciaddr: Ipv4Addr,
    request_broadcast: bool,
    yiaddr: Ipv4Addr,
) -> Option<ReplyAddressing> {
    let nak = match message_type {
        MessageType::Offer | MessageType::Ack => false,
        MessageType::Nak => true,
        _ => return None,
    };
    if !giaddr.is_unspecified() {
        return Some(ReplyAddressing {
            dest_ip: giaddr,
            dest_port: SERVER_PORT,
            broadcast_bit: request_broadcast || nak,
        });
    }
    let dest_ip = if nak {
        Ipv4Addr::BROADCAST
    } else if !ciaddr.is_unspecified() {
        ciaddr
    } else if request_broadcast || yiaddr.is_unspecified() {
        Ipv4Addr::BROADCAST
    } else {
        yiaddr
    };
    Some(ReplyAddressing {
        dest_ip,
        dest_port: CLIENT_PORT,
        broadcast_bit: request_broadcast,
    })
}

/// Addressing for the DHCPACK that answers a DHCPINFORM (RFC 2131 4.3.5: "directly to the
/// address given in the 'ciaddr' field").
///
/// With `giaddr` zero the reply goes to `ciaddr` on port 68. With `giaddr` non-zero it goes to
/// the relay on port 67 with the request's broadcast bit kept: 4.1 sends "any return messages"
/// to the relay in that case and 4.3.5 does not say otherwise, so the relay delivers it. Returns
/// `None` when `ciaddr` is zero, since there is then no address to answer.
#[must_use]
pub fn inform_ack_addressing(
    giaddr: Ipv4Addr,
    ciaddr: Ipv4Addr,
    request_broadcast: bool,
) -> Option<ReplyAddressing> {
    if ciaddr.is_unspecified() {
        return None;
    }
    if !giaddr.is_unspecified() {
        return Some(ReplyAddressing {
            dest_ip: giaddr,
            dest_port: SERVER_PORT,
            broadcast_bit: request_broadcast,
        });
    }
    Some(ReplyAddressing {
        dest_ip: ciaddr,
        dest_port: CLIENT_PORT,
        broadcast_bit: request_broadcast,
    })
}
