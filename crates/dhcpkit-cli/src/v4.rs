//! Text rendering of a decoded `DHCPv4` message.

use dhcpkit::DecodeError;
use dhcpkit::v4::relay_info::{self, RelayAgentInfo};
use dhcpkit::v4::{Message, MessageType, Op, classless, code};

use crate::util::{colon_hex, escape, hex, line};

/// The name of an option code, when RFC 2132 as implemented in
/// `dhcpkit::v4::options::code` (or the two modules named in the match) knows it.
fn option_name(c: u8) -> &'static str {
    match c {
        code::PAD => "pad",
        code::SUBNET_MASK => "subnet-mask",
        code::ROUTER => "router",
        code::DNS => "dns",
        code::HOST_NAME => "host-name",
        code::DOMAIN_NAME => "domain-name",
        code::BROADCAST => "broadcast",
        code::VENDOR_SPECIFIC => "vendor-specific",
        code::REQUESTED_IP => "requested-ip",
        code::LEASE_TIME => "lease-time",
        code::OVERLOAD => "overload",
        code::MESSAGE_TYPE => "message-type",
        code::SERVER_ID => "server-id",
        code::PARAM_REQUEST_LIST => "param-request-list",
        code::MESSAGE => "message",
        code::MAX_MESSAGE_SIZE => "max-message-size",
        code::RENEWAL_TIME => "renewal-time",
        code::REBINDING_TIME => "rebinding-time",
        code::VENDOR_CLASS => "vendor-class",
        code::CLIENT_ID => "client-id",
        code::TFTP_SERVER_NAME => "tftp-server-name",
        code::BOOTFILE_NAME => "bootfile-name",
        code::USER_CLASS => "user-class",
        code::CLIENT_ARCH => "client-arch",
        code::CLIENT_NDI => "client-ndi",
        code::CLIENT_UUID => "client-uuid",
        relay_info::OPTION_CODE => "relay-agent-info",
        classless::CLASSLESS_STATIC_ROUTE => "classless-static-route",
        classless::MS_CLASSLESS_STATIC_ROUTE => "ms-classless-static-route",
        code::END => "end",
        _ => "unknown",
    }
}

fn type_name(t: MessageType) -> &'static str {
    match t {
        MessageType::Discover => "DISCOVER",
        MessageType::Offer => "OFFER",
        MessageType::Request => "REQUEST",
        MessageType::Decline => "DECLINE",
        MessageType::Ack => "ACK",
        MessageType::Nak => "NAK",
        MessageType::Release => "RELEASE",
        MessageType::Inform => "INFORM",
    }
}

/// Decode `buf` and append its rendering to `out`.
///
/// # Errors
/// The [`DecodeError`] from the codec; `out` holds nothing in that case.
pub fn render(buf: &[u8], out: &mut String) -> Result<(), DecodeError> {
    let m = Message::decode(buf)?;
    let (op, op_name) = match m.op {
        Op::Request => (1, "BOOTREQUEST"),
        Op::Reply => (2, "BOOTREPLY"),
    };
    line!(out, "op: {op} {op_name}");
    line!(out, "htype: {}", m.htype);
    line!(out, "hlen: {}", m.hlen);
    line!(out, "hops: {}", m.hops);
    line!(out, "xid: 0x{:08x}", m.xid);
    line!(out, "secs: {}", m.secs);
    let bcast = if m.broadcast() { " broadcast" } else { "" };
    line!(out, "flags: 0x{:04x}{bcast}", m.flags);
    line!(out, "ciaddr: {}", m.ciaddr);
    line!(out, "yiaddr: {}", m.yiaddr);
    line!(out, "siaddr: {}", m.siaddr);
    line!(out, "giaddr: {}", m.giaddr);
    line!(out, "chaddr: {}", colon_hex(m.hw_addr()));
    line!(out, "sname: {}", escape(&m.sname));
    line!(out, "file: {}", escape(&m.file));
    line!(out, "cookie: {}", if m.has_cookie { "yes" } else { "no" });
    if let Some(t) = m.message_type() {
        line!(out, "message-type: {} {}", t.to_u8(), type_name(t));
    }
    line!(out, "options: {}", m.options.len());
    for (c, v) in m.options.iter() {
        line!(out, "option {c} {} {} {}", option_name(c), v.len(), hex(v));
        detail(out, c, v);
    }
    Ok(())
}

/// Typed lines for the options that have a decoder in the library.
fn detail(out: &mut String, c: u8, v: &[u8]) {
    match c {
        relay_info::OPTION_CODE => match RelayAgentInfo::decode(v) {
            Ok(info) => {
                for (sc, sv) in info.iter() {
                    let name = match sc {
                        relay_info::SUBOPT_CIRCUIT_ID => "circuit-id",
                        relay_info::SUBOPT_REMOTE_ID => "remote-id",
                        _ => "unknown",
                    };
                    line!(out, "  sub-option {sc} {name} {} {}", sv.len(), hex(sv));
                }
            }
            Err(e) => line!(out, "  relay-agent-info: undecodable: {e}"),
        },
        classless::CLASSLESS_STATIC_ROUTE | classless::MS_CLASSLESS_STATIC_ROUTE => {
            match classless::decode(v) {
                Ok(routes) => {
                    for r in routes {
                        line!(
                            out,
                            "  route {}/{} via {}",
                            r.destination,
                            r.width,
                            r.router
                        );
                    }
                }
                Err(e) => line!(out, "  classless-static-route: undecodable: {e}"),
            }
        }
        code::CLIENT_ID => {
            if let Some((ty, rest)) = v.split_first() {
                line!(out, "  client-id: type {ty} {}", colon_hex(rest));
            }
        }
        _ => {}
    }
}
