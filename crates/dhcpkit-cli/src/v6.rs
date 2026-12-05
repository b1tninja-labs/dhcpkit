//! Text rendering of a decoded `DHCPv6` message or relay chain.

use dhcpkit::DecodeError;
use dhcpkit::v6::duid::{Duid, DuidView};
use dhcpkit::v6::relay::{self, RelayKind};
use dhcpkit::v6::{IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code};

use crate::util::{colon_hex, hex, line};

/// How many levels of nested options (`IA_NA`, then `IAADDR`, then a status code) are expanded.
const MAX_NEST: usize = 3;

fn option_name(c: u16) -> &'static str {
    match c {
        code::CLIENTID => "client-id",
        code::SERVERID => "server-id",
        code::IA_NA => "ia-na",
        code::IAADDR => "ia-addr",
        code::ORO => "oro",
        code::PREFERENCE => "preference",
        code::ELAPSED_TIME => "elapsed-time",
        relay::OPTION_RELAY_MSG => "relay-message",
        code::STATUS_CODE => "status-code",
        code::RAPID_COMMIT => "rapid-commit",
        relay::OPTION_INTERFACE_ID => "interface-id",
        code::INFORMATION_REFRESH_TIME => "information-refresh-time",
        code::BOOTFILE_URL => "bootfile-url",
        code::BOOTFILE_PARAM => "bootfile-param",
        code::CLIENT_ARCH_TYPE => "client-arch-type",
        code::NII => "nii",
        _ => "unknown",
    }
}

fn type_name(t: MessageType) -> &'static str {
    match t {
        MessageType::Solicit => "SOLICIT",
        MessageType::Advertise => "ADVERTISE",
        MessageType::Request => "REQUEST",
        MessageType::Confirm => "CONFIRM",
        MessageType::Renew => "RENEW",
        MessageType::Rebind => "REBIND",
        MessageType::Reply => "REPLY",
        MessageType::Release => "RELEASE",
        MessageType::Decline => "DECLINE",
        MessageType::Reconfigure => "RECONFIGURE",
        MessageType::InformationRequest => "INFORMATION-REQUEST",
    }
}

/// Decode `buf` and append its rendering to `out`. A relay chain is unwrapped
/// and each layer printed, then the innermost message.
///
/// # Errors
/// The [`DecodeError`] from the codec. Lines already appended to `out` stay.
pub fn render(buf: &[u8], out: &mut String) -> Result<(), DecodeError> {
    match buf.first() {
        Some(&relay::RELAY_FORW | &relay::RELAY_REPL) => {
            let u = relay::decode_relay(buf)?;
            line!(out, "relay-layers: {}", u.layers.len());
            for (i, l) in u.layers.iter().enumerate() {
                let (n, kind) = match l.kind {
                    RelayKind::Forward => (relay::RELAY_FORW, "RELAY-FORW"),
                    RelayKind::Reply => (relay::RELAY_REPL, "RELAY-REPL"),
                };
                line!(out, "layer {i}: {n} {kind}");
                line!(out, "  hop-count: {}", l.hop_count);
                line!(out, "  link-address: {}", l.link_address);
                line!(out, "  peer-address: {}", l.peer_address);
                line!(out, "  options: {}", l.options.len());
                for o in &l.options {
                    option(out, o, 2, 0);
                }
            }
            line!(out, "inner: {} octets", u.inner.len());
            message(u.inner, out)
        }
        _ => message(buf, out),
    }
}

fn message(buf: &[u8], out: &mut String) -> Result<(), DecodeError> {
    let m = Message::decode(buf)?;
    line!(
        out,
        "message-type: {} {}",
        m.msg_type.to_u8(),
        type_name(m.msg_type)
    );
    line!(out, "xid: 0x{}", hex(&m.xid));
    line!(out, "options: {}", m.options.len());
    for o in &m.options {
        option(out, o, 0, 0);
    }
    Ok(())
}

/// One option line plus typed detail lines, indented by `indent` spaces.
fn option(out: &mut String, o: &Opt, indent: usize, depth: usize) {
    let pad = " ".repeat(indent);
    line!(
        out,
        "{pad}option {} {} {} {}",
        o.code,
        option_name(o.code),
        o.data.len(),
        hex(&o.data)
    );
    let pad = " ".repeat(indent + 2);
    match o.code {
        code::CLIENTID | code::SERVERID => match Duid::decode(&o.data) {
            Ok(d) => line!(out, "{pad}duid: {}", duid(&d)),
            Err(e) => line!(out, "{pad}duid: undecodable: {e}"),
        },
        code::IA_NA => match IaNa::decode(&o.data) {
            Ok(ia) => {
                line!(out, "{pad}iaid: {} t1: {} t2: {}", ia.iaid, ia.t1, ia.t2);
                nested(out, &ia.options, indent + 2, depth);
            }
            Err(e) => line!(out, "{pad}ia-na: undecodable: {e}"),
        },
        code::IAADDR => match IaAddr::decode(&o.data) {
            Ok(a) => {
                line!(
                    out,
                    "{pad}address: {} preferred: {} valid: {}",
                    a.addr,
                    a.preferred,
                    a.valid
                );
                nested(out, &a.options, indent + 2, depth);
            }
            Err(e) => line!(out, "{pad}ia-addr: undecodable: {e}"),
        },
        code::STATUS_CODE => match StatusCode::decode(&o.data) {
            Ok(s) => line!(out, "{pad}status: {} message: {:?}", s.status, s.message),
            Err(e) => line!(out, "{pad}status-code: undecodable: {e}"),
        },
        _ => {}
    }
}

fn nested(out: &mut String, opts: &[Opt], indent: usize, depth: usize) {
    if depth + 1 >= MAX_NEST {
        return;
    }
    for o in opts {
        option(out, o, indent, depth + 1);
    }
}

fn duid(d: &Duid) -> String {
    match d.view() {
        Some(DuidView::Llt {
            hardware_type,
            time,
            link_layer,
        }) => format!(
            "LLT hardware-type {hardware_type} time {time} link-layer {}",
            colon_hex(link_layer)
        ),
        Some(DuidView::En {
            enterprise,
            identifier,
        }) => format!("EN enterprise {enterprise} identifier {}", hex(identifier)),
        Some(DuidView::Ll {
            hardware_type,
            link_layer,
        }) => format!(
            "LL hardware-type {hardware_type} link-layer {}",
            colon_hex(link_layer)
        ),
        Some(DuidView::Uuid(u)) => format!("UUID {}", hex(u)),
        None => format!("type {} body {}", d.duid_type(), hex(d.body())),
    }
}
