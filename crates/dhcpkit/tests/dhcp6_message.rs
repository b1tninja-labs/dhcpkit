//! Row `dhcp6.message`: RFC 9915 sections 7.3 and 8.

use dhcpkit::error::DecodeError;
use dhcpkit::v6::relay::{RELAY_FORW, RELAY_REPL};
use dhcpkit::v6::{Message, MessageType, Opt, code};

/// 7.3: SOLICIT (1) to INFORMATION-REQUEST (11) use the client/server header.
const CLIENT_SERVER: [(u8, MessageType); 11] = [
    (1, MessageType::Solicit),
    (2, MessageType::Advertise),
    (3, MessageType::Request),
    (4, MessageType::Confirm),
    (5, MessageType::Renew),
    (6, MessageType::Rebind),
    (7, MessageType::Reply),
    (8, MessageType::Release),
    (9, MessageType::Decline),
    (10, MessageType::Reconfigure),
    (11, MessageType::InformationRequest),
];

/// 8, figure 2: msg-type, 3 octets of transaction id, options.
#[test]
fn header_and_options_are_byte_exact() {
    for (wire, ty) in CLIENT_SERVER {
        let b = [wire, 0x01, 0x02, 0x03, 0, 8, 0, 2, 0x12, 0x34, 1, 0, 0, 0];
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.msg_type, ty);
        assert_eq!(m.xid, [1, 2, 3]);
        assert_eq!(
            m.options,
            [
                Opt::new(code::ELAPSED_TIME, [0x12, 0x34]),
                Opt::new(0x0100, [])
            ]
        );
        assert_eq!(m.encode().unwrap(), b);
        assert_eq!(MessageType::from_wire(wire), Some(ty));
        assert_eq!(ty.to_u8(), wire);
    }
}

/// 7.3: the other two of the thirteen are the relay types, which have the
/// section 9 header and are not decoded as client/server messages.
#[test]
fn relay_types_are_twelve_and_thirteen() {
    assert_eq!((RELAY_FORW, RELAY_REPL), (12, 13));
    for t in [RELAY_FORW, RELAY_REPL] {
        assert_eq!(MessageType::from_wire(t), None);
        assert_eq!(
            Message::decode_raw(&[t, 0, 0, 0]),
            Err(DecodeError::Unsupported(t))
        );
    }
}

/// Unknown types are kept as raw values.
#[test]
fn unknown_types_keep_the_raw_value() {
    for t in (0..=u8::MAX).filter(|t| !(1..=13).contains(t)) {
        let b = [t, 0xaa, 0xbb, 0xcc, 0, 14, 0, 0];
        let (got, xid, opts) = Message::decode_raw(&b).unwrap();
        assert_eq!((got, xid), (t, [0xaa, 0xbb, 0xcc]));
        assert_eq!(opts, [Opt::new(code::RAPID_COMMIT, [])]);
        assert_eq!(Message::encode_raw(got, xid, &opts).unwrap(), b);
        assert_eq!(MessageType::from_wire(t), None);
    }
}

#[test]
fn raw_decode_rejects_short_and_truncated_input() {
    let b = [200, 0, 0, 1, 0, 1, 0, 2, 9, 9];
    for n in 0..b.len() {
        assert_eq!(Message::decode_raw(&b[..n]).is_ok(), n == 4, "cut {n}");
    }
}
