//! Row `dhcp6.obsolete`: RFC 9915 appendix A, sections 21.5, 21.12, 21.13.
//! There is no `DHCPv6` server yet, so what a server replies is not tested here.

use dhcpkit::v6::{Message, MessageType, Opt, StatusCode, code};

/// A Reply carrying all three legacy items before a usable `IA_NA`.
fn legacy() -> Vec<u8> {
    let mut b = vec![7, 0, 0, 1];
    b.extend([0, 4, 0, 1, 0xff]); // IA_TA, too short to be one
    b.extend([0, 12, 0, 16]); // Server Unicast
    b.extend([0xfe; 16]);
    b.extend([0, 13, 0, 2, 0, 5]); // UseMulticast
    b.extend([0, 3, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    b
}

#[test]
fn legacy_items_decode_as_data_and_processing_continues() {
    assert_eq!((code::IA_TA, code::UNICAST), (4, 12));
    let b = legacy();
    let m = Message::decode(&b).unwrap();
    assert_eq!(m.msg_type, MessageType::Reply);
    assert_eq!(m.get(code::IA_TA), Some(&[0xff][..]));
    assert_eq!(m.get(code::UNICAST), Some(&[0xfe; 16][..]));
    let s = m.status().unwrap();
    assert!(s.is_obsolete() && s.name().is_none());
    assert_eq!(m.checked_ia_nas().unwrap().len(), 1);
    assert_eq!(m.ia_nas_from_server()[0].iaid, 1);
    assert_eq!(m.encode().unwrap(), b);
}

#[test]
fn only_the_two_options_are_obsolete() {
    for c in 0..=u16::MAX {
        assert_eq!(
            Opt::new(c, []).is_obsolete(),
            c == 4 || c == 12,
            "option {c}"
        );
    }
}

#[test]
fn use_multicast_cannot_be_built_to_send() {
    assert_eq!(StatusCode::new(5, "use multicast"), None);
    assert!(StatusCode::new(4, "").is_some_and(|s| !s.is_obsolete()));
}
