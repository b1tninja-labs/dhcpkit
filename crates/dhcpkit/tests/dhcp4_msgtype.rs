//! Row `dhcp4.msgtype`: option 53 (RFC 2132 section 9.6, with verified erratum 486).

mod common;

use common::raw_v4;
use dhcpkit::v4::{Message, MessageType};

const KNOWN: [MessageType; 8] = [
    MessageType::Discover,
    MessageType::Offer,
    MessageType::Request,
    MessageType::Decline,
    MessageType::Ack,
    MessageType::Nak,
    MessageType::Release,
    MessageType::Inform,
];

#[test]
fn values_1_to_8_are_the_enum() {
    for (v, want) in (1u8..).zip(KNOWN) {
        let m = Message::decode(&raw_v4(&[53, 1, v, 255])).unwrap();
        assert_eq!(m.message_type(), Some(want), "{v}");
        assert_eq!(want.to_u8(), v);
    }
}

#[test]
fn every_other_value_is_kept_raw_and_is_not_an_error() {
    for v in [0].into_iter().chain(9..=255u8) {
        let b = raw_v4(&[53, 1, v, 255]);
        let m = Message::decode(&b).unwrap();
        assert!(Message::decode_strict(&b).is_ok(), "{v}");
        assert_eq!(m.message_type(), None, "{v}");
        assert_eq!(MessageType::from_u8(v), None, "{v}");
        assert_eq!(m.options.get_u8(53), Some(v));
        let back = Message::decode(&m.encode(576).unwrap()).unwrap();
        assert_eq!(back.options.get_u8(53), Some(v));
    }
}

#[test]
fn a_wrong_length_is_no_type_and_the_octets_stay() {
    for area in [&[53, 0, 255][..], &[53, 2, 1, 2, 255]] {
        let m = Message::decode(&raw_v4(area)).unwrap();
        assert_eq!(m.message_type(), None);
        assert!(m.options.contains(53));
    }
}
