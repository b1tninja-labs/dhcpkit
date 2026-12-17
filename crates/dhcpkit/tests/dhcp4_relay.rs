//! Row `dhcp4.relay`: RFC 2131 4.1 (server identifier, giaddr), RFC 1542 5.4.

use std::net::Ipv4Addr;

use dhcpkit::v4::relay_srv::{is_usable_unicast, plan_reply, select_server_identifier};
use dhcpkit::v4::typed::{ReplyKind, TypedOptions};
use dhcpkit::v4::{Message, MessageType, Op, code};

const ZERO: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
const RELAY: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const IF_A: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);
const IF_B: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 3);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const YI: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 60);
const CI: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 50);

fn request(t: MessageType, giaddr: Ipv4Addr) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x1234_5678;
    m.giaddr = giaddr;
    m.chaddr[..6].copy_from_slice(&[0, 1, 2, 3, 4, 5]);
    m.options.set_dhcp_message_type(t);
    m
}

fn server_id(m: &Message) -> Option<Ipv4Addr> {
    m.options.server_identifier().unwrap()
}

#[test]
fn identifier_is_an_interface_address_for_a_relayed_message() {
    assert_eq!(
        select_server_identifier(RELAY, &[IF_A, IF_B], None),
        Some(IF_A)
    );
}

#[test]
fn identifier_with_giaddr_zero_is_also_the_interface_address() {
    assert_eq!(
        select_server_identifier(ZERO, &[IF_A, IF_B], None),
        Some(IF_A)
    );
}

#[test]
fn better_information_overrides_only_for_a_relayed_message() {
    assert_eq!(
        select_server_identifier(RELAY, &[IF_A], Some(OTHER)),
        Some(OTHER)
    );
    assert_eq!(
        select_server_identifier(ZERO, &[IF_A], Some(OTHER)),
        Some(IF_A)
    );
}

#[test]
fn unusable_better_information_is_ignored() {
    for bad in [ZERO, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1)] {
        assert_eq!(
            select_server_identifier(RELAY, &[IF_A], Some(bad)),
            Some(IF_A),
            "{bad}"
        );
    }
}

#[test]
fn unreachable_addresses_are_skipped_and_none_means_no_answer() {
    assert_eq!(
        select_server_identifier(RELAY, &[ZERO, Ipv4Addr::LOCALHOST, IF_B], None),
        Some(IF_B)
    );
    assert_eq!(select_server_identifier(RELAY, &[], None), None);
    assert_eq!(select_server_identifier(RELAY, &[ZERO], None), None);
    assert!(!is_usable_unicast(Ipv4Addr::BROADCAST));
    assert!(is_usable_unicast(IF_A));
}

#[test]
fn relayed_offer_goes_to_the_relay_on_67_with_interface_identifier() {
    let req = request(MessageType::Discover, RELAY);
    let p = plan_reply(&req, ReplyKind::Offer, &[IF_A], None, YI).unwrap();
    assert_eq!((p.addressing.dest_ip, p.addressing.dest_port), (RELAY, 67));
    assert_eq!(server_id(&p.message), Some(IF_A));
    assert_eq!(p.message.giaddr, RELAY);
    assert_eq!(p.message.yiaddr, YI);
    assert_eq!(p.message.xid, req.xid);
    assert_eq!(p.message.message_type(), Some(MessageType::Offer));
}

#[test]
fn relayed_reply_preserves_the_broadcast_flag() {
    for bit in [false, true] {
        let mut req = request(MessageType::Request, RELAY);
        req.flags = if bit { 0x8000 } else { 0 };
        let p = plan_reply(&req, ReplyKind::Ack, &[IF_A], None, YI).unwrap();
        assert_eq!(p.addressing.broadcast_bit, bit);
        assert_eq!(p.message.broadcast(), bit);
    }
}

#[test]
fn relayed_nak_sets_the_broadcast_bit_in_the_message() {
    let req = request(MessageType::Request, RELAY);
    let p = plan_reply(&req, ReplyKind::Nak, &[IF_A], None, ZERO).unwrap();
    assert_eq!(p.addressing.dest_ip, RELAY);
    assert!(p.message.broadcast());
    assert_eq!(server_id(&p.message), Some(IF_A));
}

#[test]
fn direct_reply_is_not_sent_to_a_relay() {
    let req = request(MessageType::Discover, ZERO);
    let p = plan_reply(&req, ReplyKind::Offer, &[IF_A], None, YI).unwrap();
    assert_eq!((p.addressing.dest_ip, p.addressing.dest_port), (YI, 68));
}

#[test]
fn inform_ack_through_a_relay_goes_to_the_relay_not_to_ciaddr() {
    let mut req = request(MessageType::Inform, RELAY);
    req.ciaddr = CI;
    let p = plan_reply(&req, ReplyKind::Ack, &[IF_A], None, ZERO).unwrap();
    assert_eq!((p.addressing.dest_ip, p.addressing.dest_port), (RELAY, 67));
}

#[test]
fn inform_ack_without_ciaddr_is_not_answered() {
    let req = request(MessageType::Inform, RELAY);
    assert!(plan_reply(&req, ReplyKind::Ack, &[IF_A], None, ZERO).is_none());
}

#[test]
fn no_answer_when_no_identifier_is_known() {
    let req = request(MessageType::Discover, RELAY);
    assert!(plan_reply(&req, ReplyKind::Offer, &[], None, YI).is_none());
}

#[test]
fn no_answer_to_an_undeliverable_giaddr_or_a_reply_message() {
    for g in [
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(239, 1, 1, 1),
        Ipv4Addr::LOCALHOST,
    ] {
        let req = request(MessageType::Discover, g);
        assert!(
            plan_reply(&req, ReplyKind::Offer, &[IF_A], None, YI).is_none(),
            "{g}"
        );
    }
    let mut rep = request(MessageType::Discover, RELAY);
    rep.op = Op::Reply;
    assert!(plan_reply(&rep, ReplyKind::Offer, &[IF_A], None, YI).is_none());
}

#[test]
fn client_identifier_is_echoed_and_option_54_is_present() {
    let mut req = request(MessageType::Discover, RELAY);
    req.options.set(code::CLIENT_ID, vec![1, 9, 9, 9]);
    let p = plan_reply(&req, ReplyKind::Offer, &[IF_A], None, YI).unwrap();
    assert_eq!(
        p.message.options.get(code::CLIENT_ID),
        Some(&[1u8, 9, 9, 9][..])
    );
    assert!(p.message.options.get(code::SERVER_ID).is_some());
}
