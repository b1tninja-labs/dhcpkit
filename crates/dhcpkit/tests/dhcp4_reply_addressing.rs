//! Row `dhcp4.reply.addressing`: RFC 2131 4.1, 4.3.2, 4.3.5; RFC 1542 5.4.

use std::net::Ipv4Addr;

use dhcpkit::v4::MessageType::{self, Ack, Nak, Offer};
use dhcpkit::v4::reply::{
    CLIENT_PORT, ReplyAddressing, SERVER_PORT, inform_ack_addressing, reply_addressing,
};

const ZERO: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
const RELAY: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const CI: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 50);
const YI: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 60);

fn to(ip: Ipv4Addr, port: u16, bit: bool) -> ReplyAddressing {
    ReplyAddressing {
        dest_ip: ip,
        dest_port: port,
        broadcast_bit: bit,
    }
}

#[test]
fn ports_are_67_and_68() {
    assert_eq!((SERVER_PORT, CLIENT_PORT), (67, 68));
}

#[test]
fn giaddr_set_goes_to_relay_on_67_for_offer_and_ack() {
    for t in [Offer, Ack] {
        for bit in [false, true] {
            // ciaddr and the broadcast bit do not divert it (RFC 2131 4.1 first rule wins).
            assert_eq!(
                reply_addressing(t, RELAY, CI, bit, YI),
                Some(to(RELAY, 67, bit)),
                "{t:?} {bit}"
            );
        }
    }
}

#[test]
fn giaddr_set_nak_goes_to_relay_with_broadcast_bit_set() {
    for bit in [false, true] {
        assert_eq!(
            reply_addressing(Nak, RELAY, ZERO, bit, ZERO),
            Some(to(RELAY, 67, true))
        );
    }
}

#[test]
fn giaddr_zero_nak_is_broadcast_whatever_ciaddr_and_flag() {
    for ci in [ZERO, CI] {
        for bit in [false, true] {
            let r = reply_addressing(Nak, ZERO, ci, bit, ZERO).unwrap();
            assert_eq!((r.dest_ip, r.dest_port), (Ipv4Addr::BROADCAST, 68));
            assert!(r.is_broadcast());
            assert_eq!(r.broadcast_bit, bit, "bit is passed through");
        }
    }
}

#[test]
fn giaddr_zero_ciaddr_set_unicasts_offer_and_ack_to_ciaddr() {
    for t in [Offer, Ack] {
        for bit in [false, true] {
            assert_eq!(
                reply_addressing(t, ZERO, CI, bit, YI),
                Some(to(CI, 68, bit)),
                "{t:?}"
            );
        }
    }
}

#[test]
fn giaddr_zero_ciaddr_zero_flag_set_broadcasts() {
    for t in [Offer, Ack] {
        assert_eq!(
            reply_addressing(t, ZERO, ZERO, true, YI),
            Some(to(Ipv4Addr::BROADCAST, 68, true))
        );
    }
}

#[test]
fn giaddr_zero_ciaddr_zero_flag_clear_unicasts_to_yiaddr() {
    for t in [Offer, Ack] {
        assert_eq!(
            reply_addressing(t, ZERO, ZERO, false, YI),
            Some(to(YI, 68, false))
        );
    }
}

#[test]
fn unicast_to_zero_yiaddr_is_impossible_so_it_broadcasts() {
    assert_eq!(
        reply_addressing(Offer, ZERO, ZERO, false, ZERO),
        Some(to(Ipv4Addr::BROADCAST, 68, false))
    );
}

#[test]
fn types_a_server_does_not_answer_with_give_none() {
    use MessageType::{Decline, Discover, Inform, Release, Request};
    for t in [Discover, Request, Decline, Release, Inform] {
        assert_eq!(reply_addressing(t, ZERO, CI, false, YI), None, "{t:?}");
    }
}

#[test]
fn inform_ack_goes_to_ciaddr_on_68() {
    for bit in [false, true] {
        assert_eq!(inform_ack_addressing(ZERO, CI, bit), Some(to(CI, 68, bit)));
    }
}

#[test]
fn inform_ack_via_relay_goes_to_relay_on_67_keeping_the_bit() {
    for bit in [false, true] {
        assert_eq!(
            inform_ack_addressing(RELAY, CI, bit),
            Some(to(RELAY, 67, bit))
        );
    }
}

#[test]
fn inform_with_zero_ciaddr_has_no_answer() {
    assert_eq!(inform_ack_addressing(ZERO, ZERO, false), None);
    assert_eq!(inform_ack_addressing(RELAY, ZERO, true), None);
}
