//! Row `dhcp4.bootp`: plain BOOTP service (RFC 1534 2 with erratum 545, RFC 951 7.3, RFC 1542
//! 2.1, 5.1, 5.3, 5.4 with erratum 544).

use std::net::Ipv4Addr;

use dhcpkit::v4::bootp::{
    Binding, BootpConfig, BootpReply, Discard, Outcome, Received, answer, is_bootp,
    reply_addressing,
};
use dhcpkit::v4::{Message, Op, code};

const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 50);
const RELAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

fn cfg() -> BootpConfig {
    BootpConfig {
        enabled: true,
        server_addr: SERVER,
        boot_file: b"/tftpboot/vmunix".to_vec(),
        ..BootpConfig::default()
    }
}

fn rx() -> Received {
    Received {
        dest_port: 67,
        datagram_len: 300,
    }
}

fn req() -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x1234_5678;
    m.chaddr[..6].copy_from_slice(&[0, 1, 2, 3, 4, 5]);
    m
}

fn reply(o: Outcome) -> BootpReply {
    match o {
        Outcome::Reply(r) => *r,
        other => panic!("expected a reply, got {other:?}"),
    }
}

#[test]
fn the_default_serves_nobody_and_has_automatic_off() {
    let d = BootpConfig::default();
    assert!(!d.enabled);
    assert!(!d.automatic_addresses);
    assert_eq!(
        answer(&d, rx(), &req(), Binding::Static(CLIENT)),
        Outcome::Discard(Discard::Disabled)
    );
}

#[test]
fn option_53_decides_not_its_value() {
    // Erratum 545: the option is 53 (message type), not 51 (lease time).
    assert!(is_bootp(&req()));
    let mut m = req();
    m.options.set(code::LEASE_TIME, vec![0, 0, 0, 60]);
    assert!(is_bootp(&m), "option 51 does not make a request DHCP");
    for v in [vec![1u8], vec![99], vec![]] {
        let mut d = req();
        d.options.set(code::MESSAGE_TYPE, v);
        assert!(!is_bootp(&d));
        assert_eq!(
            answer(&cfg(), rx(), &d, Binding::Static(CLIENT)),
            Outcome::NotBootp
        );
    }
}

#[test]
fn a_static_binding_gets_a_bootreply_with_file_and_siaddr() {
    let r = reply(answer(&cfg(), rx(), &req(), Binding::Static(CLIENT)));
    let m = &r.message;
    assert_eq!(m.op, Op::Reply);
    assert_eq!(m.yiaddr, CLIENT);
    assert_eq!(m.siaddr, SERVER);
    assert_eq!(m.file, b"/tftpboot/vmunix");
    assert_eq!(m.xid, 0x1234_5678);
    assert_eq!(m.chaddr, req().chaddr);
    assert!(!r.infinite_lease);
}

#[test]
fn the_reply_has_no_option_53_and_is_300_octets() {
    let mut c = cfg();
    c.options.set(code::MESSAGE_TYPE, vec![2]);
    c.options.set(code::OVERLOAD, vec![1]);
    c.options.set(code::SUBNET_MASK, vec![255, 255, 255, 0]);
    let r = reply(answer(&c, rx(), &req(), Binding::Static(CLIENT)));
    assert!(!r.message.options.contains(code::MESSAGE_TYPE));
    assert!(!r.message.options.contains(code::OVERLOAD));
    assert!(r.message.options.contains(code::SUBNET_MASK));
    let wire = r.message.encode(300).unwrap();
    assert_eq!(wire.len(), 300);
    let back = Message::decode(&wire).unwrap();
    assert!(!back.options.contains(code::MESSAGE_TYPE));
    assert_eq!(back.file, b"/tftpboot/vmunix");
}

#[test]
fn options_that_do_not_fit_in_60_octets_are_left_out_whole() {
    let mut c = cfg();
    c.options.set(code::DNS, vec![1u8; 40]); // 42 octets
    c.options.set(code::HOST_NAME, vec![b'a'; 30]); // 32 more: over
    c.options.set(code::ROUTER, vec![10, 0, 0, 1]); // 6 more: fits (42+6+END = 49)
    let r = reply(answer(&c, rx(), &req(), Binding::Static(CLIENT)));
    assert_eq!(r.dropped_options, vec![code::HOST_NAME]);
    assert!(r.message.options.contains(code::DNS));
    assert!(r.message.options.contains(code::ROUTER));
    let wire = r.message.encode(300).unwrap();
    assert_eq!(wire.len(), 300);
    assert_eq!(
        Message::decode(&wire).unwrap().options,
        r.message.options,
        "no overload was needed"
    );
}

#[test]
fn options_filling_the_area_exactly_fit() {
    let mut c = cfg();
    c.options.set(code::DNS, vec![1u8; 57]); // 59 + END = 60
    let r = reply(answer(&c, rx(), &req(), Binding::Static(CLIENT)));
    assert_eq!(r.dropped_options, Vec::<u8>::new());
    let mut c = cfg();
    c.options.set(code::DNS, vec![1u8; 58]);
    let r = reply(answer(&c, rx(), &req(), Binding::Static(CLIENT)));
    assert_eq!(r.dropped_options, vec![code::DNS]);
}

#[test]
fn automatic_addresses_need_the_switch_and_get_an_infinite_lease() {
    let off = cfg();
    assert_eq!(
        answer(&off, rx(), &req(), Binding::Automatic(CLIENT)),
        Outcome::Discard(Discard::AutomaticOff)
    );
    let mut on = cfg();
    on.automatic_addresses = true;
    let r = reply(answer(&on, rx(), &req(), Binding::Automatic(CLIENT)));
    assert_eq!(r.message.yiaddr, CLIENT);
    assert!(r.infinite_lease);
    // The reply carries no lease time of its own.
    assert!(!r.message.options.contains(code::LEASE_TIME));
}

#[test]
fn zero_ciaddr_and_no_entry_discards_but_a_known_ciaddr_is_answered() {
    assert_eq!(
        answer(&cfg(), rx(), &req(), Binding::None),
        Outcome::Discard(Discard::NoAddress)
    );
    let mut m = req();
    m.ciaddr = CLIENT;
    let r = reply(answer(&cfg(), rx(), &m, Binding::None));
    assert_eq!(r.message.ciaddr, CLIENT, "RFC 1542 5.3: ciaddr preserved");
    assert_eq!(r.message.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(r.addressing.dest_ip, CLIENT);
}

#[test]
fn port_68_and_every_non_67_port_is_discarded_even_for_a_dhcp_message() {
    for port in [68, 0, 1067] {
        let rx = Received {
            dest_port: port,
            datagram_len: 300,
        };
        assert_eq!(
            answer(&cfg(), rx, &req(), Binding::Static(CLIENT)),
            Outcome::Discard(Discard::WrongPort(port))
        );
        let mut d = req();
        d.options.set(code::MESSAGE_TYPE, vec![1]);
        assert_eq!(
            answer(&cfg(), rx, &d, Binding::Static(CLIENT)),
            Outcome::Discard(Discard::WrongPort(port))
        );
    }
}

#[test]
fn consistency_checks_discard_a_reply_op_and_a_short_datagram() {
    let mut m = req();
    m.op = Op::Reply;
    assert_eq!(
        answer(&cfg(), rx(), &m, Binding::Static(CLIENT)),
        Outcome::Discard(Discard::Inconsistent)
    );
    let short = Received {
        dest_port: 67,
        datagram_len: 299,
    };
    assert_eq!(
        answer(&cfg(), short, &req(), Binding::Static(CLIENT)),
        Outcome::Discard(Discard::Inconsistent)
    );
    let long = Received {
        dest_port: 67,
        datagram_len: 576,
    };
    assert!(matches!(
        answer(&cfg(), long, &req(), Binding::Static(CLIENT)),
        Outcome::Reply(_)
    ));
}

#[test]
fn a_misconfigured_server_discards_rather_than_reply_with_siaddr_zero() {
    let mut c = cfg();
    c.server_addr = Ipv4Addr::UNSPECIFIED;
    assert_eq!(
        answer(&c, rx(), &req(), Binding::Static(CLIENT)),
        Outcome::Discard(Discard::BadConfig)
    );
    let mut c = cfg();
    c.boot_file = vec![b'x'; 128];
    assert_eq!(
        answer(&c, rx(), &req(), Binding::Static(CLIENT)),
        Outcome::Discard(Discard::BadConfig)
    );
    c.boot_file = vec![b'x'; 127];
    assert!(matches!(
        answer(&c, rx(), &req(), Binding::Static(CLIENT)),
        Outcome::Reply(_)
    ));
}

#[test]
fn the_broadcast_flag_is_read_from_the_request() {
    // Erratum 544: BOOTREQUEST carries the flag.
    let mut m = req();
    m.flags = 0x8000;
    let r = reply(answer(&cfg(), rx(), &m, Binding::Static(CLIENT)));
    assert_eq!(r.addressing.dest_ip, Ipv4Addr::BROADCAST);
    assert_eq!(r.addressing.dest_port, 68);
    assert!(r.addressing.broadcast_bit);
    assert_eq!(r.message.flags, 0x8000);
    let r = reply(answer(&cfg(), rx(), &req(), Binding::Static(CLIENT)));
    assert_eq!(r.addressing.dest_ip, CLIENT);
    assert!(!r.addressing.broadcast_bit);
}

#[test]
fn the_broadcast_flag_is_preserved_through_a_relay() {
    for flags in [0u16, 0x8000] {
        let mut m = req();
        m.flags = flags;
        m.giaddr = RELAY;
        let r = reply(answer(&cfg(), rx(), &m, Binding::Static(CLIENT)));
        assert_eq!(r.addressing.dest_ip, RELAY);
        assert_eq!(r.addressing.dest_port, 67);
        assert_eq!(r.addressing.broadcast_bit, flags != 0);
        assert_eq!(r.message.flags, flags);
        assert_eq!(r.message.giaddr, RELAY);
    }
}

#[test]
fn the_delivery_table_of_rfc_1542_5_4() {
    let z = Ipv4Addr::UNSPECIFIED;
    // ciaddr non-zero: ciaddr, port 68, whatever giaddr and B are.
    for (g, b) in [(z, false), (z, true), (RELAY, false), (RELAY, true)] {
        let a = reply_addressing(CLIENT, g, b, CLIENT);
        assert_eq!((a.dest_ip, a.dest_port), (CLIENT, 68));
    }
    // giaddr non-zero: giaddr, port 67.
    for b in [false, true] {
        let a = reply_addressing(z, RELAY, b, CLIENT);
        assert_eq!((a.dest_ip, a.dest_port), (RELAY, 67));
    }
    let a = reply_addressing(z, z, false, CLIENT);
    assert_eq!((a.dest_ip, a.dest_port), (CLIENT, 68));
    let a = reply_addressing(z, z, true, CLIENT);
    assert_eq!((a.dest_ip, a.dest_port), (Ipv4Addr::BROADCAST, 68));
    // No yiaddr to unicast to: broadcast is allowed.
    let a = reply_addressing(z, z, false, z);
    assert_eq!(a.dest_ip, Ipv4Addr::BROADCAST);
}

#[test]
fn a_cookieless_request_is_bootp_and_gets_an_answer() {
    let mut m = req();
    m.has_cookie = false;
    assert!(is_bootp(&m));
    let r = reply(answer(&cfg(), rx(), &m, Binding::Static(CLIENT)));
    assert_eq!(r.message.yiaddr, CLIENT);
}
