//! Row `dhcp4.options.core`: typed accessors and builders (RFC 2132 sections
//! 3 and 9, RFC 2131 table 3).

use std::net::Ipv4Addr;

use dhcpkit::DecodeError;
use dhcpkit::v4::typed::{ReplyKind, TypedOptions, server_reply};
use dhcpkit::v4::{FIXED_LEN, Message, MessageType, Op, Options, code};

const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn with(c: u8, v: &[u8]) -> Options {
    let mut o = Options::new();
    o.set(c, v);
    o
}

fn bad_length<T: std::fmt::Debug>(r: Result<T, DecodeError>, n: usize) {
    match r {
        Err(DecodeError::BadLength { len, .. }) => assert_eq!(len, n),
        other => panic!("length {n}: {other:?}"),
    }
}

fn order(o: &Options) -> Vec<u8> {
    o.iter().map(|(c, _)| c).collect()
}

#[test]
fn every_builder_is_read_back_after_the_wire() {
    let mut m = Message::new(Op::Reply);
    let o = &mut m.options;
    o.set_dhcp_message_type(MessageType::Ack);
    o.set_subnet_mask(Ipv4Addr::new(255, 255, 255, 0));
    o.set_routers(&[B, A]).unwrap();
    o.set_dns_servers(&[A, B]).unwrap();
    o.set_host_name("host").unwrap();
    o.set_domain_name("example.test").unwrap();
    o.set_requested_address(A);
    o.set_lease_time(0x0102_0304);
    o.set_server_identifier(B);
    o.set_parameter_request_list(&[1, 3, 6]).unwrap();
    o.set_maximum_message_size(576).unwrap();
    o.set_renewal_time(5);
    o.set_rebinding_time(6);
    o.set_message_text("no").unwrap();
    o.set_client_identifier(&[1, 2]).unwrap();
    let got = Message::decode(&m.encode(1500).unwrap()).unwrap().options;
    assert_eq!(got.dhcp_message_type(), Ok(Some(MessageType::Ack)));
    assert_eq!(got.subnet_mask(), Ok(Some(Ipv4Addr::new(255, 255, 255, 0))));
    assert_eq!(got.routers(), Ok(Some(vec![B, A])), "preference order kept");
    assert_eq!(got.dns_servers(), Ok(Some(vec![A, B])));
    assert_eq!(got.host_name(), Ok(Some(&b"host"[..])));
    assert_eq!(got.domain_name(), Ok(Some(&b"example.test"[..])));
    assert_eq!(got.requested_address(), Ok(Some(A)));
    assert_eq!(got.lease_time(), Ok(Some(0x0102_0304)));
    assert_eq!(got.server_identifier(), Ok(Some(B)));
    assert_eq!(got.parameter_request_list(), Ok(Some(&[1, 3, 6][..])));
    assert_eq!(got.maximum_message_size(), Ok(Some(576)));
    assert_eq!(got.renewal_time(), Ok(Some(5)));
    assert_eq!(got.rebinding_time(), Ok(Some(6)));
    assert_eq!(got.message_text(), Ok(Some(&b"no"[..])));
    assert_eq!(got.client_identifier(), Ok(Some(&[1, 2][..])));
}

#[test]
fn absent_options_are_none() {
    let o = Options::new();
    assert_eq!(o.subnet_mask(), Ok(None));
    assert_eq!(o.routers(), Ok(None));
    assert_eq!(o.host_name(), Ok(None));
    assert_eq!(o.option_overload(), Ok(None));
    assert_eq!(o.dhcp_message_type(), Ok(None));
    assert_eq!(o.maximum_message_size(), Ok(None));
    assert_eq!(o.client_identifier(), Ok(None));
}

#[test]
fn four_octet_options_reject_every_other_length() {
    for n in [0usize, 3, 5, 8] {
        let v = vec![7u8; n];
        bad_length(with(code::SUBNET_MASK, &v).subnet_mask(), n);
        bad_length(with(code::REQUESTED_IP, &v).requested_address(), n);
        bad_length(with(code::LEASE_TIME, &v).lease_time(), n);
        bad_length(with(code::SERVER_ID, &v).server_identifier(), n);
        bad_length(with(code::RENEWAL_TIME, &v).renewal_time(), n);
        bad_length(with(code::REBINDING_TIME, &v).rebinding_time(), n);
    }
}

#[test]
fn address_lists_are_a_non_zero_multiple_of_four() {
    for n in [0usize, 3, 5, 7] {
        let v = vec![7u8; n];
        bad_length(with(code::ROUTER, &v).routers(), n);
        bad_length(with(code::DNS, &v).dns_servers(), n);
    }
    assert!(Options::new().set_routers(&[]).is_err());
    assert!(Options::new().set_dns_servers(&[]).is_err());
}

#[test]
fn names_and_message_need_one_octet_and_lose_trailing_nuls() {
    for c in [code::HOST_NAME, code::DOMAIN_NAME, code::MESSAGE] {
        let read = |v: &[u8]| {
            let o = with(c, v);
            let r = match c {
                code::HOST_NAME => o.host_name(),
                code::DOMAIN_NAME => o.domain_name(),
                _ => o.message_text(),
            };
            r.map(|x| x.unwrap().to_vec())
        };
        bad_length(read(b""), 0);
        bad_length(read(b"\0\0"), 0);
        assert_eq!(read(b"a"), Ok(b"a".to_vec()), "no NUL required");
        assert_eq!(read(b"a\0b\0\0"), Ok(b"a\0b".to_vec()), "only trailing");
        // Received bytes outside ASCII are returned, not judged.
        assert_eq!(read(&[0x82]), Ok(vec![0x82]));
    }
    for bad in ["", "a\0", "caf\u{e9}"] {
        let mut o = Options::new();
        assert!(o.set_host_name(bad).is_err(), "{bad:?}");
        assert!(o.set_domain_name(bad).is_err(), "{bad:?}");
        assert!(o.set_message_text(bad).is_err(), "{bad:?}");
        assert!(o.is_empty());
    }
}

#[test]
fn overload_and_message_type_are_exactly_one_octet() {
    for n in [0usize, 2] {
        let v = vec![1u8; n];
        bad_length(with(code::OVERLOAD, &v).option_overload(), n);
        bad_length(with(code::MESSAGE_TYPE, &v).dhcp_message_type(), n);
    }
    for v in 1u8..=3 {
        assert_eq!(with(code::OVERLOAD, &[v]).option_overload(), Ok(Some(v)));
    }
    for v in [0u8, 4] {
        assert_eq!(
            with(code::OVERLOAD, &[v]).option_overload(),
            Err(DecodeError::BadOverload(v))
        );
    }
    for v in 1u8..=8 {
        let t = with(code::MESSAGE_TYPE, &[v]).dhcp_message_type();
        assert_eq!(t.unwrap().unwrap().to_u8(), v);
    }
    for v in [0u8, 9] {
        assert!(
            with(code::MESSAGE_TYPE, &[v]).dhcp_message_type().is_err(),
            "{v}"
        );
    }
}

#[test]
fn maximum_message_size_is_two_octets_and_at_least_576() {
    for n in [0usize, 1, 3, 4] {
        bad_length(
            with(code::MAX_MESSAGE_SIZE, &vec![9; n]).maximum_message_size(),
            n,
        );
    }
    let at = |s: u16| with(code::MAX_MESSAGE_SIZE, &s.to_be_bytes()).maximum_message_size();
    assert!(at(575).is_err());
    assert_eq!(at(576), Ok(Some(576)));
    assert!(Options::new().set_maximum_message_size(575).is_err());
}

#[test]
fn parameter_list_and_client_identifier_minimums() {
    bad_length(with(55, &[]).parameter_request_list(), 0);
    assert_eq!(with(55, &[1]).parameter_request_list(), Ok(Some(&[1][..])));
    assert!(Options::new().set_parameter_request_list(&[]).is_err());
    for n in [0usize, 1] {
        bad_length(with(code::CLIENT_ID, &vec![1; n]).client_identifier(), n);
        assert!(Options::new().set_client_identifier(&vec![1; n]).is_err());
    }
}

#[test]
fn subnet_mask_is_ahead_of_router_in_either_building_order() {
    let mask = Ipv4Addr::new(255, 0, 0, 0);
    let mut o = Options::new();
    o.set_routers(&[A]).unwrap();
    o.set_lease_time(1);
    o.set_subnet_mask(mask);
    assert_eq!(order(&o), [51, 1, 3]);
    assert_eq!(o.routers(), Ok(Some(vec![A])));
    let mut o = Options::new();
    o.set_subnet_mask(mask);
    o.set_routers(&[A]).unwrap();
    assert_eq!(order(&o), [1, 3]);
    // A router put there with the raw setter is moved too.
    let mut o = with(code::ROUTER, &A.octets());
    o.set(code::SUBNET_MASK, mask.octets());
    o.set_routers(&[B]).unwrap();
    assert_eq!(order(&o), [1, 3]);
    let mut m = Message::new(Op::Reply);
    m.options = o;
    let wire = m.encode(576).unwrap();
    assert_eq!(wire[FIXED_LEN], code::SUBNET_MASK);
}

#[test]
fn an_option_with_no_data_still_carries_its_length_octet() {
    // Code 80 was defined after RFC 2132 and has a fixed length of zero.
    let mut m = Message::new(Op::Reply);
    m.options.set(80, []);
    let wire = m.encode(576).unwrap();
    assert_eq!(&wire[FIXED_LEN..FIXED_LEN + 3], &[80, 0, 255]);
    let back = Message::decode(&wire).unwrap();
    assert_eq!(back.options.get(80), Some(&[][..]));
    // Without the length octet the option is cut short, not guessed at.
    assert!(Message::decode(&wire[..=FIXED_LEN]).is_err());
}

#[test]
fn offer_ack_and_nak_carry_the_server_identifier() {
    let request = Message::new(Op::Request);
    for (kind, t) in [
        (ReplyKind::Offer, MessageType::Offer),
        (ReplyKind::Ack, MessageType::Ack),
        (ReplyKind::Nak, MessageType::Nak),
    ] {
        let r = server_reply(&request, kind, B);
        let back = Message::decode(&r.encode(576).unwrap()).unwrap();
        assert_eq!(back.op, Op::Reply);
        assert_eq!(back.message_type(), Some(t));
        assert_eq!(back.options.server_identifier(), Ok(Some(B)));
    }
}
