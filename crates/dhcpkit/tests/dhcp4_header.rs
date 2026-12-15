//! Row `dhcp4.header`: the fixed BOOTP-format header (RFC 2131 section 2, figure 1 and table 1;
//! RFC 951 section 3; RFC 1542 section 2.1).

mod common;

use std::net::Ipv4Addr;

use common::raw_v4;
use dhcpkit::v4::{FIXED_LEN, HEADER_LEN, MIN_PACKET, Message, Op};
use dhcpkit::{DecodeError, EncodeError};

/// A 300-octet reply with a distinct value in every header field, laid out by offset.
fn wire() -> Vec<u8> {
    let mut b = vec![0u8; MIN_PACKET];
    b[..4].copy_from_slice(&[2, 7, 16, 3]); // op htype hlen hops
    b[4..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]); // xid
    b[8..10].copy_from_slice(&[0x55, 0x66]); // secs
    b[10..12].copy_from_slice(&[0x80, 0x01]); // flags
    b[12..16].copy_from_slice(&[10, 1, 0, 1]); // ciaddr
    b[16..20].copy_from_slice(&[10, 2, 0, 2]); // yiaddr
    b[20..24].copy_from_slice(&[10, 3, 0, 3]); // siaddr
    b[24..28].copy_from_slice(&[10, 4, 0, 4]); // giaddr
    for (i, o) in (1u8..).zip(&mut b[28..44]) {
        *o = i; // chaddr
    }
    b[44..107].fill(b's'); // sname: 63 octets and a NUL
    b[108..235].fill(b'f'); // file: 127 octets and a NUL
    b[236..241].copy_from_slice(&[99, 130, 83, 99, 255]);
    b
}

#[test]
fn every_field_is_decoded_from_its_offset() {
    let m = Message::decode(&wire()).unwrap();
    assert_eq!((m.op, m.htype, m.hlen, m.hops), (Op::Reply, 7, 16, 3));
    assert_eq!((m.xid, m.secs, m.flags), (0x1122_3344, 0x5566, 0x8001));
    assert_eq!(m.ciaddr, Ipv4Addr::new(10, 1, 0, 1));
    assert_eq!(m.yiaddr, Ipv4Addr::new(10, 2, 0, 2));
    assert_eq!(m.siaddr, Ipv4Addr::new(10, 3, 0, 3));
    assert_eq!(m.giaddr, Ipv4Addr::new(10, 4, 0, 4));
    assert_eq!(
        m.chaddr,
        core::array::from_fn(|i| u8::try_from(i + 1).unwrap())
    );
    assert_eq!(m.sname, [b's'; 63]);
    assert_eq!(m.file, [b'f'; 127]);
    assert!(m.has_cookie);
}

#[test]
fn encode_gives_back_the_same_octets() {
    let b = wire();
    assert_eq!(Message::decode(&b).unwrap().encode(576).unwrap(), b);
}

#[test]
fn sname_and_file_end_at_the_first_nul_and_must_leave_room_for_it() {
    let mut b = wire();
    b[46] = 0;
    b[110] = 0;
    let m = Message::decode(&b).unwrap();
    assert_eq!((&m.sname[..], &m.file[..]), (&b"ss"[..], &b"ff"[..]));
    let mut m = Message::new(Op::Reply);
    m.sname = vec![b's'; 64];
    assert_eq!(m.encode(576), Err(EncodeError::FieldTooLong("sname")));
    m.sname.clear();
    m.file = vec![b'f'; 128];
    assert_eq!(m.encode(576), Err(EncodeError::FieldTooLong("file")));
}

#[test]
fn the_cookie_is_looked_for_after_the_header() {
    let good = raw_v4(&[53, 1, 1, 255]);
    let m = Message::decode(&good).unwrap();
    assert!(m.has_cookie);
    assert_eq!(m.options.get(53), Some(&[1][..]));
    for i in HEADER_LEN..FIXED_LEN {
        let mut b = good.clone();
        b[i] ^= 1;
        let m = Message::decode(&b).unwrap();
        assert!(!m.has_cookie && m.options.is_empty(), "octet {i}");
    }
}

#[test]
fn hlen_above_chaddr_is_an_error_both_ways() {
    let mut b = wire();
    b[2] = 17;
    assert_eq!(Message::decode(&b), Err(DecodeError::BadHlen(17)));
    let mut m = Message::new(Op::Reply);
    m.hlen = 17;
    assert_eq!(m.encode(576), Err(EncodeError::FieldTooLong("hlen")));
    m.hlen = 16;
    assert!(m.encode(576).is_ok());
}

#[test]
fn a_datagram_shorter_than_the_header_is_an_error() {
    let b = wire();
    for cut in 0..HEADER_LEN {
        assert_eq!(
            Message::decode(&b[..cut]),
            Err(DecodeError::Truncated("BOOTP header")),
            "cut {cut}"
        );
    }
    assert!(Message::decode(&b[..HEADER_LEN]).is_ok());
}

#[test]
fn the_bootp_minimum_is_a_separate_check_and_larger_messages_are_accepted() {
    let mut b = wire();
    assert!(Message::meets_bootp_minimum(&b));
    assert!(!Message::meets_bootp_minimum(&b[..299]));
    // A SHOULD: decode itself does not discard a short message.
    assert!(Message::decode(&b[..299]).is_ok());
    b.resize(1500, 0);
    assert!(Message::meets_bootp_minimum(&b));
    assert_eq!(Message::decode(&b).unwrap().xid, 0x1122_3344);
}
