//! Boundary tests added by the mutation sweep for the `DHCPv6` codec: the
//! exact edges of the 16-bit option length (RFC 9915 section 21.1) and of
//! the fixed-size structures.

#![allow(clippy::assert_is_empty)]

use dhcpkit::error::DecodeError;
use dhcpkit::v6::{IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code};
use std::net::Ipv6Addr;

#[test]
fn the_option_length_cap_is_exactly_65535() {
    let mut m = Message::new(MessageType::Solicit, [0; 3]);
    m.set(1, vec![0u8; 65_535]);
    let b = m.encode().unwrap();
    assert_eq!(b.len(), 4 + 4 + 65_535);
    assert_eq!(Message::decode(&b).unwrap(), m);
    m.set(1, vec![0u8; 65_536]);
    assert!(m.encode().is_err());
}

#[test]
fn a_nested_option_over_the_cap_refuses_to_encode() {
    let ia = |n: usize| IaNa {
        iaid: 1,
        t1: 0,
        t2: 0,
        options: vec![Opt::new(code::STATUS_CODE, vec![0u8; n])],
    };
    assert!(ia(65_535).encode().is_ok());
    assert!(ia(65_536).encode().is_err());
    let addr = |n: usize| IaAddr {
        addr: Ipv6Addr::LOCALHOST,
        preferred: 0,
        valid: 0,
        options: vec![Opt::new(code::STATUS_CODE, vec![0u8; n])],
    };
    assert!(addr(65_535).encode().is_ok());
    assert!(addr(65_536).encode().is_err());
}

#[test]
fn header_and_option_header_boundaries() {
    // Four octets is a message with no options; three is truncated.
    assert!(Message::decode(&[1, 0, 0, 0]).unwrap().options.is_empty());
    assert!(matches!(
        Message::decode(&[1, 0, 0]),
        Err(DecodeError::Truncated(_))
    ));
    // An option header of three octets is cut short; four is an empty option.
    assert!(Message::decode(&[1, 0, 0, 0, 0, 1, 0]).is_err());
    assert_eq!(
        Message::decode(&[1, 0, 0, 0, 0, 1, 0, 0])
            .unwrap()
            .options
            .len(),
        1
    );
    // A declared length one over the remaining data is refused.
    assert_eq!(
        Message::decode(&[1, 0, 0, 0, 0, 1, 0, 2, 9]).unwrap_err(),
        DecodeError::OptionTruncated(1)
    );
}

#[test]
fn status_code_needs_two_octets_and_round_trips() {
    assert!(StatusCode::decode(&[0]).is_err());
    let s = StatusCode::decode(&[0, 2]).unwrap();
    assert_eq!(s.status, 2);
    assert_eq!(s.message, "");
    assert_eq!(StatusCode::decode(&s.encode()).unwrap(), s);
}
