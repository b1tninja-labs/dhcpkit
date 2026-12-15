//! Row `dhcp6.options.dns`: RFC 3646 sections 3 to 5, RFC 9915 section 10, RFC 1035 section 3.1.

#![allow(clippy::assert_is_empty)]

use std::net::Ipv6Addr;

use dhcpkit::error::DecodeError;
use dhcpkit::v6::opts::{
    DomainName, MessageOptions, encode_dns_servers, encode_domain_list, parse_dns_servers,
    parse_domain_list,
};
use dhcpkit::v6::{Message, MessageType};

const LIST: &[u8] = b"\x07example\x03com\x00\x02lo\x00";

fn msg(t: MessageType) -> Message {
    Message::new(t, [0; 3])
}

fn addrs() -> [Ipv6Addr; 2] {
    [
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
    ]
}

/// RFC 3646 3: option 23, addresses in order of preference.
#[test]
fn servers_round_trip_in_order() {
    let mut m = msg(MessageType::Reply);
    m.set_dns_servers(&addrs()).unwrap();
    let v = m.get(23).unwrap();
    assert_eq!(v.len(), 32);
    assert_eq!(&v[..4], [0x20, 1, 0x0d, 0xb8]);
    assert_eq!((v[15], v[31]), (1, 2));
    assert_eq!(m.dns_servers().unwrap().unwrap(), addrs());
    assert_eq!(msg(MessageType::Reply).dns_servers(), Ok(None));
}

#[test]
fn servers_every_prefix_truncation() {
    let full = encode_dns_servers(&addrs()).unwrap();
    for n in 0..=full.len() {
        let r = parse_dns_servers(&full[..n]);
        if n == 16 || n == 32 {
            assert_eq!(r.unwrap(), &addrs()[..n / 16]);
        } else {
            assert_eq!(
                r,
                Err(DecodeError::BadLength {
                    what: "DNS servers",
                    len: n
                })
            );
        }
    }
}

#[test]
fn servers_hostile_lengths() {
    assert!(parse_dns_servers(&vec![0; 65536]).is_err());
    assert!(encode_dns_servers(&[]).is_err());
    assert!(encode_dns_servers(&vec![Ipv6Addr::LOCALHOST; 4095]).is_ok());
    assert!(encode_dns_servers(&vec![Ipv6Addr::LOCALHOST; 4096]).is_err());
}

/// RFC 9915 10: RFC 1035 3.1 labels, root label included.
#[test]
fn search_list_wire_form() {
    let names = parse_domain_list(LIST).unwrap();
    assert_eq!(names.len(), 2);
    assert_eq!(
        names[0].labels().collect::<Vec<_>>(),
        [&b"example"[..], b"com"]
    );
    assert_eq!(names[0], DomainName::from_dotted("example.com.").unwrap());
    assert_eq!(names[1], DomainName::from_dotted("lo").unwrap());
    assert_eq!(encode_domain_list(&names).unwrap(), LIST);
    let mut m = msg(MessageType::Advertise);
    m.set_domain_search_list(&names).unwrap();
    assert_eq!(m.get(24).unwrap(), LIST);
    assert_eq!(m.domain_search_list().unwrap().unwrap(), names);
    assert_eq!(parse_domain_list(&[]).unwrap(), []);
    assert_eq!(DomainName::from_dotted(".").unwrap().as_wire(), [0]);
}

#[test]
fn search_list_every_prefix_truncation() {
    for n in 0..=LIST.len() {
        let r = parse_domain_list(&LIST[..n]);
        match n {
            0 => assert_eq!(r.unwrap().len(), 0),
            13 => assert_eq!(r.unwrap().len(), 1),
            17 => assert_eq!(r.unwrap().len(), 2),
            _ => assert_eq!(r, Err(DecodeError::Truncated("domain name")), "prefix {n}"),
        }
    }
}

/// RFC 9915 10: compression MUST NOT be used; RFC 1035 3.1: labels to 63, names to 255 octets.
#[test]
fn search_list_hostile_names() {
    let bad = DecodeError::InvalidValue("domain name label length");
    for first in [0x40u8, 0x80, 0xc0, 0xff] {
        let mut v = vec![first; 1];
        v.extend([0; 300]);
        assert_eq!(parse_domain_list(&v), Err(bad.clone()), "{first:#x}");
    }
    // A pointer after a good label.
    assert_eq!(parse_domain_list(b"\x01a\xc0\x00"), Err(bad));
    assert!(parse_domain_list(b"\x05ab\x00").is_err());

    let name = |last: usize| {
        let mut v = Vec::new();
        for n in [63, 63, 63, last] {
            v.push(u8::try_from(n).unwrap());
            v.extend(vec![b'a'; n]);
        }
        v.push(0);
        v
    };
    assert_eq!(name(61).len(), 255);
    assert!(parse_domain_list(&name(61)).is_ok());
    assert!(parse_domain_list(&name(62)).is_err());
    let labels = |last: usize| {
        [
            vec![b'a'; 63],
            vec![b'a'; 63],
            vec![b'a'; 63],
            vec![b'a'; last],
        ]
    };
    assert_eq!(
        DomainName::from_labels(&labels(61))
            .unwrap()
            .as_wire()
            .len(),
        255
    );
    assert!(DomainName::from_labels(&labels(62)).is_err());
    assert!(DomainName::from_labels(&[vec![b'a'; 64]]).is_err());
    assert!(DomainName::from_dotted("").is_err());
    assert!(DomainName::from_dotted("a..b").is_err());
    // Hostile total length.
    assert!(parse_domain_list(&vec![0; 65535]).is_ok());
    assert!(parse_domain_list(&vec![0; 65536]).is_err());
    let many = vec![DomainName::from_labels(&labels(61)).unwrap(); 258];
    assert!(encode_domain_list(&many).is_err());
}

/// RFC 3646 5: Solicit, Advertise, Request, Renew, Rebind, Information-request and Reply only.
#[test]
fn only_in_the_named_message_types() {
    use MessageType as T;
    let yes = [
        T::Solicit,
        T::Advertise,
        T::Request,
        T::Renew,
        T::Rebind,
        T::InformationRequest,
        T::Reply,
    ];
    let names = [DomainName::from_dotted("lo").unwrap()];
    for t in yes {
        let mut m = msg(t);
        assert!(m.set_dns_servers(&addrs()).is_ok(), "{t:?}");
        assert!(m.set_domain_search_list(&names).is_ok(), "{t:?}");
    }
    for t in [T::Confirm, T::Release, T::Decline, T::Reconfigure] {
        let mut m = msg(t);
        assert!(m.set_dns_servers(&addrs()).is_err(), "{t:?}");
        assert!(m.set_domain_search_list(&names).is_err(), "{t:?}");
        assert!(m.options.is_empty());
        assert_eq!(m.dns_servers(), Ok(None));
        m.set(23, [0; 16]);
        m.set(24, LIST);
        assert!(m.dns_servers().is_err(), "{t:?}");
        assert!(m.domain_search_list().is_err(), "{t:?}");
    }
}
