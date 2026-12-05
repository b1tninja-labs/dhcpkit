//! Row `dhcp6.duid`: RFC 9915 sections 11, 11.1 to 11.5, 21.2, 21.3.

use dhcpkit::error::DecodeError;
use dhcpkit::v6::duid::{Duid, DuidView, MessageDuid};
use dhcpkit::v6::{Message, MessageType};
use std::collections::HashSet;

fn raw(t: u16, n: usize) -> Vec<u8> {
    let mut v = t.to_be_bytes().to_vec();
    v.extend(vec![0xab; n]);
    v
}

/// 11.1: the body after the 2-octet type is at least 1 and at most 128.
#[test]
fn length_boundaries() {
    assert!(Duid::decode(&raw(1, 0)).is_err());
    assert!(Duid::decode(&raw(1, 1)).is_ok());
    assert!(Duid::decode(&raw(1, 128)).is_ok());
    assert_eq!(
        Duid::decode(&raw(1, 129)),
        Err(DecodeError::BadLength {
            what: "duid",
            len: 129
        })
    );
    assert!(Duid::from_parts(1, &[]).is_err());
    assert!(Duid::from_parts(1, &[0; 128]).is_ok());
    assert!(Duid::from_parts(1, &[0; 129]).is_err());
}

/// 11.1: prefixes shorter than type plus one octet are rejected; longer
/// prefixes of a valid DUID are valid opaque DUIDs, and a cut LLT has no view.
#[test]
fn every_prefix_truncation() {
    let full = Duid::llt(1, 7, &[1, 2, 3, 4, 5, 6]).unwrap().encode();
    for n in 0..=2 {
        assert!(Duid::decode(&full[..n]).is_err(), "prefix {n}");
    }
    for n in 3..=full.len() {
        let d = Duid::decode(&full[..n]).unwrap();
        assert_eq!(d.as_bytes(), &full[..n]);
        if n < 2 + 6 {
            assert!(d.view().is_none(), "prefix {n}");
        } else {
            assert!(d.view().is_some(), "prefix {n}");
        }
    }
}

/// 11 paragraph 2: types other than 1 to 4 are kept, never rejected.
#[test]
fn unknown_types_kept() {
    for t in [0u16, 5, 6, 0x1234, 0xffff] {
        let r = raw(t, 5);
        let d = Duid::decode(&r).unwrap();
        assert_eq!(d.duid_type(), t);
        assert_eq!(d.encode(), r);
        assert!(d.view().is_none());
    }
}

/// 11.2 Figure 4: type 1, hardware type, time, link-layer address.
#[test]
fn llt_fields() {
    let d = Duid::llt(1, 0x0102_0304, &[9, 8, 7, 6, 5, 4]).unwrap();
    assert_eq!(
        d.as_bytes(),
        &[0, 1, 0, 1, 1, 2, 3, 4, 9, 8, 7, 6, 5, 4][..]
    );
    assert_eq!(
        d.view(),
        Some(DuidView::Llt {
            hardware_type: 1,
            time: 0x0102_0304,
            link_layer: &[9, 8, 7, 6, 5, 4]
        })
    );
}

/// 11.3 Figure 6: the example DUID-EN with enterprise number 32473.
#[test]
fn en_example() {
    let wire = [0, 2, 0, 0, 126, 217, 12, 192, 132, 211, 3, 0, 9, 18];
    let d = Duid::decode(&wire).unwrap();
    assert_eq!(
        d.view(),
        Some(DuidView::En {
            enterprise: 32473,
            identifier: &[12, 192, 132, 211, 3, 0, 9, 18]
        })
    );
    assert_eq!(Duid::en(32473, &wire[6..]).unwrap(), d);
}

/// 11.4 Figure 7: type 3, hardware type, link-layer address.
#[test]
fn ll_fields() {
    let d = Duid::ll(1, &[1, 2, 3, 4, 5, 6]).unwrap();
    assert_eq!(d.as_bytes(), &[0, 3, 0, 1, 1, 2, 3, 4, 5, 6][..]);
    assert_eq!(
        d.view(),
        Some(DuidView::Ll {
            hardware_type: 1,
            link_layer: &[1, 2, 3, 4, 5, 6]
        })
    );
}

/// 11.5 Figure 8: type 4 and 16 octets; another length has no UUID view but is kept.
#[test]
fn uuid_exactly_16() {
    let d = Duid::uuid([7; 16]);
    assert_eq!(d.as_bytes().len(), 18);
    assert_eq!(d.view(), Some(DuidView::Uuid(&[7; 16])));
    for n in [1, 15, 17, 128] {
        let d = Duid::decode(&raw(4, n)).unwrap();
        assert!(d.view().is_none(), "{n}");
    }
}

/// 11 paragraph 2: equality and hashing compare raw bytes only.
#[test]
fn identity_is_raw_bytes() {
    let a = Duid::ll(1, &[1, 2, 3, 4, 5, 6]).unwrap();
    let b = Duid::decode(a.as_bytes()).unwrap();
    let c = Duid::ll(1, &[1, 2, 3, 4, 5, 7]).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
    let set: HashSet<Duid> = [a.clone(), b, c].into_iter().collect();
    assert_eq!(set.len(), 2);
    assert!(set.contains(&a));
}

/// 21.2 and 21.3: option data is the DUID; round trip through a message.
#[test]
fn message_round_trip() {
    let c = Duid::llt(1, 99, &[1, 2, 3, 4, 5, 6]).unwrap();
    let s = Duid::uuid([3; 16]);
    let mut m = Message::new(MessageType::Solicit, [1, 2, 3]);
    assert_eq!(m.client_duid(), Ok(None));
    assert_eq!(m.server_duid(), Ok(None));
    m.set_client_duid(&c);
    m.set_server_duid(&s);
    let wire = m.encode().unwrap();
    let back = Message::decode(&wire).unwrap();
    assert_eq!(back.client_duid(), Ok(Some(c)));
    assert_eq!(back.server_duid(), Ok(Some(s)));
}

/// 21.2: an invalid Client Identifier surfaces as an error, not a panic.
#[test]
fn message_bad_identifier() {
    let mut m = Message::new(MessageType::Solicit, [0; 3]);
    m.set(1, vec![0, 1]);
    assert!(m.client_duid().is_err());
    m.set(2, raw(1, 129));
    assert!(m.server_duid().is_err());
}
