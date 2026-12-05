//! Codec tests added by the mutation sweep: each one kills a mutant that no
//! earlier test noticed. Exact boundaries of RFC 2131 section 4.1 option
//! overload (file and sname reuse), and the lease pool.

#![allow(clippy::assert_is_empty)]

mod common;

use common::*;
use dhcpkit::EncodeError;
use dhcpkit::v4::{Leases, Message, MessageType, Op, code};

fn reply(
    opts: &[(u8, usize)],
    sname: bool,
    file: bool,
    max: usize,
) -> Result<Vec<u8>, EncodeError> {
    let mut m = Message::new(Op::Reply);
    for &(c, n) in opts {
        m.options.set(c, vec![b'x'; n]);
    }
    if sname {
        m.sname = b"s".to_vec();
    }
    if file {
        m.file = b"f".to_vec();
    }
    m.encode(max)
}

#[test]
fn an_option_that_fills_the_options_field_exactly_needs_no_overload() {
    // max 576: 336 octets of options field, one for END, so 335 for options.
    // Option 12 with 331 data octets is two pieces (255 and 76), 335 framed.
    for (sname, file) in [(false, false), (true, true), (true, false), (false, true)] {
        let bytes = reply(&[(12, 331)], sname, file, 576).expect("fits exactly");
        assert_eq!(bytes[240], 12, "no overload option first");
        let back = Message::decode(&bytes).unwrap();
        assert_eq!(back.options.get(12).unwrap().len(), 331);
        assert_eq!(back.sname.is_empty(), !sname);
        assert_eq!(back.file.is_empty(), !file);
    }
    // One more octet does overload when it can, and fails when it cannot.
    assert_eq!(
        reply(&[(12, 332)], true, true, 576).unwrap_err(),
        EncodeError::TooLarge
    );
    let bytes = reply(&[(12, 332)], false, false, 576).unwrap();
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 1]);
}

#[test]
fn a_piece_is_split_when_exactly_one_data_octet_fits() {
    // max 300: 60 octets of options field, 59 usable, 56 once the overload
    // option is announced. Option 12 takes 53 of those 56, leaving room for
    // a 2-octet header and one data octet of option 15. `sname` is in use, so
    // `file` (127 octets) has to take what is left: 39 + 2 of option 15 and
    // all 86 of option 56 is exactly 127 only if the single octet moved.
    let bytes = reply(&[(12, 51), (15, 40), (56, 84)], true, false, 300)
        .expect("fits only if the one-octet split is made");
    let back = Message::decode(&bytes).unwrap();
    assert_eq!(back.options.get(12).unwrap().len(), 51);
    assert_eq!(back.options.get(15).unwrap().len(), 40);
    assert_eq!(back.options.get(56).unwrap().len(), 84);
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 1]);
}

#[test]
fn overload_uses_the_one_spill_area_that_is_free() {
    // `file` is taken, so the overflow goes to `sname` alone (value 2); and
    // the other way round (value 1).
    let bytes = reply(&[(12, 56), (15, 40)], false, true, 300).expect("spills to sname");
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 2]);
    let back = Message::decode(&bytes).unwrap();
    assert_eq!(back.options.get(12).unwrap().len(), 56);
    assert_eq!(back.options.get(15).unwrap().len(), 40);
    assert_eq!(back.file, b"f");
    let bytes = reply(&[(12, 56), (15, 40)], true, false, 300).expect("spills to file");
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 1]);
    assert_eq!(Message::decode(&bytes).unwrap().sname, b"s");
}

#[test]
fn client_keys_do_not_collide_between_identifier_and_hardware_address() {
    // A client with no option 61 is keyed by htype and chaddr. A client that
    // sends option 61 = [htype, those same octets] must not be the same
    // client, or it could take over or release the first one's lease.
    let mut a = client(MessageType::Discover, 1);
    a.htype = 1;
    let mut b = client(MessageType::Discover, 2);
    b.htype = 1;
    let mut id = vec![1u8];
    id.extend_from_slice(&mac(1));
    b.options.set(code::CLIENT_ID, id);
    assert_ne!(a.client_key(), b.client_key());
    let mut l = Leases::new(100, 103);
    let ip_a = l.allocate(&a.client_key(), None, 0, 60).unwrap();
    let ip_b = l.allocate(&b.client_key(), None, 0, 60).unwrap();
    assert_ne!(ip_a, ip_b, "distinct clients, distinct leases");
    // And B cannot release A's lease.
    l.release(&b.client_key());
    assert_eq!(l.find(&a.client_key(), 1), Some(ip_a));
}

#[test]
fn a_repeated_offer_does_not_shorten_a_bound_lease_or_lose_an_offer() {
    // Client 1 binds the only address at t=0 for 3600 s (offer hold 60 s).
    let mut l = Leases::new(100, 100);
    let ip = l.allocate(b"1", None, 0, 60).unwrap();
    l.bind(ip, b"1", 0, 3600);
    // It asks again at t=10; that must not turn the lease into an offer.
    assert_eq!(l.allocate(b"1", None, 10, 60), Some(ip));
    assert_eq!(l.allocate(b"2", None, 200, 60), None, "bound at t=200");
    // An unbound offer, by contrast, has its hold refreshed by a repeat.
    let mut l = Leases::new(100, 100);
    assert_eq!(l.allocate(b"1", None, 0, 60), Some(100));
    assert_eq!(l.allocate(b"1", None, 50, 60), Some(100));
    assert_eq!(
        l.allocate(b"2", None, 100, 60),
        None,
        "hold refreshed to 110"
    );
    assert_eq!(l.allocate(b"2", None, 110, 60), Some(100));
}

#[test]
fn a_pool_far_smaller_than_the_demand_stays_bounded() {
    // Distinct clients far past the pool: four offers, then nothing.
    let mut l = Leases::new(100, 103);
    let mut offers = 0;
    for n in 0..2000u32 {
        if l.allocate(&n.to_be_bytes(), None, 0, 60).is_some() {
            offers += 1;
        }
    }
    assert_eq!(offers, 4, "pool of four hands out four offers");
}
