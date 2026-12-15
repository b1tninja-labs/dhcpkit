//! Row `dhcp4.clientid`: echo (RFC 6842 section 3), lease identity (RFC 4361
//! sections 6.3 and 6.4) and the two wire forms of option 61.

use std::net::Ipv4Addr;

use dhcpkit::DecodeError;
use dhcpkit::v4::typed::{
    ClientIdentifier, Pool, ReplyKind, TypedOptions, echo_client_identifier,
    node_specific_client_identifier, server_reply,
};
use dhcpkit::v4::{Message, Op, code};
use dhcpkit::v6::duid::Duid;

const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const KINDS: [ReplyKind; 3] = [ReplyKind::Offer, ReplyKind::Ack, ReplyKind::Nak];

fn request(mac: u8, id: Option<&[u8]>) -> Message {
    let mut m = Message::new(Op::Request);
    m.chaddr[..6].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
    if let Some(id) = id {
        m.options.set(code::CLIENT_ID, id);
    }
    m
}

fn over_wire(m: &Message) -> Message {
    Message::decode(&m.encode(1500).unwrap()).unwrap()
}

#[test]
fn a_sent_identifier_comes_back_unaltered_in_offer_ack_and_nak() {
    // Ordinary, too short to be legal, and long enough to be split in two.
    let long = vec![0xAB; 300];
    for id in [&[0u8, 1, 0, 255][..], &[7], &[], &long] {
        for kind in KINDS {
            let got = over_wire(&server_reply(
                &over_wire(&request(1, Some(id))),
                kind,
                SERVER,
            ));
            assert_eq!(got.options.get(code::CLIENT_ID), Some(id), "{kind:?}");
        }
    }
}

#[test]
fn an_identifier_the_client_did_not_send_is_never_added() {
    let req = request(1, None);
    for kind in KINDS {
        let got = over_wire(&server_reply(&req, kind, SERVER));
        assert!(!got.options.contains(code::CLIENT_ID), "{kind:?}");
    }
    // Even one a caller had put there.
    let mut reply = req.reply_skeleton();
    reply.options.set(code::CLIENT_ID, [1, 2]);
    echo_client_identifier(&mut reply, &req);
    assert!(!reply.options.contains(code::CLIENT_ID));
}

#[test]
fn the_identifier_keys_the_lease_and_chaddr_is_the_fallback() {
    let mut pool = Pool::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 9),
        100,
        10,
    )
    .unwrap();
    let mut lease = |m: &Message| pool.offer(&m.client_key(), None, 0).unwrap();
    // Same identifier, another interface: same client.
    let a = lease(&request(1, Some(&[0, 9])));
    assert_eq!(lease(&request(2, Some(&[0, 9]))), a);
    // Same hardware, another identifier: another client.
    let b = lease(&request(1, Some(&[0, 8])));
    assert_ne!(b, a);
    // No identifier: keyed by the hardware address.
    let c = lease(&request(1, None));
    assert!(c != a && c != b);
    assert_eq!(lease(&request(1, None)), c);
    assert_ne!(lease(&request(3, None)), c);
}

#[test]
fn node_specific_form_is_type_255_iaid_duid() {
    let duid = Duid::ll(1, &[2, 0, 0, 0, 0, 1]).unwrap();
    let value = node_specific_client_identifier([1, 2, 3, 4], &duid);
    assert_eq!(value, [255, 1, 2, 3, 4, 0, 3, 0, 1, 2, 0, 0, 0, 0, 1]);
    assert_eq!(
        ClientIdentifier::parse(&value),
        Ok(ClientIdentifier::NodeSpecific {
            iaid: [1, 2, 3, 4],
            duid
        })
    );
    // Cut inside the IAID, the DUID type, and an empty DUID body.
    for cut in [2, 4, 5, 6, 7] {
        assert!(ClientIdentifier::parse(&value[..cut]).is_err(), "cut {cut}");
    }
    assert!(ClientIdentifier::parse(&value[..8]).is_ok());
}

#[test]
fn legacy_form_is_an_opaque_type_and_value_of_two_octets_or_more() {
    assert_eq!(
        ClientIdentifier::parse(&[1, 0xAA]),
        Ok(ClientIdentifier::Legacy {
            kind: 1,
            value: &[0xAA]
        })
    );
    assert_eq!(
        ClientIdentifier::parse(&[0, b'h', b'i']),
        Ok(ClientIdentifier::Legacy {
            kind: 0,
            value: b"hi"
        })
    );
    for short in [&[][..], &[1], &[255]] {
        assert!(matches!(
            ClientIdentifier::parse(short),
            Err(DecodeError::BadLength { .. })
        ));
    }
    let req = request(1, Some(&[1]));
    assert!(req.options.client_identifier().is_err());
}
