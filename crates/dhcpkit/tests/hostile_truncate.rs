//! `kit.hostile.truncate`: every parser, given every prefix of a valid input,
//! returns an error or a shorter reading and never panics.
//!
//! The parsers and their fixtures are in `corpus`. A fixture states, for each
//! prefix length, whether the framing allows a reading, and how many items it
//! holds. So a parser that accepts a cut inside an item (an off-by-one in a
//! bound), or refuses a cut at an item boundary, fails here as well as one
//! that panics.

mod corpus;

use corpus::{Verdict, fixtures, targets};

fn registry() -> std::collections::BTreeMap<&'static str, corpus::Target> {
    targets().into_iter().map(|t| (t.name, t)).collect()
}

#[test]
fn every_prefix_of_every_fixture_meets_its_verdict() {
    let reg = registry();
    let mut runs = 0usize;
    for fx in fixtures() {
        let target = reg
            .get(fx.target)
            .unwrap_or_else(|| panic!("no target {}", fx.target));
        // The whole fixture is valid for its target.
        let whole = (target.run)(&fx.bytes);
        assert!(whole.is_some(), "{} / {}: whole input", fx.target, fx.label);
        for cut in 0..=fx.bytes.len() {
            let got = (target.run)(&fx.bytes[..cut]);
            runs += 1;
            let ctx = format!(
                "{} / {} cut {cut} of {}",
                fx.target,
                fx.label,
                fx.bytes.len()
            );
            match (fx.verdict)(cut) {
                Verdict::Err => assert_eq!(got, None, "{ctx}: must be refused"),
                Verdict::Ok(None) => assert!(got.is_some(), "{ctx}: must be read"),
                Verdict::Ok(Some(n)) => assert_eq!(got, Some(n), "{ctx}: items read"),
                Verdict::Free => {}
            }
        }
        // The whole input is never refused by a verdict that says Err for it.
        assert!(
            !matches!((fx.verdict)(fx.bytes.len()), Verdict::Err),
            "{}",
            fx.label
        );
    }
    assert!(runs > 3000, "only {runs} prefixes ran");
}

#[test]
fn every_target_has_a_fixture() {
    let have: std::collections::BTreeSet<_> = fixtures().iter().map(|f| f.target).collect();
    for t in targets() {
        assert!(have.contains(t.name), "target {} has no fixture", t.name);
    }
}

#[test]
fn every_suffix_and_every_window_of_every_fixture_is_safe() {
    // Truncation from the front: a datagram that begins mid-structure.
    let reg = registry();
    for fx in fixtures() {
        let target = &reg[fx.target];
        for start in 0..fx.bytes.len() {
            let _ = (target.run)(&fx.bytes[start..]);
        }
        // And a window cut from both ends, for the short fixtures.
        if fx.bytes.len() <= 64 {
            for start in 0..fx.bytes.len() {
                for end in start..=fx.bytes.len() {
                    let _ = (target.run)(&fx.bytes[start..end]);
                }
            }
        }
    }
}

#[test]
fn every_prefix_of_every_fixture_is_safe_for_every_parser() {
    // A prefix of a v6 message is not a v4 packet, but nothing may panic when
    // the wrong parser reads it either.
    let all = targets();
    for fx in fixtures() {
        for cut in 0..=fx.bytes.len() {
            for t in &all {
                let _ = (t.run)(&fx.bytes[..cut]);
            }
        }
    }
}

#[test]
fn a_v4_header_prefix_is_truncated_below_236_and_a_reading_from_there() {
    use dhcpkit::DecodeError;
    use dhcpkit::v4::{HEADER_LEN, Message};
    let full = Message::new(dhcpkit::v4::Op::Request)
        .encode(300)
        .expect("a bare message encodes");
    for cut in 0..HEADER_LEN {
        assert!(
            matches!(
                Message::decode(&full[..cut]),
                Err(DecodeError::Truncated(_))
            ),
            "cut {cut}"
        );
    }
    // From the end of the fixed header the bootp reading is allowed, with
    // or without a whole cookie.
    for cut in HEADER_LEN..=full.len() {
        assert!(Message::decode(&full[..cut]).is_ok(), "cut {cut}");
    }
}

#[test]
fn a_v6_header_prefix_is_truncated_below_four() {
    use dhcpkit::DecodeError;
    use dhcpkit::v6::{Message, MessageType};
    let full = Message::new(MessageType::Solicit, [1, 2, 3])
        .encode()
        .unwrap();
    for cut in 0..4 {
        assert!(matches!(
            Message::decode(&full[..cut]),
            Err(DecodeError::Truncated(_))
        ));
    }
    assert!(Message::decode(&full).is_ok());
}

#[test]
fn a_prefix_of_a_relay_message_is_never_a_reading_of_a_shorter_message() {
    // Relay-forward wrapping a Solicit: unwrapping a prefix can never yield
    // the inner message as if it were whole, because the Relay Message option
    // declares its length.
    use dhcpkit::v6::relay::{RelayLayer, decode_relay, wrap};
    use dhcpkit::v6::{Message, MessageType};
    let inner = Message::new(MessageType::Solicit, [1, 2, 3])
        .encode()
        .unwrap();
    let layer = RelayLayer::forward(
        0,
        std::net::Ipv6Addr::LOCALHOST,
        std::net::Ipv6Addr::LOCALHOST,
    );
    let wrapped = wrap(&[layer], &inner).unwrap();
    for cut in 0..wrapped.len() {
        assert!(decode_relay(&wrapped[..cut]).is_err(), "cut {cut}");
    }
    assert_eq!(decode_relay(&wrapped).unwrap().inner, inner);
}
