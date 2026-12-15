//! Row `dhcp6.options.framing`: RFC 9915 section 21.1. Refusing a length that
//! runs past the parent is codec policy.

use dhcpkit::error::{DecodeError, EncodeError};
use dhcpkit::v6::{Message, MessageType, Opt, code};

/// Figure 12: 2 octets of code, 2 of length, then the data, no padding.
#[test]
fn code_and_length_are_two_octets_network_order() {
    let opts = [
        Opt::new(0x0102, vec![7u8; 0x0103]),
        Opt::new(0xfffe, []),
        Opt::new(1, [5]),
    ];
    let b = Opt::encode_all(&opts).unwrap();
    assert_eq!(&b[..4], [1, 2, 1, 3]);
    assert_eq!(&b[4 + 0x0103..], [0xff, 0xfe, 0, 0, 0, 1, 0, 1, 5]);
    assert_eq!(Opt::decode_all(&b).unwrap(), opts);
}

#[test]
fn length_boundary_of_two_octets() {
    let max = [Opt::new(9, vec![0; 65_535])];
    let b = Opt::encode_all(&max).unwrap();
    assert_eq!(&b[..4], [0, 9, 0xff, 0xff]);
    assert_eq!(Opt::decode_all(&b).unwrap(), max);
    assert_eq!(
        Opt::encode_all(&[Opt::new(9, vec![0; 65_536])]),
        Err(EncodeError::ValueTooLong("DHCPv6 option"))
    );
}

#[test]
fn a_length_past_the_area_or_a_partial_header_is_an_error() {
    assert_eq!(
        Opt::decode_all(&[0, 8, 0, 3, 1, 2]),
        Err(DecodeError::OptionTruncated(8))
    );
    for n in 1..4 {
        assert_eq!(
            Opt::decode_all(&[0, 8, 0, 0][..n]),
            Err(DecodeError::Truncated("DHCPv6 option header"))
        );
    }
}

/// An `IA_NA` whose nested option claims `claim` octets but holds 2, followed by
/// a further top-level option that an unbounded parser would swallow.
fn message(claim: u8) -> Vec<u8> {
    let mut b = vec![7, 0, 0, 1];
    b.extend([0, 3, 0, 18]); // IA_NA, 12 + 6
    b.extend([0; 12]);
    b.extend([0, 13, 0, claim, 0, 0]); // Status Code
    b.extend([0, 14, 0, 0]); // Rapid Commit, outside the IA_NA
    b
}

#[test]
fn nested_options_are_bounded_by_the_parent() {
    let good = Message::decode(&message(2)).unwrap();
    assert_eq!(good.checked_ia_nas().unwrap().len(), 1);
    assert_eq!(good.get(code::RAPID_COMMIT), Some(&[][..]));

    let bad = Message::decode(&message(6)).unwrap();
    assert_eq!(bad.msg_type, MessageType::Reply);
    assert_eq!(
        bad.checked_ia_nas(),
        Err(DecodeError::OptionTruncated(code::STATUS_CODE.into()))
    );
    assert_eq!(bad.ia_nas().len(), 0);
}

/// Two levels down: inside an address inside an `IA_NA`, and likewise a prefix.
#[test]
fn second_level_nesting_is_bounded_too() {
    let overrun = [0, 13, 0, 9, 0, 0];
    for (outer, inner, fixed) in [
        (code::IA_NA, code::IAADDR, 24),
        (code::IA_PD, code::IAPREFIX, 25),
    ] {
        let mut lease = vec![0; fixed];
        lease.extend(overrun);
        let mut ia = vec![0; 12];
        ia.extend(Opt::encode_all(&[Opt::new(inner, lease)]).unwrap());
        let mut m = Message::new(MessageType::Reply, [0; 3]);
        m.options.push(Opt::new(outer, ia));
        let r = if outer == code::IA_NA {
            m.checked_ia_nas()
        } else {
            m.checked_ia_pds()
        };
        assert_eq!(
            r,
            Err(DecodeError::OptionTruncated(code::STATUS_CODE.into()))
        );
    }
}
