//! Row `dhcp4.options.overload`: option 52 (RFC 2132 section 9.3; RFC 2131 section 4.1 and
//! table 3).

mod common;

use common::raw_v4;
use dhcpkit::v4::options::{OptionField, StrictError, parse_area};
use dhcpkit::v4::{FIXED_LEN, Message, Op, Options};
use dhcpkit::{DecodeError, EncodeError};

/// Options field `main`, with `file` and `sname` starting at their first octet.
fn packet(main: &[u8], file: &[u8], sname: &[u8]) -> Vec<u8> {
    let mut b = raw_v4(main);
    b[108..108 + file.len()].copy_from_slice(file);
    b[44..44 + sname.len()].copy_from_slice(sname);
    b
}

const FILE: &[u8] = &[12, 1, b'f', 255];
const SNAME: &[u8] = &[12, 1, b's', 255];

#[test]
fn the_value_says_which_fields_hold_options() {
    // Option 12 starts in `options`; the order is options, then file, then sname.
    let read = |v: u8| {
        // A field that is not overloaded holds a name.
        let file: &[u8] = if v == 2 { b"boot" } else { FILE };
        let sname: &[u8] = if v == 1 { b"host" } else { SNAME };
        let b = packet(&[12, 1, b'm', 52, 1, v, 255], file, sname);
        let m = Message::decode_strict(&b).unwrap();
        assert!(!m.options.contains(52));
        (m.options.get(12).unwrap().to_vec(), m.file, m.sname)
    };
    assert_eq!(read(1), (b"mf".to_vec(), vec![], b"host".to_vec()));
    assert_eq!(read(2), (b"ms".to_vec(), b"boot".to_vec(), vec![]));
    assert_eq!(read(3), (b"mfs".to_vec(), vec![], vec![]));
    for v in [0, 4] {
        let b = packet(&[52, 1, v, 255], FILE, SNAME);
        assert_eq!(Message::decode(&b), Err(DecodeError::BadOverload(v)));
    }
}

#[test]
fn without_option_52_the_fields_are_not_read_as_options() {
    let m = Message::decode(&packet(&[255], FILE, SNAME)).unwrap();
    assert!(m.options.is_empty());
    assert_eq!(m.file, FILE);
    assert_eq!(m.sname, SNAME);
}

#[test]
fn every_field_in_use_ends_with_end_and_is_padded() {
    let main = [52, 1, 3, 255];
    assert!(Message::decode_strict(&packet(&main, FILE, SNAME)).is_ok());
    let cases = [
        (
            packet(&[52, 1, 3], FILE, SNAME),
            StrictError::MissingEnd(OptionField::Options),
        ),
        (
            packet(&main, &[12, 1, b'f'], SNAME),
            StrictError::MissingEnd(OptionField::File),
        ),
        (
            packet(&main, FILE, &[12, 1, b's']),
            StrictError::MissingEnd(OptionField::Sname),
        ),
        (
            packet(&main, &[255, 0, 7], SNAME),
            StrictError::TrailingData(OptionField::File),
        ),
        (
            packet(&main, FILE, &[255, 7]),
            StrictError::TrailingData(OptionField::Sname),
        ),
    ];
    for (b, want) in cases {
        assert_eq!(Message::decode_strict(&b), Err(want));
    }
}

#[test]
fn no_option_crosses_a_field_boundary() {
    // Lengths that would fit in the datagram but not in the field.
    for (file, sname) in [(&[12, 200][..], &[255][..]), (&[255][..], &[12, 63][..])] {
        let b = packet(&[52, 1, 3, 255], file, sname);
        assert_eq!(Message::decode(&b), Err(DecodeError::OptionTruncated(12)));
    }
}

#[test]
fn a_second_level_of_overload_is_refused() {
    let nested = [52, 1, 2, 255];
    let cases = [
        (packet(&[52, 1, 1, 255], &nested, SNAME), OptionField::File),
        (packet(&[52, 1, 2, 255], FILE, &nested), OptionField::Sname),
    ];
    for (b, field) in cases {
        assert_eq!(
            Message::decode_strict(&b),
            Err(StrictError::NestedOverload(field))
        );
        // `decode` does not follow it: `sname` is not read a second time.
        let m = Message::decode(&b).unwrap();
        assert!(!m.options.contains(52));
    }
}

fn reply(message_type: u8, fill: usize) -> Message {
    let mut m = Message::new(Op::Reply);
    m.options.set(53, [message_type]);
    m.options.set(56, vec![b'm'; fill]);
    m
}

#[test]
fn encode_fills_the_fields_as_the_rules_say() {
    let m = reply(2, 200);
    let b = m.encode(300).unwrap();
    assert_eq!(&b[FIXED_LEN..FIXED_LEN + 3], &[52, 1, 3]);
    assert_eq!(Message::decode_strict(&b).unwrap(), m);
    let mut all = Options::new();
    for (area, field) in [(&b[108..236], "file"), (&b[44..108], "sname")] {
        assert_eq!(area[0], 56, "{field} starts with an option");
        parse_area(area, &mut all).unwrap();
    }
}

#[test]
fn offer_and_ack_overload_and_nak_never_does() {
    for t in [2, 5] {
        let m = reply(t, 120);
        let b = m.encode(300).unwrap();
        assert_eq!(b[FIXED_LEN], 52, "type {t}");
        assert_eq!(Message::decode_strict(&b).unwrap(), m);
    }
    let nak = reply(6, 120);
    assert_eq!(nak.encode(300), Err(EncodeError::TooLarge));
    let b = nak.encode(576).unwrap();
    assert_eq!(b[FIXED_LEN], 53);
    assert!(b[44..236].iter().all(|&o| o == 0));
}

#[test]
fn a_received_overloaded_nak_fails_the_strict_reading() {
    let b = packet(&[53, 1, 6, 52, 1, 1, 255], FILE, b"");
    assert_eq!(Message::decode_strict(&b), Err(StrictError::OverloadInNak));
    assert!(Message::decode(&b).is_ok());
}
