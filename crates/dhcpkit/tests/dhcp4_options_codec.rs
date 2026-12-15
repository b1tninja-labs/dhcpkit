//! Row `dhcp4.options.codec`: the options area after the cookie (RFC 2132 sections 2, 3.1 and
//! 3.2). `decode` stays lenient; `decode_strict` tells the four faults apart.

mod common;

use common::raw_v4;
use dhcpkit::DecodeError;
use dhcpkit::v4::options::{OptionField, StrictError};
use dhcpkit::v4::{FIXED_LEN, Message, Op};

fn strict(area: &[u8]) -> Result<Message, StrictError> {
    Message::decode_strict(&raw_v4(area))
}

#[test]
fn pad_end_and_code_length_value() {
    let m = strict(&[0, 0, 12, 2, b'h', b'i', 0, 80, 0, 255, 0, 0]).unwrap();
    let got: Vec<_> = m.options.iter().collect();
    assert_eq!(got, [(12, &b"hi"[..]), (80, &[][..])]);
}

#[test]
fn unknown_options_are_raw_bytes_in_wire_order() {
    let area = [224, 2, 0, 255, 7, 1, 9, 130, 3, 255, 0, 1, 255];
    let m = strict(&area).unwrap();
    let got: Vec<_> = m.options.iter().collect();
    assert_eq!(
        got,
        [(224, &[0, 255][..]), (7, &[9][..]), (130, &[255, 0, 1][..])]
    );
    let wire = m.encode(576).unwrap();
    assert_eq!(&wire[FIXED_LEN..FIXED_LEN + area.len()], &area);
}

#[test]
fn a_missing_cookie_is_its_own_error() {
    let mut b = raw_v4(&[255]);
    b[236] = 0;
    assert_eq!(Message::decode_strict(&b), Err(StrictError::MissingCookie));
    assert_eq!(
        Message::decode_strict(&b[..236]),
        Err(StrictError::MissingCookie)
    );
}

#[test]
fn a_missing_end_is_its_own_error() {
    let e = Err(StrictError::MissingEnd(OptionField::Options));
    assert_eq!(strict(&[]), e);
    assert_eq!(strict(&[53, 1, 1]), e);
    assert_eq!(strict(&[53, 1, 1, 0]), e);
}

#[test]
fn a_length_past_the_buffer_is_its_own_error() {
    for area in [&[12][..], &[12, 5, b'a'], &[12, 5, b'a', 255]] {
        assert_eq!(
            strict(area),
            Err(StrictError::Decode(DecodeError::OptionTruncated(12))),
            "{area:?}"
        );
        assert_eq!(
            Message::decode(&raw_v4(area)),
            Err(DecodeError::OptionTruncated(12))
        );
    }
}

#[test]
fn data_after_end_is_its_own_error() {
    for area in [&[255, 1][..], &[53, 1, 1, 255, 0, 0, 12]] {
        assert_eq!(
            strict(area),
            Err(StrictError::TrailingData(OptionField::Options)),
            "{area:?}"
        );
        // The lenient reading is unchanged.
        assert!(Message::decode(&raw_v4(area)).is_ok());
    }
}

#[test]
fn what_encode_writes_passes_the_strict_reading() {
    let mut m = Message::new(Op::Reply);
    assert!(Message::decode_strict(&m.encode(300).unwrap()).is_ok());
    m.options.set(53, [2]);
    m.options.set(56, vec![b'm'; 120]);
    let wire = m.encode(300).unwrap();
    assert_eq!(Message::decode_strict(&wire).unwrap(), m);
}
