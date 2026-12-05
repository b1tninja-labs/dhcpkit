//! Row `dhcp4.interop.windows`, option 250 only: [MS-DHCPE] 2.2.9 (Microsoft's
//! long-option continuation; not RFC 3396). Where the text is silent the tests
//! pin the conservative behaviour documented in `dhcpkit::v4::msft`.

use dhcpkit::DecodeError;
use dhcpkit::v4::msft::{
    CONTINUATION, ContinuationError, DEFAULT_MAX_LEN, fold, parse_items, split,
};

fn item(c: u8, n: usize, fill: u8) -> (u8, Vec<u8>) {
    (c, vec![fill; n])
}

/// Serialise items as an option area, END-terminated.
fn wire(items: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (c, d) in items {
        out.push(*c);
        out.push(u8::try_from(d.len()).unwrap());
        out.extend_from_slice(d);
    }
    out.push(255);
    out
}

#[test]
fn the_600_octet_example_is_255_255_90() {
    // [MS-DHCPE] 2.2.9: 600 bytes -> 255, then 250 with 255, then 250 with 90.
    let data: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
    let pieces = split(&[(67, data.clone())], DEFAULT_MAX_LEN).unwrap();
    let lens: Vec<_> = pieces.iter().map(|(c, d)| (*c, d.len())).collect();
    assert_eq!(lens, [(67, 255), (250, 255), (250, 90)]);
    assert_eq!(fold(&pieces, DEFAULT_MAX_LEN).unwrap(), [(67, data)]);
}

#[test]
fn exactly_255_is_not_split_and_256_is() {
    let a = split(&[item(12, 255, 1)], DEFAULT_MAX_LEN).unwrap();
    assert_eq!(a.len(), 1);
    let b = split(&[item(12, 256, 1)], DEFAULT_MAX_LEN).unwrap();
    assert_eq!(
        b.iter().map(|(c, d)| (*c, d.len())).collect::<Vec<_>>(),
        [(12, 255), (250, 1)]
    );
}

#[test]
fn round_trip_through_the_wire_with_neighbours() {
    let items = vec![item(53, 1, 5), item(67, 700, 7), item(6, 8, 9)];
    let bytes = wire(&split(&items, DEFAULT_MAX_LEN).unwrap());
    let parsed = parse_items(&bytes).unwrap();
    assert_eq!(fold(&parsed, DEFAULT_MAX_LEN).unwrap(), items);
}

#[test]
fn parse_items_keeps_repeated_codes_apart() {
    // Unlike parse_area, the 250 pieces stay in wire order.
    let bytes = [250, 1, 1, 250, 1, 2, 255];
    assert_eq!(
        parse_items(&bytes).unwrap(),
        [(250, vec![1]), (250, vec![2])]
    );
    assert_eq!(
        parse_items(&[67, 3, 1]),
        Err(DecodeError::OptionTruncated(67))
    );
}

#[test]
fn a_250_first_has_nothing_to_continue() {
    assert_eq!(
        fold(&[item(250, 3, 0)], DEFAULT_MAX_LEN),
        Err(ContinuationError::Orphan(0))
    );
}

#[test]
fn a_250_after_a_short_piece_is_refused() {
    // The text says 255 octets precede the first 250; a shorter option was complete.
    let items = [item(67, 100, 1), item(250, 5, 2)];
    assert_eq!(
        fold(&items, DEFAULT_MAX_LEN),
        Err(ContinuationError::ShortPredecessor(1))
    );
    // A short middle 250 piece also ends the chain.
    let items = [item(67, 255, 1), item(250, 10, 2), item(250, 5, 3)];
    assert_eq!(
        fold(&items, DEFAULT_MAX_LEN),
        Err(ContinuationError::ShortPredecessor(2))
    );
}

#[test]
fn interleaved_codes_continue_the_immediately_preceding_option() {
    // 67(255), 12(255), 250 -> the 250 belongs to 12, and 67 is not extended.
    let items = [item(67, 255, 1), item(12, 255, 2), item(250, 4, 3)];
    let out = fold(&items, DEFAULT_MAX_LEN).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].1.len(), 255);
    assert_eq!(out[1].1.len(), 259);
}

#[test]
fn a_chain_over_the_cap_is_refused() {
    let items = [item(67, 255, 1), item(250, 255, 1), item(250, 255, 1)];
    assert_eq!(fold(&items, 600), Err(ContinuationError::TooLong(67)));
    assert_eq!(fold(&items, 764), Err(ContinuationError::TooLong(67)));
    assert!(fold(&items, 765).is_ok());
    assert_eq!(
        split(&[item(67, 766, 0)], 765),
        Err(ContinuationError::TooLong(67))
    );
}

#[test]
fn split_refuses_reserved_codes() {
    // A caller item with code 250 would be read back as a continuation.
    for c in [0u8, CONTINUATION, 255] {
        assert_eq!(
            split(&[item(c, 1, 0)], DEFAULT_MAX_LEN),
            Err(ContinuationError::ReservedCode(c))
        );
    }
}

#[test]
fn empty_options_survive() {
    let items = [(43u8, vec![])];
    let s = split(&items, DEFAULT_MAX_LEN).unwrap();
    assert_eq!(s, items);
    assert_eq!(fold(&s, DEFAULT_MAX_LEN).unwrap(), items);
}
