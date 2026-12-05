//! `parse_area` is public: a caller parses an option area that has no magic cookie, such as the
//! encapsulated sub-options of option 43 (RFC 2132 section 8.4), with the same bounds checks.

use dhcpkit::DecodeError;
use dhcpkit::v4::Options;
use dhcpkit::v4::options::parse_area;

#[test]
fn a_cookieless_area_parses_with_pad_end_and_repeats_concatenated() {
    let mut o = Options::default();
    // pad, code 6 len 2, code 6 len 1 (repeat), end, trailing byte after end is ignored
    parse_area(&[0, 6, 2, 1, 2, 6, 1, 3, 255, 9], &mut o).unwrap();
    assert_eq!(o.get(6), Some(&[1, 2, 3][..]));
}

#[test]
fn a_length_past_the_buffer_is_truncated_not_a_panic() {
    let mut o = Options::default();
    assert_eq!(
        parse_area(&[6, 5, 1], &mut o),
        Err(DecodeError::OptionTruncated(6))
    );
    assert_eq!(
        parse_area(&[6], &mut o),
        Err(DecodeError::OptionTruncated(6))
    );
}
