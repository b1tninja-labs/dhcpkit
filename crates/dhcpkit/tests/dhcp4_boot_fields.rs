//! Row `dhcp4.boot-fields`: `siaddr`, `file` and options 66 and 67 (RFC 2131
//! section 2, RFC 2132 sections 9.4 and 9.5).

use std::net::Ipv4Addr;

use dhcpkit::EncodeError;
use dhcpkit::v4::typed::BootProfile;
use dhcpkit::v4::{FIXED_LEN, Message, Op, code};

const NEXT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

fn profile(len: usize) -> BootProfile {
    BootProfile {
        next_server: NEXT,
        boot_file: (b'a'..=b'z').cycle().take(len).collect(),
    }
}

fn applied(p: &BootProfile) -> Message {
    let mut m = Message::new(Op::Reply);
    p.apply(&mut m).unwrap();
    m
}

#[test]
fn all_four_fields_agree_on_the_wire() {
    let p = profile(8);
    let wire = applied(&p).encode(576).unwrap();
    assert_eq!(&wire[20..24], &NEXT.octets());
    assert_eq!(&wire[108..117], b"abcdefgh\0");
    let back = Message::decode(&wire).unwrap();
    assert_eq!(back.siaddr, NEXT);
    assert_eq!(back.file, p.boot_file);
    assert_eq!(
        back.options.get(code::TFTP_SERVER_NAME),
        Some(&b"192.0.2.10"[..])
    );
    assert_eq!(
        back.options.get(code::BOOTFILE_NAME),
        Some(&p.boot_file[..])
    );
}

#[test]
fn a_name_of_127_octets_is_the_longest_in_file() {
    let m = applied(&profile(127));
    assert_eq!(m.file, profile(127).boot_file);
    assert!(m.encode(576).is_ok());
    let m = applied(&profile(128));
    assert_eq!(m.file, b"");
    assert_eq!(
        m.options.get(code::BOOTFILE_NAME),
        Some(&profile(128).boot_file[..])
    );
}

#[test]
fn an_over_long_name_goes_to_option_space_whole() {
    // Longer than one option, so also split (RFC 3396).
    for len in [128, 300] {
        let p = profile(len);
        let back = Message::decode(&applied(&p).encode(1500).unwrap()).unwrap();
        assert!(back.file.is_empty(), "{len}");
        assert_eq!(
            back.options.get(code::BOOTFILE_NAME),
            Some(&p.boot_file[..])
        );
    }
}

#[test]
fn an_over_long_name_overloads_when_the_options_field_is_small() {
    let p = profile(200);
    let wire = applied(&p).encode(300).unwrap();
    assert_eq!(wire[FIXED_LEN], code::OVERLOAD);
    let back = Message::decode(&wire).unwrap();
    assert_eq!(
        back.options.get(code::BOOTFILE_NAME),
        Some(&p.boot_file[..])
    );
}

#[test]
fn a_name_that_cannot_fit_is_an_error_not_a_prefix() {
    assert_eq!(
        applied(&profile(400)).encode(300),
        Err(EncodeError::TooLarge)
    );
}

#[test]
fn a_nul_in_the_name_is_refused_and_nothing_changes() {
    let mut m = applied(&profile(5));
    let before = m.clone();
    let p = BootProfile {
        next_server: Ipv4Addr::new(10, 0, 0, 1),
        boot_file: b"ab\0cd".to_vec(),
    };
    assert!(p.apply(&mut m).is_err());
    assert_eq!(m, before);
}

#[test]
fn applying_again_leaves_nothing_stale() {
    let mut m = applied(&profile(5));
    profile(128).apply(&mut m).unwrap();
    assert!(m.file.is_empty(), "the short name does not stay in file");
    BootProfile {
        next_server: Ipv4Addr::UNSPECIFIED,
        boot_file: Vec::new(),
    }
    .apply(&mut m)
    .unwrap();
    assert_eq!(m, Message::new(Op::Reply));
}
