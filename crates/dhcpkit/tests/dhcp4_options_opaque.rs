//! Row `dhcp4.options.opaque`: options 43, 60, 66 and 67 are bytes (RFC 2132 sections 8.4, 9.4,
//! 9.5 and 9.13). `Options::get` is the accessor that returns them.

mod common;

use std::fs;
use std::path::Path;

use common::raw_v4;
use dhcpkit::v4::{Message, Op, code};

const OPAQUE: [u8; 4] = [
    code::VENDOR_SPECIFIC,
    code::VENDOR_CLASS,
    code::TFTP_SERVER_NAME,
    code::BOOTFILE_NAME,
];

#[test]
fn values_are_carried_byte_for_byte() {
    assert_eq!(OPAQUE, [43, 60, 66, 67]);
    // Not text, not sub-options: NULs, 255, a length that runs past the value, a trailing NUL.
    let value = [0u8, 255, 6, 200, 1, 0x80, 0];
    let mut m = Message::new(Op::Reply);
    for c in OPAQUE {
        m.options.set(c, value);
    }
    let back = Message::decode(&m.encode(576).unwrap()).unwrap();
    for c in OPAQUE {
        assert_eq!(back.options.get(c), Some(&value[..]), "option {c}");
    }
}

#[test]
fn a_value_that_is_no_valid_sub_option_list_still_decodes() {
    let m = Message::decode_strict(&raw_v4(&[43, 2, 6, 200, 255])).unwrap();
    assert_eq!(m.options.get(43), Some(&[6, 200][..]));
}

fn scan(dir: &Path, seen: &mut usize) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            scan(&p, seen);
        } else {
            *seen += 1;
            let text = fs::read_to_string(&p).unwrap().to_ascii_lowercase();
            // `PXEClient` and any PXE sub-option parser would both name it.
            assert!(!text.contains("pxe"), "{} names PXE", p.display());
        }
    }
}

#[test]
fn the_library_names_no_boot_protocol() {
    let mut seen = 0;
    scan(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut seen,
    );
    assert!(seen >= 5, "found only {seen} source files");
}
