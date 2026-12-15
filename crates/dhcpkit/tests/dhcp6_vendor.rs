//! Row `dhcp6.vendor`: RFC 9915 sections 21.15, 21.16, 21.17.

#![allow(clippy::assert_is_empty)]

use dhcpkit::error::DecodeError;
use dhcpkit::v6::opts::{
    MessageOptions, VendorClass, VendorOpts, encode_user_classes, parse_user_classes,
};
use dhcpkit::v6::{Message, MessageType, Opt};

const USER: &[u8] = &[0, 2, b'h', b'i', 0, 1, b'x'];
const CLASS: &[u8] = &[0, 0, 1, 0x37, 0, 2, b'h', b'i', 0, 0];
const OPTS: &[u8] = &[0, 0, 1, 0x37, 0, 1, 0, 2, 9, 8, 0, 2, 0, 0];

fn msg() -> Message {
    Message::new(MessageType::Solicit, [0; 3])
}

/// 21.15: 2-octet-length items and no enterprise number.
#[test]
fn user_class_wire_form() {
    assert_eq!(
        parse_user_classes(USER).unwrap(),
        [b"hi".to_vec(), b"x".to_vec()]
    );
    let mut m = msg();
    m.set_user_classes(&[b"hi", b"x"]).unwrap();
    assert_eq!(m.get(15), Some(USER));
    assert_eq!(m.user_classes().unwrap().unwrap().len(), 2);
    assert_eq!(msg().user_classes(), Ok(None));
}

/// 21.16: enterprise number then length-prefixed items.
#[test]
fn vendor_class_wire_form() {
    let c = VendorClass::decode(CLASS).unwrap();
    assert_eq!(c.enterprise, 311);
    assert_eq!(c.items, [b"hi".to_vec(), vec![]]);
    assert_eq!(c.encode().unwrap(), CLASS);
}

/// 21.17: enterprise number then code/length/value with 2+2 octet headers.
#[test]
fn vendor_opts_wire_form() {
    let o = VendorOpts::decode(OPTS).unwrap();
    assert_eq!(o.enterprise, 311);
    assert_eq!(o.options, [Opt::new(1, [9, 8]), Opt::new(2, [])]);
    assert_eq!(o.encode().unwrap(), OPTS);
}

#[test]
fn every_prefix_truncation() {
    for n in 0..=USER.len() {
        let r = parse_user_classes(&USER[..n]);
        assert_eq!(r.is_ok(), n == 4 || n == 7, "user {n}");
    }
    for n in 0..=CLASS.len() {
        let r = VendorClass::decode(&CLASS[..n]);
        assert_eq!(r.is_ok(), n == 8 || n == 10, "class {n}");
    }
    for n in 0..=OPTS.len() {
        let r = VendorOpts::decode(&OPTS[..n]);
        assert_eq!(r.is_ok(), n == 4 || n == 10 || n == 14, "opts {n}");
    }
}

#[test]
fn hostile_lengths() {
    assert!(parse_user_classes(&[0xff, 0xff, 0]).is_err());
    assert!(VendorClass::decode(&[0, 0, 0, 1, 0xff, 0xff, 0]).is_err());
    assert_eq!(
        VendorOpts::decode(&[0, 0, 0, 1, 0, 7, 0xff, 0xff, 0]),
        Err(DecodeError::OptionTruncated(7))
    );
    assert!(parse_user_classes(&vec![0; 65536]).is_err());
    assert!(VendorClass::decode(&vec![0; 65536]).is_err());
    assert!(VendorOpts::decode(&vec![0; 65536]).is_err());
    assert!(encode_user_classes(&[vec![0; 65533]]).is_ok());
    assert!(encode_user_classes(&[vec![0; 65534]]).is_err());
    assert!(encode_user_classes(&[vec![0; 40_000], vec![0; 40_000]]).is_err());
    assert!(encode_user_classes::<Vec<u8>>(&[]).is_err());
    let big = VendorClass {
        enterprise: 1,
        items: vec![vec![0; 65530]],
    };
    assert!(big.encode().is_err());
    let empty = VendorClass {
        enterprise: 1,
        items: vec![],
    };
    assert!(empty.encode().is_err());
    let big = VendorOpts {
        enterprise: 1,
        options: vec![Opt::new(1, vec![0; 65530])],
    };
    assert!(big.encode().is_err());
}

fn class(enterprise: u32, item: &[u8]) -> VendorClass {
    VendorClass {
        enterprise,
        items: vec![item.to_vec()],
    }
}

fn opts(enterprise: u32, code: u16) -> VendorOpts {
    VendorOpts {
        enterprise,
        options: vec![Opt::new(code, [])],
    }
}

/// 21.16, 21.17: at most one instance of each option per enterprise number.
#[test]
fn one_instance_per_enterprise() {
    let mut m = msg();
    m.set_vendor_class(&class(1, b"a")).unwrap();
    m.set_vendor_class(&class(2, b"b")).unwrap();
    m.set_vendor_class(&class(1, b"c")).unwrap();
    assert_eq!(
        m.vendor_classes().unwrap(),
        [class(1, b"c"), class(2, b"b")]
    );
    m.set_vendor_opts(&opts(1, 1)).unwrap();
    m.set_vendor_opts(&opts(2, 1)).unwrap();
    m.set_vendor_opts(&opts(1, 2)).unwrap();
    assert_eq!(m.vendor_opts().unwrap(), [opts(1, 2), opts(2, 1)]);
    assert_eq!(m.options.len(), 4);

    let dup = DecodeError::InvalidValue("repeated enterprise number");
    let mut m = msg();
    for item in [b"a", b"b"] {
        m.options
            .push(Opt::new(16, class(5, item).encode().unwrap()));
        m.options.push(Opt::new(17, opts(5, 1).encode().unwrap()));
    }
    assert_eq!(m.vendor_classes(), Err(dup.clone()));
    assert_eq!(m.vendor_opts(), Err(dup));
    // Writing repairs the duplicate.
    m.set_vendor_class(&class(5, b"z")).unwrap();
    assert_eq!(m.vendor_classes().unwrap(), [class(5, b"z")]);
    m.options.push(Opt::new(16, [0]));
    assert!(m.vendor_classes().is_err());
}

/// The strings of a boot client are opaque items, kept byte for byte.
#[test]
fn boot_client_strings_are_not_interpreted() {
    for s in [&b"PXEClient"[..], b"HTTPClient", b"\xff\x00"] {
        let c = class(343, s);
        assert_eq!(VendorClass::decode(&c.encode().unwrap()).unwrap(), c);
    }
}
