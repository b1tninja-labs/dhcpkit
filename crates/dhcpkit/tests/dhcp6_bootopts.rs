//! Row `dhcp6.bootopts`: RFC 5970 sections 3.1 to 3.4 and 4; RFC 3986 appendix A.

#![allow(clippy::assert_is_empty)]

use dhcpkit::error::DecodeError;
use dhcpkit::v6::opts::{
    MessageOptions, boot_codes_requestable, encode_boot_file_params, parse_boot_file_params,
    parse_boot_file_url, reply_arch_types,
};
use dhcpkit::v6::{Message, MessageType, Nii};

const URL: &str = "tftp://[2001:db8::1]:69/boot/x.efi";

fn msg(t: MessageType) -> Message {
    Message::new(t, [0; 3])
}

#[test]
fn round_trip_on_the_wire() {
    let mut m = msg(MessageType::Reply);
    m.set_boot_file_url(URL).unwrap();
    m.set_boot_file_params(&["root=/dev/x", "", "q"]).unwrap();
    m.set_boot_arch_types(&[16, 7]).unwrap();
    let nii = Nii {
        kind: 1,
        major: 3,
        minor: 16,
    };
    m.set_boot_nii(nii).unwrap();
    assert_eq!(m.get(59), Some(URL.as_bytes()));
    assert_eq!(&m.get(60).unwrap()[..4], [0, 11, b'r', b'o']);
    assert_eq!(m.get(61), Some(&[0, 16, 0, 7][..]));
    assert_eq!(m.get(62), Some(&[1, 3, 16][..]));
    let back = Message::decode(&m.encode().unwrap()).unwrap();
    assert_eq!(back.boot_file_url(), Ok(Some(URL)));
    assert_eq!(
        back.boot_file_params().unwrap().unwrap(),
        ["root=/dev/x", "", "q"]
    );
    assert_eq!(back.boot_arch_types(), Ok(Some(vec![16, 7])));
    assert_eq!(back.boot_nii(), Ok(Some(nii)));
    let none = msg(MessageType::Reply);
    assert_eq!(none.boot_file_url(), Ok(None));
    assert_eq!(none.boot_arch_types(), Ok(None));
}

/// 3.1: an RFC 3986 URI, IPv6 hosts in brackets, not NUL-terminated.
#[test]
fn urls() {
    for good in [
        URL,
        "http://boot.example.com/a%20b?x=1&y=/?#frag",
        "https://user:pw@192.0.2.1:8080",
        "http://[::ffff:192.0.2.1]/",
        "http://[v7.a:b]/",
        "tftp://host",
        "file:///srv/boot",
        "urn:isbn:0",
        "x+y-z.1:",
    ] {
        assert_eq!(parse_boot_file_url(good.as_bytes()), Ok(good), "{good}");
    }
    for bad in [
        "boot.efi",
        "/srv/boot.efi",
        "//host/path",
        "1tp://h",
        "ht tp://h",
        "http://h/a b",
        "http://h/\0",
        "http://h/x\0",
        "http://h/\u{e9}",
        "http://h/%",
        "http://h/%2",
        "http://h/%zz",
        "http://h/#a#b",
        "http://h/[x]",
        "tftp://2001:db8::1/boot",
        "http://[2001:db8::1/",
        "http://[2001:db8::g]/",
        "http://[192.0.2.1]/",
        "http://[fe80::1%25eth0]/",
        "http://[::1]x/",
        "http://[v.a]/",
        "http://h:8a/",
        "http://a@b@c/",
        "http://a[@h/",
    ] {
        assert_eq!(
            parse_boot_file_url(bad.as_bytes()),
            Err(DecodeError::InvalidValue("boot file URL")),
            "{bad}"
        );
        let mut m = msg(MessageType::Reply);
        assert!(m.set_boot_file_url(bad).is_err());
        assert!(m.options.is_empty());
    }
    assert!(parse_boot_file_url(b"http://\xff/").is_err());
}

#[test]
fn url_every_prefix_and_hostile_lengths() {
    let full = URL.as_bytes();
    // Shortest prefix that is a URI: "tftp:". A cut inside the brackets is not one.
    let open = URL.find('[').unwrap();
    let close = URL.find(']').unwrap();
    for n in 0..=full.len() {
        let ok = parse_boot_file_url(&full[..n]).is_ok();
        let cut_literal = n > open && n <= close;
        // "tftp:/" and "tftp://" are a path and an empty authority.
        let port_ok = n >= 5 && !cut_literal;
        assert_eq!(ok, port_ok, "prefix {n}");
    }
    assert!(parse_boot_file_url(b"").is_err());
    let mut long = b"a:".to_vec();
    long.resize(65535, b'x');
    assert!(parse_boot_file_url(&long).is_ok());
    long.push(b'x');
    assert!(matches!(
        parse_boot_file_url(&long),
        Err(DecodeError::BadLength { .. })
    ));
}

/// 3.2: repeated u16 length and UTF-8 string, order preserved.
#[test]
fn params_every_prefix_truncation() {
    let full = encode_boot_file_params(&["ab", "", "c"]).unwrap();
    assert_eq!(full, [0, 2, b'a', b'b', 0, 0, 0, 1, b'c']);
    for n in 0..=full.len() {
        let r = parse_boot_file_params(&full[..n]);
        let count = match n {
            0 => 0,
            4 => 1,
            6 => 2,
            9 => 3,
            _ => {
                assert!(r.is_err(), "prefix {n}");
                continue;
            }
        };
        assert_eq!(r.unwrap(), ["ab", "", "c"][..count]);
    }
}

#[test]
fn params_hostile() {
    assert!(parse_boot_file_params(&[0xff, 0xff, b'a']).is_err());
    assert_eq!(
        parse_boot_file_params(&[0, 1, 0xff]),
        Err(DecodeError::InvalidValue("boot file parameter"))
    );
    assert!(parse_boot_file_params(&vec![0; 65536]).is_err());
    assert!(encode_boot_file_params(&["x".repeat(65533)]).is_ok());
    assert!(encode_boot_file_params(&["x".repeat(65534)]).is_err());
}

/// 3.3: even, non-zero length; 3.4: exactly three octets.
#[test]
fn arch_and_nii_lengths() {
    let full = [0, 16, 0, 7];
    for n in 0..=full.len() {
        let mut m = msg(MessageType::Solicit);
        m.set(61, &full[..n]);
        assert_eq!(m.boot_arch_types().is_ok(), n == 2 || n == 4, "arch {n}");
    }
    for n in 0..=5 {
        let mut m = msg(MessageType::Solicit);
        m.set(62, vec![1; n]);
        assert_eq!(m.boot_nii().is_ok(), n == 3, "nii {n}");
    }
    let mut m = msg(MessageType::Solicit);
    assert!(m.set_boot_arch_types(&[]).is_err());
    assert!(m.set_boot_arch_types(&vec![7; 32768]).is_err());
    assert!(m.options.is_empty());
    assert!(m.set_boot_arch_types(&vec![7; 32767]).is_ok());
}

/// 3.3: a reply lists only queried types, in descending priority.
#[test]
fn server_lists_only_queried_types() {
    assert_eq!(
        reply_arch_types(&[16, 7, 9, 7], &[7, 16, 11]),
        Some(vec![16, 7])
    );
    assert_eq!(reply_arch_types(&[16], &[7]), None);
    assert_eq!(reply_arch_types(&[], &[7]), None);
}

/// 4: the message types that carry the options, and those whose ORO may list them.
#[test]
fn placement() {
    use MessageType as T;
    let nii = Nii {
        kind: 1,
        major: 0,
        minor: 0,
    };
    for t in [
        T::Solicit,
        T::Advertise,
        T::Request,
        T::Renew,
        T::Rebind,
        T::InformationRequest,
        T::Reply,
    ] {
        let mut m = msg(t);
        assert!(m.set_boot_file_url(URL).is_ok(), "{t:?}");
        assert!(m.set_boot_nii(nii).is_ok(), "{t:?}");
    }
    for t in [T::Confirm, T::Release, T::Decline, T::Reconfigure] {
        let mut m = msg(t);
        assert!(m.set_boot_file_url(URL).is_err(), "{t:?}");
        assert!(m.set_boot_file_params(&["a"]).is_err(), "{t:?}");
        assert!(m.set_boot_arch_types(&[7]).is_err(), "{t:?}");
        assert!(m.set_boot_nii(nii).is_err(), "{t:?}");
        assert!(m.options.is_empty());
        m.set(59, URL.as_bytes());
        m.set(60, [0, 0]);
        m.set(61, [0, 7]);
        m.set(62, [1, 0, 0]);
        assert!(m.boot_file_url().is_err(), "{t:?}");
        assert!(m.boot_file_params().is_err(), "{t:?}");
        assert!(m.boot_arch_types().is_err(), "{t:?}");
        assert!(m.boot_nii().is_err(), "{t:?}");
    }
    let requestable = [
        T::Solicit,
        T::Request,
        T::Renew,
        T::Rebind,
        T::InformationRequest,
        T::Reconfigure,
    ];
    assert!(requestable.into_iter().all(boot_codes_requestable));
    for t in [T::Advertise, T::Reply, T::Confirm, T::Release, T::Decline] {
        assert!(!boot_codes_requestable(t), "{t:?}");
    }
}
