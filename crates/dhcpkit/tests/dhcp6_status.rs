//! Row `dhcp6.status`: RFC 9915 sections 7.5, 21.13 (table 3), appendix A.

use dhcpkit::error::DecodeError;
use dhcpkit::v6::{IaNa, Message, MessageType, Opt, StatusCode, code};

#[test]
fn layout_is_code_then_unterminated_text() {
    assert_eq!(code::STATUS_CODE, 13);
    let s = StatusCode::new(0x0102, "h\u{e9}").unwrap();
    assert_eq!(s.encode(), [1, 2, b'h', 0xc3, 0xa9]);
    assert_eq!(StatusCode::decode(&s.encode()).unwrap(), s);
    assert_eq!(StatusCode::decode(&[0, 0]).unwrap().message, "");
    for short in [&[][..], &[0]] {
        assert_eq!(
            StatusCode::decode(short),
            Err(DecodeError::Truncated("status code"))
        );
    }
    assert_eq!(StatusCode::new(0, "nul\0"), None);
}

#[test]
fn table_3_values_and_names() {
    let table = [
        (StatusCode::SUCCESS, 0, "Success"),
        (StatusCode::UNSPEC_FAIL, 1, "UnspecFail"),
        (StatusCode::NO_ADDRS_AVAIL, 2, "NoAddrsAvail"),
        (StatusCode::NO_BINDING, 3, "NoBinding"),
        (StatusCode::NOT_ON_LINK, 4, "NotOnLink"),
        (StatusCode::NO_PREFIX_AVAIL, 6, "NoPrefixAvail"),
    ];
    for (constant, value, name) in table {
        assert_eq!(constant, value);
        assert_eq!(StatusCode::new(value, "").unwrap().name(), Some(name));
    }
}

#[test]
fn unknown_values_are_kept() {
    for v in [7u16, 255, 0xffff] {
        let s = StatusCode::decode(&[v.to_be_bytes()[0], v.to_be_bytes()[1], b'x']).unwrap();
        assert_eq!((s.status, s.name(), s.is_obsolete()), (v, None, false));
        assert_eq!(StatusCode::new(v, "x"), Some(s));
    }
}

/// Appendix A: `UseMulticast` is obsolete; not a live value.
#[test]
fn use_multicast_is_not_live() {
    let s = StatusCode::decode(&[0, 5]).unwrap();
    assert_eq!((s.status, s.name(), s.is_obsolete()), (5, None, true));
    assert_eq!(StatusCode::new(5, ""), None);
}

/// 7.5 and 21.13: absent means Success, in a message or inside an option.
#[test]
fn absent_means_success() {
    let mut m = Message::new(MessageType::Reply, [0; 3]);
    assert_eq!(m.status().unwrap().status, 0);
    let mut ia = IaNa::request(1, vec![]);
    assert_eq!(ia.status().unwrap().status, 0);

    let s = Opt::new(code::STATUS_CODE, [0, 1, b'n', b'o']);
    ia.options.push(s.clone());
    assert_eq!(ia.status().unwrap().message, "no");
    // Inside the IA only: the message itself still reads Success.
    m.options.push(Opt::new(code::IA_NA, ia.encode().unwrap()));
    assert_eq!(m.status().unwrap().status, 0);
    m.options.push(s);
    assert_eq!(m.status().unwrap().status, 1);
}

/// A present but short Status Code is not read as Success.
#[test]
fn a_short_status_option_is_an_error() {
    assert!(StatusCode::from_options(&[Opt::new(code::STATUS_CODE, [0])]).is_err());
}
