//! Row `dhcp6.oro`: RFC 9915 sections 18.3, 21.7, 21.17, 21.23.

#![allow(clippy::assert_is_empty)]

use dhcpkit::error::DecodeError;
use dhcpkit::v6::opts::{
    MessageOptions, ORO_FORBIDDEN, encode_oro, oro_required, parse_oro, select_reply_options,
};
use dhcpkit::v6::{Message, MessageType, Opt, code};

fn msg(t: MessageType) -> Message {
    Message::new(t, [1, 2, 3])
}

/// 21.7: option-code 6, option-len 2 * number of codes, network byte order.
#[test]
fn hand_built_wire_form() {
    let wire = [1u8, 1, 2, 3, 0, 6, 0, 4, 0, 23, 0, 59];
    let m = Message::decode(&wire).unwrap();
    assert_eq!(m.option_request().unwrap(), Some(vec![23, 59]));
    let mut built = msg(MessageType::Solicit);
    built.set_option_request(&[23, 59]).unwrap();
    assert_eq!(built.encode().unwrap(), wire);
    assert_eq!(msg(MessageType::Solicit).option_request(), Ok(None));
}

#[test]
fn every_prefix_truncation() {
    let full = encode_oro(&[17, 23, 24, 32]).unwrap();
    for n in 0..=full.len() {
        let r = parse_oro(&full[..n]);
        if n % 2 == 0 {
            assert_eq!(r.unwrap().len(), n / 2, "prefix {n}");
        } else {
            assert_eq!(
                r,
                Err(DecodeError::BadLength {
                    what: "option request",
                    len: n
                })
            );
        }
    }
}

#[test]
fn hostile_lengths() {
    assert!(parse_oro(&vec![0; 65534]).is_ok());
    assert!(parse_oro(&vec![0; 65536]).is_err());
    assert!(encode_oro(&vec![23; 32767]).is_ok());
    assert!(encode_oro(&vec![23; 32768]).is_err());
    // An option-len past the datagram never reaches the parser.
    assert!(Message::decode(&[1, 0, 0, 0, 0, 6, 0xff, 0xff, 0, 23]).is_err());
}

/// 21.7: the codes that must not be listed, by the numbers of section 21.
#[test]
fn forbidden_codes_are_refused() {
    let named = [
        1, 2, 3, 4, 25, 5, 26, 6, 8, 7, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20,
    ];
    assert_eq!(ORO_FORBIDDEN, named);
    for c in named {
        let mut m = msg(MessageType::Solicit);
        assert_eq!(
            m.set_option_request(&[23, c]),
            Err(DecodeError::InvalidValue("requested option code")),
            "code {c}"
        );
        assert!(m.options.is_empty());
    }
    for c in [17, 23, 24, 59, 60, 61, 62, 82, 0xffff] {
        assert!(encode_oro(&[c]).is_ok(), "code {c}");
    }
    // A peer that lists one anyway is still parsed.
    assert_eq!(parse_oro(&[0, 1]).unwrap(), vec![1]);
}

/// 21.23: Information Refresh Time is requested in Information-request only.
#[test]
fn refresh_time_only_in_information_request() {
    let irt = code::INFORMATION_REFRESH_TIME;
    assert!(
        msg(MessageType::InformationRequest)
            .set_option_request(&[irt])
            .is_ok()
    );
    assert!(
        msg(MessageType::Solicit)
            .set_option_request(&[irt])
            .is_err()
    );
}

/// 21.7: the message types in which a client must send the option.
#[test]
fn required_message_types() {
    use MessageType as T;
    let yes = [
        T::Solicit,
        T::Request,
        T::Renew,
        T::Rebind,
        T::InformationRequest,
    ];
    let no = [
        T::Advertise,
        T::Confirm,
        T::Reply,
        T::Release,
        T::Decline,
        T::Reconfigure,
    ];
    assert!(yes.into_iter().all(oro_required));
    assert!(!no.into_iter().any(oro_required));
}

/// 18.3: a request, not a restriction. 21.17 and 21.23: two options go only to a client that asked.
#[test]
fn reply_selection() {
    let configured = [
        Opt::new(23, [0; 16]),
        Opt::new(17, [0, 0, 0, 9]),
        Opt::new(24, []),
        Opt::new(32, [0, 0, 2, 88]),
    ];
    let codes = |r: &[u16]| -> Vec<u16> {
        select_reply_options(&configured, r)
            .iter()
            .map(|o| o.code)
            .collect()
    };
    assert_eq!(codes(&[]), [23, 24]);
    assert_eq!(codes(&[23]), [23, 24]);
    assert_eq!(codes(&[17]), [23, 17, 24]);
    assert_eq!(codes(&[32, 17, 99]), [23, 17, 24, 32]);
}
