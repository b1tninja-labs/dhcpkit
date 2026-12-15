//! Row `dhcp4.relayinfo`: Relay Agent Information (option 82), RFC 3046
//! sections 2.0, 2.2 and 3.1, RFC 6607 sections 7.2 and 8.

use dhcpkit::DecodeError;
use dhcpkit::v4::relay_info::{
    EchoOutcome, EchoPolicy, OPTION_CODE, RelayAgentInfo, SUBOPT_CIRCUIT_ID, SUBOPT_REMOTE_ID,
    SubOptionError, echo_into,
};
use dhcpkit::v4::{FIXED_LEN, Message, Op, code};

fn request_with(value: &[u8]) -> Message {
    let mut m = Message::new(Op::Request);
    m.options.set(code::MESSAGE_TYPE, vec![1]);
    m.options.set(OPTION_CODE, value.to_vec());
    m
}

fn sample() -> Vec<u8> {
    // circuit id "ab", remote id "xyz", unknown sub-option 200 with no value,
    // unknown sub-option 7 out of code order.
    vec![1, 2, b'a', b'b', 2, 3, b'x', b'y', b'z', 200, 0, 7, 1, 0xff]
}

/// RFC 3046 2.0: the field is a sequence of SubOpt/Length/Value tuples; the
/// decoded list re-encodes to the same octets, order included (sub-options
/// need not be in code order), and a zero-length value is legal.
#[test]
fn decode_encode_round_trip_byte_exact() {
    let v = sample();
    let info = RelayAgentInfo::decode(&v).unwrap();
    assert_eq!(info.len(), 4);
    assert_eq!(info.get(SUBOPT_CIRCUIT_ID), Some(&b"ab"[..]));
    assert_eq!(info.get(SUBOPT_REMOTE_ID), Some(&b"xyz"[..]));
    assert_eq!(info.get(200), Some(&b""[..]));
    assert_eq!(info.encode(), v);
}

/// RFC 3046 2.0: "A sub-option length may be zero", and the minimum length
/// of the option is two, so a single empty sub-option is the smallest field.
#[test]
fn zero_length_value_is_legal_and_empty_field_is_not() {
    let info = RelayAgentInfo::decode(&[5, 0]).unwrap();
    assert_eq!(info.get(5), Some(&b""[..]));
    assert!(matches!(
        RelayAgentInfo::decode(&[]),
        Err(DecodeError::InvalidValue(_))
    ));
}

/// RFC 3046 2.0: no pad sub-option is defined and the field shall not be
/// terminated with 255, so neither can be decoded or built.
#[test]
fn pad_and_end_sub_options_are_refused() {
    assert!(matches!(
        RelayAgentInfo::decode(&[0, 0, 1, 1, 9]),
        Err(DecodeError::InvalidValue(_))
    ));
    assert!(matches!(
        RelayAgentInfo::decode(&[1, 1, 9, 255]),
        Err(DecodeError::InvalidValue(_))
    ));
    let mut i = RelayAgentInfo::new();
    assert_eq!(i.push(0, vec![]), Err(SubOptionError::ReservedCode(0)));
    assert_eq!(i.push(255, vec![]), Err(SubOptionError::ReservedCode(255)));
    assert_eq!(
        i.push(1, vec![0; 256]),
        Err(SubOptionError::ValueTooLong(256))
    );
    i.push(1, vec![0; 255]).unwrap();
    assert!(i.encode().ends_with(&[0]));
    assert_ne!(i.encode().last(), Some(&255));
}

/// RFC 3046 2.0: N includes all bytes of every code/length/value tuple, so
/// a decode that stops early would leave trailing octets; every strict
/// prefix of an encoded field is either an error or ends exactly on a tuple
/// boundary, and never panics.
#[test]
fn every_prefix_of_an_encoded_value() {
    let v = sample();
    let boundaries = [0usize, 4, 9, 11, 14];
    for cut in 0..=v.len() {
        let r = RelayAgentInfo::decode(&v[..cut]);
        let on_boundary = boundaries.contains(&cut) && cut != 0;
        assert_eq!(r.is_ok(), on_boundary, "cut {cut}");
        if let Ok(info) = r {
            assert_eq!(info.encode(), &v[..cut], "cut {cut}");
        }
    }
}

/// Hostile lengths: a sub-option claiming more than remains is an error
/// (not a short read), a missing length octet is an error, and nothing is
/// allocated from the claimed length.
#[test]
fn hostile_sub_option_length_is_an_error() {
    assert_eq!(
        RelayAgentInfo::decode(&[1, 255, 1, 2, 3]),
        Err(DecodeError::OptionTruncated(1))
    );
    assert_eq!(
        RelayAgentInfo::decode(&[1, 2, 9, 9, 2, 200]),
        Err(DecodeError::OptionTruncated(2))
    );
    assert!(matches!(
        RelayAgentInfo::decode(&[1, 0, 2]),
        Err(DecodeError::Truncated(_))
    ));
    // A full message carrying such an option still decodes (option 82 is
    // opaque to the message layer); the sub-option layer reports the error.
    let m = request_with(&[1, 200, 1]);
    assert!(RelayAgentInfo::decode(m.options.get(OPTION_CODE).unwrap()).is_err());
}

/// RFC 3046 2.0 and 3.1: unknown sub-options are carried unchanged and a
/// value is never parsed; arbitrary octets survive a message round trip.
#[test]
fn unknown_sub_options_survive_a_message_round_trip() {
    let v = sample();
    let m = request_with(&v);
    let wire = m.encode(576).unwrap();
    let back = Message::decode(&wire).unwrap();
    let raw = back.options.get(OPTION_CODE).unwrap();
    assert_eq!(raw, &v[..]);
    assert_eq!(RelayAgentInfo::decode(raw).unwrap().encode(), v);
}

/// RFC 3046 2.2: the server echoes the entire contents, and SHOULD copy the
/// option as the last option in the response.
#[test]
fn echo_is_whole_and_last() {
    let v = sample();
    let req = request_with(&v);
    let mut reply = req.reply_skeleton();
    reply.options.set(OPTION_CODE, vec![9, 0]); // stale value is replaced
    reply.options.set(code::MESSAGE_TYPE, vec![2]);
    reply.options.set(code::SERVER_ID, vec![10, 0, 0, 1]);
    let out = echo_into(&mut reply, &req, &EchoPolicy::new(), 576);
    assert_eq!(out, EchoOutcome::Echoed);
    assert!(out.echoed());
    assert_eq!(reply.options.get(OPTION_CODE), Some(&v[..]));
    let wire = reply.encode(576).unwrap();
    let area = &wire[FIXED_LEN..];
    let tail = [
        &[OPTION_CODE, u8::try_from(v.len()).unwrap()][..],
        &v[..],
        &[255],
    ]
    .concat();
    assert!(area.windows(tail.len()).any(|w| w == &tail[..]));
    // Everything after the echo is END or pad.
    let pos = area
        .windows(tail.len())
        .position(|w| w == &tail[..])
        .unwrap();
    assert!(area[pos + tail.len()..].iter().all(|&b| b == 0));
}

/// RFC 3046 2.2: a server that cannot copy the full field sends the reply
/// without it, and never places it in overloaded `sname` or `file`. Here the
/// other options fill the options field so that only overload would hold 82.
#[test]
fn reply_that_cannot_hold_it_is_sent_without_it() {
    let v = sample();
    let req = request_with(&v);
    let mut reply = req.reply_skeleton();
    reply.options.set(code::MESSAGE_TYPE, vec![2]);
    // 300 - 240 = 60 octets of options field; leave too little for 82, and
    // take both overflow fields so that nothing can move out of its way.
    reply.options.set(code::MESSAGE, vec![b'm'; 50]);
    reply.file = b"f".to_vec();
    reply.sname = b"s".to_vec();
    let before = reply.clone();
    let out = echo_into(&mut reply, &req, &EchoPolicy::new(), 300);
    assert_eq!(out, EchoOutcome::DoesNotFit);
    assert_eq!(reply, before);
    let wire = reply.encode(300).unwrap();
    let back = Message::decode(&wire).unwrap();
    assert!(!back.options.contains(OPTION_CODE));
    assert_eq!((&back.file[..], &back.sname[..]), (&b"f"[..], &b"s"[..]));
}

/// RFC 3046 2.2: a reply that needs overload for its own options carries 82
/// whole and last in the options field, never in `file` / `sname`; the other
/// options move there instead.
#[test]
fn kept_in_the_options_field_when_others_overload() {
    let req = request_with(&sample());
    let mut reply = req.reply_skeleton();
    reply.options.set(code::MESSAGE_TYPE, vec![2]);
    reply.options.set(code::MESSAGE, vec![b'm'; 120]);
    let out = echo_into(&mut reply, &req, &EchoPolicy::new(), 300);
    assert_eq!(out, EchoOutcome::Echoed);
    let wire = reply.encode(300).unwrap();
    assert_eq!(wire.len(), 300);
    let v = sample();
    let tail = [&[OPTION_CODE, 14][..], &v[..], &[255]].concat();
    assert!(
        wire[FIXED_LEN..].ends_with(&tail),
        "{:?}",
        &wire[FIXED_LEN..]
    );
    // Overload is in use (option 52 = file) and `file` holds no option 82.
    assert_eq!(&wire[FIXED_LEN..FIXED_LEN + 3], &[52, 1, 1]);
    let mut spilled = dhcpkit::v4::Options::new();
    dhcpkit::v4::options::parse_area(&wire[108..236], &mut spilled).unwrap();
    assert!(!spilled.contains(OPTION_CODE));
    let back = Message::decode_strict(&wire).unwrap();
    assert_eq!(back.options.get(OPTION_CODE), Some(&v[..]));
    assert_eq!(back.options.get(code::MESSAGE), Some(&[b'm'; 120][..]));
}

/// RFC 2131 table 3: a DHCPNAK has no overflow fields, so an echo that would
/// need them is left out.
#[test]
fn a_nak_never_overloads_to_make_room() {
    let req = request_with(&sample());
    let mut reply = req.reply_skeleton();
    reply.options.set(code::MESSAGE_TYPE, vec![6]);
    reply.options.set(code::MESSAGE, vec![b'm'; 50]);
    let out = echo_into(&mut reply, &req, &EchoPolicy::new(), 300);
    assert_eq!(out, EchoOutcome::DoesNotFit);
    assert!(!reply.options.contains(OPTION_CODE));
}

/// RFC 6607 8 (updating RFC 3046 2.2): the echo is complete "except if
/// otherwise specified in the definition of specific ... sub-options"; the
/// policy lists such codes. RFC 6607 7.2 shows one such case (VSS-Control is
/// not copied); no code is hard wired here.
#[test]
fn policy_excludes_listed_sub_options() {
    let req = request_with(&sample());
    let mut reply = req.reply_skeleton();
    let out = echo_into(&mut reply, &req, &EchoPolicy::excluding(&[2, 200]), 576);
    assert_eq!(out, EchoOutcome::Echoed);
    let got = RelayAgentInfo::decode(reply.options.get(OPTION_CODE).unwrap()).unwrap();
    let codes: Vec<u8> = got.iter().map(|(c, _)| c).collect();
    assert_eq!(codes, vec![1, 7]);
    // Excluding everything adds no option at all (an empty field is invalid).
    let mut reply = req.reply_skeleton();
    let all = EchoPolicy::excluding(&[1, 2, 7, 200]);
    assert_eq!(echo_into(&mut reply, &req, &all, 576), EchoOutcome::Nothing);
    assert!(!reply.options.contains(OPTION_CODE));
}

/// RFC 3046 2.2: a server MUST NOT expect relay options to always be there: a request without
/// option 82 (for example a unicast one) yields a reply without it, and a
/// malformed one is not echoed.
#[test]
fn absent_or_malformed_request_option() {
    let mut req = Message::new(Op::Request);
    req.options.set(code::MESSAGE_TYPE, vec![1]);
    let mut reply = req.reply_skeleton();
    assert_eq!(
        echo_into(&mut reply, &req, &EchoPolicy::new(), 576),
        EchoOutcome::Nothing
    );
    let bad = request_with(&[1, 200, 1]);
    let mut reply = bad.reply_skeleton();
    assert_eq!(
        echo_into(&mut reply, &bad, &EchoPolicy::new(), 576),
        EchoOutcome::Malformed
    );
    assert!(!reply.options.contains(OPTION_CODE));
}

/// A field over 255 octets would be split by the options packer (RFC 3396),
/// which is not a whole copy as the last option: it is reported as not fitting.
#[test]
fn field_over_255_octets_is_not_echoed() {
    let mut info = RelayAgentInfo::new();
    for _ in 0..3 {
        info.push(1, vec![7; 100]).unwrap();
    }
    let req = request_with(&info.encode());
    let mut reply = req.reply_skeleton();
    assert_eq!(
        echo_into(&mut reply, &req, &EchoPolicy::new(), 1500),
        EchoOutcome::DoesNotFit
    );
    assert!(!reply.options.contains(OPTION_CODE));
}
