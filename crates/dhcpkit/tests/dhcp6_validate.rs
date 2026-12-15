//! Row `dhcp6.validate`: RFC 9915 section 16 and 16.1 to 16.14.

use dhcpkit::v6::validate::{
    Decision, DiscardReason, Violation, validate, validate_datagram, validate_raw,
};
use dhcpkit::v6::{Message, MessageType, Opt, code};

const SID: &[u8] = &[0, 3, 0, 1, 1, 2, 3, 4, 5, 6];
const OTHER: &[u8] = &[0, 3, 0, 1, 9, 9, 9, 9, 9, 9];
const CID: &[u8] = &[0, 1, 0, 1, 7, 7, 7, 7, 0, 0, 0, 0, 1, 2];

fn cid() -> Opt {
    Opt::new(code::CLIENTID, CID)
}
fn sid(v: &[u8]) -> Opt {
    Opt::new(code::SERVERID, v)
}
fn run(t: MessageType, opts: Vec<Opt>) -> Decision {
    let mut m = Message::new(t, [1, 2, 3]);
    m.options = opts;
    validate(&m, SID)
}
fn discard(r: DiscardReason) -> Decision {
    Decision::Discard(r)
}
fn ia_na() -> Opt {
    Opt::new(code::IA_NA, [0u8; 12])
}

/// 16: unknown message type MUST be discarded; known types 1 to 11 are not unknown.
#[test]
fn unknown_message_type() {
    for t in [0u8, 14, 99, 255] {
        assert_eq!(
            validate_raw(t, &[cid()], SID),
            discard(DiscardReason::UnknownMessageType(t))
        );
    }
}

/// 16.3, 16.10, 16.11, 16.14: servers discard Advertise, Reply, Reconfigure, Relay-reply.
#[test]
fn server_never_accepts_these_types() {
    for (t, raw) in [
        (MessageType::Advertise, 2u8),
        (MessageType::Reply, 7),
        (MessageType::Reconfigure, 10),
    ] {
        // Complete with every identifier, so only the type can be the reason.
        let d = run(t, vec![cid(), sid(SID)]);
        assert_eq!(d, discard(DiscardReason::NotForServers(raw)));
    }
    assert_eq!(
        validate_raw(13, &[], SID),
        discard(DiscardReason::NotForServers(13))
    );
    assert_eq!(
        validate_datagram(&[13, 0, 0, 0], SID),
        discard(DiscardReason::NotForServers(13))
    );
}

/// 16.13: only clients discard a Relay-forward; the server unwraps it.
#[test]
fn relay_forward_is_not_discarded() {
    assert_eq!(validate_raw(12, &[], SID), Decision::Accept);
    assert_eq!(validate_datagram(&[12], SID), Decision::Accept);
}

/// 16.2, 16.5, 16.7: Solicit, Confirm and Rebind need a Client ID and must not have a Server ID.
#[test]
fn solicit_confirm_rebind() {
    for t in [
        MessageType::Solicit,
        MessageType::Confirm,
        MessageType::Rebind,
    ] {
        assert_eq!(run(t, vec![cid()]), Decision::Accept, "{t:?} valid");
        assert_eq!(
            run(t, vec![]),
            discard(DiscardReason::MissingClientId),
            "{t:?} no client id"
        );
        assert_eq!(
            run(t, vec![cid(), sid(SID)]),
            discard(DiscardReason::UnexpectedServerId),
            "{t:?} server id present, even a matching one"
        );
        assert_eq!(
            run(t, vec![cid(), sid(OTHER)]),
            discard(DiscardReason::UnexpectedServerId),
            "{t:?} other server id"
        );
    }
}

/// 16.4, 16.6, 16.8, 16.9: Request, Renew, Decline, Release need Client ID and a matching Server ID.
#[test]
fn request_renew_decline_release() {
    for t in [
        MessageType::Request,
        MessageType::Renew,
        MessageType::Decline,
        MessageType::Release,
    ] {
        assert_eq!(run(t, vec![cid(), sid(SID)]), Decision::Accept, "{t:?}");
        assert_eq!(
            run(t, vec![sid(SID)]),
            discard(DiscardReason::MissingClientId),
            "{t:?} no client id"
        );
        assert_eq!(
            run(t, vec![cid()]),
            discard(DiscardReason::MissingServerId),
            "{t:?} no server id"
        );
        assert_eq!(
            run(t, vec![cid(), sid(OTHER)]),
            discard(DiscardReason::ServerIdMismatch),
            "{t:?} wrong server id"
        );
        // A prefix or extension of our DUID is not a match.
        assert_eq!(
            run(t, vec![cid(), sid(&SID[..SID.len() - 1])]),
            discard(DiscardReason::ServerIdMismatch),
            "{t:?} short server id"
        );
        let mut long = SID.to_vec();
        long.push(0);
        assert_eq!(
            run(t, vec![cid(), sid(&long)]),
            discard(DiscardReason::ServerIdMismatch),
            "{t:?} long server id"
        );
    }
}

/// 16.12: Information-request: matching Server ID is not a discard, a different one is, an IA is.
#[test]
fn information_request() {
    let t = MessageType::InformationRequest;
    assert_eq!(run(t, vec![]), Decision::Accept, "no client id is fine");
    assert_eq!(run(t, vec![cid()]), Decision::Accept);
    assert_eq!(run(t, vec![cid(), sid(SID)]), Decision::Accept);
    assert_eq!(
        run(t, vec![cid(), sid(OTHER)]),
        discard(DiscardReason::ServerIdMismatch)
    );
    for c in [code::IA_NA, code::IA_PD] {
        assert_eq!(
            run(t, vec![cid(), Opt::new(c, [0u8; 12])]),
            discard(DiscardReason::IaInInformationRequest),
            "IA code {c}"
        );
    }
    // Discard wins over the Invalid class: an IA with a bad body is still a discard.
    assert_eq!(
        run(t, vec![Opt::new(code::IA_NA, [1u8])]),
        discard(DiscardReason::IaInInformationRequest)
    );
}

/// 16: unknown options and the obsolete `IA_TA` and Server Unicast never cause a discard or invalid.
#[test]
fn unknown_options_are_ignored() {
    for t in [
        MessageType::Solicit,
        MessageType::Request,
        MessageType::InformationRequest,
    ] {
        let mut opts = vec![cid()];
        if t == MessageType::Request {
            opts.push(sid(SID));
        }
        opts.push(Opt::new(0xfff0, [1, 2, 3]));
        opts.push(Opt::new(code::IA_TA, [0u8; 4]));
        opts.push(Opt::new(code::UNICAST, [0u8; 16]));
        opts.push(Opt::new(17, [0, 0, 0, 1])); // vendor options, unknown enterprise
        assert_eq!(run(t, opts), Decision::Accept, "{t:?}");
    }
}

/// Section 16 opening and Appendix B: a known option out of place is Invalid and UnspecFail-eligible,
/// not a discard.
#[test]
fn out_of_place_options_are_invalid() {
    let cases = [
        (MessageType::Solicit, Opt::new(code::PREFERENCE, [1])),
        (MessageType::Request, Opt::new(code::RAPID_COMMIT, [])),
        (MessageType::Confirm, Opt::new(code::ORO, [0, 23])),
        (MessageType::Renew, Opt::new(code::STATUS_CODE, [0, 0])),
        (MessageType::Rebind, Opt::new(19, [5])),
        (MessageType::Confirm, Opt::new(code::IA_PD, [0u8; 12])),
    ];
    for (t, o) in cases {
        let mut opts = vec![cid(), o.clone()];
        if matches!(t, MessageType::Request | MessageType::Renew) {
            opts.push(sid(SID));
        }
        let d = run(t, opts);
        assert_eq!(
            d,
            Decision::Invalid(Violation::OptionNotAllowed(o.code)),
            "{t:?} code {}",
            o.code
        );
        assert!(d.unspec_fail_eligible() && !d.is_discard() && !d.is_accept());
    }
    // The same options where Appendix B allows them are accepted.
    assert_eq!(
        run(
            MessageType::Solicit,
            vec![cid(), Opt::new(code::RAPID_COMMIT, []), ia_na()]
        ),
        Decision::Accept
    );
}

/// A MUST-discard is never UnspecFail-eligible; Accept is not either.
#[test]
fn only_invalid_is_unspec_fail_eligible() {
    let d = run(MessageType::Solicit, vec![]);
    assert!(d.is_discard() && !d.unspec_fail_eligible());
    assert!(Decision::Accept.is_accept() && !Decision::Accept.unspec_fail_eligible());
    // Both an identifier fault and a stray option: the MUST-discard wins.
    assert!(run(MessageType::Solicit, vec![Opt::new(code::PREFERENCE, [1])]).is_discard());
}

/// A malformed IA body is invalid, not a panic.
#[test]
fn malformed_ia() {
    for body in [vec![], vec![0u8; 11], {
        let mut v = vec![0u8; 12];
        v.extend_from_slice(&[0, 5, 0, 9]); // nested option runs past the end
        v
    }] {
        for c in [code::IA_NA, code::IA_PD] {
            assert_eq!(
                run(MessageType::Solicit, vec![cid(), Opt::new(c, body.clone())]),
                Decision::Invalid(Violation::MalformedIa(c))
            );
        }
    }
}

/// Datagram entry point: decodes, validates, and turns garbage into a decision.
#[test]
fn datagram() {
    let good = Message {
        msg_type: MessageType::Request,
        xid: [1, 2, 3],
        options: vec![cid(), sid(SID)],
    }
    .encode()
    .unwrap();
    assert_eq!(validate_datagram(&good, SID), Decision::Accept);
    assert_eq!(
        validate_datagram(&good, OTHER),
        discard(DiscardReason::ServerIdMismatch)
    );
    assert_eq!(
        validate_datagram(&[], SID),
        discard(DiscardReason::Malformed)
    );
    assert_eq!(
        validate_datagram(&[1, 0, 0], SID),
        discard(DiscardReason::Malformed)
    );
    assert_eq!(
        validate_datagram(&[1, 0, 0, 0, 0, 1, 0, 9], SID),
        discard(DiscardReason::Malformed)
    );
    assert_eq!(
        validate_datagram(&[77, 0, 0, 0], SID),
        discard(DiscardReason::UnknownMessageType(77))
    );
}

/// Never panics: every prefix of a valid datagram and every message type byte.
#[test]
fn never_panics() {
    let good = Message {
        msg_type: MessageType::Renew,
        xid: [9, 9, 9],
        options: vec![cid(), sid(SID), ia_na(), Opt::new(code::ORO, [0, 23])],
    }
    .encode()
    .unwrap();
    for n in 0..=good.len() {
        let _ = validate_datagram(&good[..n], SID);
    }
    for t in 0..=255u8 {
        let _ = validate_raw(t, &[], &[]);
        let _ = validate_raw(t, &[cid(), sid(&[])], &[]);
        let mut d = good.clone();
        d[0] = t;
        let _ = validate_datagram(&d, SID);
    }
}
