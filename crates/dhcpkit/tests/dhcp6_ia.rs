//! Row `dhcp6.ia`: RFC 9915 sections 7.7, 21.4, 21.5, 21.6, 21.21, 21.22.

use dhcpkit::error::{DecodeError, EncodeError};
use dhcpkit::v6::{IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code};

const INF: u32 = 0xffff_ffff;

fn addr(preferred: u32, valid: u32) -> IaAddr {
    IaAddr {
        addr: "2001:db8::1".parse().unwrap(),
        preferred,
        valid,
        options: vec![],
    }
}

fn na(t1: u32, t2: u32, options: Vec<Opt>) -> Opt {
    let ia = IaNa {
        iaid: 7,
        t1,
        t2,
        options,
    };
    Opt::new(code::IA_NA, ia.encode().unwrap())
}

fn pd(t1: u32, t2: u32, options: Vec<Opt>) -> Opt {
    Opt::new(code::IA_PD, na(t1, t2, options).data)
}

fn a(preferred: u32, valid: u32) -> Opt {
    Opt::new(code::IAADDR, addr(preferred, valid).encode().unwrap())
}

fn p(preferred: u32, valid: u32) -> Opt {
    Opt::new(
        code::IAPREFIX,
        addr(preferred, valid).encode_prefix(56).unwrap(),
    )
}

fn msg(options: Vec<Opt>) -> Message {
    let mut m = Message::new(MessageType::Reply, [0; 3]);
    m.options = options;
    m
}

#[test]
fn codes_and_infinity() {
    assert_eq!(
        (code::IA_NA, code::IAADDR, code::IA_PD, code::IAPREFIX),
        (3, 5, 25, 26)
    );
    assert_eq!(IaNa::INFINITY, INF);
}

/// 21.4 / 21.21: IAID, T1, T2, then options; 12 octets at least.
#[test]
fn ia_na_and_ia_pd_layout() {
    let v = [0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 2];
    let m = msg(vec![Opt::new(code::IA_NA, v), Opt::new(code::IA_PD, v)]);
    for ia in [&m.ia_nas()[0], &m.ia_pds()[0]] {
        assert_eq!((ia.iaid, ia.t1, ia.t2), (7, 1, 2));
        assert_eq!(ia.encode().unwrap(), v);
    }
    let short = msg(vec![Opt::new(code::IA_PD, &v[..11])]);
    assert_eq!(short.checked_ia_pds(), Err(DecodeError::Truncated("IA_NA")));
}

/// 21.22, figure 34: preferred, valid, prefix length, prefix; 25 octets.
#[test]
fn ia_prefix_layout() {
    let mut v = vec![0, 0, 0, 10, 0, 0, 0, 20, 56];
    v.extend([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(v.len(), 25);
    let (len, pre) = IaAddr::decode_prefix(&v).unwrap();
    assert_eq!((len, pre.preferred, pre.valid), (56, 10, 20));
    assert_eq!(
        pre.addr,
        "2001:db8::".parse::<std::net::Ipv6Addr>().unwrap()
    );
    assert_eq!(pre.encode_prefix(len).unwrap(), v);
    for n in 0..25 {
        assert_eq!(
            IaAddr::decode_prefix(&v[..n]),
            Err(DecodeError::Truncated("IAPREFIX"))
        );
    }
    v[8] = 128;
    assert!(IaAddr::decode_prefix(&v).is_ok());
    v[8] = 129;
    assert!(IaAddr::decode_prefix(&v).is_err());
    assert_eq!(
        pre.encode_prefix(129),
        Err(EncodeError::ValueTooLong("prefix length"))
    );
}

/// 21.4 and 21.21: T1 > T2 with both non-zero discards that IA only.
#[test]
fn a_client_discards_an_ia_with_t1_above_t2() {
    let cases = [
        (2, 1, false),
        (INF, 1, false),
        (1, 2, true),
        (2, 2, true),
        (0, 1, true),
        (2, 0, true),
        (1, INF, true),
        (INF, INF, true),
    ];
    for (t1, t2, kept) in cases {
        let m = msg(vec![
            na(t1, t2, vec![]),
            pd(t1, t2, vec![]),
            na(0, 0, vec![]),
        ]);
        assert_eq!(
            m.ia_nas_from_server().len(),
            1 + usize::from(kept),
            "{t1} {t2}"
        );
        assert_eq!(m.ia_pds_from_server().len(), usize::from(kept), "{t1} {t2}");
        assert_eq!(m.ia_nas().len(), 2, "the raw view keeps everything");
    }
}

/// 21.6 and 21.22: preferred above valid discards that address or prefix.
#[test]
fn a_client_discards_a_lease_with_preferred_above_valid() {
    for (preferred, valid, kept) in [
        (21, 20, false),
        (INF, 20, false),
        (20, 20, true),
        (20, INF, true),
        (INF, INF, true),
        (0, 0, true),
    ] {
        let m = msg(vec![
            na(0, 0, vec![a(preferred, valid), a(1, 2)]),
            pd(0, 0, vec![p(preferred, valid), p(1, 2)]),
        ]);
        let n = 1 + usize::from(kept);
        assert_eq!(m.ia_nas_from_server()[0].addresses().len(), n);
        assert_eq!(m.ia_pds_from_server()[0].prefixes().len(), n);
    }
}

/// 21.4, 21.6, 21.21, 21.22: clients send zeros and a server ignores whatever
/// arrives, so nothing is discarded for those values.
#[test]
fn a_server_ignores_client_timers_and_lifetimes() {
    let r = IaNa::request(9, vec![a(0, 0)]);
    assert_eq!((r.iaid, r.t1, r.t2), (9, 0, 0));

    let status = Opt::new(code::STATUS_CODE, [0, 0]);
    let m = msg(vec![
        na(9, 1, vec![a(30, 20), status.clone()]),
        pd(9, 1, vec![p(30, 20), status.clone()]),
    ]);
    for (ia, lease) in [
        (&m.ia_nas_from_client()[0], a(0, 0)),
        (&m.ia_pds_from_client()[0], p(0, 0)),
    ] {
        assert_eq!((ia.iaid, ia.t1, ia.t2), (7, 0, 0));
        assert_eq!(ia.options, [lease, status.clone()]);
    }
}

/// 21.6: IA Address only inside `IA_NA`; 21.22: IA Prefix only inside `IA_PD`.
#[test]
fn a_lease_option_outside_its_ia_is_not_used() {
    let m = msg(vec![
        a(1, 2),
        p(1, 2),
        na(0, 0, vec![p(1, 2)]),
        pd(0, 0, vec![a(1, 2)]),
    ]);
    for ias in [
        m.ia_nas_from_server(),
        m.ia_pds_from_server(),
        m.ia_nas_from_client(),
        m.ia_pds_from_client(),
    ] {
        assert_eq!(ias.len(), 1);
        assert_eq!(ias[0].options.len(), 0);
    }
}

/// 21.4, 21.21, 21.22: the status of an IA or lease is inside its options.
#[test]
fn status_codes_sit_inside_the_ia() {
    let s = |v: u8| Opt::new(code::STATUS_CODE, [0, v]);
    let mut lease = addr(1, 2);
    lease.options = vec![s(4)];
    let m = msg(vec![
        na(
            0,
            0,
            vec![Opt::new(code::IAADDR, lease.encode().unwrap()), s(2)],
        ),
        pd(0, 0, vec![s(6)]),
    ]);
    let ia = &m.ia_nas_from_server()[0];
    assert_eq!(ia.status().unwrap().status, StatusCode::NO_ADDRS_AVAIL);
    assert_eq!(
        ia.addresses()[0].status().unwrap().status,
        StatusCode::NOT_ON_LINK
    );
    assert_eq!(
        m.ia_pds()[0].status().unwrap().status,
        StatusCode::NO_PREFIX_AVAIL
    );
    assert_eq!(m.status().unwrap().status, StatusCode::SUCCESS);
}

/// 21.5: `IA_TA` is ignored and the rest of the message is processed.
#[test]
fn ia_ta_is_ignored() {
    assert_eq!(code::IA_TA, 4);
    let m = msg(vec![Opt::new(code::IA_TA, [1]), na(0, 0, vec![a(1, 2)])]);
    let m = Message::decode(&m.encode().unwrap()).unwrap();
    assert_eq!(m.checked_ia_nas().unwrap().len(), 1);
    assert_eq!(m.ia_nas_from_server()[0].addresses().len(), 1);
    assert_eq!(m.ia_pds().len(), 0);
}

/// Every prefix of a nested `IA_PD` value is an error or a whole reading.
#[test]
fn every_truncation_of_an_ia_pd() {
    let v = pd(1, 2, vec![p(1, 2)]).data;
    for n in 0..=v.len() {
        let m = msg(vec![Opt::new(code::IA_PD, &v[..n])]);
        assert_eq!(m.checked_ia_pds().is_ok(), n == 12 || n == v.len(), "{n}");
    }
}
