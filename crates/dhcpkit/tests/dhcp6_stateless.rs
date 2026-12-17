//! Row `dhcp6.exchange.stateless`: RFC 9915 sections 16.12, 18.3.6, 21.23 to 21.25.

use dhcpkit::v6::stateless::{
    Answer, ConfigOption, IRT_DEFAULT, IRT_MINIMUM, OPTION_INF_MAX_RT, OPTION_SOL_MAX_RT,
    StatelessConfig, respond, respond_datagram,
};
use dhcpkit::v6::validate::DiscardReason;
use dhcpkit::v6::{Message, MessageType, Opt, code};

const SERVER: &[u8] = &[0, 3, 0, 1, 2, 2, 2, 2, 2, 2];
const CLIENT: &[u8] = &[0, 1, 0, 1, 9, 9, 9, 9, 1, 2, 3, 4, 5, 6];
const XID: [u8; 3] = [0xab, 0xcd, 0xef];

fn oro(codes: &[u16]) -> Opt {
    Opt::new(
        code::ORO,
        codes
            .iter()
            .flat_map(|c| c.to_be_bytes())
            .collect::<Vec<u8>>(),
    )
}

fn request(client: bool, requested: &[u16]) -> Message {
    let mut m = Message::new(MessageType::InformationRequest, XID);
    if client {
        m.options.push(Opt::new(code::CLIENTID, CLIENT));
    }
    m.options.push(Opt::new(code::ELAPSED_TIME, [0, 0]));
    m.options.push(oro(requested));
    m
}

fn config() -> StatelessConfig {
    let mut c = StatelessConfig::new(SERVER);
    c.options.push(ConfigOption::general(Opt::new(
        23,
        [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    )));
    c.options.push(ConfigOption::for_client(Opt::new(
        24,
        b"\x03lan\x00".to_vec(),
    )));
    c.information_refresh_time = Some(3600);
    c.sol_max_rt = Some(7200);
    c.inf_max_rt = Some(1800);
    c
}

fn reply(a: Answer) -> Message {
    match a {
        Answer::Reply(m) => m,
        other => panic!("expected a Reply, got {other:?}"),
    }
}

fn u32_of(m: &Message, c: u16) -> Option<u32> {
    m.get(c).map(|d| u32::from_be_bytes(d.try_into().unwrap()))
}

#[test]
fn constants() {
    assert_eq!(OPTION_SOL_MAX_RT, 82);
    assert_eq!(OPTION_INF_MAX_RT, 83);
    assert_eq!((IRT_MINIMUM, IRT_DEFAULT), (600, 86400));
}

/// 18.3.6: msg-type REPLY, transaction ID copied, Server ID present, Client ID copied.
#[test]
fn reply_header_and_identifiers() {
    let r = reply(respond(&request(true, &[23]), &config()));
    assert_eq!(r.msg_type, MessageType::Reply);
    assert_eq!(r.xid, XID);
    assert_eq!(r.server_id(), Some(SERVER));
    assert_eq!(r.client_id(), Some(CLIENT));
    assert!(r.get(23).is_some());
}

/// 16.12: a Server ID that matches is accepted; the Reply still carries our DUID.
#[test]
fn matching_server_id_accepted() {
    let mut m = request(true, &[23]);
    m.options.push(Opt::new(code::SERVERID, SERVER));
    let r = reply(respond(&m, &config()));
    assert_eq!(
        r.options
            .iter()
            .filter(|o| o.code == code::SERVERID)
            .count(),
        1
    );
}

/// 16.12: mismatching Server ID and any IA option are discarded, not answered.
#[test]
fn discards_from_validate() {
    let mut m = request(true, &[23]);
    m.options.push(Opt::new(code::SERVERID, [1, 2, 3]));
    assert_eq!(
        respond(&m, &config()),
        Answer::Discard(DiscardReason::ServerIdMismatch)
    );
    let mut m = request(true, &[23]);
    m.options.push(Opt::new(code::IA_NA, [0; 12]));
    assert_eq!(
        respond(&m, &config()),
        Answer::Discard(DiscardReason::IaInInformationRequest)
    );
}

#[test]
fn other_message_types_are_not_ours() {
    let mut m = Message::new(MessageType::Solicit, XID);
    m.options.push(Opt::new(code::CLIENTID, CLIENT));
    assert_eq!(respond(&m, &config()), Answer::NotInformationRequest);
}

/// 18.3.6: without a Client ID, only parameters not determined by identity.
#[test]
fn anonymous_gets_general_parameters_only() {
    let r = reply(respond(&request(false, &[23, 24]), &config()));
    assert_eq!(r.client_id(), None);
    assert_eq!(r.server_id(), Some(SERVER));
    assert!(r.get(23).is_some());
    assert!(r.get(24).is_none());
    let with_id = reply(respond(&request(true, &[23, 24]), &config()));
    assert!(with_id.get(24).is_some());
}

#[test]
fn anonymous_can_be_declined() {
    let mut c = config();
    c.answer_anonymous = false;
    assert_eq!(respond(&request(false, &[23]), &c), Answer::Declined);
    assert!(matches!(
        respond(&request(true, &[23]), &c),
        Answer::Reply(_)
    ));
}

/// 21.23: included when requested, never below `IRT_MINIMUM`, absent when not requested.
#[test]
fn information_refresh_time() {
    let r = reply(respond(
        &request(true, &[code::INFORMATION_REFRESH_TIME]),
        &config(),
    ));
    assert_eq!(u32_of(&r, code::INFORMATION_REFRESH_TIME), Some(3600));
    let r = reply(respond(&request(true, &[23]), &config()));
    assert!(r.get(code::INFORMATION_REFRESH_TIME).is_none());

    let mut c = config();
    c.information_refresh_time = Some(5);
    let r = reply(respond(
        &request(true, &[code::INFORMATION_REFRESH_TIME]),
        &c,
    ));
    assert_eq!(
        u32_of(&r, code::INFORMATION_REFRESH_TIME),
        Some(IRT_MINIMUM)
    );
    c.information_refresh_time = Some(u32::MAX);
    let r = reply(respond(
        &request(true, &[code::INFORMATION_REFRESH_TIME]),
        &c,
    ));
    assert_eq!(u32_of(&r, code::INFORMATION_REFRESH_TIME), Some(u32::MAX));
    c.information_refresh_time = None;
    let r = reply(respond(
        &request(true, &[code::INFORMATION_REFRESH_TIME]),
        &c,
    ));
    assert!(r.get(code::INFORMATION_REFRESH_TIME).is_none());
}

/// 21.24, 21.25: top-level, four octets, only to a client that requested them, range 60..=86400.
#[test]
fn max_rt_options() {
    let r = reply(respond(&request(true, &[82, 83]), &config()));
    assert_eq!(r.get(82), Some(&7200u32.to_be_bytes()[..]));
    assert_eq!(r.get(83), Some(&1800u32.to_be_bytes()[..]));
    let r = reply(respond(&request(true, &[83]), &config()));
    assert!(r.get(82).is_none());
    assert!(r.get(83).is_some());
    let r = reply(respond(&request(true, &[23]), &config()));
    assert!(r.get(82).is_none() && r.get(83).is_none());

    let mut c = config();
    c.sol_max_rt = Some(1);
    c.inf_max_rt = Some(u32::MAX);
    let r = reply(respond(&request(true, &[82, 83]), &c));
    assert_eq!(u32_of(&r, 82), Some(60));
    assert_eq!(u32_of(&r, 83), Some(86400));
}

/// Options the module builds itself, and codes 21.7 forbids, cannot be smuggled in via config.
#[test]
fn config_cannot_override_built_options() {
    let mut c = StatelessConfig::new(SERVER);
    c.options.push(ConfigOption::general(Opt::new(
        code::INFORMATION_REFRESH_TIME,
        1u32.to_be_bytes(),
    )));
    c.options
        .push(ConfigOption::general(Opt::new(82, 1u32.to_be_bytes())));
    c.options
        .push(ConfigOption::general(Opt::new(code::SERVERID, [9])));
    c.options
        .push(ConfigOption::general(Opt::new(code::STATUS_CODE, [0, 0])));
    let r = reply(respond(&request(true, &[32, 82]), &c));
    assert_eq!(
        r.options
            .iter()
            .filter(|o| o.code == code::SERVERID)
            .count(),
        1
    );
    assert_eq!(r.server_id(), Some(SERVER));
    assert!(r.get(code::STATUS_CODE).is_none());
    assert!(r.get(32).is_none() && r.get(82).is_none());
}

/// A malformed (odd-length) Option Request requests nothing: no optional options appear.
#[test]
fn malformed_oro_requests_nothing() {
    let mut m = Message::new(MessageType::InformationRequest, XID);
    m.options.push(Opt::new(code::CLIENTID, CLIENT));
    m.options.push(Opt::new(code::ORO, [0, 32, 0]));
    let r = reply(respond(&m, &config()));
    assert!(r.get(32).is_none() && r.get(82).is_none());
}

/// The datagram path: bytes in, an encodable Reply out; bad bytes are discarded.
#[test]
fn datagram_round_trip() {
    let wire = request(true, &[23, 32]).encode().unwrap();
    let r = reply(respond_datagram(&wire, &config()));
    let back = Message::decode(&r.encode().unwrap()).unwrap();
    assert_eq!(back, r);
    assert_eq!(
        respond_datagram(&wire[..3], &config()),
        Answer::Discard(DiscardReason::Malformed)
    );
    let mut relay = wire.clone();
    relay[0] = 12;
    assert_eq!(
        respond_datagram(&relay, &config()),
        Answer::NotInformationRequest
    );
}
