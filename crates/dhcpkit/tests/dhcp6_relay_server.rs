//! `dhcp6.relay.server`: RFC 9915 sections 9.2, 13.1, 19.3, 19.4, 21.18; RFC 4994 section 5.

use std::net::Ipv6Addr;

use dhcpkit::error::DecodeError;
use dhcpkit::v6::relay::{
    HEADER_LEN, OPTION_INTERFACE_ID, RELAY_REPL, RelayKind, RelayLayer, decode_relay, wrap,
};
use dhcpkit::v6::relay_server::{OPTION_ERO, receive, receive_with};
use dhcpkit::v6::{Message, MessageType, Opt};

fn a(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)
}

fn client_msg() -> Vec<u8> {
    let mut m = Message::new(MessageType::Solicit, [1, 2, 3]);
    m.options
        .push(Opt::new(1, vec![0, 3, 0, 1, 9, 9, 9, 9, 9, 9]));
    m.encode().expect("encode")
}

fn reply_msg() -> Vec<u8> {
    Message::new(MessageType::Reply, [1, 2, 3])
        .encode()
        .expect("encode")
}

/// Figure 10 shape: client C -> relay A -> relay B -> server. Outermost first.
fn two_relays() -> Vec<RelayLayer> {
    let mut outer = RelayLayer::forward(1, Ipv6Addr::UNSPECIFIED, a(0xa));
    outer
        .options
        .push(Opt::new(OPTION_INTERFACE_ID, b"outer".to_vec()));
    let mut inner = RelayLayer::forward(0, a(0x11), a(0xc));
    inner
        .options
        .push(Opt::new(OPTION_INTERFACE_ID, b"inner".to_vec()));
    vec![outer, inner]
}

#[test]
fn direct_message_has_no_context() {
    let m = client_msg();
    let r = receive(&m).expect("direct");
    assert!(r.context.is_none());
    assert_eq!(r.message, &m[..]);
}

#[test]
fn unwraps_and_returns_inner_untouched() {
    let m = client_msg();
    let buf = wrap(&two_relays(), &m).unwrap();
    let r = receive(&buf).expect("relayed");
    assert_eq!(r.message, &m[..]);
    let ctx = r.context.expect("context");
    assert_eq!(ctx.depth(), 2);
    assert_eq!(ctx.chain(), &two_relays()[..]);
    assert_eq!(ctx.reply_to(), a(0xa));
    assert_eq!(ctx.client_address(), a(0xc));
    assert_eq!(ctx.interface_id(), Some(&b"inner"[..]));
}

/// Section 19.3, figure 10: the reply mirrors hop-count, link-address and peer-address.
#[test]
fn reply_matches_figure_10() {
    let buf = wrap(&two_relays(), &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    let out = ctx.wrap_reply(&reply_msg()).unwrap();
    assert_eq!(out[0], RELAY_REPL);
    let u = decode_relay(&out).unwrap();
    assert_eq!(u.inner, &reply_msg()[..]);
    assert_eq!(u.layers.len(), 2);
    assert_eq!(u.layers[0].kind, RelayKind::Reply);
    assert_eq!(u.layers[0].hop_count, 1);
    assert_eq!(u.layers[0].link_address, Ipv6Addr::UNSPECIFIED);
    assert_eq!(u.layers[0].peer_address, a(0xa));
    assert_eq!(u.layers[1].kind, RelayKind::Reply);
    assert_eq!(u.layers[1].hop_count, 0);
    assert_eq!(u.layers[1].link_address, a(0x11));
    assert_eq!(u.layers[1].peer_address, a(0xc));
}

/// Section 21.18: the Interface-Id of each layer is copied into its own Relay-reply layer.
#[test]
fn interface_id_echoed_per_layer() {
    let buf = wrap(&two_relays(), &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    let u_bytes = ctx.wrap_reply(&reply_msg()).unwrap();
    let u = decode_relay(&u_bytes).unwrap();
    assert_eq!(
        u.layers[0].options,
        vec![Opt::new(OPTION_INTERFACE_ID, b"outer".to_vec())]
    );
    assert_eq!(
        u.layers[1].options,
        vec![Opt::new(OPTION_INTERFACE_ID, b"inner".to_vec())]
    );
}

/// Section 13.1: zero link-address ignored, most encapsulated non-zero wins.
#[test]
fn link_selection() {
    let buf = wrap(&two_relays(), &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    assert_eq!(ctx.link_address(), Some(a(0x11)));

    // Most encapsulated is zero: fall back to the outer non-zero one.
    let mut layers = two_relays();
    layers[0].link_address = a(0x22);
    layers[1].link_address = Ipv6Addr::UNSPECIFIED;
    let buf = wrap(&layers, &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    assert_eq!(ctx.link_address(), Some(a(0x22)));

    // Both non-zero: the inner one.
    layers[1].link_address = a(0x33);
    let buf = wrap(&layers, &client_msg()).unwrap();
    assert_eq!(
        receive(&buf).unwrap().context.unwrap().link_address(),
        Some(a(0x33))
    );

    // All zero: no link.
    layers[0].link_address = Ipv6Addr::UNSPECIFIED;
    layers[1].link_address = Ipv6Addr::UNSPECIFIED;
    let buf = wrap(&layers, &client_msg()).unwrap();
    assert_eq!(receive(&buf).unwrap().context.unwrap().link_address(), None);
}

/// RFC 4994 section 5: listed options present in the Relay-forward are copied verbatim.
#[test]
fn ero_options_copied_verbatim() {
    let mut layers = two_relays();
    layers[1].options.push(Opt::new(79, vec![1, 2, 3]));
    layers[1].options.push(Opt::new(80, vec![4]));
    layers[1].options.push(Opt::new(OPTION_ERO, vec![0, 79]));
    let buf = wrap(&layers, &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    let out = ctx.wrap_reply(&reply_msg()).unwrap();
    let u = decode_relay(&out).unwrap();
    assert_eq!(
        u.layers[1].options,
        vec![
            Opt::new(OPTION_INTERFACE_ID, b"inner".to_vec()),
            Opt::new(79, vec![1, 2, 3])
        ]
    );
    // The outer layer asked for nothing.
    assert_eq!(u.layers[0].options.len(), 1);
}

/// RFC 4994 section 5 b and a: absent options and options already present are ignored.
#[test]
fn ero_absent_and_duplicate_ignored() {
    let mut layers = two_relays();
    // 99 is not in the forward; 18 is already copied; 79 listed twice.
    layers[1].options.push(Opt::new(79, vec![7]));
    layers[1]
        .options
        .push(Opt::new(OPTION_ERO, vec![0, 99, 0, 18, 0, 79, 0, 79]));
    let buf = wrap(&layers, &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    let out = ctx.wrap_reply(&reply_msg()).unwrap();
    let u = decode_relay(&out).unwrap();
    assert_eq!(
        u.layers[1].options,
        vec![
            Opt::new(OPTION_INTERFACE_ID, b"inner".to_vec()),
            Opt::new(79, vec![7])
        ]
    );
}

/// Options are echoed only from the layer that asked, never from another layer.
#[test]
fn ero_is_per_layer() {
    let mut layers = two_relays();
    layers[0].options.push(Opt::new(79, vec![5]));
    layers[1].options.push(Opt::new(OPTION_ERO, vec![0, 79]));
    let buf = wrap(&layers, &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    let u = decode_relay(&ctx.wrap_reply(&reply_msg()).unwrap())
        .unwrap()
        .layers;
    assert!(u[1].options.iter().all(|o| o.code != 79));
    assert!(u[0].options.iter().all(|o| o.code != 79));
}

/// The server may choose not to echo; Interface-Id is still copied.
#[test]
fn policy_can_refuse_echo_but_not_interface_id() {
    let mut layers = two_relays();
    layers[1].options.push(Opt::new(79, vec![1]));
    layers[1].options.push(Opt::new(OPTION_ERO, vec![0, 79]));
    let buf = wrap(&layers, &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    let out = ctx.wrap_reply_with(&reply_msg(), |_| false).unwrap();
    let u = decode_relay(&out).unwrap();
    assert_eq!(
        u.layers[1].options,
        vec![Opt::new(OPTION_INTERFACE_ID, b"inner".to_vec())]
    );
}

/// A trailing odd octet in an ERO is not a code and does not panic.
#[test]
fn odd_length_ero_tolerated() {
    let mut layers = two_relays();
    layers[1].options.push(Opt::new(79, vec![1]));
    layers[1].options.push(Opt::new(OPTION_ERO, vec![0, 79, 0]));
    let buf = wrap(&layers, &client_msg()).unwrap();
    let ctx = receive(&buf).unwrap().context.unwrap();
    let out = ctx.wrap_reply(&reply_msg()).unwrap();
    let u = decode_relay(&out).unwrap();
    assert!(u.layers[1].options.iter().any(|o| o.code == 79));
}

/// Section 16.14: a server never receives a Relay-reply.
#[test]
fn relay_reply_is_refused() {
    let mut layers = two_relays();
    layers[0].kind = RelayKind::Reply;
    let buf = wrap(&layers, &client_msg()).unwrap();
    assert!(matches!(receive(&buf), Err(DecodeError::InvalidValue(_))));
    // An inner Relay-reply inside a forward is refused too.
    let mut layers = two_relays();
    layers[1].kind = RelayKind::Reply;
    let buf = wrap(&layers, &client_msg()).unwrap();
    assert!(matches!(receive(&buf), Err(DecodeError::InvalidValue(_))));
}

#[test]
fn hostile_relay_input_is_an_error() {
    let m = client_msg();
    let buf = wrap(&two_relays(), &m).unwrap();
    for cut in 1..buf.len() {
        // Never panics; short relay buffers error, never claim a direct message.
        let _ = receive(&buf[..cut]);
    }
    assert!(receive(&buf[..HEADER_LEN - 1]).is_err());
    assert!(receive_with(&buf, 1).is_err());
    assert!(receive(&[]).is_err());
}
