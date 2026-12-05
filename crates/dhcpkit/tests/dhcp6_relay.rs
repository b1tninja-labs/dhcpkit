//! `dhcp6.relay` and the link selection helper of `dhcp6.relay.server`: RFC 9915 sections 9,
//! 13.1, 19.1 to 19.4, 21.10 and 21.18.

use std::net::Ipv6Addr;

use dhcpkit::error::DecodeError;
use dhcpkit::v6::relay::{
    HEADER_LEN, HOP_COUNT_LIMIT, MAX_RELAY_DEPTH, OPTION_INTERFACE_ID, RELAY_FORW, RELAY_REPL,
    RelayKind, RelayLayer, decode_relay, decode_relay_with, must_discard_forward,
    select_link_address, wrap, wrap_reply, wrap_reply_with,
};
use dhcpkit::v6::{Message, MessageType, Opt};

fn a(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)
}

fn client_msg() -> Vec<u8> {
    let mut m = Message::new(MessageType::Solicit, [1, 2, 3]);
    m.options
        .push(Opt::new(1, vec![0, 3, 0, 1, 9, 9, 9, 9, 9, 9]));
    m.encode().expect("encode client message")
}

/// `n` Relay-forward layers, outermost first, hop-counts n-1 down to 0 (19.1.1, 19.1.2).
fn chain(n: u8) -> Vec<RelayLayer> {
    (0..n)
        .map(|i| {
            let hop = n - 1 - i;
            let mut l = RelayLayer::forward(hop, a(u16::from(hop) + 100), a(u16::from(hop) + 200));
            l.options
                .push(Opt::new(OPTION_INTERFACE_ID, vec![b'e', b't', b'h', hop]));
            l
        })
        .collect()
}

/// Section 9.1, figure 3: header layout and the Relay Message option (21.10).
#[test]
fn header_layout_section_9_1() {
    let l = RelayLayer::forward(3, a(1), a(2));
    let w = l.encode(&[7, 0, 0, 1]).unwrap();
    assert_eq!(w[0], RELAY_FORW);
    assert_eq!(w[1], 3);
    assert_eq!(&w[2..18], &a(1).octets());
    assert_eq!(&w[18..34], &a(2).octets());
    assert_eq!(w.len(), HEADER_LEN + 4 + 4);
    assert_eq!(&w[34..38], &[0, 9, 0, 4]);
    assert_eq!(&w[38..], &[7, 0, 0, 1]);
}

#[test]
fn single_layer_roundtrip_is_byte_exact() {
    let inner = client_msg();
    let w = RelayLayer::forward(0, a(1), a(2)).encode(&inner).unwrap();
    let u = decode_relay(&w).unwrap();
    assert_eq!(u.layers.len(), 1);
    assert_eq!(u.layers[0].kind, RelayKind::Forward);
    assert_eq!(u.inner, &inner[..]);
}

/// Sections 19.2 and 19.4: nothing in the encapsulated message changes.
#[test]
fn nested_chain_preserves_inner_bytes_19_4() {
    let inner = client_msg();
    let c = chain(u8::try_from(MAX_RELAY_DEPTH).unwrap());
    let w = wrap(&c, &inner).unwrap();
    let u = decode_relay(&w).unwrap();
    assert_eq!(u.layers, c);
    assert_eq!(u.inner, &inner[..]);
    // Re-wrapping what was unwrapped reproduces the datagram exactly.
    assert_eq!(wrap(&u.layers, u.inner).unwrap(), w);
}

#[test]
fn inner_message_with_odd_bytes_is_not_interpreted() {
    let inner = [0xff, 0x00, 0x01];
    let w = wrap(&chain(2), &inner).unwrap();
    assert_eq!(decode_relay(&w).unwrap().inner, &inner);
}

/// Sections 9.2, 19.3 and 21.18: header fields and Interface-Id copied back.
#[test]
fn reply_copies_hop_link_peer_and_interface_id_9_2_19_3() {
    let c = chain(2);
    let reply = Message::new(MessageType::Reply, [1, 2, 3])
        .encode()
        .unwrap();
    let w = wrap_reply(&c, &reply).unwrap();
    assert_eq!(w[0], RELAY_REPL);
    let u = decode_relay(&w).unwrap();
    assert_eq!(u.inner, &reply[..]);
    assert_eq!(u.layers.len(), 2);
    for (f, r) in c.iter().zip(&u.layers) {
        assert_eq!(r.kind, RelayKind::Reply);
        assert_eq!(r.hop_count, f.hop_count);
        assert_eq!(r.link_address, f.link_address);
        assert_eq!(r.peer_address, f.peer_address);
        assert_eq!(r.options, f.options);
    }
}

#[test]
fn reply_drops_unechoed_options_and_echo_is_selectable() {
    let mut c = chain(1);
    c[0].options.push(Opt::new(79, vec![1, 2]));
    let w = wrap_reply(&c, &[7, 1, 2, 3]).unwrap();
    let u = decode_relay(&w).unwrap();
    assert_eq!(u.layers[0].options.len(), 1);
    assert_eq!(u.layers[0].options[0].code, OPTION_INTERFACE_ID);
    let w = wrap_reply_with(&c, &[7, 1, 2, 3], |_| true).unwrap();
    assert_eq!(decode_relay(&w).unwrap().layers[0].options.len(), 2);
}

/// Section 19.3, figure 10: client C via relay A then relay B.
#[test]
fn reply_example_figure_10() {
    let layers = vec![
        RelayLayer::forward(1, Ipv6Addr::UNSPECIFIED, a(0xa)),
        RelayLayer::forward(0, a(0x11), a(0xc)),
    ];
    let w = wrap_reply(&layers, &[7, 0, 0, 0]).unwrap();
    let u = decode_relay(&w).unwrap();
    assert_eq!(u.layers[0].hop_count, 1);
    assert_eq!(u.layers[0].link_address, Ipv6Addr::UNSPECIFIED);
    assert_eq!(u.layers[0].peer_address, a(0xa));
    assert_eq!(u.layers[1].hop_count, 0);
    assert_eq!(u.layers[1].peer_address, a(0xc));
}

/// Section 7.6 table 1 and 19.1.2.
#[test]
fn hop_count_limit_and_depth_policy_19_1_2() {
    assert_eq!(HOP_COUNT_LIMIT, 8);
    assert_eq!(MAX_RELAY_DEPTH, 9);
    let mut w = vec![RELAY_FORW, 7];
    assert!(!must_discard_forward(&w));
    w[1] = 8;
    assert!(must_discard_forward(&w));
    w[0] = RELAY_REPL;
    assert!(
        !must_discard_forward(&w),
        "only a Relay-forward is discarded"
    );
    assert!(!must_discard_forward(&[RELAY_FORW]));
    let ok = wrap(&chain(9), &[1, 0, 0, 0]).unwrap();
    assert!(decode_relay(&ok).is_ok());
    let deep = wrap(&chain(10), &[1, 0, 0, 0]).unwrap();
    assert_eq!(
        decode_relay(&deep),
        Err(DecodeError::InvalidValue("relay nesting too deep"))
    );
    assert_eq!(decode_relay_with(&deep, 10).unwrap().layers.len(), 10);
    assert!(decode_relay_with(&ok, 8).is_err());
}

#[test]
fn depth_bomb_returns_error_without_recursion() {
    // 1700 nested layers (the most a 16-bit option length allows) built iteratively. The decode runs on a 64 KiB stack.
    let mut msg = vec![1, 0, 0, 0];
    let l = RelayLayer::forward(0, a(1), a(2));
    for _ in 0..1700 {
        msg = l.encode(&msg).unwrap();
    }
    let h = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || {
            assert_eq!(
                decode_relay(&msg),
                Err(DecodeError::InvalidValue("relay nesting too deep"))
            );
            // Even a huge configured cap needs heap only, not stack.
            assert_eq!(
                decode_relay_with(&msg, usize::MAX).unwrap().layers.len(),
                1700
            );
        })
        .unwrap();
    h.join().unwrap();
}

#[test]
fn every_prefix_of_a_nested_message_is_an_error() {
    let w = wrap(&chain(3), &client_msg()).unwrap();
    for n in 0..w.len() {
        assert!(decode_relay(&w[..n]).is_err(), "prefix {n} decoded");
    }
    assert!(decode_relay(&w).is_ok());
}

#[test]
fn truncated_header_names_the_header() {
    let w = RelayLayer::forward(0, a(1), a(2)).encode(&[1]).unwrap();
    assert_eq!(
        decode_relay(&w[..33]),
        Err(DecodeError::Truncated("relay header"))
    );
    assert_eq!(
        decode_relay(&[]),
        Err(DecodeError::Truncated("relay header"))
    );
}

#[test]
fn non_relay_outermost_is_unsupported() {
    assert_eq!(
        decode_relay(&client_msg()),
        Err(DecodeError::Unsupported(1))
    );
}

#[test]
fn length_lie_in_relay_message_option() {
    let mut w = RelayLayer::forward(0, a(1), a(2))
        .encode(&[1, 0, 0, 0])
        .unwrap();
    // Relay Message option-len says 5, only 4 follow.
    w[37] = 5;
    assert_eq!(decode_relay(&w), Err(DecodeError::OptionTruncated(9)));
    // Declared 0xffff.
    w[36] = 0xff;
    w[37] = 0xff;
    assert_eq!(decode_relay(&w), Err(DecodeError::OptionTruncated(9)));
}

#[test]
fn length_lie_in_other_option_and_dangling_header() {
    let mut l = RelayLayer::forward(0, a(1), a(2));
    l.options.push(Opt::new(18, vec![1, 2, 3]));
    let mut w = l.encode(&[1, 0, 0, 0]).unwrap();
    w[37] = 200;
    assert_eq!(decode_relay(&w), Err(DecodeError::OptionTruncated(18)));
    let mut w = l.encode(&[1, 0, 0, 0]).unwrap();
    w.extend_from_slice(&[0, 1]);
    assert_eq!(
        decode_relay(&w),
        Err(DecodeError::Truncated("DHCPv6 option header"))
    );
}

#[test]
fn zero_length_relay_message_is_refused() {
    let mut w = vec![RELAY_FORW, 0];
    w.extend_from_slice(&[0; 32]);
    w.extend_from_slice(&[0, 9, 0, 0]);
    assert_eq!(
        decode_relay(&w),
        Err(DecodeError::InvalidValue("empty Relay Message option"))
    );
    // An inner layer with an empty Relay Message is refused too.
    let outer = RelayLayer::forward(1, a(1), a(2)).encode(&w).unwrap();
    assert!(decode_relay(&outer).is_err());
}

#[test]
fn missing_and_repeated_relay_message_option() {
    let mut w = vec![RELAY_FORW, 0];
    w.extend_from_slice(&[0; 32]);
    assert_eq!(
        decode_relay(&w),
        Err(DecodeError::InvalidValue("missing Relay Message option"))
    );
    w.extend_from_slice(&[0, 18, 0, 1, 5]);
    assert!(decode_relay(&w).is_err());
    let mut two = RelayLayer::forward(0, a(1), a(2)).encode(&[1]).unwrap();
    two.extend_from_slice(&[0, 9, 0, 1, 1]);
    assert_eq!(
        decode_relay(&two),
        Err(DecodeError::InvalidValue("repeated Relay Message option"))
    );
}

#[test]
fn relay_message_option_may_precede_other_options() {
    let mut w = vec![RELAY_FORW, 0];
    w.extend_from_slice(&a(1).octets());
    w.extend_from_slice(&a(2).octets());
    w.extend_from_slice(&[0, 9, 0, 2, 1, 0]);
    w.extend_from_slice(&[0, 18, 0, 1, 42]);
    let u = decode_relay(&w).unwrap();
    assert_eq!(u.inner, &[1, 0]);
    assert_eq!(
        u.layers[0].options,
        vec![Opt::new(OPTION_INTERFACE_ID, vec![42])]
    );
}

#[test]
fn oversized_inner_message_cannot_be_encoded() {
    let big = vec![1u8; 70_000];
    assert!(RelayLayer::forward(0, a(1), a(2)).encode(&big).is_err());
}

#[test]
fn encoding_is_deterministic() {
    let c = chain(4);
    let w = wrap(&c, &client_msg()).unwrap();
    assert_eq!(w, wrap(&c, &client_msg()).unwrap());
    assert_eq!(decode_relay(&w).unwrap(), decode_relay(&w).unwrap());
}

/// Section 13.1: ignore zero link-addresses, prefer the most encapsulated.
#[test]
fn link_selection_prefers_most_encapsulated_nonzero_13_1() {
    let z = Ipv6Addr::UNSPECIFIED;
    let l = |link| RelayLayer::forward(0, link, a(9));
    // Outermost first: the last entry is closest to the client.
    assert_eq!(select_link_address(&[l(a(1)), l(a(2))]), Some(a(2)));
    assert_eq!(select_link_address(&[l(a(1)), l(z)]), Some(a(1)));
    assert_eq!(select_link_address(&[l(z), l(a(2))]), Some(a(2)));
    assert_eq!(select_link_address(&[l(z), l(z)]), None);
    assert_eq!(select_link_address(&[]), None);
}

#[test]
fn link_selection_from_decoded_wire() {
    let layers = vec![
        RelayLayer::forward(1, Ipv6Addr::UNSPECIFIED, a(1)),
        RelayLayer::forward(0, a(77), a(2)),
    ];
    let w = wrap(&layers, &client_msg()).unwrap();
    assert_eq!(
        select_link_address(&decode_relay(&w).unwrap().layers),
        Some(a(77))
    );
}
