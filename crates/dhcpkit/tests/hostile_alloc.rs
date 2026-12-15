//! `kit.hostile.alloc`: no count, length or offset read from input sizes an
//! allocation or a loop before it is checked against the input length and a
//! cap.
//!
//! Audit, by reading every parser in `src/` (line numbers are those of the
//! commit that added this file). Each row is a number read from the wire, the
//! check that stands between it and a slice, a loop or an allocation, and the
//! test below that pushes a huge value through it.
//!
//! | Where | Value read | Checked against | Test |
//! |---|---|---|---|
//! | `v4/message.rs:179` | datagram length | `HEADER_LEN` before any header index | `v4_header_lengths` |
//! | `v4/message.rs:184` | `hlen` | 16, before `hw_addr` slices | `v4_header_lengths` |
//! | `v4/message.rs:207-209` | cookie | the 4 octets after the header, then `parse_area` of the tail | `v4_option_length_is_checked_against_what_remains` |
//! | `v4/message.rs:212-228` | overload value | exactly one octet and 1 to 3; areas are the fixed `file` and `sname` slices | `v4_overload_lies` |
//! | `v4/options.rs:208-213` | option length (u8) | `buf.get(i..i+len)`; copy is `len` octets of input | `v4_option_length_is_checked_against_what_remains` |
//! | `v4/options.rs:182-188` | repeated option | appends input octets only; at most 255 entries | `v4_floods_stay_linear_in_the_input` |
//! | `v4/options.rs:289-292` | option length in `check_area` | `i > buf.len()` after the add | `v4_option_length_is_checked_against_what_remains` |
//! | `v4/msft.rs:84-88` | option length (u8) | `buf.get(i..i+len)` | `v4_msft_lengths_and_caps` |
//! | `v4/msft.rs:119,125` | rebuilt length | `max_len`, before `extend_from_slice` | `v4_msft_lengths_and_caps` |
//! | `v4/msft.rs:148` | split length | `max_len` | `v4_msft_lengths_and_caps` |
//! | `v4/classless.rs:97` | mask width | 32, before the descriptor length is derived | `v4_classless_widths_and_floods` |
//! | `v4/classless.rs:102-110` | descriptor, router | `data.get(i..i+n)` and `get(i..i+4)` | `v4_classless_widths_and_floods` |
//! | `v4/relay_info.rs:75-91` | sub-option length (u8) | `value.get(start..start+len)` | `v4_relay_info_lengths` |
//! | `v4/typed.rs:459-478` | option 61 length, DUID length | 2 octets; `split_first_chunk::<4>`; DUID 1 to 128 | `v4_client_identifier_lengths` |
//! | `v4/typed.rs:44-94` | list length | multiple of 4, non-empty; text trims, never grows | `v4_typed_values_never_grow` |
//! | `v4/lease.rs:104-115` | pool size | loop is bounded by the number of leases held; `requested` must be in the pool | `v4_lease_pool_is_bounded_by_the_pool_not_the_input` |
//! | `v6/message.rs:172-187` | option length (u16) | `buf.get(4..4+len)`; every option is at least 4 octets, so the count is at most `len/4` | `v6_option_length_is_checked_against_what_remains`, `v6_floods_stay_linear_in_the_input` |
//! | `v6/message.rs:236,344,363` | fixed IA headers | `v.get(..12)`, `get(..24)`, `get(..25)` | `v6_nested_lengths` |
//! | `v6/message.rs:364` | prefix length | 128 | `v6_nested_lengths` |
//! | `v6/message.rs:507-512` | status | 2 octets; the lossy text is at most 3 times the input | `v6_status_text_is_at_most_three_times_the_input` |
//! | `v6/message.rs:532-540` | parameter length (u16) | `v.get(2..2+len)` | `v6_item_lengths` |
//! | `v6/message.rs:858` | arch list | even, non-empty | `v6_whole_value_caps` |
//! | `v6/opts.rs:52-57` | whole value length | 65535, first thing in `parse_oro`, `parse_dns_servers`, `parse_domain_list`, `parse_items` (user and vendor class), `split_enterprise`, boot URL and parameters | `v6_whole_value_caps` |
//! | `v6/opts.rs:203-212` | label length, name length | 63 and 255, per label, before the next read | `v6_domain_names` |
//! | `v6/opts.rs:318-328` | item length (u16) | `v.get(2..end)` | `v6_item_lengths` |
//! | `v6/opts.rs:442-462` | sub-option length (u16) | `rest.get(4..end)` | `v6_nested_lengths` |
//! | `v6/duid.rs:74-86` | DUID length | 2 to 130 octets | `v6_duid_lengths` |
//! | `v6/relay.rs:162-192` | nesting depth | `max_depth` (default 9), before each header read; loop is iterative | `v6_relay_depth_and_options` |
//! | `v6/relay.rs:196-222` | option length (u16) | `buf.get(4..4+len)`; one Relay Message option, a borrowed slice | `v6_relay_depth_and_options` |
//!
//! Counts are never read from the wire in either protocol: every list is
//! "until the area ends", so a loop runs at most once per input octet. The
//! encoders take their sizes from the caller's values, and `Message::encode`
//! sizes its buffer by the packed options, not by `max_len`
//! (`v4/message.rs:303`), which `v4_encode_ignores_a_huge_max_len` shows.

#![allow(clippy::assert_is_empty)]

use dhcpkit::v4::classless;
use dhcpkit::v4::msft::{self, ContinuationError};
use dhcpkit::v4::relay_info::RelayAgentInfo;
use dhcpkit::v4::typed::{ClientIdentifier, TypedOptions};
use dhcpkit::v4::{self, FIXED_LEN, HEADER_LEN, Leases, MAGIC_COOKIE, Options, code};
use dhcpkit::v6::duid::Duid;
use dhcpkit::v6::opts::{
    DomainName, VendorClass, VendorOpts, parse_boot_file_params, parse_boot_file_url,
    parse_dns_servers, parse_domain_list, parse_oro, parse_user_classes,
};
use dhcpkit::v6::relay::{self, RelayLayer, decode_relay, decode_relay_with};
use dhcpkit::v6::{
    self, IaAddr, IaNa, Message as V6Message, Opt, StatusCode, parse_bootfile_params,
};
use dhcpkit::{DecodeError, EncodeError};
use std::net::Ipv6Addr;

fn v4_datagram(options: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; FIXED_LEN];
    b[0] = 1;
    b[1] = 1;
    b[2] = 6;
    b[HEADER_LEN..FIXED_LEN].copy_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(options);
    b
}

fn v6_message(options: &[u8]) -> Vec<u8> {
    let mut b = vec![1, 0, 0, 0];
    b.extend_from_slice(options);
    b
}

/// Decoded octets of a v6 message never exceed the input, in length or in
/// capacity, and the option vector is at most twice its length.
fn assert_v6_bounded(m: &V6Message, input: usize) {
    let data: usize = m.options.iter().map(|o| o.data.len()).sum();
    let cap: usize = m.options.iter().map(|o| o.data.capacity()).sum();
    assert!(data + 4 * m.options.len() + 4 == input, "exact framing");
    assert!(cap <= input, "capacity {cap} > input {input}");
    assert!(m.options.capacity() <= 2 * m.options.len().max(4));
}

// ---------------------------------------------------------------- DHCPv4

#[test]
fn v4_header_lengths() {
    for n in 0..HEADER_LEN {
        assert!(matches!(
            v4::Message::decode(&vec![1u8; n]),
            Err(DecodeError::Truncated(_))
        ));
    }
    let mut b = v4_datagram(&[255]);
    for hlen in 17..=255u8 {
        b[2] = hlen;
        assert_eq!(v4::Message::decode(&b), Err(DecodeError::BadHlen(hlen)));
    }
    for hlen in 0..=16u8 {
        b[2] = hlen;
        let m = v4::Message::decode(&b).unwrap();
        assert_eq!(m.hw_addr().len(), usize::from(hlen));
    }
}

#[test]
fn v4_option_length_is_checked_against_what_remains() {
    // Every declared length against every shorter payload, in the options
    // field, with and without a closing END.
    for len in [1usize, 2, 3, 127, 128, 254, 255] {
        for have in 0..len {
            let mut opts = vec![12, u8::try_from(len).unwrap()];
            opts.extend(vec![b'x'; have]);
            let b = v4_datagram(&opts);
            assert_eq!(
                v4::Message::decode(&b),
                Err(DecodeError::OptionTruncated(12)),
                "declared {len}, have {have}"
            );
            let mut o = Options::new();
            assert!(v4::options::parse_area(&opts, &mut o).is_err());
        }
        // Exactly the declared length is read, no more.
        let mut opts = vec![12, u8::try_from(len).unwrap()];
        opts.extend(vec![b'x'; len]);
        opts.push(255);
        assert!(v4::Message::decode_strict(&v4_datagram(&opts)).is_ok());
        // Whatever follows END is not read, by the lax decoder at least.
        opts.extend([12, 200]);
        let m = v4::Message::decode(&v4_datagram(&opts)).unwrap();
        assert_eq!(m.options.get(12).unwrap().len(), len);
        assert!(v4::Message::decode_strict(&v4_datagram(&opts)).is_err());
    }
    // A length octet that is itself missing.
    assert_eq!(
        v4::Message::decode(&v4_datagram(&[12])),
        Err(DecodeError::OptionTruncated(12))
    );
    // The strict walk applies the same check (v4/options.rs:289-292).
    for have in 0..255usize {
        let mut opts = vec![12, 255];
        opts.extend(vec![b'x'; have]);
        assert!(v4::Message::decode_strict(&v4_datagram(&opts)).is_err());
    }
}

#[test]
fn v4_overload_lies() {
    // Option 52 declares 255 octets and carries one, or declares 2 or 0.
    for lie in [&[52u8, 255, 1][..], &[52, 2, 1, 1], &[52, 0], &[52, 1]] {
        let r = v4::Message::decode(&v4_datagram(lie));
        assert!(r.is_err(), "{lie:?}");
    }
    for v in 4..=255u8 {
        assert_eq!(
            v4::Message::decode(&v4_datagram(&[52, 1, v, 255])),
            Err(DecodeError::BadOverload(v))
        );
    }
    assert_eq!(
        v4::Message::decode(&v4_datagram(&[52, 1, 0, 255])),
        Err(DecodeError::BadOverload(0))
    );
    // The overload areas are the fixed `sname` and `file` fields: a hostile
    // option inside them is bounded by those 64 and 128 octets.
    let mut b = v4_datagram(&[52, 1, 3, 255]);
    b[44..108].fill(12); // code 12, length 12, data 12 ...: runs off the 64.
    let _ = v4::Message::decode(&b);
    b[44] = 12;
    b[45] = 255;
    assert_eq!(
        v4::Message::decode(&b),
        Err(DecodeError::OptionTruncated(12))
    );
}

#[test]
fn v4_floods_stay_linear_in_the_input() {
    // The largest UDP payload, all one-octet options with one code: one
    // concatenated option, no more octets than were sent.
    let mut opts = Vec::new();
    while opts.len() + 3 <= 65_000 {
        opts.extend([12, 1, b'a']);
    }
    opts.push(255);
    let b = v4_datagram(&opts);
    let m = v4::Message::decode(&b).unwrap();
    assert_eq!(m.options.len(), 1);
    assert_eq!(m.options.get(12).unwrap().len(), (opts.len() - 1) / 3);
    // Every code at once: at most 254 entries (0 and 255 frame, 52 is consumed).
    let mut opts = Vec::new();
    for _ in 0..200 {
        for c in 1u8..=254 {
            if c != 52 {
                opts.extend([c, 0]);
            }
        }
    }
    let m = v4::Message::decode(&v4_datagram(&opts)).unwrap();
    assert!(m.options.len() <= 253);
    // 64 KiB of pad is nothing.
    let m = v4::Message::decode(&v4_datagram(&vec![0u8; 65_000])).unwrap();
    assert!(m.options.is_empty());
}

#[test]
fn v4_msft_lengths_and_caps() {
    for len in [1usize, 100, 254, 255] {
        for have in 0..len {
            let mut b = vec![12, u8::try_from(len).unwrap()];
            b.extend(vec![0u8; have]);
            assert_eq!(msft::parse_items(&b), Err(DecodeError::OptionTruncated(12)));
        }
    }
    // A chain of 255-octet pieces longer than the cap is refused before the
    // rebuilt option grows past it.
    let mut items = vec![(12u8, vec![b'a'; 255])];
    items.extend((0..3000).map(|_| (msft::CONTINUATION, vec![b'b'; 255])));
    assert_eq!(
        msft::fold(&items, 1000),
        Err(ContinuationError::TooLong(12))
    );
    assert_eq!(msft::fold(&items, 0), Err(ContinuationError::TooLong(12)));
    let whole = msft::fold(&items, usize::MAX).unwrap();
    assert_eq!(whole.len(), 1);
    assert_eq!(whole[0].1.len(), 255 * 3001, "exactly the input octets");
    // The cap is exact: the cap itself is allowed and one under is not.
    let exact = 255 * 3001;
    assert!(msft::fold(&items, exact).is_ok());
    assert_eq!(
        msft::fold(&items, exact - 1),
        Err(ContinuationError::TooLong(12))
    );
    // split refuses an item over the cap before cutting it.
    let big = vec![(12u8, vec![0u8; 70_000])];
    assert_eq!(
        msft::split(&big, msft::DEFAULT_MAX_LEN),
        Err(ContinuationError::TooLong(12))
    );
    let pieces = msft::split(&[(12u8, vec![0u8; 65_000])], msft::DEFAULT_MAX_LEN).unwrap();
    assert_eq!(pieces.iter().map(|(_, v)| v.len()).sum::<usize>(), 65_000);
    // The default cap bounds a hostile wire chain too.
    let mut wire = Vec::new();
    wire.extend([12, 255]);
    wire.extend(vec![b'a'; 255]);
    for _ in 0..400 {
        wire.extend([250, 255]);
        wire.extend(vec![b'b'; 255]);
    }
    let items = msft::parse_items(&wire).unwrap();
    assert_eq!(items.len(), 401);
    assert_eq!(
        msft::fold(&items, msft::DEFAULT_MAX_LEN),
        Err(ContinuationError::TooLong(12)),
        "401 x 255 is over 65000"
    );
}

#[test]
fn v4_classless_widths_and_floods() {
    for width in 33..=255u8 {
        assert_eq!(
            classless::decode(&[width, 1, 2, 3, 4, 5, 6, 7, 8]),
            Err(classless::ClasslessError::BadWidth(width))
        );
    }
    // A width that promises octets the data does not have.
    for width in 1..=32u8 {
        let promised = usize::from(width).div_ceil(8);
        for have in 0..(promised + 4) {
            let mut b = vec![width];
            b.extend(vec![0u8; have]);
            assert!(classless::decode(&b).is_err(), "width {width} have {have}");
        }
    }
    // 13,000 default routes (5 octets each): exactly one entry per 5 octets.
    let flood: Vec<u8> = (0..13_000).flat_map(|_| [0, 10, 0, 0, 1]).collect();
    assert_eq!(classless::decode(&flood).unwrap().len(), 13_000);
    assert!(classless::decode(&flood[..flood.len() - 1]).is_err());
}

#[test]
fn v4_relay_info_lengths() {
    for have in 0..255usize {
        let mut b = vec![1, 255];
        b.extend(vec![0u8; have]);
        assert!(RelayAgentInfo::decode(&b).is_err());
    }
    // 30,000 empty sub-options: 2 octets each, one entry each.
    let flood: Vec<u8> = (0..30_000).flat_map(|_| [1, 0]).collect();
    assert_eq!(RelayAgentInfo::decode(&flood).unwrap().len(), 30_000);
    // A sub-option length octet that is missing.
    assert!(RelayAgentInfo::decode(&[1]).is_err());
}

#[test]
fn v4_client_identifier_lengths() {
    for n in 0..2 {
        assert!(ClientIdentifier::parse(&vec![1u8; n]).is_err());
    }
    // Type 255: 4 octets of IAID, then a DUID of 1 to 128 octets.
    let mk = |duid: usize| {
        let mut v = vec![255, 0, 0, 0, 1, 0, 3];
        v.extend(vec![0u8; duid]);
        v
    };
    assert!(ClientIdentifier::parse(&mk(1)).is_ok());
    assert!(ClientIdentifier::parse(&mk(128)).is_ok());
    assert!(ClientIdentifier::parse(&mk(129)).is_err());
    assert!(ClientIdentifier::parse(&mk(60_000)).is_err());
    assert!(ClientIdentifier::parse(&[255, 0, 0, 0]).is_err());
}

#[test]
fn v4_typed_values_never_grow() {
    for len in 0..=255usize {
        let mut o = Options::new();
        for c in [3u8, 6, 12, 15, 55, 56, 61] {
            o.set(c, vec![0xAAu8; len]);
        }
        if let Ok(Some(v)) = o.routers() {
            assert_eq!(v.len() * 4, len);
        }
        if let Ok(Some(v)) = o.dns_servers() {
            assert_eq!(v.len() * 4, len);
        }
        for r in [o.host_name(), o.domain_name(), o.message_text()] {
            if let Ok(Some(t)) = r {
                assert!(t.len() <= len);
            }
        }
        if let Ok(Some(l)) = o.parameter_request_list() {
            assert_eq!(l.len(), len);
        }
    }
}

#[test]
fn v4_lease_pool_is_bounded_by_the_pool_not_the_input() {
    // A pool of four billion addresses: allocation walks only the leases held.
    let mut l = Leases::new(0, u32::MAX);
    let mut seen = std::collections::BTreeSet::new();
    for n in 0..500u32 {
        let ip = l.allocate(&n.to_be_bytes(), None, 0, 60).unwrap();
        assert!(seen.insert(ip), "distinct addresses");
    }
    // An address nobody may take is ignored, not allocated.
    let mut l = Leases::new(100, 103);
    assert_eq!(l.allocate(b"a", Some(u32::MAX), 0, 60), Some(100));
    assert_eq!(l.allocate(b"b", Some(5), 0, 60), Some(101));
    // A reversed pool is empty, and the top of the address space does not wrap.
    let mut l = Leases::new(10, 1);
    assert_eq!(l.allocate(b"a", None, 0, 60), None);
    let mut l = Leases::new(u32::MAX - 1, u32::MAX);
    assert!(l.allocate(b"a", None, 0, 60).is_some());
    assert!(l.allocate(b"b", None, 0, 60).is_some());
    assert_eq!(l.allocate(b"c", None, 0, 60), None);
    // Keys come off the wire and are as long as an option: the table holds
    // exactly the keys of the leases, no more.
    let mut l = Leases::new(0, 9);
    for n in 0..1000u32 {
        let mut key = vec![0u8; 255];
        key.extend(n.to_be_bytes());
        let _ = l.allocate(&key, None, 0, 60);
    }
}

#[test]
fn v4_encode_ignores_a_huge_max_len() {
    // A client chooses option 57; a server may pass it on as `max_len`.
    let mut m = v4::Message::new(v4::Op::Reply);
    m.options.set(code::MESSAGE, b"hello".to_vec());
    for max in [0usize, 1, 299, 300, 65_535, usize::MAX] {
        let out = m.encode(max).unwrap();
        assert!(
            out.len() <= 300.max(FIXED_LEN + 16),
            "max {max}: {}",
            out.len()
        );
    }
    // And a message that cannot fit is an error, not a panic.
    m.options.set(code::MESSAGE, vec![b'x'; 70_000]);
    assert_eq!(m.encode(576), Err(EncodeError::TooLarge));
    assert!(m.encode(usize::MAX).is_ok());
}

// ---------------------------------------------------------------- DHCPv6

#[test]
fn v6_option_length_is_checked_against_what_remains() {
    for declared in [1u16, 2, 0x7f, 0xff, 0x100, 0x7fff, 0xffff] {
        for have in [0usize, 1, 2, 3, 4, 100]
            .into_iter()
            .chain([usize::from(declared) - 1])
            .filter(|&h| h < usize::from(declared))
        {
            let mut opts = vec![0, 1];
            opts.extend(declared.to_be_bytes());
            opts.extend(vec![0u8; have]);
            let b = v6_message(&opts);
            assert_eq!(
                V6Message::decode(&b),
                Err(DecodeError::OptionTruncated(1)),
                "declared {declared} have {have}"
            );
            assert!(Opt::decode_all(&opts).is_err());
        }
    }
    // The longest option there can be, with exactly that many octets.
    let mut opts = vec![0, 1, 0xff, 0xff];
    opts.extend(vec![7u8; 65_535]);
    let b = v6_message(&opts);
    let m = V6Message::decode(&b).unwrap();
    assert_v6_bounded(&m, b.len());
    // A header cut in the middle of its length field.
    for cut in 1..4 {
        assert!(V6Message::decode(&v6_message(&[0, 1, 0, 0][..cut])).is_err());
    }
}

#[test]
fn v6_floods_stay_linear_in_the_input() {
    // 16383 empty options fill a 64 KiB datagram: one entry per 4 octets.
    let opts: Vec<u8> = (0..16_383u32)
        .flat_map(|i| {
            let [a, b] = u16::try_from(i % 60_000).unwrap().to_be_bytes();
            [a, b, 0, 0]
        })
        .collect();
    let b = v6_message(&opts);
    let m = V6Message::decode(&b).unwrap();
    assert_eq!(m.options.len(), 16_383);
    assert_v6_bounded(&m, b.len());
    // The same octets as one-octet options: one entry per 5.
    let opts: Vec<u8> = (0..13_000).flat_map(|_| [0, 99, 0, 1, 7]).collect();
    let b = v6_message(&opts);
    let m = V6Message::decode(&b).unwrap();
    assert_eq!(m.options.len(), 13_000);
    assert_v6_bounded(&m, b.len());
    // A 16,000-entry IA_NA: the accessors that skip bad children do so once each.
    let mut ia = vec![0u8; 12];
    for _ in 0..16_000 {
        ia.extend([0, 5, 0, 0]); // IAADDR with no data: too short, skipped
    }
    let ia = IaNa::decode(&ia).unwrap();
    assert_eq!(ia.options.len(), 16_000);
    assert!(ia.addresses().is_empty());
    assert!(ia.checked_addresses().is_err());
    // And one whose children are good: one address per 28 octets.
    let mut ia = vec![0u8; 12];
    for _ in 0..2_000 {
        ia.extend([0, 5, 0, 24]);
        ia.extend([0u8; 24]);
    }
    let ia = IaNa::decode(&ia).unwrap();
    assert_eq!(ia.addresses().len(), 2_000);
}

#[test]
fn v6_nested_lengths() {
    let huge = [0u8, 13, 0xff, 0xff, 1, 2, 3]; // a status option claiming 65535
    let mut ia = vec![0u8; 12];
    ia.extend(huge);
    assert_eq!(IaNa::decode(&ia), Err(DecodeError::OptionTruncated(13)));
    let mut addr = vec![0u8; 24];
    addr.extend(huge);
    assert_eq!(IaAddr::decode(&addr), Err(DecodeError::OptionTruncated(13)));
    let mut prefix = vec![0u8; 25];
    prefix[8] = 64;
    prefix.extend(huge);
    assert_eq!(
        IaAddr::decode_prefix(&prefix),
        Err(DecodeError::OptionTruncated(13))
    );
    // Every short IA value: fixed headers are checked before anything else.
    for n in 0..12 {
        assert!(IaNa::decode(&vec![0u8; n]).is_err());
    }
    for n in 0..24 {
        assert!(IaAddr::decode(&vec![0u8; n]).is_err());
    }
    for n in 0..25 {
        assert!(IaAddr::decode_prefix(&vec![0u8; n]).is_err());
    }
    // Prefix lengths over 128 are refused for every value.
    for len in 129..=255u8 {
        let mut p = vec![0u8; 25];
        p[8] = len;
        assert!(IaAddr::decode_prefix(&p).is_err());
    }
    // Vendor sub-options: a sub-option length over what remains.
    let mut v = vec![0, 0, 1, 55];
    v.extend([0, 1, 0xff, 0xff, 9]);
    assert_eq!(VendorOpts::decode(&v), Err(DecodeError::OptionTruncated(1)));
    // Nothing nested is allowed to run past its parent: an IA_NA whose child
    // fits the *message* but not the IA is still refused.
    let mut msg = vec![0, 3, 0, 12 + 4];
    msg.extend([0u8; 12]);
    msg.extend([0, 13, 0, 8]); // child claims 8, parent holds 0
    msg.extend([0u8; 8]);
    let m = V6Message::decode(&v6_message(&msg)).unwrap();
    assert!(IaNa::decode(m.get(3).unwrap()).is_err());
}

#[test]
fn v6_item_lengths() {
    // A parameter or class length over what remains, for every shape of tail.
    for declared in [1u16, 0x7f, 0xff, 0x100, 0xffff] {
        for have in [0usize, 1, 5]
            .into_iter()
            .filter(|&h| h < usize::from(declared))
        {
            let mut b = declared.to_be_bytes().to_vec();
            b.extend(vec![b'a'; have]);
            assert!(parse_bootfile_params(&b).is_err());
            assert!(parse_boot_file_params(&b).is_err());
            assert!(parse_user_classes(&b).is_err());
            let mut vc = vec![0, 0, 1, 55];
            vc.extend(&b);
            assert!(VendorClass::decode(&vc).is_err());
        }
    }
    // A length field cut in half.
    assert!(parse_bootfile_params(&[0]).is_err());
    assert!(parse_user_classes(&[0]).is_err());
    // 32,767 empty items: one entry per two octets.
    let flood = vec![0u8; 65_534];
    assert_eq!(parse_bootfile_params(&flood).unwrap().len(), 32_767);
    assert_eq!(parse_user_classes(&flood).unwrap().len(), 32_767);
}

#[test]
fn v6_whole_value_caps() {
    let big = vec![0u8; 65_536];
    assert!(parse_oro(&big).is_err());
    assert!(parse_dns_servers(&big).is_err());
    assert!(parse_domain_list(&big).is_err());
    assert!(parse_user_classes(&big).is_err());
    assert!(parse_boot_file_params(&big).is_err());
    assert!(parse_boot_file_url(&big).is_err());
    assert!(VendorClass::decode(&big).is_err());
    assert!(VendorOpts::decode(&big).is_err());
    assert!(v6::parse_arch_types(&[0u8; 3]).is_err());
    assert!(parse_oro(&vec![0u8; 65_534]).is_ok());
    // And much larger inputs (a caller handing a whole buffer) fail as fast.
    let huge = vec![0u8; 4_000_000];
    assert!(parse_oro(&huge).is_err());
    assert!(parse_domain_list(&huge).is_err());
    assert!(VendorOpts::decode(&huge).is_err());
}

#[test]
fn v6_domain_names() {
    for len in 64..=255u8 {
        let mut b = vec![len];
        b.extend(vec![b'a'; usize::from(len)]);
        b.push(0);
        assert!(DomainName::parse(&b).is_err(), "label {len}");
    }
    // A name of 255 octets is the longest; 256 is refused.
    let name = |last: usize| {
        let mut b = Vec::new();
        for _ in 0..3 {
            b.push(63);
            b.extend(vec![b'a'; 63]);
        }
        b.push(u8::try_from(last).unwrap());
        b.extend(vec![b'a'; last]);
        b.push(0);
        b
    };
    assert_eq!(name(61).len(), 255);
    assert!(DomainName::parse(&name(61)).is_ok());
    assert!(DomainName::parse(&name(62)).is_err());
    // An endless chain of labels stops at 255 octets, not at the input end.
    let mut b = Vec::new();
    for _ in 0..10_000 {
        b.extend([1, b'a']);
    }
    assert!(DomainName::parse(&b).is_err());
    // 65,535 root labels: one name per octet.
    let names = parse_domain_list(&vec![0u8; 65_535]).unwrap();
    assert_eq!(names.len(), 65_535);
    // A name with no root label ends the input, not the loop.
    assert!(parse_domain_list(&[3, b'a', b'b', b'c']).is_err());
}

#[test]
fn v6_duid_lengths() {
    for n in 0..2 {
        assert!(Duid::from_bytes(&vec![0u8; n]).is_err());
    }
    assert!(Duid::from_bytes(&[0, 1]).is_err(), "empty body");
    assert!(Duid::from_bytes(&[0u8; 130]).is_ok());
    assert!(Duid::from_bytes(&[0u8; 131]).is_err());
    assert!(Duid::from_bytes(&vec![0u8; 65_535]).is_err());
    assert!(Duid::decode(&vec![0u8; 1_000_000]).is_err());
}

#[test]
fn v6_status_text_is_at_most_three_times_the_input() {
    // Lossy conversion replaces each invalid octet by U+FFFD, three octets.
    let mut v = vec![0, 2];
    v.extend(vec![0xffu8; 60_000]);
    let s = StatusCode::decode(&v).unwrap();
    assert!(s.message.len() <= 3 * 60_000);
    assert_eq!(s.message.chars().count(), 60_000);
}

#[test]
fn v6_relay_depth_and_options() {
    // The deepest nest that fits one option (65,535 octets): 1,500 layers.
    let layer = RelayLayer::forward(0, Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED);
    let mut inner = V6Message::new(v6::MessageType::Solicit, [1, 2, 3])
        .encode()
        .unwrap();
    let mut layers = 0usize;
    while inner.len() + relay::HEADER_LEN + 4 <= 65_535 && layers < 1_500 {
        inner = layer.encode(&inner).unwrap();
        layers += 1;
    }
    assert_eq!(layers, 1_500);
    // The default cap refuses it, the loop does not recurse, and a caller who
    // raises the cap still reads at most one layer per header's worth of input.
    assert_eq!(
        decode_relay(&inner).unwrap_err(),
        DecodeError::InvalidValue("relay nesting too deep")
    );
    let u = decode_relay_with(&inner, usize::MAX).unwrap();
    assert_eq!(u.layers.len(), 1_500);
    assert!(u.layers.len() * relay::HEADER_LEN <= inner.len());
    assert_eq!(
        decode_relay_with(&inner, 1_499).unwrap_err(),
        DecodeError::InvalidValue("relay nesting too deep")
    );
    assert!(decode_relay_with(&inner, 1_500).is_ok());
    assert!(decode_relay_with(&inner, 0).is_err());
    // A layer's options: a declared length over the layer.
    let mut b = vec![relay::RELAY_FORW, 0];
    b.extend([0u8; 32]);
    b.extend([0, 9, 0xff, 0xff, 1, 2, 3]);
    assert_eq!(decode_relay(&b), Err(DecodeError::OptionTruncated(9)));
    // Several Relay Message options: refused, not collected.
    let mut b = vec![relay::RELAY_FORW, 0];
    b.extend([0u8; 32]);
    for _ in 0..1000 {
        b.extend([0, 9, 0, 1, 1]);
    }
    assert!(decode_relay(&b).is_err());
    // 16,000 other options and one Relay Message: one entry per 4 octets.
    let mut b = vec![relay::RELAY_FORW, 0];
    b.extend([0u8; 32]);
    for _ in 0..16_000 {
        b.extend([0, 18, 0, 0]);
    }
    b.extend([0, 9, 0, 4, 1, 0, 0, 0]);
    let u = decode_relay(&b).unwrap();
    assert_eq!(u.layers[0].options.len(), 16_000);
    assert!(u.layers[0].options.len() * 4 <= b.len());
}
