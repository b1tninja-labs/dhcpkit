//! A registry of every byte-level parser in the crate, with hand-built valid
//! fixtures for each, shared by `hostile_truncate`, `hostile_alloc` and
//! `hostile_fuzz`.
//!
//! A [`Target`] takes arbitrary bytes, never panics, and reports `None` for
//! an error or `Some(n)` for a reading (`n` is a count of items or octets,
//! whatever the target documents). While it runs, a target also drives every
//! accessor of what it decoded and asserts the invariants that hold for any
//! input: a reading is no larger than its input, and a value that decodes
//! survives an encode and a decode.
//!
//! A [`Fixture`] pairs valid bytes with a [`Verdict`] for each prefix of them,
//! so a truncation test knows exactly where the framing allows a reading.

#![allow(dead_code, clippy::type_complexity, clippy::too_many_lines)]

use std::net::{Ipv4Addr, Ipv6Addr};

use dhcpkit::v4::classless::{self, Route};
use dhcpkit::v4::msft;
use dhcpkit::v4::options::parse_area;
use dhcpkit::v4::relay_info::{EchoPolicy, RelayAgentInfo, echo_into};
use dhcpkit::v4::typed::{
    BootProfile, ClientIdentifier, ReplyKind, TypedOptions, node_specific_client_identifier,
    server_reply,
};
use dhcpkit::v4::{self, Leases, MAGIC_COOKIE, MessageType as V4Type, Op, Options};
use dhcpkit::v6::duid::{Duid, MessageDuid};
use dhcpkit::v6::opts::{
    DomainName, MessageOptions, VendorClass, VendorOpts, encode_boot_file_params,
    encode_dns_servers, encode_domain_list, encode_oro, encode_user_classes,
    parse_boot_file_params, parse_boot_file_url, parse_dns_servers, parse_domain_list, parse_oro,
    parse_user_classes,
};
use dhcpkit::v6::relay::{
    self, RelayKind, RelayLayer, decode_relay, decode_relay_with, must_discard_forward,
};
use dhcpkit::v6::{
    self, IaAddr, IaNa, Message as V6Message, MessageType as V6Type, Nii, Opt, StatusCode,
    parse_arch_types, parse_bootfile_params,
};

/// What a parse of `prefix[..cut]` of a fixture must do.
pub enum Verdict {
    /// The parse must fail.
    Err,
    /// The parse must succeed, with this measure when known.
    Ok(Option<usize>),
    /// Either, but never a panic.
    Free,
}

/// A byte-level parser under test.
pub struct Target {
    /// Stable name, also the key of its fixtures.
    pub name: &'static str,
    /// Parse and exercise; `None` for an error.
    pub run: Box<dyn Fn(&[u8]) -> Option<usize>>,
}

/// Valid bytes for one target.
pub struct Fixture {
    /// The [`Target::name`] this is valid input for.
    pub target: &'static str,
    /// What the fixture is.
    pub label: &'static str,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// The required outcome for the prefix of this length.
    pub verdict: Box<dyn Fn(usize) -> Verdict>,
}

// ------------------------------------------------------------------ verdicts

/// `(start, end)` of consecutive items of the given sizes from offset `start`.
pub fn spans(start: usize, sizes: &[usize]) -> Vec<(usize, usize)> {
    let mut at = start;
    sizes
        .iter()
        .map(|&n| {
            let s = at;
            at += n;
            (s, at)
        })
        .collect()
}

/// A prefix fails when it is shorter than `err_below` or ends strictly inside
/// an item; otherwise it succeeds, reading as many items as it holds whole
/// when `count` is set.
pub fn framed(
    err_below: usize,
    spans: Vec<(usize, usize)>,
    count: bool,
) -> Box<dyn Fn(usize) -> Verdict> {
    Box::new(move |cut| {
        if cut < err_below || spans.iter().any(|&(s, e)| s < cut && cut < e) {
            Verdict::Err
        } else if count {
            Verdict::Ok(Some(spans.iter().filter(|&&(_, e)| e <= cut).count()))
        } else {
            Verdict::Ok(None)
        }
    })
}

/// Only the whole input is read; every shorter prefix fails.
pub fn whole_only(len: usize, measure: Option<usize>) -> Box<dyn Fn(usize) -> Verdict> {
    Box::new(move |cut| {
        if cut == len {
            Verdict::Ok(measure)
        } else {
            Verdict::Err
        }
    })
}

/// A prefix shorter than `err_below` fails; anything longer is not judged.
pub fn free_from(err_below: usize) -> Box<dyn Fn(usize) -> Verdict> {
    Box::new(move |cut| {
        if cut < err_below {
            Verdict::Err
        } else {
            Verdict::Free
        }
    })
}

// ------------------------------------------------------------- v4 fixtures

fn v4_client(mt: V4Type, n: u8) -> v4::Message {
    let mut m = v4::Message::new(Op::Request);
    m.xid = 0x1000 + u32::from(n);
    m.chaddr[..6].copy_from_slice(&[2, 0, 0, 0, 0, n]);
    m.options.set(v4::code::MESSAGE_TYPE, [mt.to_u8()]);
    m
}

/// Spans of the options between the cookie and the END of a datagram, found
/// by walking the bytes directly rather than through the codec.
fn v4_spans(bytes: &[u8]) -> (Vec<(usize, usize)>, usize) {
    let mut i = v4::FIXED_LEN;
    let mut out = Vec::new();
    while bytes[i] != 255 {
        if bytes[i] == 0 {
            i += 1;
            continue;
        }
        let end = i + 2 + usize::from(bytes[i + 1]);
        out.push((i, end));
        i = end;
    }
    (out, i + 1)
}

fn v4_message_fixtures(out: &mut Vec<Fixture>) {
    let mut plain = v4_client(V4Type::Request, 1);
    plain
        .options
        .set_ipv4(v4::code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 100));
    plain
        .options
        .set_ipv4(v4::code::SERVER_ID, Ipv4Addr::new(192, 168, 1, 1));
    plain
        .options
        .set(v4::code::PARAM_REQUEST_LIST, [1, 3, 6, 15]);
    plain
        .options
        .set(v4::code::HOST_NAME, b"client-one".to_vec());
    plain
        .options
        .set(v4::code::CLIENT_ID, [1, 2, 0, 0, 0, 0, 1]);
    plain.options.set(
        relay_info_code(),
        RelayAgentInfo::decode(&[1, 2, 7, 8]).unwrap().encode(),
    );
    let plain = plain.encode(1472).unwrap();
    let (sp, end) = v4_spans(&plain);
    let counted = {
        let sp = sp.clone();
        Box::new(move |cut: usize| {
            if cut < v4::HEADER_LEN {
                Verdict::Err
            } else if cut < v4::FIXED_LEN {
                Verdict::Ok(Some(0))
            } else if sp.iter().any(|&(s, e)| s < cut && cut < e) {
                Verdict::Err
            } else {
                Verdict::Ok(Some(sp.iter().filter(|&&(_, e)| e <= cut).count()))
            }
        })
    };
    out.push(Fixture {
        target: "v4.message",
        label: "request with typed options",
        bytes: plain.clone(),
        verdict: counted,
    });
    out.push(Fixture {
        target: "v4.message_strict",
        label: "request with typed options",
        bytes: plain.clone(),
        // The strict reading needs the cookie and an END.
        verdict: Box::new(move |cut| {
            if cut >= end {
                Verdict::Ok(None)
            } else {
                Verdict::Err
            }
        }),
    });
    // Options area alone: the same bytes as `v4.area` input.
    let area = plain[v4::FIXED_LEN..].to_vec();
    let area_spans: Vec<_> = sp
        .iter()
        .map(|&(s, e)| (s - v4::FIXED_LEN, e - v4::FIXED_LEN))
        .collect();
    out.push(Fixture {
        target: "v4.area",
        label: "options area of the request",
        bytes: area,
        verdict: framed(0, area_spans, true),
    });
    // Pad before, between and after, with END ending the scan.
    out.push(Fixture {
        target: "v4.area",
        label: "pad and end",
        bytes: vec![0, 0, 12, 3, b'a', b'b', b'c', 0, 15, 1, b'x', 255, 12, 9],
        verdict: Box::new(|cut| match cut {
            3..=6 | 9 | 10 => Verdict::Err,
            0..=2 => Verdict::Ok(Some(0)),
            7 | 8 => Verdict::Ok(Some(1)),
            _ => Verdict::Ok(Some(2)),
        }),
    });

    // Vendor blob (opaque), overload and split long option, and a message
    // without a cookie: only the header is judged.
    let mut vendor = v4_client(V4Type::Request, 2);
    vendor.options.set(
        v4::code::VENDOR_SPECIFIC,
        [6, 1, 3, 71, 4, 0, 1, 0, 0, 255].to_vec(),
    );
    out.push(Fixture {
        target: "v4.message",
        label: "vendor blob",
        bytes: vendor.encode(1472).unwrap(),
        verdict: free_from(v4::HEADER_LEN),
    });
    let mut over = v4_client(V4Type::Inform, 3);
    over.options.set(v4::code::DOMAIN_NAME, vec![b'd'; 100]);
    over.options.set(v4::code::HOST_NAME, vec![b'h'; 40]);
    let over = over.encode(300).unwrap();
    assert!(over[44] != 0 || over[108] != 0, "fixture overloads");
    for target in ["v4.message", "v4.message_strict"] {
        out.push(Fixture {
            target,
            label: "overloaded",
            bytes: over.clone(),
            verdict: free_from(v4::HEADER_LEN),
        });
    }
    let mut long = v4_client(V4Type::Request, 4);
    long.options
        .set(v4::code::PARAM_REQUEST_LIST, vec![3u8; 600]);
    out.push(Fixture {
        target: "v4.message",
        label: "split long option",
        bytes: long.encode(1472).unwrap(),
        verdict: free_from(v4::HEADER_LEN),
    });
    let mut bootp = v4_client(V4Type::Discover, 5).encode(1472).unwrap();
    bootp.truncate(v4::HEADER_LEN);
    out.push(Fixture {
        target: "v4.message",
        label: "BOOTP without cookie",
        bytes: bootp,
        verdict: free_from(v4::HEADER_LEN),
    });
}

fn relay_info_code() -> u8 {
    dhcpkit::v4::relay_info::OPTION_CODE
}

fn v4_sub_fixtures(out: &mut Vec<Fixture>) {
    // msft: a 255-octet piece, its continuation, then an ordinary item.
    let mut b = vec![12, 255];
    b.extend(vec![b'a'; 255]);
    b.extend([250, 100]);
    b.extend(vec![b'b'; 100]);
    b.extend([3, 4, 10, 0, 0, 1, 255]);
    out.push(Fixture {
        target: "v4.msft_items",
        label: "continued option",
        bytes: b,
        verdict: framed(0, spans(0, &[257, 102, 6]), true),
    });

    // classless routes of widths 24, 0, 32 and 9.
    let routes = [
        (
            24u8,
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(10, 0, 0, 1),
        ),
        (0, Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(10, 0, 0, 254)),
        (32, Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::UNSPECIFIED),
        (9, Ipv4Addr::new(10, 128, 0, 0), Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let list: Vec<Route> = routes
        .iter()
        .map(|&(width, destination, router)| Route {
            width,
            destination,
            router,
        })
        .collect();
    let sizes: Vec<usize> = routes
        .iter()
        .map(|&(w, _, _)| 1 + usize::from(w).div_ceil(8) + 4)
        .collect();
    out.push(Fixture {
        target: "v4.classless",
        label: "four routes",
        bytes: classless::encode(&list).unwrap(),
        verdict: framed(1, spans(0, &sizes), true),
    });

    // relay agent information with an empty sub-option.
    let mut info = RelayAgentInfo::new();
    info.push(1, b"circuit-1".to_vec()).unwrap();
    info.push(2, b"remote".to_vec()).unwrap();
    info.push(5, Vec::new()).unwrap();
    out.push(Fixture {
        target: "v4.relay_info",
        label: "three sub-options",
        bytes: info.encode(),
        verdict: framed(1, spans(0, &[11, 8, 2]), true),
    });

    // Client identifiers: legacy and node-specific.
    out.push(Fixture {
        target: "v4.client_id",
        label: "legacy",
        bytes: vec![1, 2, 0, 0, 0, 0, 1],
        verdict: framed(2, vec![], false),
    });
    let duid = Duid::ll(1, &[2, 0, 0, 0, 0, 1]).unwrap();
    out.push(Fixture {
        target: "v4.client_id",
        label: "node-specific",
        bytes: node_specific_client_identifier([0, 0, 0, 7], &duid),
        // type, IAID (4), DUID type (2) and at least one body octet.
        verdict: framed(8, vec![], false),
    });

    // Typed accessors: each option value, valid whole, cut anywhere.
    let typed: [(&'static str, Vec<u8>, usize, Vec<usize>); 14] = [
        ("v4.typed.1", vec![255, 255, 255, 0], 1, vec![4]),
        ("v4.typed.3", vec![10, 0, 0, 1, 10, 0, 0, 2], 1, vec![4, 4]),
        ("v4.typed.6", vec![8, 8, 8, 8, 8, 8, 4, 4], 1, vec![4, 4]),
        ("v4.typed.12", b"pxehost".to_vec(), 1, vec![]),
        ("v4.typed.15", b"example.com\0".to_vec(), 1, vec![]),
        ("v4.typed.50", vec![10, 0, 0, 9], 1, vec![4]),
        ("v4.typed.51", vec![0, 0, 14, 16], 1, vec![4]),
        ("v4.typed.52", vec![3], 1, vec![]),
        ("v4.typed.53", vec![1], 1, vec![]),
        ("v4.typed.54", vec![10, 0, 0, 1], 1, vec![4]),
        ("v4.typed.55", vec![1, 3, 6, 15], 1, vec![]),
        ("v4.typed.57", vec![2, 64], 2, vec![]),
        ("v4.typed.58", vec![0, 0, 7, 8], 1, vec![4]),
        ("v4.typed.61", vec![1, 2, 0, 0, 0, 0, 1], 2, vec![]),
    ];
    for (target, bytes, err_below, sizes) in typed {
        let sp = if sizes.is_empty() {
            vec![]
        } else {
            spans(0, &sizes)
        };
        // A fixed-size value is read whole or not at all.
        let err_below = if sizes.is_empty() { err_below } else { 1 };
        out.push(Fixture {
            target,
            label: "option value",
            bytes,
            verdict: framed(err_below, sp, false),
        });
    }
    // 56, 59 and 60-class values share the shapes above.
    out.push(Fixture {
        target: "v4.typed.56",
        label: "message text",
        bytes: b"no addresses available".to_vec(),
        verdict: framed(1, vec![], false),
    });
    out.push(Fixture {
        target: "v4.typed.59",
        label: "rebinding time",
        bytes: vec![0, 0, 12, 0],
        verdict: framed(1, spans(0, &[4]), false),
    });
}

// ------------------------------------------------------------- v6 fixtures

fn opt_sizes(opts: &[Opt]) -> Vec<usize> {
    opts.iter().map(|o| 4 + o.data.len()).collect()
}

fn status(code: u16, text: &str) -> Vec<u8> {
    StatusCode {
        status: code,
        message: text.into(),
    }
    .encode()
}

/// A Solicit that reaches every option parser.
pub fn v6_rich_solicit() -> V6Message {
    let mut m = V6Message::new(V6Type::Solicit, [1, 2, 3]);
    let duid = Duid::llt(1, 0x1234_5678, &[2, 0, 0, 0, 0, 9]).unwrap();
    m.set(v6::code::CLIENTID, duid.encode());
    m.set(v6::code::ELAPSED_TIME, [0, 0]);
    m.set(v6::code::ORO, encode_oro(&[23, 24, 59, 60]).unwrap());
    let addr = IaAddr {
        addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5),
        preferred: 100,
        valid: 200,
        options: vec![Opt::new(v6::code::STATUS_CODE, status(0, "ok"))],
    };
    let ia_na = IaNa {
        iaid: 7,
        t1: 0,
        t2: 0,
        options: vec![
            Opt::new(v6::code::IAADDR, addr.encode().unwrap()),
            Opt::new(v6::code::STATUS_CODE, status(2, "none")),
        ],
    };
    m.options
        .push(Opt::new(v6::code::IA_NA, ia_na.encode().unwrap()));
    let prefix = IaAddr {
        addr: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
        preferred: 10,
        valid: 20,
        options: vec![],
    };
    let ia_pd = IaNa {
        iaid: 8,
        t1: 0,
        t2: 0,
        options: vec![Opt::new(
            v6::code::IAPREFIX,
            prefix.encode_prefix(48).unwrap(),
        )],
    };
    m.options
        .push(Opt::new(v6::code::IA_PD, ia_pd.encode().unwrap()));
    m.set(
        15,
        encode_user_classes(&[&b"a"[..], &b""[..], &b"classB"[..]]).unwrap(),
    );
    m.set(
        16,
        VendorClass {
            enterprise: 311,
            items: vec![b"PXEClient".to_vec()],
        }
        .encode()
        .unwrap(),
    );
    m.set(
        17,
        VendorOpts {
            enterprise: 311,
            options: vec![Opt::new(1, [1, 2, 3]), Opt::new(2, [])],
        }
        .encode()
        .unwrap(),
    );
    m.set(
        23,
        encode_dns_servers(&[Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED]).unwrap(),
    );
    m.set(
        24,
        encode_domain_list(&[
            DomainName::from_dotted("example.com").unwrap(),
            DomainName::from_dotted("a.b").unwrap(),
        ])
        .unwrap(),
    );
    m.set(
        v6::code::BOOTFILE_URL,
        b"tftp://[2001:db8::1]/boot.efi".to_vec(),
    );
    m.set(
        v6::code::BOOTFILE_PARAM,
        encode_boot_file_params(&["-a", "", "bb"]).unwrap(),
    );
    m.set_client_arch_types(&[7, 9]);
    m.set(v6::code::NII, [1, 3, 16]);
    m
}

fn v6_fixtures(out: &mut Vec<Fixture>) {
    let rich = v6_rich_solicit();
    let rich_bytes = rich.encode().unwrap();
    let rich_spans = spans(4, &opt_sizes(&rich.options));
    for target in ["v6.message", "v6.message_raw"] {
        out.push(Fixture {
            target,
            label: "solicit with every option",
            bytes: rich_bytes.clone(),
            verdict: framed(4, rich_spans.clone(), true),
        });
    }
    out.push(Fixture {
        target: "v6.opt_decode_all",
        label: "options of the solicit",
        bytes: rich_bytes[4..].to_vec(),
        verdict: framed(0, spans(0, &opt_sizes(&rich.options)), true),
    });
    // The nested IA option values, each cut inside its nested options.
    for o in &rich.options {
        let inner_spans = |start: usize, data: &[u8]| {
            let opts = Opt::decode_all(&data[start..]).unwrap();
            spans(start, &opt_sizes(&opts))
        };
        match o.code {
            v6::code::IA_NA => out.push(Fixture {
                target: "v6.ia_na",
                label: "IA_NA with address and status",
                bytes: o.data.clone(),
                verdict: framed(12, inner_spans(12, &o.data), true),
            }),
            v6::code::IA_PD => out.push(Fixture {
                target: "v6.ia_na",
                label: "IA_PD with prefix",
                bytes: o.data.clone(),
                verdict: framed(12, inner_spans(12, &o.data), true),
            }),
            _ => {}
        }
    }
    let ia = IaNa::decode(rich.get(v6::code::IA_NA).unwrap()).unwrap();
    let inner = ia.options[0].data.clone();
    out.push(Fixture {
        target: "v6.ia_addr",
        label: "IAADDR with status",
        bytes: inner.clone(),
        verdict: framed(24, spans(24, &[8]), true),
    });
    let pd = IaNa::decode(rich.get(v6::code::IA_PD).unwrap()).unwrap();
    out.push(Fixture {
        target: "v6.ia_prefix",
        label: "IAPREFIX",
        bytes: pd.options[0].data.clone(),
        verdict: framed(25, vec![], true),
    });
    let with_status = IaAddr {
        addr: Ipv6Addr::LOCALHOST,
        preferred: 1,
        valid: 2,
        options: vec![
            Opt::new(v6::code::STATUS_CODE, status(1, "x")),
            Opt::new(9999, [0; 5]),
        ],
    };
    out.push(Fixture {
        target: "v6.ia_prefix",
        label: "IAPREFIX with options",
        bytes: with_status.encode_prefix(64).unwrap(),
        verdict: framed(25, spans(25, &[4 + 3, 4 + 5]), true),
    });
    out.push(Fixture {
        target: "v6.status",
        label: "status with text",
        bytes: status(2, "no addresses available"),
        verdict: framed(2, vec![], false),
    });
    out.push(Fixture {
        target: "v6.bootfile_params",
        label: "three parameters",
        bytes: encode_boot_file_params(&["-a", "", "bb"]).unwrap(),
        verdict: framed(0, spans(0, &[4, 2, 4]), true),
    });
    out.push(Fixture {
        target: "v6.boot_params",
        label: "three parameters",
        bytes: encode_boot_file_params(&["-a", "", "bb"]).unwrap(),
        verdict: framed(0, spans(0, &[4, 2, 4]), true),
    });
    out.push(Fixture {
        target: "v6.arch_types",
        label: "three types",
        bytes: v6::encode_arch_types(&[7, 0, 9]),
        verdict: framed(1, spans(0, &[2, 2, 2]), true),
    });
    out.push(Fixture {
        target: "v6.nii",
        label: "UNDI 3.16",
        bytes: vec![1, 3, 16],
        verdict: framed(3, vec![], false),
    });
    out.push(Fixture {
        target: "v6.boot_url",
        label: "tftp URL",
        bytes: b"tftp://[2001:db8::1]/boot.efi".to_vec(),
        verdict: Box::new(|cut| {
            if cut == 0 {
                Verdict::Err
            } else {
                Verdict::Free
            }
        }),
    });

    // Relay: two layers around a solicit.
    let mut inner = V6Message::new(V6Type::Solicit, [9, 9, 9]);
    inner.set(v6::code::CLIENTID, [0, 3, 0, 1, 2, 3]);
    inner.set_oro(&[23]);
    let mut outer_layer = RelayLayer::forward(1, Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED);
    outer_layer
        .options
        .push(Opt::new(relay::OPTION_INTERFACE_ID, b"eth0".to_vec()));
    let layers = [
        outer_layer,
        RelayLayer::forward(0, Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST),
    ];
    let wrapped = relay::wrap(&layers, &inner.encode().unwrap()).unwrap();
    out.push(Fixture {
        target: "v6.relay",
        label: "two layers",
        verdict: whole_only(wrapped.len(), Some(2)),
        bytes: wrapped,
    });

    // DUIDs.
    for (label, d) in [
        ("llt", Duid::llt(1, 99, &[2, 0, 0, 0, 0, 1]).unwrap()),
        ("en", Duid::en(311, b"identifier").unwrap()),
        ("ll", Duid::ll(1, &[2, 0, 0, 0, 0, 2]).unwrap()),
        ("uuid", Duid::uuid([0xA5; 16])),
    ] {
        out.push(Fixture {
            target: "v6.duid",
            label,
            bytes: d.encode(),
            // A DUID is a type and 1 to 128 octets; any such prefix is one.
            verdict: framed(3, vec![], false),
        });
    }

    // Option values.
    out.push(Fixture {
        target: "v6.oro",
        label: "four codes",
        bytes: encode_oro(&[23, 24, 59, 60]).unwrap(),
        verdict: framed(0, spans(0, &[2, 2, 2, 2]), true),
    });
    out.push(Fixture {
        target: "v6.dns",
        label: "two servers",
        bytes: encode_dns_servers(&[Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED]).unwrap(),
        verdict: framed(1, spans(0, &[16, 16]), true),
    });
    let a = DomainName::from_dotted("example.com").unwrap();
    let b = DomainName::from_dotted("a.b").unwrap();
    out.push(Fixture {
        target: "v6.domain_name",
        label: "example.com",
        verdict: whole_only(a.as_wire().len(), None),
        bytes: a.as_wire().to_vec(),
    });
    let sizes = [a.as_wire().len(), b.as_wire().len()];
    out.push(Fixture {
        target: "v6.domain_list",
        label: "two names",
        bytes: encode_domain_list(&[a, b]).unwrap(),
        verdict: framed(0, spans(0, &sizes), true),
    });
    out.push(Fixture {
        target: "v6.user_classes",
        label: "three classes",
        bytes: encode_user_classes(&[&b"a"[..], &b""[..], &b"classB"[..]]).unwrap(),
        verdict: framed(1, spans(0, &[3, 2, 8]), true),
    });
    out.push(Fixture {
        target: "v6.vendor_class",
        label: "two items",
        bytes: VendorClass {
            enterprise: 311,
            items: vec![b"PXEClient".to_vec(), b"x".to_vec()],
        }
        .encode()
        .unwrap(),
        // At least one whole item after the enterprise number.
        verdict: framed(4 + 11, spans(4, &[11, 3]), true),
    });
    out.push(Fixture {
        target: "v6.vendor_opts",
        label: "two sub-options",
        bytes: VendorOpts {
            enterprise: 311,
            options: vec![Opt::new(1, [1, 2, 3]), Opt::new(2, [])],
        }
        .encode()
        .unwrap(),
        verdict: framed(4, spans(4, &[7, 4]), true),
    });
}

/// Every fixture.
pub fn fixtures() -> Vec<Fixture> {
    let mut out = Vec::new();
    v4_message_fixtures(&mut out);
    v4_sub_fixtures(&mut out);
    v6_fixtures(&mut out);
    out
}

// ------------------------------------------------------------------- targets

fn bounded(measure: usize, data: &[u8]) -> usize {
    assert!(
        measure <= data.len(),
        "a reading of {measure} from {} octets",
        data.len()
    );
    measure
}

/// Drive every accessor over decoded v4 options.
fn chain_v4(m: &v4::Message) {
    let o = &m.options;
    let _ = (
        m.client_key(),
        m.message_type(),
        m.reply_skeleton(),
        m.broadcast(),
        m.hw_addr().len(),
    );
    let _ = (
        o.subnet_mask(),
        o.routers(),
        o.dns_servers(),
        o.host_name(),
        o.domain_name(),
        o.requested_address(),
        o.lease_time(),
        o.option_overload(),
        o.dhcp_message_type(),
        o.server_identifier(),
        o.parameter_request_list(),
        o.message_text(),
        o.maximum_message_size(),
        o.renewal_time(),
        o.rebinding_time(),
        o.client_identifier(),
    );
    let _ = (o.get_u8(1), o.get_u16(57), o.get_u32(51), o.get_ipv4(50));
    for c in [
        classless::CLASSLESS_STATIC_ROUTE,
        classless::MS_CLASSLESS_STATIC_ROUTE,
        classless::STATIC_ROUTES,
    ] {
        if let Some(Ok(routes)) = classless::get(o, c) {
            let _ = classless::encode(&routes);
        }
    }
    if let Some(v) = o.get(relay_info_code()) {
        if let Ok(info) = RelayAgentInfo::decode(v) {
            let _ = (info.encode(), info.without(&[1]), info.get(1), info.len());
        }
    }
    if let Some(v) = o.get(v4::code::CLIENT_ID) {
        let _ = ClientIdentifier::parse(v);
    }
    // Vendor options of option 43 share the option syntax.
    if let Some(v) = o.get(v4::code::VENDOR_SPECIFIC) {
        let mut sub = Options::new();
        let _ = parse_area(v, &mut sub);
    }
    // Replies built from the request, and the relay agent echo.
    for kind in [ReplyKind::Offer, ReplyKind::Ack, ReplyKind::Nak] {
        let mut reply = server_reply(m, kind, Ipv4Addr::new(10, 0, 0, 1));
        let profile = BootProfile {
            next_server: Ipv4Addr::new(10, 0, 0, 2),
            boot_file: b"boot.efi".to_vec(),
        };
        let _ = profile.apply(&mut reply);
        let _ = echo_into(&mut reply, m, &EchoPolicy::new(), 576);
        let _ = reply.encode(576);
    }
    // The lease pool, keyed by whatever the client sent.
    let mut leases = Leases::new(0x0A00_0001, 0x0A00_00C8);
    let key = m.client_key();
    let wanted = o.get_ipv4(v4::code::REQUESTED_IP).map(u32::from);
    if let Some(ip) = leases.allocate(&key, wanted, 0, 60) {
        assert!(leases.in_pool(ip));
        leases.bind(ip, &key, 1, 3600);
        assert_eq!(leases.find(&key, 2), Some(ip));
        leases.decline(ip, &key, 3, 600);
    }
    leases.release(&key);
}

fn t_v4_message(d: &[u8]) -> Option<usize> {
    match v4::Message::decode(d) {
        Ok(m) => {
            chain_v4(&m);
            if m.has_cookie {
                if let Ok(re) = m.encode(8192) {
                    assert_eq!(v4::Message::decode(&re).as_ref(), Ok(&m), "round trip");
                }
            }
            let total: usize = m.options.iter().map(|(_, v)| v.len()).sum::<usize>()
                + m.sname.len()
                + m.file.len();
            assert!(total <= d.len(), "{total} octets read from {}", d.len());
            Some(m.options.len())
        }
        Err(e) => {
            let _ = e.to_string();
            None
        }
    }
}

fn t_v4_strict(d: &[u8]) -> Option<usize> {
    match v4::Message::decode_strict(d) {
        Ok(m) => {
            chain_v4(&m);
            // Strict is stricter: whatever it accepts the lax decoder reads too.
            assert_eq!(v4::Message::decode(d).as_ref(), Ok(&m));
            Some(m.options.len())
        }
        Err(e) => {
            let _ = e.to_string();
            None
        }
    }
}

fn t_v4_area(d: &[u8]) -> Option<usize> {
    let mut o = Options::new();
    parse_area(d, &mut o).ok()?;
    let total: usize = o.iter().map(|(_, v)| v.len()).sum();
    assert!(total <= d.len());
    Some(o.len())
}

fn t_msft(d: &[u8]) -> Option<usize> {
    let items = msft::parse_items(d).ok()?;
    let total: usize = items.iter().map(|(_, v)| v.len()).sum();
    assert!(total <= d.len());
    if let Ok(folded) = msft::fold(&items, msft::DEFAULT_MAX_LEN) {
        let after: usize = folded.iter().map(|(_, v)| v.len()).sum();
        assert!(after <= total, "fold grew the data");
        if let Ok(back) = msft::split(&folded, msft::DEFAULT_MAX_LEN) {
            assert_eq!(back.iter().map(|(_, v)| v.len()).sum::<usize>(), after);
        }
    }
    Some(items.len())
}

fn t_classless(d: &[u8]) -> Option<usize> {
    let routes = classless::decode(d).ok()?;
    assert!(routes.len() * classless::MIN_LEN <= d.len());
    let enc = classless::encode(&routes).expect("decoded routes encode");
    assert_eq!(classless::decode(&enc).as_ref(), Ok(&routes));
    Some(routes.len())
}

fn t_relay_info(d: &[u8]) -> Option<usize> {
    let info = RelayAgentInfo::decode(d).ok()?;
    assert_eq!(info.encode(), d, "sub-options re-encode to the same octets");
    assert!(info.iter().map(|(_, v)| v.len()).sum::<usize>() <= d.len());
    Some(info.len())
}

fn t_client_id(d: &[u8]) -> Option<usize> {
    match ClientIdentifier::parse(d).ok()? {
        ClientIdentifier::Legacy { value, .. } => Some(bounded(value.len(), d)),
        ClientIdentifier::NodeSpecific { iaid, duid } => {
            assert_eq!(node_specific_client_identifier(iaid, &duid), d);
            Some(bounded(duid.as_bytes().len(), d))
        }
    }
}

fn typed(code: u8, d: &[u8]) -> Option<usize> {
    let mut o = Options::new();
    o.set(code, d.to_vec());
    let ok = match code {
        1 => o.subnet_mask().is_ok(),
        3 => o.routers().is_ok(),
        6 => o.dns_servers().is_ok(),
        12 => o.host_name().is_ok(),
        15 => o.domain_name().is_ok(),
        50 => o.requested_address().is_ok(),
        51 => o.lease_time().is_ok(),
        52 => o.option_overload().is_ok(),
        53 => o.dhcp_message_type().is_ok(),
        54 => o.server_identifier().is_ok(),
        55 => o.parameter_request_list().is_ok(),
        56 => o.message_text().is_ok(),
        57 => o.maximum_message_size().is_ok(),
        58 => o.renewal_time().is_ok(),
        59 => o.rebinding_time().is_ok(),
        61 => o.client_identifier().is_ok(),
        _ => unreachable!(),
    };
    ok.then_some(d.len())
}

// ----- v6

fn drive_duid(d: &Duid) {
    let _ = (d.view(), d.duid_type(), d.body().len(), d.encode());
    assert_eq!(Duid::from_bytes(d.as_bytes()).as_ref(), Ok(d));
}

fn drive_ia(ia: &IaNa) {
    let _ = (ia.timers_valid(), ia.status(), ia.checked_addresses());
    let _ = (ia.prefixes(), ia.checked_prefixes());
    for a in ia.addresses() {
        let _ = (a.lifetimes_valid(), a.status(), a.encode());
    }
}

fn chain_v6(m: &V6Message) {
    let _ = (
        m.oro(),
        m.client_arch_types(),
        m.nii(),
        m.status(),
        m.client_id(),
        m.server_id(),
        m.checked_ia_nas().map(|v| v.len()),
        m.checked_ia_pds().map(|v| v.len()),
    );
    for list in [
        m.ia_nas(),
        m.ia_pds(),
        m.ia_nas_from_server(),
        m.ia_pds_from_server(),
        m.ia_nas_from_client(),
        m.ia_pds_from_client(),
    ] {
        for ia in &list {
            drive_ia(ia);
        }
    }
    let _ = (
        m.option_request(),
        m.dns_servers(),
        m.domain_search_list(),
        m.user_classes(),
        m.vendor_classes(),
        m.vendor_opts(),
        m.boot_file_url().map(|u| u.map(str::len)),
        m.boot_file_params(),
        m.boot_arch_types(),
        m.boot_nii(),
    );
    for d in [m.client_duid(), m.server_duid()]
        .into_iter()
        .flatten()
        .flatten()
    {
        drive_duid(&d);
    }
    for o in &m.options {
        let _ = o.is_obsolete();
        // Treat any option's value as a nested option area too.
        let _ = Opt::decode_all(&o.data);
        let _ = IaNa::decode(&o.data);
        let _ = IaAddr::decode(&o.data);
        let _ = IaAddr::decode_prefix(&o.data);
        let _ = StatusCode::decode(&o.data);
    }
}

fn t_v6_message(d: &[u8]) -> Option<usize> {
    match V6Message::decode(d) {
        Ok(m) => {
            assert_eq!(m.encode().as_deref(), Ok(d), "canonical re-encode");
            let total: usize = m.options.iter().map(|o| o.data.len() + 4).sum::<usize>() + 4;
            assert_eq!(total, d.len(), "exact framing");
            chain_v6(&m);
            Some(m.options.len())
        }
        Err(e) => {
            let _ = e.to_string();
            None
        }
    }
}

fn t_v6_raw(d: &[u8]) -> Option<usize> {
    let (t, xid, opts) = V6Message::decode_raw(d).ok()?;
    assert_eq!(V6Message::encode_raw(t, xid, &opts).as_deref(), Ok(d));
    Some(opts.len())
}

fn t_v6_opts(d: &[u8]) -> Option<usize> {
    let opts = Opt::decode_all(d).ok()?;
    assert_eq!(Opt::encode_all(&opts).as_deref(), Ok(d));
    Some(opts.len())
}

fn t_ia_na(d: &[u8]) -> Option<usize> {
    let ia = IaNa::decode(d).ok()?;
    drive_ia(&ia);
    assert_eq!(IaNa::decode(&ia.encode().unwrap()).as_ref(), Ok(&ia));
    Some(ia.options.len())
}

fn t_ia_addr(d: &[u8]) -> Option<usize> {
    let a = IaAddr::decode(d).ok()?;
    let _ = (a.lifetimes_valid(), a.status());
    assert_eq!(IaAddr::decode(&a.encode().unwrap()).as_ref(), Ok(&a));
    Some(a.options.len())
}

fn t_ia_prefix(d: &[u8]) -> Option<usize> {
    let (len, a) = IaAddr::decode_prefix(d).ok()?;
    assert!(len <= 128);
    let enc = a.encode_prefix(len).unwrap();
    assert_eq!(IaAddr::decode_prefix(&enc).as_ref(), Ok(&(len, a.clone())));
    Some(a.options.len())
}

fn t_status(d: &[u8]) -> Option<usize> {
    let s = StatusCode::decode(d).ok()?;
    assert_eq!(s.status, u16::from_be_bytes([d[0], d[1]]));
    let _ = (s.name(), s.is_obsolete());
    // Lossy UTF-8 turns an invalid octet into U+FFFD (three octets).
    assert!(s.message.len() <= 3 * (d.len() - 2));
    Some(d.len() - 2)
}

fn t_bootfile_params(d: &[u8]) -> Option<usize> {
    let p = parse_bootfile_params(d).ok()?;
    assert_eq!(p.iter().map(|x| x.len() + 2).sum::<usize>(), d.len());
    Some(p.len())
}

fn t_boot_params(d: &[u8]) -> Option<usize> {
    let p = parse_boot_file_params(d).ok()?;
    let enc = encode_boot_file_params(&p).unwrap();
    assert_eq!(enc, d);
    Some(p.len())
}

fn t_arch(d: &[u8]) -> Option<usize> {
    let l = parse_arch_types(d).ok()?;
    assert_eq!(v6::encode_arch_types(&l), d);
    Some(l.len())
}

fn t_nii(d: &[u8]) -> Option<usize> {
    let n = Nii::parse(d).ok()?;
    assert_eq!(n.to_bytes().as_slice(), d);
    Some(3)
}

fn t_boot_url(d: &[u8]) -> Option<usize> {
    let u = parse_boot_file_url(d).ok()?;
    assert_eq!(u.as_bytes(), d);
    Some(u.len())
}

fn t_relay(d: &[u8]) -> Option<usize> {
    let _ = must_discard_forward(d);
    let _ = decode_relay_with(d, 1);
    let u = decode_relay(d).ok()?;
    assert!(u.layers.len() <= relay::MAX_RELAY_DEPTH);
    assert!(u.layers.len() * relay::HEADER_LEN <= d.len());
    assert!(u.inner.len() < d.len());
    assert!(
        d.as_ptr_range().contains(&u.inner.as_ptr()),
        "inner borrows the input"
    );
    // Re-wrapping may reorder options (the relay message is written last)
    // but must read back as the same layers.
    let again = relay::wrap(&u.layers, u.inner).expect("decoded layers wrap");
    let back = decode_relay(&again).expect("re-wrapped message decodes");
    assert_eq!(back.layers, u.layers);
    assert_eq!(back.inner, u.inner);
    if let Ok(m) = V6Message::decode(u.inner) {
        chain_v6(&m);
    }
    let chain: Vec<RelayLayer> = u.layers.clone();
    let _ = (
        relay::select_link_address(&chain),
        relay::wrap_reply(&chain, u.inner),
    );
    let _ = RelayKind::Forward.to_u8();
    Some(u.layers.len())
}

fn t_duid(d: &[u8]) -> Option<usize> {
    let duid = Duid::decode(d).ok()?;
    drive_duid(&duid);
    Some(bounded(duid.as_bytes().len(), d))
}

fn t_oro(d: &[u8]) -> Option<usize> {
    let l = parse_oro(d).ok()?;
    bounded(l.len() * 2, d);
    Some(l.len())
}

fn t_dns(d: &[u8]) -> Option<usize> {
    let l = parse_dns_servers(d).ok()?;
    assert_eq!(encode_dns_servers(&l).as_deref(), Ok(d));
    Some(l.len())
}

fn t_domain_name(d: &[u8]) -> Option<usize> {
    let (n, rest) = DomainName::parse(d).ok()?;
    assert_eq!(n.as_wire().len() + rest.len(), d.len());
    let _ = n.labels().count();
    Some(n.as_wire().len())
}

fn t_domain_list(d: &[u8]) -> Option<usize> {
    let l = parse_domain_list(d).ok()?;
    assert_eq!(encode_domain_list(&l).as_deref(), Ok(d));
    assert!(l.len() <= d.len());
    Some(l.len())
}

fn t_user_classes(d: &[u8]) -> Option<usize> {
    let l = parse_user_classes(d).ok()?;
    assert_eq!(encode_user_classes(&l).as_deref(), Ok(d));
    Some(l.len())
}

fn t_vendor_class(d: &[u8]) -> Option<usize> {
    let v = VendorClass::decode(d).ok()?;
    assert_eq!(v.encode().as_deref(), Ok(d));
    Some(v.items.len())
}

fn t_vendor_opts(d: &[u8]) -> Option<usize> {
    let v = VendorOpts::decode(d).ok()?;
    assert_eq!(v.encode().as_deref(), Ok(d));
    Some(v.options.len())
}

/// Every target.
pub fn targets() -> Vec<Target> {
    fn t(name: &'static str, f: fn(&[u8]) -> Option<usize>) -> Target {
        Target {
            name,
            run: Box::new(f),
        }
    }
    let mut v = vec![
        t("v4.message", t_v4_message),
        t("v4.message_strict", t_v4_strict),
        t("v4.area", t_v4_area),
        t("v4.msft_items", t_msft),
        t("v4.classless", t_classless),
        t("v4.relay_info", t_relay_info),
        t("v4.client_id", t_client_id),
        t("v6.message", t_v6_message),
        t("v6.message_raw", t_v6_raw),
        t("v6.opt_decode_all", t_v6_opts),
        t("v6.ia_na", t_ia_na),
        t("v6.ia_addr", t_ia_addr),
        t("v6.ia_prefix", t_ia_prefix),
        t("v6.status", t_status),
        t("v6.bootfile_params", t_bootfile_params),
        t("v6.boot_params", t_boot_params),
        t("v6.arch_types", t_arch),
        t("v6.nii", t_nii),
        t("v6.boot_url", t_boot_url),
        t("v6.relay", t_relay),
        t("v6.duid", t_duid),
        t("v6.oro", t_oro),
        t("v6.dns", t_dns),
        t("v6.domain_name", t_domain_name),
        t("v6.domain_list", t_domain_list),
        t("v6.user_classes", t_user_classes),
        t("v6.vendor_class", t_vendor_class),
        t("v6.vendor_opts", t_vendor_opts),
    ];
    for (name, code) in [
        ("v4.typed.1", 1u8),
        ("v4.typed.3", 3),
        ("v4.typed.6", 6),
        ("v4.typed.12", 12),
        ("v4.typed.15", 15),
        ("v4.typed.50", 50),
        ("v4.typed.51", 51),
        ("v4.typed.52", 52),
        ("v4.typed.53", 53),
        ("v4.typed.54", 54),
        ("v4.typed.55", 55),
        ("v4.typed.56", 56),
        ("v4.typed.57", 57),
        ("v4.typed.58", 58),
        ("v4.typed.59", 59),
        ("v4.typed.61", 61),
    ] {
        v.push(Target {
            name,
            run: Box::new(move |d| typed(code, d)),
        });
    }
    v
}

/// The `v4` header with a cookie, then `options` verbatim.
pub fn v4_framed(options: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; v4::FIXED_LEN];
    b[0] = 1;
    b[1] = 1;
    b[2] = 6;
    b[v4::HEADER_LEN..].copy_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(options);
    b
}
