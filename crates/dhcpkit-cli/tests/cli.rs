//! Drives the `dhcpkit` binary over hand-built packets.

use std::io::Write;
use std::process::{Command, Stdio};

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_with(args: &[&str], stdin: Option<&[u8]>) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dhcpkit"))
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dhcpkit");
    if let Some(data) = stdin {
        // The child may exit before reading everything; that is not a test failure.
        let _ = child.stdin.take().expect("stdin").write_all(data);
    }
    let out = child.wait_with_output().expect("wait");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn run(args: &[&str]) -> Run {
    run_with(args, None)
}

fn to_hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A DHCPDISCOVER with options 53, 61, 82 (circuit and remote id) and 121.
fn discover() -> Vec<u8> {
    let mut p = vec![0u8; 236];
    p[0] = 1; // op
    p[1] = 1; // htype
    p[2] = 6; // hlen
    p[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    p[10] = 0x80; // broadcast
    p[28..34].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
    p[44..49].copy_from_slice(b"snm\"\x01");
    p.extend_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, 1]);
    p.extend_from_slice(&[61, 7, 1, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
    p.extend_from_slice(&[82, 9, 1, 3, b'e', b't', b'h', 2, 2, 0xaa, 0xbb]);
    // 192.168.1.0/24 via 10.0.0.1, and a default route via 10.0.0.254.
    p.extend_from_slice(&[121, 13, 24, 192, 168, 1, 10, 0, 0, 1, 0, 10, 0, 0, 254]);
    p.extend_from_slice(&[200, 2, 0x41, 0x42]);
    p.push(255);
    p.resize(300, 0);
    p
}

fn solicit() -> Vec<u8> {
    let mut p = vec![1, 1, 2, 3];
    // Client Identifier: DUID-LL, Ethernet.
    p.extend_from_slice(&[0, 1, 0, 10, 0, 3, 0, 1, 0xde, 0xad, 0xbe, 0xef, 0, 1]);
    // IA_NA, IAID 7, with one IAADDR holding a status code.
    let status = [0u8, 13, 0, 4, 0, 0, b'o', b'k'];
    let mut addr = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    addr.extend_from_slice(&[0, 0, 0, 100, 0, 0, 0, 200]);
    addr.extend_from_slice(&status);
    let mut ia = vec![0, 0, 0, 7, 0, 0, 0, 50, 0, 0, 0, 80];
    ia.extend_from_slice(&[0, 5, 0, u8::try_from(addr.len()).unwrap()]);
    ia.extend_from_slice(&addr);
    p.extend_from_slice(&[0, 3, 0, u8::try_from(ia.len()).unwrap()]);
    p.extend_from_slice(&ia);
    p.extend_from_slice(&[0, 8, 0, 2, 0, 0]); // elapsed time
    p
}

fn relay_layer(kind: u8, hop: u8, link_last: u8, inner: &[u8]) -> Vec<u8> {
    let mut p = vec![kind, hop];
    let mut link = [0u8; 16];
    link[0] = 0x20;
    link[1] = 0x01;
    link[15] = link_last;
    p.extend_from_slice(&link);
    let mut peer = [0u8; 16];
    peer[0] = 0xfe;
    peer[1] = 0x80;
    peer[15] = 9;
    p.extend_from_slice(&peer);
    p.extend_from_slice(&[0, 18, 0, 2, b'e', b'0']); // interface id
    let len = u16::try_from(inner.len()).unwrap();
    p.extend_from_slice(&[0, 9]);
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(inner);
    p
}

fn relay_forward() -> Vec<u8> {
    relay_layer(12, 0, 1, &solicit())
}

fn assert_clean_exit(r: &Run, what: &str) {
    assert!(
        r.code == 0 || r.code == 1,
        "{what}: exit {} stderr {}",
        r.code,
        r.stderr
    );
}

#[test]
fn v4_discover_is_rendered() {
    let r = run(&["v4", "--hex", &to_hex(&discover())]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let o = r.stdout;
    for want in [
        "op: 1 BOOTREQUEST\n",
        "hlen: 6\n",
        "xid: 0x12345678\n",
        "flags: 0x8000 broadcast\n",
        "chaddr: de:ad:be:ef:00:01\n",
        "sname: \"snm\\\"\\x01\"\n",
        "file: \"\"\n",
        "message-type: 1 DISCOVER\n",
        "option 53 message-type 1 01\n",
        "option 61 client-id 7 01deadbeef0001\n",
        "  client-id: type 1 de:ad:be:ef:00:01\n",
        "option 82 relay-agent-info 9 01036574680202aabb\n",
        "  sub-option 1 circuit-id 3 657468\n",
        "  sub-option 2 remote-id 2 aabb\n",
        "option 121 classless-static-route 13 ",
        "  route 192.168.1.0/24 via 10.0.0.1\n",
        "  route 0.0.0.0/0 via 10.0.0.254\n",
        "option 200 unknown 2 4142\n",
    ] {
        assert!(o.contains(want), "missing {want:?} in:\n{o}");
    }
}

#[test]
fn v4_bad_classless_is_reported_not_fatal() {
    let mut p = discover();
    // Overwrite option 121's first descriptor width with 33.
    let at = p.iter().position(|&b| b == 121).unwrap() + 2;
    p[at] = 33;
    let r = run(&["v4", "--hex", &to_hex(&p)]);
    assert_eq!(r.code, 0);
    assert!(r.stdout.contains("classless-static-route: undecodable"));
}

#[test]
fn v6_solicit_is_rendered() {
    let r = run(&["v6", "--hex", &to_hex(&solicit())]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let o = r.stdout;
    for want in [
        "message-type: 1 SOLICIT\n",
        "xid: 0x010203\n",
        "option 1 client-id 10 ",
        "  duid: LL hardware-type 1 link-layer de:ad:be:ef:00:01\n",
        "option 3 ia-na ",
        "  iaid: 7 t1: 50 t2: 80\n",
        "    address: 2001:db8::1 preferred: 100 valid: 200\n",
        "      status: 0 message: \"ok\"\n",
        "option 8 elapsed-time 2 0000\n",
    ] {
        assert!(o.contains(want), "missing {want:?} in:\n{o}");
    }
}

#[test]
fn v6_relay_forward_is_unwrapped() {
    let r = run(&["v6", "--hex", &to_hex(&relay_forward())]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let o = r.stdout;
    for want in [
        "relay-layers: 1\n",
        "layer 0: 12 RELAY-FORW\n",
        "  hop-count: 0\n",
        "  link-address: 2001::1\n",
        "  peer-address: fe80::9\n",
        "  option 18 interface-id 2 6530\n",
        "inner: ",
        "message-type: 1 SOLICIT\n",
        "  duid: LL hardware-type 1",
    ] {
        assert!(o.contains(want), "missing {want:?} in:\n{o}");
    }
}

#[test]
fn v6_two_layers_are_both_printed() {
    let two = relay_layer(12, 1, 2, &relay_forward());
    let r = run(&["v6", "--hex", &to_hex(&two)]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("relay-layers: 2\n"));
    assert!(r.stdout.contains("layer 0: 12 RELAY-FORW\n"));
    assert!(r.stdout.contains("layer 1: 12 RELAY-FORW\n"));
    assert!(r.stdout.contains("  link-address: 2001::2\n"));
}

#[test]
fn every_prefix_exits_zero_or_one() {
    let packets = [
        ("v4", discover()),
        ("v6", solicit()),
        ("v6", relay_forward()),
        ("v6", relay_layer(12, 1, 2, &relay_forward())),
    ];
    let jobs: Vec<(&str, &[u8])> = packets
        .iter()
        .flat_map(|(proto, p)| (0..=p.len()).map(move |n| (*proto, &p[..n])))
        .collect();
    // Each case is a process spawn, so spread them over a few threads.
    let workers = 8;
    std::thread::scope(|scope| {
        for w in 0..workers {
            let jobs = &jobs;
            scope.spawn(move || {
                for (proto, prefix) in jobs.iter().skip(w).step_by(workers) {
                    let n = prefix.len();
                    let r = run(&[proto, "--hex", &to_hex(prefix)]);
                    assert_clean_exit(&r, &format!("{proto} prefix {n}"));
                    if r.code == 1 {
                        assert!(
                            r.stderr.contains("decode error"),
                            "{proto} prefix {n}: {}",
                            r.stderr
                        );
                    }
                }
            });
        }
    });
}

#[test]
fn truncation_reports_the_decode_error_on_stderr() {
    let r = run(&["v6", "--hex", "0102"]);
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("truncated DHCPv6 header"), "{}", r.stderr);
    assert_eq!(r.stdout, "");
    let r = run(&["v4", "--hex", &to_hex(&discover()[..100])]);
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("truncated BOOTP header"));
}

#[test]
fn hostile_inputs_do_not_crash() {
    // Relay nesting far beyond the limit.
    let mut p = solicit();
    for _ in 0..200 {
        p = relay_layer(12, 0, 1, &p);
    }
    let r = run(&["v6", "--hex", &to_hex(&p[..p.len().min(4096)])]);
    assert_clean_exit(&r, "deep relay");
    // A relay layer whose option length runs past the buffer.
    let mut q = relay_forward();
    q[34 + 2] = 0xff;
    q[34 + 3] = 0xff;
    assert_eq!(run(&["v6", "--hex", &to_hex(&q)]).code, 1);
    // Every byte pattern in the BOOTP op and hlen positions.
    for b in [0u8, 3, 0x7f, 0xff] {
        let mut d = discover();
        d[0] = b;
        d[2] = b;
        assert_clean_exit(&run(&["v4", "--hex", &to_hex(&d)]), "odd header");
    }
    // An option length past the end of the options area.
    let mut d = discover();
    d[240 + 1] = 200;
    assert_eq!(run(&["v4", "--hex", &to_hex(&d)]).code, 1);
}

#[test]
fn hex_separators_are_accepted() {
    let p = solicit();
    let plain = run(&["v6", "--hex", &to_hex(&p)]).stdout;
    let colons: Vec<String> = p.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(run(&["v6", "--hex", &colons.join(":")]).stdout, plain);
    let ox: Vec<String> = p.iter().map(|b| format!("0x{b:02X}")).collect();
    assert_eq!(run(&["v6", "--hex", &ox.join(" ")]).stdout, plain);
    let spaced = colons.join(" \n\t");
    assert_eq!(run(&["v6", &format!("--hex={spaced}")]).stdout, plain);
}

#[test]
fn bad_hex_is_a_usage_error() {
    let r = run(&["v4", "--hex", "abc"]);
    assert_eq!(r.code, 2);
    assert!(
        r.stderr.contains("odd number of hex digits"),
        "{}",
        r.stderr
    );
    let r = run(&["v6", "--hex", "01 zz"]);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("invalid character"), "{}", r.stderr);
    assert_eq!(r.stdout, "");
}

#[test]
fn oversize_is_refused_and_the_limit_is_exact() {
    let at_limit = "00".repeat(4096);
    let r = run(&["v4", "--hex", &at_limit]);
    assert_eq!(r.code, 1, "4096 octets reach the decoder: {}", r.stderr);
    let over = "00".repeat(4097);
    let r = run(&["v4", "--hex", &over]);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("larger than 4096"), "{}", r.stderr);
    // Raw input through stdin has the same limit.
    let r = run_with(&["v4", "-"], Some(&[0u8; 4096]));
    assert_eq!(r.code, 1, "{}", r.stderr);
    let r = run_with(&["v4", "-"], Some(&vec![0u8; 100_000]));
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("larger than 4096"), "{}", r.stderr);
}

#[test]
fn stdin_and_file_carry_raw_bytes() {
    let p = discover();
    let via_hex = run(&["v4", "--hex", &to_hex(&p)]).stdout;
    let r = run_with(&["v4", "-"], Some(&p));
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, via_hex);

    let dir = std::env::temp_dir();
    let path = dir.join(format!("dhcpkit-cli-test-{}.bin", std::process::id()));
    std::fs::write(&path, &p).unwrap();
    let r = run(&["v4", "--file", path.to_str().unwrap()]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, via_hex);

    let r = run(&["v4", "--file", "definitely/not/here.bin"]);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("cannot open"), "{}", r.stderr);
}

#[test]
fn usage_errors_exit_two() {
    for args in [
        &[][..],
        &["bogus"][..],
        &["v4"][..],
        &["v6", "--hex"][..],
        &["v4", "--file"][..],
        &["v4", "--hex", "00", "-"][..],
        &["v4", "--hex", "00", "--hex", "00"][..],
        &["v4", "--frob"][..],
        &["v6", "extra", "--hex", "00"][..],
    ] {
        let r = run(args);
        assert_eq!(r.code, 2, "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains("usage:"), "{args:?}");
        assert_eq!(r.stdout, "", "{args:?}");
    }
}

#[test]
fn help_and_version() {
    for flag in ["--help", "-h"] {
        let r = run(&[flag]);
        assert_eq!(r.code, 0);
        assert!(r.stdout.starts_with("usage: dhcpkit v4"), "{}", r.stdout);
    }
    let r = run(&["--version"]);
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, format!("dhcpkit {}\n", env!("CARGO_PKG_VERSION")));
}
