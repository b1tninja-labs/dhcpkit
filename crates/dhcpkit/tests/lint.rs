//! `kit.hostile.noio`: the library has no socket, file, clock or randomness API and no `unsafe`.
//!
//! The scan reads the crate's own `src/` as text and fails on a banned token outside comments.
//! Address types such as `std::net::Ipv4Addr` are data, not I/O, and are allowed.

use std::fs;
use std::path::{Path, PathBuf};

const BANNED: &[&str] = &[
    "UdpSocket",
    "TcpStream",
    "TcpListener",
    "std::fs",
    "std::io::Read",
    "std::io::Write",
    "std::process",
    "std::env",
    "SystemTime",
    "Instant",
    "thread_rng",
    "getrandom",
    "rand::",
    "unsafe",
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).expect("read src dir") {
        let p = e.expect("dir entry").path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Offending `path:line: token` strings found in non-comment lines of `text`.
fn offences(path: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        let code = code.split("//").next().unwrap_or("");
        for tok in BANNED {
            if code.contains(tok) {
                found.push(format!("{path}:{}: {tok}", n + 1));
            }
        }
    }
    found
}

#[test]
fn library_source_has_no_io_clock_randomness_or_unsafe() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() >= 5, "found only {} source files", files.len());
    let mut all = Vec::new();
    for f in &files {
        let text = fs::read_to_string(f).expect("read source");
        all.extend(offences(&f.display().to_string(), &text));
    }
    assert!(all.is_empty(), "banned tokens in src: {all:#?}");
}

#[test]
fn the_scan_detects_a_banned_token() {
    let bad = "let s = std::net::UdpSocket::bind(a);\nlet t = std::time::Instant::now();\n";
    assert_eq!(offences("x.rs", bad).len(), 2);
    let clean = offences(
        "x.rs",
        "// UdpSocket in a comment
let a = Ipv4Addr::LOCALHOST;
",
    );
    assert_eq!(clean.len(), 0, "{clean:?}");
}

/// Row `dhcp4.options.opaque`: boot-protocol knowledge belongs to the consumer.
#[test]
fn library_source_does_not_name_pxe() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    for f in &files {
        let text = fs::read_to_string(f).expect("read source");
        assert!(!text.contains("PXE"), "{} names PXE", f.display());
    }
}
