//! `dhcpkit`: a read-only `DHCPv4` and `DHCPv6` packet inspector.
//!
//! It decodes one packet given as hex, a file or standard input and prints a
//! line-oriented rendering. It never opens a socket and never writes a file.
//! Exit codes: 0 decoded, 1 decode error, 2 usage or input error.

mod hex;
mod util;
mod v4;
mod v6;

use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

/// The largest packet accepted, in decoded octets.
const MAX_PACKET: usize = 4096;

const USAGE: &str = "\
usage: dhcpkit v4 [--hex HEX | --file PATH | -]
       dhcpkit v6 [--hex HEX | --file PATH | -]
       dhcpkit --help | --version

Decode one DHCP packet and print it. The packet is read from HEX (octets as
hex digits, separated by whitespace or ':', optional 0x prefixes), from the
raw bytes of PATH, or from raw bytes on standard input (-). Packets over 4096
octets are refused. Nothing is sent and nothing is written.

exit codes: 0 decoded, 1 decode error, 2 usage or input error
";

#[derive(Debug, PartialEq, Eq)]
enum Proto {
    V4,
    V6,
}

#[derive(Debug, PartialEq, Eq)]
enum Source {
    Hex(String),
    File(String),
    Stdin,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Decode(Proto, Source),
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let first = args.first().ok_or("missing command")?;
    let proto = match first.as_str() {
        "--help" | "-h" => return Ok(Command::Help),
        "--version" | "-V" => return Ok(Command::Version),
        "v4" => Proto::V4,
        "v6" => Proto::V6,
        other => return Err(format!("unknown command {other:?}")),
    };
    let mut source: Option<Source> = None;
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        let next = if arg == "--hex" || arg == "--file" {
            let v = rest.next().ok_or_else(|| format!("{arg} needs a value"))?;
            if arg == "--hex" {
                Source::Hex(v.clone())
            } else {
                Source::File(v.clone())
            }
        } else if let Some(v) = arg.strip_prefix("--hex=") {
            Source::Hex(v.to_string())
        } else if let Some(v) = arg.strip_prefix("--file=") {
            Source::File(v.to_string())
        } else if arg == "-" {
            Source::Stdin
        } else if arg == "--help" || arg == "-h" {
            return Ok(Command::Help);
        } else {
            return Err(format!("unexpected argument {arg:?}"));
        };
        if source.replace(next).is_some() {
            return Err("only one of --hex, --file and - may be given".to_string());
        }
    }
    let source = source.ok_or("no input: give --hex HEX, --file PATH or -")?;
    Ok(Command::Decode(proto, source))
}

/// Read at most `MAX_PACKET` octets from `r`, refusing anything longer.
fn read_bounded(r: impl Read) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_PACKET + 1).unwrap_or(u64::MAX);
    r.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read input: {e}"))?;
    if buf.len() > MAX_PACKET {
        return Err(format!("input is larger than {MAX_PACKET} octets"));
    }
    Ok(buf)
}

fn load(source: &Source) -> Result<Vec<u8>, String> {
    match source {
        Source::Hex(text) => hex::decode(text, MAX_PACKET).map_err(|e| e.to_string()),
        Source::File(path) => {
            let f = File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
            read_bounded(f)
        }
        Source::Stdin => read_bounded(io::stdin().lock()),
    }
}

fn emit(text: &str) {
    // A closed pipe is the reader's choice, not an error worth a panic.
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

fn run(args: &[String]) -> ExitCode {
    let cmd = match parse_args(args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("dhcpkit: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let (proto, source) = match cmd {
        Command::Help => {
            emit(USAGE);
            return ExitCode::SUCCESS;
        }
        Command::Version => {
            emit(&format!("dhcpkit {}\n", env!("CARGO_PKG_VERSION")));
            return ExitCode::SUCCESS;
        }
        Command::Decode(p, s) => (p, s),
    };
    let packet = match load(&source) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("dhcpkit: {msg}");
            return ExitCode::from(2);
        }
    };
    let mut out = String::new();
    let result = match proto {
        Proto::V4 => v4::render(&packet, &mut out),
        Proto::V6 => v6::render(&packet, &mut out),
    };
    emit(&out);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dhcpkit: decode error: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for a in std::env::args_os().skip(1) {
        let Ok(s) = a.into_string() else {
            eprintln!("dhcpkit: arguments must be valid UTF-8\n\n{USAGE}");
            return ExitCode::from(2);
        };
        args.push(s);
    }
    run(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_sources() {
        assert_eq!(
            parse_args(&args(&["v4", "--hex", "00"])),
            Ok(Command::Decode(Proto::V4, Source::Hex("00".into())))
        );
        assert_eq!(
            parse_args(&args(&["v6", "-"])),
            Ok(Command::Decode(Proto::V6, Source::Stdin))
        );
        assert!(parse_args(&args(&["v6"])).is_err());
        assert!(parse_args(&args(&["v6", "-", "--hex", "00"])).is_err());
        assert!(parse_args(&args(&["v6", "--hex"])).is_err());
    }

    #[test]
    fn bounded_read() {
        assert_eq!(
            read_bounded(&[0u8; MAX_PACKET][..]).map(|v| v.len()),
            Ok(MAX_PACKET)
        );
        assert!(read_bounded(&[0u8; MAX_PACKET + 1][..]).is_err());
    }
}
