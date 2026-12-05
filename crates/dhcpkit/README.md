# dhcpkit

A sans-I/O DHCPv4 and DHCPv6 codec for Rust: bytes in, typed messages out, and back. No sockets, no files, no clock,
no randomness, no `unsafe`, no dependencies. It holds no boot-protocol logic: PXE, ProxyDHCP and boot-file selection
belong to the caller.

- **DHCPv4** (RFC 2131, 2132): the BOOTP-format message, the options area, option overload, long options (RFC 3396),
  Relay Agent Information (RFC 3046), classless static routes (RFC 3442), Microsoft's long-option continuation, a
  bounded in-memory lease pool.
- **DHCPv6** (RFC 9915, which obsoletes RFC 8415): the client/server message, options, identity associations, status
  codes, DUIDs and relay-forward/relay-reply framing with an iterative, depth-capped unwrap.
- **Hostile input**: every decoder returns an error or a shorter reading on any input and never panics; allocation is
  bounded by the input length. Tests cover every prefix of each packet, seeded mutation fuzz and length lies.

```rust
use dhcpkit::v4::{Message, MessageType, Op, code};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// Build a DHCPDISCOVER, put it on the wire, read it back.
let mut discover = Message::new(Op::Request);
discover.xid = 0x1234_5678;
discover.chaddr[..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
discover.options.set(code::MESSAGE_TYPE, [1u8]);

let wire = discover.encode(576)?;
let back = Message::decode(&wire)?;
assert_eq!(back.message_type(), Some(MessageType::Discover));
assert_eq!(back.xid, 0x1234_5678);
# Ok(())
# }
```

The command-line inspector is the separate crate `dhcpkit-cli` (`dhcpkit v4 --hex ...`).

## Status

Version 0.1 is a codec. The servers (lease handling, replies, relay handling) are not part of this release: they are
being built on a hook-based core described in `docs/seam.md` of the repository. The scope, the sources for every claim
and the open obligations are in `PLAN.md`, `ROADMAP.md` and `docs/`.

## Develop

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

Minimum supported Rust version: 1.85. License: Apache-2.0.
