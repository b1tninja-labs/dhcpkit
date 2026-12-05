# dhcpkit

A sans-I/O DHCPv4 and DHCPv6 codec for Rust, and its command-line inspector. The library's own README, with a usage
example, is [crates/dhcpkit/README.md](crates/dhcpkit/README.md); the inspector is `crates/dhcpkit-cli`.

Planning documents: [PLAN.md](PLAN.md) (scope and boundaries), [ROADMAP.md](ROADMAP.md) (the obligation matrix),
`docs/` (sources, RFC map, migration from `pxekit-dhcp`, the server seam design).

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
