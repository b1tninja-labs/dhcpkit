# dhcpkit plan

Written 2026-12-05. `dhcpkit` is a Rust workspace holding a general, sans-I/O DHCPv4 and DHCPv6 codec and server core.
It is split out of `D:\code\pxekit` (crate `pxekit-dhcp`) so that anything that needs DHCP wire handling, not only a PXE
lab, can depend on it. It has no PXE-specific logic. `ROADMAP.md` holds the rows, `docs/sources.md` the sources,
`docs/rfc-map.md` the RFC spine with status read through the `rfc_*` tools, `docs/plan.md` the portfolio position.

**This is a plan.** No code has moved and none is written here: `pxekit-dhcp` is still being edited by the pxekit
agents, and the scaffold in `crates/dhcpkit` is the projecthub Rust template, empty. Every row in `ROADMAP.md` is
`[open]`.

## Scope

- **DHCPv4 codec** (`dhcpkit::v4`): the BOOTP-format message, the options area, option overload, long options, typed
  accessors for the options a server needs, client identifier forms, relay agent information echo, reply addressing
  computed as data.
- **DHCPv4 server core** (`dhcpkit::v4::server`): lease pool, the DISCOVER/OFFER, REQUEST/ACK/NAK, DECLINE, RELEASE,
  INFORM state machine, BOOTP replies, driven by `handle(received) -> datagrams` with `now` passed in. Extension
  points (below) let a caller add options and decide whether to answer.
- **DHCPv6 codec** (`dhcpkit::v6`): message and relay framing, option framing, DUIDs, identity associations, status
  codes, the option request option, vendor class and vendor-specific information, against RFC 9915.
- **DHCPv6 server core**: stateless (Information-request/Reply) and, later, stateful (Solicit/Advertise/Request/Reply
  with IA_NA and IA_PD) exchanges, relay unwrapping and wrapping, with the same extension points.
- **Hostile-input discipline**: every parser returns an error or a shorter reading, never a panic, never sizes an
  allocation from an unchecked field (`kit.hostile.*`).

## Boundaries: what stays in pxekit

Option numbers and behaviour that exist because of PXE or UEFI network boot are pxekit's:

| Stays in `pxekit` | Why |
|---|---|
| Option 43 PXE sub-options (discovery control, boot servers, boot menu, menu prompt, boot item) | Defined by the Intel PXE specification, not an RFC; option 43 itself is opaque bytes to `dhcpkit` (RFC 2132 8.4) |
| Option 60 grammar `PXEClient:Arch:...:UNDI:...` and `HTTPClient:...` | PXE and UEFI HTTP Boot; `dhcpkit` carries option 60 as bytes (RFC 2132 9.13) |
| Options 93, 94, 97 (architecture, UNDI, machine id), the architecture name table, the 128 to 135 request | RFC 4578 (informational), IANA registry, erratum 4624; boot-specific |
| ProxyDHCP: no-address OFFER, UDP 4011 boot-server exchange, discovery control | Intel PXE specification; policy, not DHCP |
| Boot-file selection (`BootTable`), HTTP boot URI validation | Boot policy |
| DHCPv6 vendor class strings `PXEClient` / `HTTPClient` and their interpretation | UEFI text |
| TFTP, HTTP, `pxeserve`, Hyper-V fixtures and lab tests | Not DHCP |

What moves to `dhcpkit`: everything in `pxekit-dhcp` that is RFC 951, 1542, 2131, 2132, 3396, 3046, 4361, 6842 (v4) or
RFC 9915 (v6), and the generic part of the server state machines. RFC 5970 (DHCPv6 boot options) is a decision
(D2): its options are generic strings and a list of 16-bit values, but they exist for network boot.

`dhcpkit` does not depend on `pxekit`, ever. `pxekit` depends on `dhcpkit` once the migration lands.

## Layering

| Layer | Holds | Depends on |
|---|---|---|
| `dhcpkit::v4::{message,options}` | header, options area, overload, long options, typed options | nothing |
| `dhcpkit::v4::{lease,server}` | pool, state machine, reply addressing as data | the layer above |
| `dhcpkit::v6::{message,option,duid}` | message and relay framing, options, DUIDs | nothing |
| `dhcpkit::v6::server` | stateless, then stateful exchanges, relay wrapping | the layer above |
| `dhcpkit::ext` | the extension seam (below) | v4 and v6 types |

One crate, `dhcpkit`, with modules, until a reason to split appears (D1). No dependencies in the first milestones; the
rows needing a dependency say so, and the commit message says why (`AGENTS.md`).

### The extension seam

Today `pxekit-dhcp`'s `v4::server` imports `crate::pxe` and its `v6` message code imports `Arch` and `Ndi` from `pxe`.
That coupling is what the split has to cut. The planned seam is a trait (name decided at `kit.seam`) that the server
core calls at fixed points and that the default implementation leaves empty:

1. **classify**: given a decoded request, return a caller-defined class or "do not answer";
2. **decorate**: given the class and the reply under construction, add or replace options and boot fields;
3. **mode**: a caller may take over addressing entirely (a proxy server answers without a lease and from another port).

`dhcpkit` never names a PXE option. pxekit implements the trait to add 43/60/93/94/97 and proxy behaviour. The shape is
not fixed until the pxekit agents finish; the plan is that nothing in `dhcpkit` would have to change to host a second
consumer (a plain lab DHCP server with no boot logic is the first test of that).

## What is deliberately not built

- **No sockets, files, clocks, randomness** in the library (`kit.hostile.noio`); `now` and any random value come in as
  arguments. Hosting a socket loop is the caller's.
- **No DHCP client state machines in v1.** A client is needed only to test a server; pxekit's simulated clients stay
  there. Revisit as D5.
- **No lease persistence.** The lease table is in memory.
- **No DHCP failover, no leasequery (v4 or v6), no bulk leasequery, no DDNS updates**; FQDN options (RFC 4702, 4704)
  are tolerated in requests and never required.
- **No DHCPv6 authentication (RFC 9915 20), no Reconfigure, no Reconfigure Accept** in v1: rows would be added if a
  consumer needs them.
- **No IA_TA, no Server Unicast option, no UseMulticast status** as features: RFC 9915 obsoleted all three
  (Appendix A). A legacy message that carries them is decoded as unknown or legacy data and never relied on
  (`dhcp6.obsolete`).
- **No RFC 8415 or RFC 3315 citations.** RFC 8415 is obsolete (RFC 9915 replaces it); every DHCPv6 row cites RFC 9915.
- **No ARP/ICMP address probing, no interface enumeration**: the caller says what is on the link.
- **No PXE, no TFTP, no HTTP** (see the boundary table).

## Hostile input

A DHCP server on a lab network is reachable by every host on it. Parsers take bytes from the guest. The rules are the
pxekit ones, carried over: errors not panics, caps before allocation, every prefix of a valid input handled
(`kit.hostile.truncate`), mutation fuzz in the normal test run (`kit.hostile.fuzz`), replies bounded in size against
the request (`kit.hostile.amplify`).

## Migration from pxekit-dhcp (summary; rows `mig.*`)

Ordered **after** pxekit's end-to-end stack passes (`srv.simclient` and the Hyper-V lab rows it can run), because
moving code under a passing end-to-end test is the safest refactor and moving it under a moving one is not. The steps
(detail in `ROADMAP.md` rows `mig.*`): freeze the `pxekit-dhcp` public API and tests; inventory every `pxe` reference
from `v4` and `v6`; build the seam in `dhcpkit` against copies; port generic code and its tests; make `pxekit-dhcp`
shrink to the PXE layer plus the trait implementation, depending on `dhcpkit`; run the pxekit end-to-end suite
unchanged; delete the moved code from pxekit in a separate commit. Nothing in `D:\code\pxekit` is touched before the
gate row `mig.gate` is `[ok]`.

## Name

`dhcpkit` has not been checked on crates.io; the scaffold's `Cargo.toml` carries `publish = false` and stays that way
until `python names.py --crates dhcpkit` says the name is free (owner decision D6). It is not registered in `D:\code\PORTFOLIO.md`; see
`docs/plan.md`.

## Ladder

M0 sources and matrix (this document set). M1 DHCPv4 codec. M2 DHCPv4 server core and the extension seam. M3 DHCPv6
codec. M4 DHCPv6 server core. M5 migration of `pxekit-dhcp`; it is gated on pxekit, not on M1 to M4 alone, and M1 to M4
may be built from a clean-room reading of the RFCs and compared against `pxekit-dhcp`'s tests, not by copying while
pxekit is still moving.
