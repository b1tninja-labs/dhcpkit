# dhcpkit roadmap: the obligation matrix and the open decisions

Written 2026-12-05. `dhcpkit` is a Rust workspace: a sans-I/O DHCPv4 and DHCPv6 codec and server core with no PXE
logic, split out of `D:\code\pxekit` (crate `pxekit-dhcp`). `PLAN.md` holds the scope, the boundary with pxekit and the
migration summary; `docs/sources.md` holds every source with its status; `docs/rfc-map.md` holds the RFC spine with
status checked through the `rfc_*` tools. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync`
reads for Rust projects; the row id leads the Obligation cell and the milestone closes it.

Status:

- `[open]` not built; every named test is an `#[ignore]` stub in `crates/dhcpkit/tests/roadmap_stubs.rs` whose reason
  names the row id, never deleted, moved to the owning module's tests when the row is built (a pointer stays here).
  **The stub file does not exist yet**: it is created by the first code commit (row `kit.stubs`), because this planning
  pass writes no code.
- `[ok]` the named tests exist, passed, and each was shown to fail when the behaviour it checks was broken once.
  Nothing is `[ok]` yet: every row below is `[open]`.

Anchors cite sources as listed in `docs/sources.md`. "(primarysource)" means the section was read through the `rfc_*`
tools; sections listed in the outlines were checked there on 2026-12-05, and the clauses behind the pxekit rows this
matrix inherits were read by the pxekit pass and are re-read at `src.recheck`. "(inherited)" marks a claim carried from
pxekit's `docs/rfc-map.md` that this pass did not re-read. No port, option number, message type, size limit or section
number in a row comes from memory; where a value is wanted and not yet read, the row says it comes from a named source
and leaves the value out.

Corrections found while writing this matrix, all recorded in `docs/rfc-map.md`:

- RFC 8415 is obsolete (RFC 9915 replaces it; `rfc_info` confirms). RFC 9915 itself obsoletes the IA_TA option, the
  Server Unicast option and the UseMulticast status code (its Appendix A).
- pxekit's row `dhcp4.reply.addressing` cites erratum 7367 on RFC 2131 4.1 as if it mattered. It is **editorial** (a
  doubled word); so are 490 and 7177 on the same section. No verified erratum changes the addressing rules.
- RFC 1542 has a verified **technical** erratum, 544 (section 3.1.1): the BROADCAST flag hint is set in BOOTREQUEST, not
  BOOTREPLY. It touches `dhcp4.bootp` and `dhcp4.reply.addressing`.

## Milestones

| Milestone | Ends with | Rows |
|---|---|---|
| M0 | Sources listed, matrix written, the stub file and the harness rows exist | `src.recheck`, `src.iana`, `src.openspecs`, `kit.stubs`, `kit.seam.design` |
| M1 | DHCPv4 codec: header, options, overload, long options, typed options, client identifier, relay agent information | `dhcp4.header`, `dhcp4.options.codec`, `dhcp4.options.overload`, `dhcp4.options.long`, `dhcp4.msgtype`, `dhcp4.options.core`, `dhcp4.options.opaque`, `dhcp4.options.classless`, `dhcp4.clientid`, `dhcp4.relayinfo`, `kit.hostile.truncate`, `kit.hostile.alloc`, `kit.hostile.noio` |
| M2 | DHCPv4 server core and the extension seam | `dhcp4.bootp`, `dhcp4.server.fsm`, `dhcp4.lease.pool`, `dhcp4.reply.addressing`, `dhcp4.relay`, `dhcp4.boot-fields`, `kit.seam`, `kit.hostile.amplify` |
| M3 | DHCPv6 codec | `dhcp6.message`, `dhcp6.options.framing`, `dhcp6.relay`, `dhcp6.duid`, `dhcp6.ia`, `dhcp6.status`, `dhcp6.oro`, `dhcp6.options.dns`, `dhcp6.vendor`, `dhcp6.obsolete`, `dhcp6.bootopts`, `kit.hostile.fuzz` |
| M4 | DHCPv6 server core | `dhcp6.validate`, `dhcp6.exchange.stateless`, `dhcp6.exchange.stateful`, `dhcp6.relay.server`, `dhcp6.ports` |
| M5 | Migration of `pxekit-dhcp`; pxekit depends on dhcpkit | `mig.gate`, `mig.freeze`, `mig.inventory`, `mig.port`, `mig.pxekit-depends`, `mig.e2e-unchanged`, `mig.remove` |

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `src.recheck`: re-read every RFC section the rows below cite, through `rfc_read`, and record the date; in particular the sections this pass confirmed only by outline (RFC 2131 4.3.x, RFC 2132 9.x, RFC 5970 3.x) and the pxekit-inherited claims (M0) | `docs/rfc-map.md` "Not re-read" | `crates/dhcpkit/tests/roadmap_stubs.rs::src_recheck` (stub) |
| [open] | `src.openspecs`: with the owner's go-ahead (the sync downloads), sync `[MS-DHCPE]` through the `openspecs` tool, read the Windows client and server rules for options 43, 60, 77, 81, 249 and 250 and DHCPv6 15, 16, 17, record where Windows departs from the RFCs, and add rows only for departures an implementation must tolerate (M0) | `docs/sources.md` "Catalog survey"; `[MS-DHCPE]` 2.2, 3.1, 3.2 (outline only, pages not downloaded) | `crates/dhcpkit/tests/roadmap_stubs.rs::src_openspecs` (stub) |
| [open] | `src.iana`: read the IANA DHCP and DHCPv6 parameter registries raw (option numbers, message types, status codes, DUID types) and record the revision date; **no table of option names is built from memory or from an RFC alone** (M0) | RFC 9915 7.3, 7.4 and 24 point at the registries (primarysource); IANA registry (not read) | `crates/dhcpkit/tests/roadmap_stubs.rs::src_iana` (stub) |
| [open] | `kit.stubs`: `crates/dhcpkit/tests/roadmap_stubs.rs` holds one `#[ignore]` test per row of this table, named as the Test column says; a row that has no stub fails `projecthub sync --check` (M0) | `AGENTS.md` invariants | `crates/dhcpkit/tests/roadmap_stubs.rs` itself (self-checking) |
| [open] | `kit.seam.design`: the extension seam is designed against the real call sites in `pxekit-dhcp` (`v4::server` use of `pxe`, `v6` use of `Arch` and `Ndi`) and written down as a decision record in `docs/` before any code moves; it names the hook points, who owns the reply under construction and how a proxy server takes over addressing (M0) | `PLAN.md` "The extension seam"; `D:\code\pxekit\crates\pxekit-dhcp\src` | `docs/seam.md` exists and names each `pxe` reference, starting from the findings recorded under decision D3 below; reviewed by the pxekit owner (document row, no test) |
| [open] | `dhcp4.header`: the fixed BOOTP-format header (op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr, chaddr, sname, file) decodes and encodes byte-exactly; hlen above the chaddr capacity and short datagrams are errors; the magic cookie is checked after the header (M1) | RFC 2131 2, 3 (primarysource); RFC 951 3 (inherited) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_header` (stub) |
| [open] | `dhcp4.options.codec`: the options area after the cookie: pad, end, code/length/value entries; a missing cookie, a missing end, a length running past the buffer and trailing bytes after end are distinct errors; unknown options kept as raw bytes in wire order (M1) | RFC 2132 2, 3.1, 3.2 (primarysource) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_options_codec` (stub) |
| [open] | `dhcp4.options.overload`: when option 52 names `file`, `sname` or both, those fields are parsed as option areas and rendered the same way; no recursion beyond one level (M1) | RFC 2132 9.3 (primarysource) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_options_overload` (stub) |
| [open] | `dhcp4.options.long`: an option that appears more than once in the options area, `file` or `sname` is concatenated before interpretation, in the order RFC 3396 states; an encoded option over 255 bytes is split on output (M1) | RFC 3396 (primarysource); RFC 2131 as updated by it | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_options_long` (stub) |
| [open] | `dhcp4.msgtype`: option 53 decoded to a closed enum with the raw value kept for unknown types; the accepted range follows verified erratum 486 (the printed `1-9` is corrected to `1-8`) (M1) | RFC 2132 9.6 and erratum 486 (primarysource, re-read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_msgtype` (stub) |
| [open] | `dhcp4.options.core`: typed accessors and builders for the options a general server needs: subnet mask, router, DNS servers, host name, domain name, requested address, lease time, server identifier, parameter request list, maximum message size, renewal and rebinding times, message, client identifier; each rejects a wrong length rather than guessing (M1) | RFC 2132 3.3, 3.5, 3.8, 3.14, 3.17, 9.1, 9.2, 9.7, 9.8, 9.9, 9.10, 9.11, 9.12, 9.14 (primarysource; outline-checked) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_options_core` (stub) |
| [open] | `dhcp4.options.opaque`: options the library does not interpret and that pxekit does (vendor specific information 43, vendor class identifier 60, TFTP server name 66, bootfile name 67) are carried and rendered as bytes with accessors that return the bytes; `dhcpkit` contains no PXE sub-option parser and no `PXEClient` string (M1) | RFC 2132 8.4, 9.4, 9.5, 9.13 (primarysource); `PLAN.md` boundary table | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_options_opaque` (stub); `tests/lint.rs` greps `src/` for `PXE` |
| [open] | `dhcp4.options.classless`: the Classless Static Route option as a typed codec: a list of routes, each a mask width, only the significant octets of the destination, and a 4-byte router; a truncated descriptor, a width above 32 or a missing router is an error; the option relies on RFC 3396 concatenation; when a client asks for it, the server does not also send Router (M1) | RFC 3442 (primarysource, read by a verification pass 2026-12-05); RFC 3396; Windows departs with its own option 249 (`src.openspecs`) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_options_classless` (stub) |
| [open] | `dhcp4.clientid`: client identifier handling accepts both the legacy hardware-type form and the node-specific form; a server reply echoes it where the updates allow; the identity used to key a lease is stated in one place (M1) | RFC 4361; RFC 6842 (primarysource, status read; sections not yet read); RFC 2132 9.14 | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_clientid` (stub) |
| [open] | `dhcp4.relayinfo`: Relay Agent Information (option 82) is carried as a sub-option list and echoed in full in every reply, copied as the last option (SHOULD), never inside the overloaded `sname` or `file`, **except where a sub-option's own definition says otherwise** (RFC 6607 8 changes the echo rule that way; its VSS sub-option is copied and VSS-Control is not, 7.2); a reply that cannot hold it is sent without it; relay options may arrive in unicast messages and are never required; the option is a sequence of sub-option, length, value tuples whose total length covers all of them, a zero-length value is legal, the field never ends with 255, unknown sub-options round-trip byte-exact and sub-options are opaque to the library (3046 2.0, 3.1, 3.2); the echo exceptions are a server policy hook, and the VSS rules are not implemented (M1) | RFC 3046 2.0, 2.2, 3.1, 3.2; RFC 6607 7.2, 8 (primarysource, read 2026-12-05 by a verification pass) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_relayinfo` (stub) |
| [open] | `dhcp4.bootp`: a request without option 53 is answered as plain BOOTP (BOOTREPLY with `file` and `siaddr` filled); a DHCP-aware client is never answered as BOOTP; the BROADCAST flag is read from BOOTREQUEST, following verified erratum 544 on RFC 1542 (M2) | RFC 951 3, 7 (inherited); RFC 1542 and erratum 544 (primarysource, re-read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_bootp` (stub) |
| [open] | `dhcp4.server.fsm`: sans-I/O server state: DISCOVER yields OFFER, REQUEST for this server yields ACK or NAK, INFORM yields ACK without a lease, DECLINE and RELEASE free the lease; a REQUEST naming another server withdraws the offer; SELECTING, INIT-REBOOT, RENEWING and REBINDING requests are told apart as the server-side text describes (M2) | RFC 2131 4.3.1 to 4.3.6 (primarysource; outline-checked) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_server_fsm` (stub) |
| [open] | `dhcp4.lease.pool`: an in-memory pool with a stated capacity, lease time, offer hold time and no persistence; `now` is an argument; exhaustion yields no OFFER, never a panic or an address outside the pool (M2) | RFC 2131 2.2, 4.3.1 (primarysource; outline-checked); `PLAN.md` not built | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_lease_pool` (stub) |
| [open] | `dhcp4.reply.addressing`: where a reply goes is a pure function of giaddr, ciaddr, the broadcast flag and yiaddr, returned as data; the library never opens a socket. Verified errata 490, 7177 and 7367 on 4.1 are editorial and change nothing (M2) | RFC 2131 4.1 and errata 490, 7177, 7367 (primarysource, re-read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_reply_addressing` (stub) |
| [open] | `dhcp4.relay`: a message with non-zero giaddr is answered to the relay; the server identifier is chosen from the interface the message arrived on, supplied by the caller as data (M2) | RFC 2131 4.1 and erratum 7177 (primarysource); RFC 1542 (inherited) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_relay` (stub) |
| [open] | `dhcp4.boot-fields`: a generic boot profile (next-server address, boot file name) sets `siaddr`, `file` and options 66 and 67 consistently; an over-long name goes to option space or overload, never silently truncated. This is the generic fields only: choosing a file by client architecture is pxekit's (M2) | RFC 2131 2; RFC 2132 9.4, 9.5 (primarysource; outline-checked) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp4_boot_fields` (stub) |
| [open] | `kit.seam`: the extension seam of `kit.seam.design` is implemented for v4 and v6; the default implementation does nothing; a test implementation adds an option and refuses an answer; a second, non-boot test consumer proves nothing in the core had to change (M2) | `docs/seam.md`; `PLAN.md` | `crates/dhcpkit/tests/roadmap_stubs.rs::kit_seam` (stub) |
| [open] | `dhcp6.message`: client/server header (msg-type 1 octet, transaction-id 3 octets) and the option area, byte-exact, network byte order; message types are the thirteen RFC 9915 7.3 lists, unknown types kept as raw values; the document cited is RFC 9915, which obsoletes RFC 8415 (M3) | RFC 9915 7.3, 8 (primarysource, read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_message` (stub) |
| [open] | `dhcp6.options.framing`: option-code and option-len are 2 octets each, followed by option-len octets; nested options (inside IAs) are bounded by their parent's length; a length running past the parent is an error (M3) | RFC 9915 21.1 (primarysource, read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_options_framing` (stub) |
| [open] | `dhcp6.relay`: Relay-forward (hop-count, link-address, peer-address, Relay Message option required) and Relay-reply framing; nesting depth is capped at the HOP_COUNT_LIMIT value of RFC 9915 7.6 (table 1: 8) or lower by policy; a relay never changes the encapsulated message (M3) | RFC 9915 7.6, 9.1, 9.2, 19.4, 21.10 (primarysource; 9.1, 19.4 and the table entry read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_relay` (stub) |
| [open] | `dhcp6.duid`: DUID types 1 to 4 (LLT, EN, LL, UUID) parsed and rendered; length 1 to 128 octets after the 2-octet type; unknown types kept as raw bytes (M3) | RFC 9915 11.1 to 11.5 (primarysource; 11.1 read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_duid` (stub) |
| [open] | `dhcp6.ia`: IA_NA, IA Address, IA_PD and IA Prefix options with T1, T2 and lifetimes, nested options bounded; the infinity value of 7.7 is handled; no IA_TA (M3) | RFC 9915 7.7, 21.4, 21.6, 21.21, 21.22 (primarysource; outline-checked) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_ia` (stub) |
| [open] | `dhcp6.status`: Status Code option and the status values of 7.5, unknown values kept; UseMulticast is not in the enum as a live value (M3) | RFC 9915 7.5, 21.13, Appendix A (primarysource; outline-checked, Appendix A read) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_status` (stub) |
| [open] | `dhcp6.oro`: the Option Request option is parsed and honoured: options are sent only where the requesting rules allow (M3) | RFC 9915 21.7 (primarysource; outline-checked) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_oro` (stub) |
| [open] | `dhcp6.options.dns`: DNS Servers (a list of 16-octet addresses, length a multiple of 16) and Domain Search List options; the name list follows the domain-name representation of RFC 9915 10 (which replaced RFC 3315's), checked before the row is built; both appear only in the message types RFC 3646 4 names (M3) | RFC 3646 3, 4, 5 (primarysource, read by a verification pass); RFC 9915 10 (outline) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_options_dns` (stub) |
| [open] | `dhcp6.vendor`: User Class, Vendor Class and Vendor-specific Information options are carried as enterprise-number plus opaque data; `dhcpkit` does not interpret `PXEClient` or `HTTPClient` strings (M3) | RFC 9915 21.15, 21.16, 21.17 (primarysource; outline-checked) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_vendor` (stub) |
| [open] | `dhcp6.obsolete`: IA_TA, Server Unicast and the UseMulticast status are decoded as legacy or unknown data when a peer sends them, never produced, never relied on; a server never replies to a message in a way that needs them (M3) | RFC 9915 Appendix A (primarysource, read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_obsolete` (stub) |
| [open] | `dhcp6.bootopts`: Boot File URL, Boot File Parameters, Client System Architecture Type and Client Network Interface Identifier (RFC 5970 3.1 to 3.4) codecs: the URL is a string not NUL-terminated, valid under RFC 3986, an IPv6 literal host in brackets (3.1); parameters are repeated u16-length plus UTF-8 strings, a length running past the option is an error and order is preserved (3.2); architecture types are an even, non-zero length list of 16-bit values, a server reply lists only types the client queried (3.3); the network interface identifier has length exactly 3 (3.4); the options appear only in Solicit, Advertise, Request, Renew, Rebind, Information-request and Reply (4), though their codes may be requested in an Option Request of a Reconfigure. **Decided D2**: dhcpkit carries the four codecs as generic framing; architecture types are a plain list of `u16` (RFC 5970 3.3 says the option mirrors RFC 4578 2.1, even length greater than zero, most preferred first), the network interface identifier is its raw bytes, and pxekit supplies `Arch` and `Ndi` names on top (M3) | RFC 5970 3.1 to 3.4, 4, 5 (primarysource, read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_bootopts` (stub) |
| [open] | `dhcp6.validate`: per-message validation: which options a server requires or rejects in Solicit, Request, Confirm, Renew, Rebind, Release, Decline, Information-request (for example a Server Identifier that is not ours, or an IA option in an Information-request, is a discard); invalid messages return a decision, not a panic (M4) | RFC 9915 16.1 to 16.14 (primarysource; 16.12 read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_validate` (stub) |
| [open] | `dhcp6.exchange.stateless`: Information-request and Reply, the default for a server that hands out no addresses (M4) | RFC 9915 5, 6.1, 16.12, 18 (primarysource; outline-checked) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_exchange_stateless` (stub) |
| [open] | `dhcp6.exchange.stateful`: Solicit, Advertise, Request, Confirm, Renew, Rebind, Release, Decline and Reply with IA_NA and IA_PD against an in-memory pool; **built only if a consumer needs it (decided D4: not now)**; rapid commit is a separate decision inside it (M4) | RFC 9915 5, 6.2, 6.3, 13, 18.3, 21.14 (primarysource; outline-checked); erratum 8821 (editorial, 18.2.7) noted | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_exchange_stateful` (stub) |
| [open] | `dhcp6.relay.server`: the server unwraps nested Relay-forward messages, answers the inner message, and wraps the Reply in matching Relay-reply messages, echoing the relay-added options the relay asked to have echoed; the link-address of the innermost relay selects the link (M4) | RFC 9915 13.1, 19.1 to 19.4 (primarysource; 19.4 read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_relay_server` (stub) |
| [open] | `dhcp6.ports`: constants for UDP 546 (client) and 547 (server and relay) and the multicast addresses of 7.1 as data; the library never binds; the Relay Source Port option (RFC 8357) is noted and not implemented (M4) | RFC 9915 7.1, 7.2 (primarysource, 7.2 read 2026-12-05) | `crates/dhcpkit/tests/roadmap_stubs.rs::dhcp6_ports` (stub) |
| [open] | `kit.hostile.truncate`: every parser given every prefix of a valid input returns an error or a shorter reading, never a panic (M1; extended to v6 at M3) | hostile-input stance, `PLAN.md` | `crates/dhcpkit/tests/roadmap_stubs.rs::kit_hostile_truncate` (stub) |
| [open] | `kit.hostile.alloc`: no count, length or offset read from input sizes an allocation or a loop before it is checked against the input length and a cap (M1) | hostile-input stance, `PLAN.md` | `crates/dhcpkit/tests/roadmap_stubs.rs::kit_hostile_alloc` (stub) |
| [open] | `kit.hostile.noio`: the library contains no socket, file, clock or randomness API and no `unsafe`; `tests/lint.rs` greps `src/` and fails on a match (M1) | `AGENTS.md` invariants; `PLAN.md` | `crates/dhcpkit/tests/roadmap_stubs.rs::kit_hostile_noio` (stub) |
| [open] | `kit.hostile.fuzz`: a deterministic mutation corpus (bit flips and length edits of hand-built fixtures) runs through every parser in the normal test run; a `cargo fuzz` target set may exist but is not part of CI (M3) | `PLAN.md` hostile-input stance | `crates/dhcpkit/tests/roadmap_stubs.rs::kit_hostile_fuzz` (stub) |
| [open] | `kit.hostile.amplify`: a reply is never larger than a stated multiple of the request, and no reply is addressed to a broadcast source address (M2) | `PLAN.md`; RFC 2131 4.1 (primarysource) | `crates/dhcpkit/tests/roadmap_stubs.rs::kit_hostile_amplify` (stub) |
| [open] | `mig.gate`: the migration starts only when pxekit's end-to-end stack passes: the pxekit row `srv.simclient` is `[ok]` in `D:\code\pxekit\ROADMAP.md`, the rows `pxe.*`, `dhcp6.*` and `boot.hostile.*` that run against `pxekit-dhcp` are `[ok]`, and the pxekit owner confirms `pxekit-dhcp` is no longer being edited; **a lab run on a Hyper-V host is not required unless the owner says so (D7)** (M5) | `D:\code\pxekit\ROADMAP.md` | `docs/migration.md` records the commit hashes of pxekit at the gate (document row, no test) |
| [open] | `mig.freeze`: at the gate, tag pxekit's last `pxekit-dhcp` commit and record its public API (`cargo public-api` or the output of `cargo doc`, kept outside the repository) and the list of its tests; this is the contract the port must meet (M5) | `D:\code\pxekit\crates\pxekit-dhcp` | `docs/migration.md` lists the API and the test names |
| [open] | `mig.inventory`: every reference from `v4` and `v6` into `pxe` is listed with the dhcpkit hook that replaces it; the known ones at planning time are `v4::server` (boot table, `PXEClient` and `HTTPClient` handling, option 43 menu, proxy mode on 4011) and `v6::message` and `v6::server` (`Arch`, `Ndi`, `encode_arch_list`, `parse_arch_list`) (M5) | `crates/pxekit-dhcp/src/{v4/server.rs,v6/message.rs,v6/server.rs}` | `docs/migration.md` table has no row marked unresolved |
| [open] | `mig.port`: the generic code and its tests move to dhcpkit, each moved test still fails when the behaviour it checks is broken once; tests that need `pxe` stay in pxekit; the pxekit fuzz test `tests/fuzz.rs` splits the same way (M5) | `crates/pxekit-dhcp/tests/{v4_flows,v6_flows,fuzz}.rs` | the moved tests, plus the mutation check recorded in the commit message |
| [open] | `mig.pxekit-depends`: `pxekit-dhcp` shrinks to the PXE layer plus the seam implementation, and depends on `dhcpkit` by path first, by version after the name check; its public API keeps every item that `pxekit-tftp`, `pxekit`, `pxeserve` use, re-exported where the type moved (M5) | `D:\code\pxekit\Cargo.toml`; `docs/migration.md` | `cargo test --workspace` in `D:\code\pxekit` |
| [open] | `mig.e2e-unchanged`: the pxekit end-to-end suite (`srv.simclient` and the fixtures of `hv.fixtures`) passes without any edit to its assertions or fixtures; if one had to change, the change is explained row by row in `docs/migration.md` (M5) | `D:\code\pxekit\ROADMAP.md` | `cargo test --workspace` in `D:\code\pxekit`, compared with the run recorded at `mig.freeze` |
| [open] | `mig.remove`: the moved code is deleted from pxekit in its own commit after `mig.e2e-unchanged` passes; no markdown heading is deleted, and the README of `pxekit-dhcp` is rewritten to point at dhcpkit, keeping its list of unverified items for the PXE layer (M5) | `AGENTS.md` heading rule | `git diff` reviewed for deleted headings; pxekit `cargo test` |

The crate for every row is `dhcpkit` (modules `v4`, `v6`, `ext`); rows `mig.*` act on `D:\code\pxekit`.

## Owner decisions

Recorded 2026-12-05 after reading `pxekit-dhcp`'s `v4/server.rs`, `v6/message.rs`, `v6/server.rs`, how the other pxekit
crates use it, and RFC 5970 3.3. They are the planner's decisions with the reasoning shown; each stands until the owner
overturns it, and none touches code.

- **D1, crate split. DECIDED: one crate `dhcpkit`, modules `v4`, `v6`, `ext`, no dependencies.** The two protocols share
  no wire format, but they share the hostile-input harness, the seam and the version, and `pxekit-dhcp` is one crate
  today. Splitting later is a mechanical move behind re-exports; merging later is not.
- **D2, RFC 5970 placement. DECIDED: dhcpkit.** RFC 5970 3.3 says option 61 "provides parity" with RFC 4578 2.1 and is
  an even-length list of 16-bit values; the other three options are a URL, a list of length-prefixed strings and a
  network interface identifier. None needs PXE knowledge. `pxekit-dhcp` today reaches into `pxe` for `Arch`, `Ndi`,
  `encode_arch_list` and `parse_arch_list` from `v6::message`, which is the coupling the split must remove: dhcpkit
  exposes `Vec<u16>` and raw bytes, pxekit wraps them in `Arch` and `Ndi`.
- **D3, the seam. DECIDED: the core has two generic modes and a policy trait; PXE lives entirely in the trait
  implementation.** Findings from `pxekit-dhcp` that fix the design:
  - `Mode::{Full(PoolConfig), Proxy(ProxyConfig)}` mixes a generic distinction (assign addresses, or answer
    information only with no lease) with PXE policy (`answer_http`, `menu`). The generic part becomes the core's
    `Leasing` and `InfoOnly` modes; the policy part leaves.
  - `Received.local_port` and `Datagram.src_port` already carry the port as data, so answering from UDP 4011 needs no
    PXE type in the core: the caller says which ports the server listens on.
  - `ServerConfig.boot: BootTable` (architecture to file or URL) and the `ClientKind` classification are PXE policy and
    move out; the core keeps only `next_server` and a boot file name (`dhcp4.boot-fields`).
  - The hooks are three methods with do-nothing defaults: `classify(&Message) -> Option<Class>` (None means do not
    answer), `decorate(&Class, &mut ReplyBuilder)` (add or replace options and boot fields) and `info_only_policy`
    (whether a DISCOVER in `InfoOnly` mode is answered, and with what). `Class` is an associated type chosen by the
    implementer, so `dhcpkit` never names a PXE type.
  - The test of the design is `kit.seam`: a second implementation with no boot logic must work without changing the
    core.
- **D4, stateful DHCPv6. DECIDED: stateless only for now.** `pxekit-dhcp` answers an IA_NA with `NoAddrsAvail`, no
  consumer needs more, and RFC 9915 obsoleted IA_TA and Server Unicast, so the stateful surface is smaller than it
  was but still a lease database. `dhcp6.exchange.stateful` stays `[open]` and unscheduled.
- **D5, DHCP clients. DECIDED: none in v1.** pxekit's simulated clients build their own packets from fixtures; a
  library client would need retransmission timers (RFC 9915 7.6, 15), which means a clock, which the library does not
  have.
- **D6, name and publication. DECIDED: `publish = false` stays; Apache-2.0 as scaffolded.** Run
  `python names.py --crates dhcpkit` only when the owner wants to publish; the script is not in this repository and
  the check goes to the network, so it was not run here.
- **D7, migration gate. DECIDED: simulated end-to-end is enough** (`srv.simclient` `[ok]`). The Hyper-V rows
  (`hv.gen1.legacy`, `hv.gen2.pxe`, `hv.gen2.http`) need the owner's host and may not exist for a long time; they are a
  regression check after the migration, not a precondition.
- **D8, history. DECIDED: fresh copy, origin commit named in the message.** Rewriting history needs every pxekit agent
  idle and a clean checkout, and gives blame on code that is about to be reshaped around the seam anyway.
- **D9, reading pxekit-dhcp meanwhile. DECIDED: yes.** M1 to M4 are written from the RFCs; `pxekit-dhcp` is read only
  at `kit.seam.design` and at `mig.freeze`, so dhcpkit does not inherit unverified claims from its README (items 1 to
  11 there, most of which are PXE and stay in pxekit).

What the other pxekit crates import from `pxekit-dhcp` (counted by a grep of `pxekit_dhcp::` over
`D:\code\pxekit\crates`, 2026-12-05): `v4::{Server, ServerConfig, Mode, ProxyConfig, MenuConfig, Received, MessageType, Op,
code, PROXY_PORT, MIN_PACKET}`, `v6` items, and `pxe::{Arch, BootItem, PxeVendorOptions, discovery}`. `mig.pxekit-depends`
keeps those names resolving, by re-export where the type moved.
