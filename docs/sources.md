# dhcpkit sources

Written 2026-12-05 (M0). **In primarysource** means a tool of the `primarysource` MCP server serves it with a ref (the
RFC series: `rfc_*`). **On disk** means a local copy exists but no tool serves it. **Not read** means it is named as a
source for a row and has not been opened in this pass. Nothing here quotes a specification, and no row in `ROADMAP.md`
takes a port, option number, message type or section number from memory.

## RFCs

All RFCs the rows cite are **in primarysource**; status, successor and errata are in [rfc-map.md](rfc-map.md). The facts
that change what a reader would assume:

| Source | Used for | State |
|---|---|---|
| RFC 8415 | none | In primarysource, **obsolete**; RFC 9915 replaces it. Every DHCPv6 row cites RFC 9915 |
| RFC 9915 | `dhcp6.*` | In primarysource, current (STD 102). Obsoletes IA_TA, Server Unicast and UseMulticast (Appendix A) |
| RFC 4578 | none here (pxekit) | In primarysource, **informational**; verified erratum 4624 swaps two architecture values; not a dhcpkit source |
| RFC 2131, 2132 | `dhcp4.*` | In primarysource, Draft Standard, with updates listed in the map |

## Registries (not read)

| Source | Used for | State |
|---|---|---|
| IANA BOOTP and DHCP parameters registry | option numbers and names for `dhcp4.options.core`; the DHCP message type values | Read 2026-12-05 and compared with the code on 2026-12-14 (tables at the end of this file). Row `src.iana` |
| IANA DHCPv6 parameters registry (named in RFC 9915 7.3, 24) | message types, option codes, status codes, DUID types beyond the four of 11.1 | Read 2026-12-05 and compared with the code on 2026-12-14 (tables at the end of this file). Row `src.iana` |

## pxekit as a source of what exists

| Source | Used for | State |
|---|---|---|
| `D:\code\pxekit\crates\pxekit-dhcp` (README, `src/lib.rs`, file sizes) | the inventory behind `PLAN.md` and `mig.inventory` | Read 2026-12-05: modules `error`, `pxe`, `v4` (message, options, lease, server) and `v6` (message, server), 4830 lines including tests. It is **still being edited**; treat the inventory as a snapshot to redo at `mig.freeze` |
| `D:\code\pxekit\PLAN.md`, `ROADMAP.md`, `docs\rfc-map.md`, `docs\sources.md`, `docs\plan.md` | the row grammar, the dhcp4 and dhcp6 rows, the inherited errata | Read 2026-12-05 |
| pxekit `docs/research/*`, the Intel PXE text under `D:\reference\pxe\`, UEFI 2.11 under `D:\reference\uefi\` | **not sources of dhcpkit.** They describe PXE and UEFI network boot, which stays in pxekit | Not read here, on purpose |

## What is not in any corpus here

- A text of the DHCPv4 and DHCPv6 interoperability test suites or of any vendor's server behaviour. The tests are
  built from RFC figures and hand-made fixtures, as `pxekit-dhcp`'s are.
- Packet captures from real clients. `dhcpkit` has none; pxekit's Hyper-V fixtures are pxekit's.

## Catalog survey: which primarysource catalogs matter (2026-12-05)

Checked through each catalog's own listing tool (`rfc_browse`, `openspecs_docs` and `openspecs_outline`, `iso_docs`,
`w3c_docs`). Result: **the RFC corpus carries the whole job; one extra catalog (`openspecs`) is worth syncing; the rest
are not DHCP sources.**

| Catalog | Verdict | Evidence |
|---|---|---|
| `rfc_*` (RFC Editor) | **Primary.** Subject `dhcp` lists 156 current documents and `dhcpv6` 74 (both "current only" listings) | `rfc_browse(subject='dhcp')`, `rfc_browse(subject='dhcpv6')` |
| `openspecs` (Microsoft Open Specifications) | **Wanted, not yet usable.** Catalogued with 0 pages downloaded: `[MS-DHCPE]` DHCP Extensions (116 pages), `[MS-DHCPF]` DHCP Failover Protocol Extension (92 pages), `[MS-DHCPM]` server management RPC (443 pages). The tool's own error text says a sync is needed; a sync downloads from the network, so it needs the owner's go-ahead (row `src.openspecs`) | `openspecs_docs`, `openspecs_outline('MS-DHCPE')` |
| `itu`, `nist`, `usb`, `bluetooth`, `gm`, `sae`, `fido`, `w3c` | Not DHCP sources. `w3c_docs` lists web documents only; no search here touched DHCP | `w3c_docs`; the other catalogs' scopes are in their server instructions |
| `iso` | Not DHCP sources. Imported standards are OSI reference models, optical disc, automotive, etc.; none concerns DHCP | `iso_docs` |
| IANA registries | **Wanted, in no catalog.** The option, message-type, status-code and DUID registries are not served by any tool here; row `src.iana` stands | none of the above lists them |

### What `[MS-DHCPE]` would add (outline read; no page text yet)

Its table of contents shows the Windows client and server behaviour for: option 12 host name, option 43 with Microsoft
vendor sub-options (the outline lists codes 0x01, 0x02, 0x03, 0x5E, 0x5F), option 60, DHCPv6 user class and vendor class
(15, 16), DHCPv4 user class (77), client FQDN (81), a Microsoft classless static route option (249), a Microsoft
long-option encoding (250), DHCPv6 vendor-specific information (17), domain name (15), client, server and
validating-server processing rules for DISCOVER, REQUEST, INFORM, RELEASE, DECLINE and the DHCPv6 messages, and MADCAP.
Why it matters: Hyper-V guests and Windows clients are the first consumers of pxekit, and a server that must interoperate
with a Windows client wants to know where Windows departs from the RFCs (options 249 and 250 especially). It is
informative, not normative: the RFCs decide, and a row cites `[MS-DHCPE]` only for a stated Windows behaviour. The
listing was read from `openspecs_outline`; no clause has been read, so no row cites one.
`[MS-DHCPF]` (Microsoft's DHCP failover extension) is out of scope with failover; `[MS-DHCPM]` manages a Windows
server over RPC and is not a wire-format source.

### Bodies of work the RFC subjects list (status "current" per the listing; not yet read)

None of these is cited by a row yet. They are the candidates a later row may cite after a read. "v1" means a row in a
milestone already in `ROADMAP.md`; "tolerate" means decode as an opaque option, never reject.

| Body of work | RFCs (from the listing) | Place |
|---|---|---|
| Core DHCPv4 and BOOTP | 951, 1542, 1534 (DHCP and BOOTP interoperation), 2131, 2132, 3396, 3942, 3679 (unused option codes) | v1 (1534 is a candidate row for `dhcp4.bootp`) |
| How options are defined | 2939 (procedures and IANA guidelines for new options and message types), 7227 (guidelines for new DHCPv6 options) | reference for the option registry and for rejecting malformed new options |
| DHCPv4 relay agent information and sub-options | 3046, 6607, 3527 (link selection), 3993 (subscriber-id), 4030 (authentication), 4014 (RADIUS attributes), 4243 (vendor-specific), 5010 (flags), 5107 (server identifier override), 6925 (relay agent identifier), 7839 (access-network identifier), 3256 (DOCSIS device class) | v1: option 82 as an opaque sub-option list (`dhcp4.relayinfo`); individual sub-options are later rows |
| DHCPv4 common options | 3004 (user class), 3925 (vendor-identifying vendor options), 3397 (domain search), 3442 (classless static route), 4039 (rapid commit), 4702 (client FQDN), 4833 (timezone), 3011 (subnet selection), 8925 (IPv6-only preferred), 8910 (captive portal) | tolerate in v1; typed codecs only on demand |
| DHCPv4 client identity | 4361, 6842 | v1 (`dhcp4.clientid`) |
| DHCPv4 server-to-server and queries | 4388 and 6926 and 7724 (leasequery, bulk, active), 6148 (lease query by remote ID), 3074 (load balancing), 3203 and 6704 (reconfigure and nonce), 3118 (authentication) | not built |
| DHCPv6 base | 9915 | v1 |
| DHCPv6 relay | 6221 (lightweight relay), 6422 (relay-supplied options), 4994 (echo request), 8357 (generalized UDP source port), 8213 (security of server-relay messages), 6977 (relay-triggered reconfigure), 4649 (remote-id), 4580 (subscriber-id), 6939 (client link-layer address), 7037 (RADIUS), 8987 (PD relay requirements) | tolerate; 8357 is already named in `dhcp6.ports` |
| DHCPv6 DUID and identity | 6355 (DUID-UUID, which RFC 9915 11 adopts as type 4), 7943 (opaque interface identifiers), 8947 (link-layer address assignment), 9686 (registering self-generated addresses) | v1: 6355 is covered by `dhcp6.duid` |
| DHCPv6 common options | 3646 (DNS), 4704 (client FQDN), 5908 (NTP), 3319 (SIP servers), 3898 (NIS), 4075 (SNTP), 4776 (civic address), 5970 (boot), 6603 (prefix exclude), 8168 (prefix-length hint) | tolerate; 5970 per D2 |
| DHCPv6 queries and failover | 5007, 5460, 7653 (leasequery, bulk, active), 8156 and 7031 (failover) | not built |
| Operational and privacy | 7610 (DHCPv6-Shield), 7819, 7824, 7844 (privacy, anonymity profiles), 5505 (principles of host configuration), 7934 | background for the hostile-input stance; no rows |
| Yang and RADIUS | 9243 (YANG model for DHCPv6), 9445 (RADIUS extensions for DHCP-configured services) | not built; 9243 is a possible reference if a configuration model is ever wanted |
| Newer transport | 7341, 8539 and 9928 (DHCPv4 over DHCPv6) | not built |

This table is a map for a later pass: titles and "current" are as the listing printed them, nothing here was read.
`rfc_info` should be run on a document before a row cites it, and its sections read.

## Update 2026-12-05 (later): sources now on disk and read

The owner said to take all free sources, so the downloads that the survey above held back were done (or found already
done by a sibling session):

- **IANA** (`primarysource iana`, files under `D:\reference\iana`, CC0 per the importer's notes): `bootp-dhcp-parameters`
  (file updated 2026-02-02), `dhcpv6-parameters` (file updated 2026-09-01) and `arp-parameters` are imported. Read:
  - DHCP message type 53 has **18** values (1 to 8 from RFC 2132, 9 FORCERENEW, 10 to 13 leasequery, 14 and 15 bulk
    leasequery, 16 to 18 active leasequery and TLS).
  - DHCPv6 message types run 0 (reserved) to 37 (14 to 37 are leasequery, reconfigure-request, DHCPv4-over-DHCPv6,
    active leasequery, failover and address-registration messages), 38 to 255 unassigned. The thirteen of RFC 9915 7.3
    are 1 to 13.
  - DHCPv6 status codes 0 to 23 (5 UseMulticast is marked obsolete; 6 NoPrefixAvail cites RFC 3633 and RFC 9915).
  - DUID types 1 to 4.
  - The relay agent sub-option registry has 22 records (1 circuit ID through 19 relay source port, 151 and 152 for
    VSS).
  - The DHCPv4 options registry has 190 records; option 82 is Relay Agent Information, 121 Classless Static Route,
    224 to 254 Reserved (Private Use). DHCPv6 has a Processor Architecture registry of 43 records that pxekit needs.
  - Read with `python -c` calling `primarysource.cli.main` or the `primarysource iana` subcommands. This session has no
    `iana_*` MCP tool.
- **`[MS-DHCPE]` and `[MS-DHCPF]`** are downloaded under `D:\reference\openspecs\pages` (116 and 92 pages); `[MS-DHCPM]`
  (443 pages) is not and is not a wire-format source. `[MS-DHCPE]` was read through `openspecs_read`; its findings are in
  row `dhcp4.interop.windows`. Windows-specific traps the spec itself has: 3.2.5.1 writes the RAS client identifier prefix
  without the trailing space that 3.2.5.2 has; 2.2.8 says option 249 should be used "instead of or in addition to" 121;
  2.2.5 gives a vendor class length of 8 that is wrong for the XBOX string.

## Registry comparison 2026-12-14 (`src.iana`)

Read through the `primarysource` tools `iana_read` and `iana_lookup` (no table here is from memory), then compared with the
constants, enums and tables in `crates/dhcpkit/src` (read only; no code was changed).

| Registry | File updated | Registry read |
|---|---|---|
| `bootp-dhcp-parameters` | 2026-02-02 | `options` (190 records), `message-type-53` (18), `relay-agent-sub-options` (values 1 and 2) |
| `dhcpv6-parameters` | 2026-09-01 | `dhcpv6-parameters-1` Message Types (39 records, 0 to 37 and 38-255 unassigned), `-2` Option Codes (152, 0 to 150 and 151-65535 unassigned), `-5` Status Codes (25, 0 to 23 and 24-65535 unassigned), `-6` DUIDs (4) |

Result: **no value the code names disagrees with the registry.** Every option code, message type, status code and DUID
type the code names has the registry's number and the registry's name (checked one by one; list below). The differences
are registry values the code does not name, and two values the code names that the registry does not assign.

| Where | Registry | Code | Kind |
|---|---|---|---|
| DHCPv4 options 249 and 250 (`v4::classless::MS_CLASSLESS_STATIC_ROUTE`, `v4::msft::CONTINUATION`) | 224 to 254 "Reserved (Private Use)"; neither is assigned | named as Microsoft's use, with `[MS-DHCPE]` as the source | Not a mismatch; the source is the Microsoft specification, not IANA |
| DHCPv4 message type 53, values 9 to 18 | 9 DHCPFORCERENEW (RFC 3203), 10 to 13 leasequery (RFC 4388), 14 and 15 bulk leasequery (RFC 6926), 16 to 18 active leasequery and TLS (RFC 7724) | `v4::MessageType` names 1 to 8; `from_u8` returns `None` above 8 and the raw value is kept (row `dhcp4.msgtype`) | By design; missing from the enum |
| DHCPv4 options with no constant in `v4::options::code` (all the others in the registry, for example 2, 4, 5, 7, 81, 119) | named in the registry | carried as raw `(code, bytes)` by `v4::options` | By design (row `dhcp4.options.codec`); `dhcp4.options.core` is `[open]` for typed accessors |
| DHCPv6 message types 14 to 37 | LEASEQUERY, LEASEQUERY-REPLY (RFC 5007), LEASEQUERY-DONE, LEASEQUERY-DATA (RFC 5460), RECONFIGURE-REQUEST, RECONFIGURE-REPLY (RFC 6977), DHCPV4-QUERY, DHCPV4-RESPONSE (RFC 7341), ACTIVELEASEQUERY, STARTTLS (RFC 7653), 24 to 35 failover (RFC 8156), ADDR-REG-INFORM, ADDR-REG-REPLY (RFC 9686) | `v6::MessageType` names 1 to 11; 12 and 13 are `v6::relay::RELAY_FORW` and `RELAY_REPL`; other values are kept raw (row `dhcp6.message`) | By design; missing from the enum |
| DHCPv6 option codes 11, 19, 20 (OPTION_AUTH, OPTION_RECONF_MSG, OPTION_RECONF_ACCEPT) | named | present only as bare numbers in `v6::opts::ORO_FORBIDDEN`, with no named constant | Gap in naming only; values match the registry and RFC 9915 21.7 |
| DHCPv6 option codes 82 and 83 (OPTION_SOL_MAX_RT, OPTION_INF_MAX_RT) | named, "Required for Solicit" and "Required for Information-request" | no constant (row `dhcp6.exchange.stateless` is `[open]`) | Missing; needed when that row is built. Information Refresh Time (32) is named |
| DHCPv6 status codes 7 to 23 | UnknownQueryType, MalformedQuery, NotConfigured, NotAllowed (RFC 5007), QueryTerminated (RFC 5460), DataMissing, CatchUpComplete, NotSupported, TLSConnectionRefused (RFC 7653), AddressInUse through ExcessiveTimeSkew (RFC 8156, 16 to 22), NoSRv6LocatorAvail (23, RFC 10038) | `StatusCode` names 0 to 4 and 6; 5 (UseMulticast, Obsolete) is a private constant; others are kept as raw `u16` and `name()` returns `None` | By design |
| DHCPv6 Option Request "Client ORO" column | "No" for 20 codes that equal the RFC 9915 21.7 list, and for many more (for example 37, 38, 43 to 48, 53, 61, 66, 68, 79 to 81, 87, 91 to 93, 114 to 135, 138 to 140, 149, 150) | `ORO_FORBIDDEN` holds the 20 of 21.7 and its doc comment says the registry forbids more | Consistent; note that the registry says "No" for 61 (OPTION_CLIENT_ARCH_TYPE) while RFC 5970 4 allows its code in an Option Request |
| DHCPv6 DUID types | 1 DUID-LLT, 2 DUID-EN, 3 DUID-LL (RFC 9915), 4 DUID-UUID (RFC 6355) | `TYPE_LLT`, `TYPE_EN`, `TYPE_LL`, `TYPE_UUID` = 1 to 4 | Match |

Values checked and found equal (name and number): DHCPv4 options 0, 1, 3, 6, 12, 15, 28, 33, 43, 50, 51, 52, 53, 54, 55, 56,
57, 58, 59, 60, 61, 66, 67, 77, 82 (and sub-options 1 Agent Circuit ID, 2 Agent Remote ID), 93, 94, 97, 121, 255; DHCPv4
message types 1 to 8; DHCPv6 option codes 1 to 9, 12 to 18, 23, 24, 25, 26, 32, 59, 60, 61, 62 (and 4 and 12 are marked
Obsolete in the registry, as the code treats them); DHCPv6 message types 1 to 13; DHCPv6 status codes 0 to 6; DUID types
1 to 4. HOP_COUNT_LIMIT, the ports and the multicast addresses are not in these registries (RFC 9915 7.1, 7.2, 7.6).

Counts for the earlier survey in this file still hold on these revisions: 18 message type values, 190 option records, 22
relay agent sub-option records, DHCPv6 message types 0 to 37, status codes 0 to 23, DUID types 1 to 4.
