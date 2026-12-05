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
| IANA BOOTP and DHCP parameters registry | option numbers and names for `dhcp4.options.core`; the DHCP message type values | **Not read.** RFC 2132 is the source for the values the rows use today. Row `src.iana` |
| IANA DHCPv6 parameters registry (named in RFC 9915 7.3, 24) | message types, option codes, status codes, DUID types beyond the four of 11.1 | **Not read.** Row `src.iana` |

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
