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
