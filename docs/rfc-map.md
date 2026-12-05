# Where every RFC claim in this repository comes from

Written 2026-12-05. Status, successor and errata below were read through the `primarysource` `rfc_*` tools
(`rfc_info`, `rfc_outline`, `rfc_read`, `rfc_grep`, `rfc_errata`) on that date. Section numbers come from `rfc_outline`;
where a row of `ROADMAP.md` says "read 2026-12-05" the text of that section was read, and where it says
"outline-checked" only the section's existence and title were. No number, section or status here is from memory.
Sources outside the RFC series are in [sources.md](sources.md).

## The spine

| Document | Title | Status | Published | Errata (at reading) | Used for |
|---|---|---|---|---|---|
| RFC 951 | Bootstrap Protocol | Draft Standard, current; updated by RFC 1395, 1497, 1532, 1542, 5494 | 1985-09 | 0 verified (1 on file) | the BOOTP message and plain-BOOTP clients (`dhcp4.header`, `dhcp4.bootp`) |
| RFC 1542 | Clarifications and Extensions for the Bootstrap Protocol | Draft Standard, current; obsoletes RFC 1532; updates RFC 951 | 1993-10 | 1 verified: 544, technical, 3.1.1 | relay behaviour and the BROADCAST flag (`dhcp4.bootp`, `dhcp4.relay`) |
| RFC 1534 | Interoperation Between DHCP and BOOTP | Draft Standard, current (per the `dhcp` subject listing; `rfc_info` not run) | 1993-10 | verified erratum 545, technical (the text says option 51, it means 53) | the rule that a request without option 53 is BOOTP (`dhcp4.bootp`) |
| RFC 2131 | Dynamic Host Configuration Protocol | Draft Standard, current; obsoletes RFC 1541; updated by RFC 3396, 4361, 5494, 6842 | 1997-03 | 7 verified (all editorial as read for 4.1: 490, 7177, 7367) | the DHCPv4 exchange; sections 2, 2.2, 3, 4.1, 4.3.1 to 4.3.6 |
| RFC 2132 | DHCP Options and BOOTP Vendor Extensions | Draft Standard, current; obsoletes RFC 1533; updated by RFC 3442, 3942, 4361, 4833, 5494 | 1997-03 | 2 verified: 486 (technical, 9.6), 2305 (technical, 3.10 copy error) | option format (2), pad and end (3.1, 3.2), typed options, vendor specific information (8.4), overload (9.3), message type (9.6), vendor class (9.13), client identifier (9.14) |
| RFC 3396 | Encoding Long Options in DHCPv4 | Proposed Standard, current; updates RFC 2131 | 2002-11 | none | repeated and over-255-byte options (`dhcp4.options.long`) |
| RFC 3046 | DHCP Relay Agent Information Option | Proposed Standard, current; updated by RFC 6607 | 2001-01 | none | echoing option 82 (`dhcp4.relayinfo`, 2.2 read) |
| RFC 6607 | Virtual Subnet Selection Options for DHCPv4 and DHCPv6 | Proposed Standard, current; updates RFC 3046 | 2012-04 | none | noted, not implemented (updates how sub-options are copied; its section 8) |
| RFC 4361 | Node-specific Client Identifiers for DHCPv4 | Proposed Standard, current; updates RFC 2131, 2132, 3315; updated by RFC 5494 | 2006-02 | 1 verified (3954, editorial) | `dhcp4.clientid` |
| RFC 6842 | Client Identifier Option in DHCP Server Replies | Proposed Standard, current; updates RFC 2131 | 2013-01 | none | echoing the client identifier (`dhcp4.clientid`) |
| RFC 5494 | IANA Allocation Guidelines for ARP | Proposed Standard, current | 2009-04 | none | updates RFC 951, 2131, 2132, 4361 (the ARP name spaces); noted, not implemented |
| RFC 3942 | Reclassifying DHCPv4 Options | Proposed Standard, current; updates RFC 2132 | 2004-11 | 0 verified (1 on file) | options 128 to 223 are publicly defined; background for pxekit, not a dhcpkit row |
| RFC 3442 | Classless Static Route Option for DHCPv4 | Proposed Standard, current; updates RFC 2132 | 2002-12 | none | status read only; not built in v1 (see below) |
| RFC 4702 | DHCP Client FQDN Option | Proposed Standard, current | 2006-10 | none | tolerated in requests, never required |
| RFC 4704 | DHCPv6 Client FQDN Option | Proposed Standard, current | 2006-10 | none | tolerated in requests, never required |
| **RFC 9915** | DHCPv6 | **Internet Standard (STD 102), current; obsoletes RFC 8415** | 2026-01 | 1 verified: 8821, editorial, 18.2.7 | the DHCPv6 base; 7.2 to 7.7, 8, 9, 11, 13, 16, 18, 19, 21; Appendix A (changes from RFC 8415) |
| RFC 8415 | DHCPv6 | Proposed Standard, **OBSOLETE, obsoleted by RFC 9915**; obsoleted RFC 3315, 3633, 3736, 4242, 7083, 7283, 7550 | 2018-11 | 1 verified | cited by the brief that started pxekit; **do not cite** |
| RFC 5970 | DHCPv6 Options for Network Boot | Proposed Standard, current | 2010-09 | none | `dhcp6.bootopts`: boot file URL (3.1), parameters (3.2), client architecture type (3.3), network interface identifier (3.4), 4 appearance, 5 download protocol |
| RFC 3646 | DNS Configuration options for DHCPv6 | Proposed Standard, current | 2003-12 | none | status read; DNS servers and search list options; not a v1 row (the options pass through as unknown data) |
| RFC 4578 | DHCP Options for the Intel PXE | Informational, current | 2006-11 | 1 verified: 4624 (technical, 2.1) | **pxekit's**; named here only because the boundary table refers to it |

## What changed from what pxekit's map says

| Item | pxekit `docs/rfc-map.md` or ROADMAP | This pass | Effect |
|---|---|---|---|
| RFC 2131 erratum 7367 | cited by `dhcp4.reply.addressing` as relevant | **Editorial**: a doubled "to to". So are 490 (typo "uicast") and 7177 ("recieved") on 4.1 | No verified erratum alters the addressing rules; the dhcpkit row says so instead of citing it as if it did |
| RFC 1542 erratum 544 | listed as "1 verified" without text | **Technical**, 3.1.1: the BROADCAST flag is set in BOOTREQUEST messages, not BOOTREPLY | Read into `dhcp4.bootp` and `dhcp4.relay` |
| RFC 2132 errata | 486 only | 486 (technical, 9.6, `1-9` becomes `1-8`) and 2305 (technical, 3.10: the cookie server code 8 is mislabelled "log server") | 2305 matters only to anyone building an option-name table; `src.iana` is the answer there |
| RFC 9915 | "1 verified" | The one is 8821, editorial, 18.2.7 (Renew should read Release) | none |
| RFC 9915 obsoletions | not recorded | Appendix A: IA_TA, the Server Unicast option and the UseMulticast status code are obsoleted; "legacy implementations MAY support them, but implementations conformant to this document MUST NOT rely on them" | `dhcp6.obsolete`, and the "deliberately not built" list in `PLAN.md` |
| RFC 9915 HOP_COUNT_LIMIT | not recorded | 7.6, table 1: 8 | the cap in `dhcp6.relay` |
| RFC 9915 DUID length | not recorded | 11.1: at least 1, at most 128 octets after the 2-octet type; types 1 to 4 | `dhcp6.duid` |
| RFC 3046 | status only | 2.2 read: servers claiming support SHALL echo the whole option in every reply, SHOULD copy it as the last option, SHALL NOT place it in overloaded `sname` or `file`; if it cannot be copied in full, send the reply without it | `dhcp4.relayinfo` |
| RFC 2131 overload and long options | `dhcp4.options.overload` cited RFC 2132 9.3 alone | The parsing order (options, `file`, `sname`), the end and padding rules and the boundary rule are in RFC 2131 4.1, not 9.3; RFC 3396 5 to 7 gives the concatenation order | rows corrected |
| RFC 2131 DECLINE | row said DECLINE and RELEASE both free the lease | 4.3.3: the server marks the address not available; only RELEASE (4.3.4) returns it | `dhcp4.server.fsm` corrected |
| RFC 6842 | "echoes it where the updates allow" | 3: the server MUST return option 61 unaltered if the client sent it and MUST NOT add it otherwise | `dhcp4.clientid` corrected |
| RFC 9915 HOP_COUNT_LIMIT | "nesting depth capped at 8" | 7.6 and 19.1.2: a relay discards a Relay-forward whose hop-count is at least 8; the first relay sets 0, so up to 9 levels | `dhcp6.relay` corrected |
| RFC 9915 Option Request | "boot options are sent only when requested" | 21.7 and 18.3: a request, not a restriction; only some options are returned solely when requested (21.17, 21.23) | `dhcp6.oro` corrected |
| RFC 9915 User Class and Vendor Class | one description for both | 21.15 has no enterprise number; 21.16 does; 21.17 carries TLV sub-options | `dhcp6.vendor` corrected |
| RFC 6607 8 | RFC 3046 echo "in full" | the echo rule has an exception for sub-options that say otherwise (VSS-Control is not copied, 7.2) | `dhcp4.relayinfo` corrected |

## Not re-read this pass (re-read at `src.recheck`)

- RFC 2131 sections 2, 3, 4.1, 4.3.x and RFC 2132 sections 3.x, 9.x: read for the rows by verification passes on
  2026-12-05 and RFC 2132 2, 3.x and 9.x (the options in `dhcp4.options.core`) are read too; `src.recheck` closes the rest.
- RFC 3396 and RFC 4361/6842 body text: status and relationships only.
- RFC 9915 sections 13, 16.1 to 16.11, 18.x, 21.4 to 21.25: outline only (16.12, 7.2, 7.3, 8, 9.1, 11.1, 19.4, 21.1 and
  Appendix A were read).
- RFC 5970 body: outline only.
- `rfc_search` was not used to look for further DHCP RFCs (for example option 82 sub-option RFCs beyond 3046 and 6607,
  leasequery, DHCPv6 relay options). None is claimed absent.
