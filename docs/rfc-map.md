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
| RFC 3646 | DNS Configuration options for DHCPv6 | Proposed Standard, current | 2003-12 | none | DNS servers and search list options (`dhcp6.options.dns`; 3, 4 and 5 read) |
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

## Verified 2026-12-14 (`src.recheck`)

Every RFC section a `ROADMAP.md` row cites was read again on 2026-12-14 through `rfc_read` (text, not outline), with
`rfc_outline` for the numbering and `rfc_errata` for the errata. The bullets under "Not re-read this pass" above were true
on 2026-12-05 and are closed by this list. "Read" means the whole section text was read and each claim in the rows that
cite it was compared with it.

| Document | Sections read 2026-12-14 | Result |
|---|---|---|
| RFC 2131 | 2 (table 1, figure 2), 2.2, 3 and 3.1 (table 2), 4.1, 4.3.1 (table 3), 4.3.2, 4.3.3, 4.3.4, 4.3.5, 4.3.6 (table 4) | Every cite and every claim holds. 4.3.3 DECLINE: "MUST mark the network address as not available"; 4.3.4 RELEASE: "marks the network address as not allocated". Errata 490, 7177 and 7367 are in 4.1 and are editorial |
| RFC 2132 | 2, 3.1, 3.2, 3.3, 3.5, 3.8, 3.14, 3.17, 8.4, 9.1 to 9.14 | Citations hold. One wording fix in `dhcp4.options.core` (3.14 and 3.17 do not say NVT ASCII; see below) |
| RFC 3396 | 5, 6, 7 | Holds: aggregate buffer order is options, `file`, `sname`; no piece over 255 octets; same code in every piece; reassembly is a MUST |
| RFC 3046 | 2.0, 2.1, 2.2, 3.1, 3.2 | Holds. The "last option" rule is a SHOULD for the server (2.2) and a SHALL for the relay (2.1) |
| RFC 6607 | 7.2, 7.3, 8 | Holds. 7.3 also says the outermost Relay-forward's VSS option wins in DHCPv6 (not used by a row) |
| RFC 4361 | 6.1 to 6.4 | Holds. Type 255, 4-octet IAID, then the DUID (6.1); servers MUST use option 61 when sent (6.3); chaddr fallback when absent (6.4, last paragraph) |
| RFC 6842 | 3 | Holds: return option 61 unaltered if sent, never add it |
| RFC 951 | 7 (7.1 to 7.5; 7.3 is an inline heading that `rfc_outline` does not list) | Holds |
| RFC 1542 | 2.1, 3.1.1, 5.1, 5.4 | Holds. 2.1 is the 300-octet SHOULD check; 5.1 discards anything addressed to port 68 |
| RFC 1534 | 2 (status Draft Standard, current, by `rfc_outline`) | Holds, with one overstatement fixed in `dhcp4.bootp` (see below) |
| RFC 3442 | the client-behaviour text by line range (the document has no numbered sections in `rfc_outline`) and `rfc_info` | Holds, with one claim marked as a design choice in `dhcp4.options.classless` (see below) |
| RFC 5970 | 3, 3.1 to 3.4, 4, 5 | Holds: option codes 59 to 62; 3.3 even length greater than zero; 3.4 length 3; 4 lists the seven message types and allows the codes in an Option Request of Reconfigure |
| RFC 3646 | 3, 4, 5 | Holds |
| RFC 9915 | 5 to 5.3, 6, 6.1, 6.2, 7.1 to 7.7 (table 1), 8, 9, 9.1, 9.2, 10, 11, 11.1 to 11.5, 13.1, 13.2, 16 and 16.1 to 16.14, 18.2.6, 18.3, 18.3.6, 19 and 19.1 to 19.4, 21.1, 21.4 to 21.7, 21.10, 21.13 to 21.17, 21.21 to 21.25, 24, Appendix A, Appendix B (parts 1 and 2) | Every cite holds. Not read in full: 6.3 (first paragraph only), 14.2, 18.2.7 (only the erratum), Appendix B part 3 and Appendix C. Three notes below |

### Corrections made on 2026-12-14

| Row | Was | Now | Source |
|---|---|---|---|
| `src.iana` anchor | "RFC 9915 7.3, 7.4 and 24 point at the registries" | 7.3, 21.13 and 24 name the registries; 7.4 only refers to RFC 7227 | RFC 9915 7.3 (iana.org URL), 7.4, 21.13 last paragraph, 24 |
| `dhcp4.bootp` | "BOOTP service is optional and off by default" | BOOTP support is optional; a server not configured for it silently discards the request; only the automatic-address feature MUST default off | RFC 1534 2 |
| `dhcp4.options.core` | host name and domain name "(NVT ASCII, ...)" | 3.14 refers to RFC 1035 for the character set; the trailing-NUL rule for NVT ASCII options is in RFC 2132 2 | RFC 2132 2, 3.14, 3.17 |
| `dhcp4.options.classless` | "when a client asks for it, the server does not also send Router" stated as if it were RFC text | marked a design choice: RFC 3442 has a supporting client MUST request both options and MUST ignore Router when both arrive | RFC 3442 client behaviour |
| `dhcp6.oro` | "a request, not a restriction" (18.3) | still true, with a note that RFC 9915 21.7 says other top-level option codes "MUST appear in the Option Request option or they will not be sent by the server", which reads stronger than 18.3 and 18.3.6 ("MAY return additional options"); the RFC is not self-consistent here | RFC 9915 18.3, 18.3.6, 21.7 |

### Notes that change no row

- RFC 9915 21.7 lists the codes an Option Request MUST NOT include as 20 option names; the IANA "Client ORO = No" column
  agrees with all 20 (checked against `dhcpv6-parameters-2`). IANA also marks many further codes "No" (for example 37, 38,
  43 to 48, 53, 66, 68, 79 to 81, 87, 91 to 93, 114 to 135, 138 to 140, 149, 150) and OPTION_CLIENT_ARCH_TYPE (61) "No",
  while RFC 5970 4 says the codes of its four options MAY appear in an Option Request. The two sources differ for 61 only
  in that the registry says a client does not request it. `ORO_FORBIDDEN` follows 21.7 and says so in its doc comment.
- RFC 9915 21.22 refers to Section 18.2.10.1, which exists below the depth this pass read; it is not cited by a row.
- Erratum counts at reading (2026-12-14, `rfc_errata`): RFC 9915 1 verified (8821, editorial, 18.2.7); RFC 2132 2 verified
  (486, 2305) and 2 held; RFC 2131 7 verified, 2 held, 3 rejected (the verified ones include 489 and 7368 on 3.1, which are
  editorial and touch no row).
