# Changelog

All notable changes to this project are recorded here. The format follows Keep a Changelog; versions follow
Semantic Versioning once 1.0 is released (0.x may change at any minor version).

## [Unreleased]

### Added

- DHCPv4 codec: the BOOTP-format message, the options area, option overload and RFC 3396 long options, typed
  message-type accessors, a bounded in-memory lease pool.
- DHCPv6 codec (RFC 9915): the client/server message, options, identity associations, status codes.
- Hostile-input tests: every-prefix truncation, seeded mutation fuzz, allocation bounds, and a lint that the library
  source contains no socket, file, clock, randomness or `unsafe`.
- Relay Agent Information (RFC 3046) sub-option codec and server echo, DHCPv4 classless static routes (RFC 3442,
  Microsoft option 249), Microsoft's option 250 long-option continuation, DHCPv6 DUIDs, DHCPv6 relay-forward and
  relay-reply framing with an iterative depth-capped unwrap and link selection.
- `dhcpkit-cli`: a read-only packet inspector (`dhcpkit v4 ...`, `dhcpkit v6 ...`) with bounded input and no
  third-party dependencies.
- `Message::decode_strict` with `options::StrictError`, which tells apart a missing cookie, a missing end, a bad
  length and data after end, and `Message::meets_bootp_minimum`.

### Changed

- `Message::encode` refuses an `hlen` over 16, and never puts a DHCPNAK's options in `file` or `sname`
  (`EncodeError::TooLarge` instead).
- A final option 82 stays whole at the end of the options field while other options overload, so `echo_into`
  now echoes it there.
- Typed DHCPv4 options with strict length checks, client identifier handling, generic boot fields and an offer/commit lease pool.
- DHCPv6: IA_PD and IA Prefix, IA discard rules, status codes, raw message types, Option Request, vendor options, DNS options, boot options and port constants.
- Changed: `Message::client_key` ignores a client identifier shorter than 2 octets and keys on the hardware address.
