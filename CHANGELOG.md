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
