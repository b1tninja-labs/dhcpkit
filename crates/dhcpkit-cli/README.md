# dhcpkit-cli

`dhcpkit` is a read-only DHCPv4 and DHCPv6 packet inspector built on the
`dhcpkit` codec crate. It decodes one packet and prints a stable,
line-oriented rendering. It has no dependencies beyond the standard library and
the `dhcpkit` crate, never opens a socket, writes nothing, and refuses packets
over 4096 octets.

```
dhcpkit v4 [--hex HEX | --file PATH | -]
dhcpkit v6 [--hex HEX | --file PATH | -]
dhcpkit --help | --version
```

`HEX` is octets as hex digits, separated by whitespace or `:`, with optional
`0x` prefixes. `--file PATH` and `-` (standard input) read the packet as raw
bytes. Exit codes: 0 decoded, 1 decode error (the message goes to stderr),
2 usage or input error (bad hex, oversize input, unreadable file).

## Examples

A DHCPv6 Solicit with a client DUID:

```
$ dhcpkit v6 --hex "01 01 02 03 00 01 00 0a 00 03 00 01 de ad be ef 00 01"
message-type: 1 SOLICIT
xid: 0x010203
options: 1
option 1 client-id 10 00030001deadbeef0001
  duid: LL hardware-type 1 link-layer de:ad:be:ef:00:01
```

A DHCPv4 DISCOVER (a 236-octet BOOTP header, the magic cookie, options 53 and
121) saved as raw bytes in `discover.bin`:

```
$ dhcpkit v4 --file discover.bin
op: 1 BOOTREQUEST
htype: 1
hlen: 6
hops: 0
xid: 0x12345678
secs: 0
flags: 0x0000
ciaddr: 0.0.0.0
yiaddr: 0.0.0.0
siaddr: 0.0.0.0
giaddr: 0.0.0.0
chaddr: de:ad:be:ef:00:01
sname: ""
file: ""
cookie: yes
message-type: 1 DISCOVER
options: 2
option 53 message-type 1 01
option 121 classless-static-route 13 18c0a8010a000001000a0000fe
  route 192.168.1.0/24 via 10.0.0.1
  route 0.0.0.0/0 via 10.0.0.254
```

Errors:

```
$ dhcpkit v6 --hex "0x01 0x01"
dhcpkit: decode error: truncated DHCPv6 header      (exit 1)
$ dhcpkit v4 --hex 0a0
dhcpkit: odd number of hex digits (3): every octet needs two digits   (exit 2)
```

A Relay-forward is unwrapped layer by layer (`layer N: ...`), then the
innermost message is printed. `option` lines read
`option CODE NAME LENGTH HEX`; indented lines under an option are the decoded
form (relay agent sub-options, routes, DUIDs, IA addresses, status codes).
