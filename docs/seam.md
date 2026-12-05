# The extension seam: decision record for `kit.seam.design`

Status: proposed, 2026-12-05, awaiting review by the pxekit owner. Documentation only: no code in either repository
changed. Read against `D:\code\pxekit\crates\pxekit-dhcp\src\v4\server.rs` (685 lines), `v6\server.rs` (204 lines) and
the pxeserve drivers `server\dhcp.rs` and `server\dhcp6.rs`. Line numbers are those files today. It elaborates
decision D3 in `ROADMAP.md` and `PLAN.md` "The extension seam".

## 1. Inventory of boot policy in the servers

"Generic" means a plain DHCP server needs it. "Boot" means it moves to the implementer.

| Where | What it reads | What it writes | Class |
|---|---|---|---|
| v4 L9-13 imports `pxe::{Arch, ClientKind, VendorClass, ...}`, `UserClasses` | none | none | boot |
| `ArchRule`, `IpxeScript`, `BootTable` L28-102 (`select`, `select_for`) | kind, archs, iPXE flag | a file or URL | boot |
| `MenuConfig`, `ProxyConfig` L126-145 | none | none | boot (menu, `answer_http`) |
| `Mode::{Full, Proxy}` L149 | none | none | mixed: the lease/no-lease split is generic, the payload is boot |
| `ServerConfig.next_server` L163 | none | siaddr, option 66 | generic (`dhcp4.boot-fields`) |
| `ServerConfig.boot` L167 | none | none | boot |
| `Server::new` L237-257 | menu type, text, prompt (`server_type::is_reserved`) | `ConfigError` | boot |
| `handle` L271-302 | op, cookie, type 53, option 61 length, option 54 | dispatch on `Mode` L297 | generic |
| `classify` L304-324 | options 60, 93, 77 | `ClientInfo{kind, archs, ipxe}` L199 | boot |
| `base_reply` L326, `send` L374 | req, `server_ip` | options 53, 54; addressing | generic |
| `echo_identity` L335 | options 93, 94, 97 | options 60, 93, 94, 97 | boot |
| `add_boot_fields` L346 | `ClientInfo` | siaddr, file, options 66, 67 (the fields are generic, the `ClientKind` branch is boot) | mixed |
| `handle_full` L432: `classify` L442; `maybe_boot` L454, 497, 524 | ci | boot fields on OFFER, ACK, INFORM | lease logic generic, calls boot |
| `maybe_boot` L531 | `BootTable` | via `add_boot_fields` | boot |
| `handle_proxy` L540: `classify(req)?` L544, `answer_http` L545, table L548, port test L549 | local_port | OFFER with option 43 L554-590; INFORM ACK L596 | boot, except the port-to-action table |
| `boot_service_ack` L608: option 43 `boot_item` L631, layer 0 L639, menu type L642, option 61 from 97 L657, `rx.src`/`PROXY_PORT` L666-671 | | ACK on 4011 | boot, but the addressing (reply to the packet source, source port 4011) is generic |
| v6 `V6BootTable` L33; `build` L183-201 | ORO, `client_arch` | options 59, 60, 61 | boot |
| v6 `handle` L99-152, `build` L154-181 | message type, ids, IA_NA | ADVERTISE/REPLY, `NoAddrsAvail` | generic |
| pxeserve `dhcp::boot_table` L90, `server.rs` L344-364 | `Config` | the table and `Mode` | stays with the implementer |
| pxeserve `describe`, `no_answer`, `no_answer_reason` in `dhcp.rs` | options 60, 93 | log reason strings | guesses why `handle` was silent (see 5.4) |

## 2. Proposed core API

Everything below is a sketch, not code to paste. The core never names option 43, 60, 93, 94 or 97.

### Modes

```rust
// sketch
pub enum Mode {
    Leasing(PoolConfig),       // today Mode::Full
    InfoOnly(InfoOnlyConfig),  // today Mode::Proxy, minus the PXE fields
}
pub struct InfoOnlyConfig {
    /// Ports the caller listens on; `Received::local_port` is checked against it.
    pub ports: Vec<u16>,
}
```

`Received.local_port` and `Datagram.src_port` already carry ports as data (D3). `PROXY_PORT` leaves the core.

### Hook trait

```rust
// sketch
pub trait Policy {
    type Class;                                   // pxekit: PxeClass
    fn classify(&self, req: &Message, ctx: &Ctx) -> Option<Self::Class>;   // None = do not answer
    fn decorate(&self, class: &Self::Class, stage: Stage, req: &Message,
                reply: &mut ReplyBuilder) -> Result<(), Refuse>;           // default Ok(())
    fn info_only(&self, class: &Self::Class, ev: &InfoEvent, req: &Message,
                 reply: &mut ReplyBuilder) -> InfoAction;                  // default Ignore
}
pub enum Stage { Offer, Ack, Inform, Nak }
pub struct InfoEvent { pub kind: MessageType, pub local_port: u16, pub src: SocketAddrV4 }
pub enum InfoAction {
    Ignore,
    Reply { kind: MessageType, to: ReplyTo, src_port: u16 },
}
pub enum ReplyTo { Rfc2131Addressing, PacketSource }
```

Names and why: `classify` and `decorate` keep D3's names. `info_only_policy` becomes `info_only` and takes the event
(type, port), because the proxy decision is a function of message type and port (L550-602), not of the class alone.
`Refuse` lets `decorate` end an answer, which `boot_service_ack` needs for layer, credentials and menu mismatch
(L639-646, silence, no NAK). `Class` has no default on stable Rust, so the core ships `NoPolicy` with `Class = ()`,
all defaults, and `Server<P: Policy = NoPolicy>`. `classify` defaults to `Some` for `NoPolicy` only.

### Reply builder ownership

The core owns the reply under construction. It creates the skeleton (`base_reply` L326: xid, flags, giaddr, chaddr,
options 53 and 54), fills lease fields (`yiaddr`, options 51, 58, 59, 1, 3, 6), then lends `&mut ReplyBuilder` to the
policy. The builder exposes only option set/get, `siaddr`, `sname` and `file`, and the size budget. It does not expose
`op`, `xid`, `giaddr`, `chaddr`, `yiaddr` or option 53/54 in `Leasing` mode. The policy never encodes. After the hook the
core addresses (`send` L374) and encodes (`max_len` L365), so `dhcp4.reply.addressing` and `kit.hostile.amplify` stay
in one place. The overlong-file rule (L350: over 127 bytes goes to option 67 only) moves into
`ReplyBuilder::set_boot_file`, the `dhcp4.boot-fields` row.

### The proxy case with generic parts only

No lease, no yiaddr. Mode `InfoOnly{ports:[67,4011]}`. DISCOVER on 67: the policy returns `Reply{Offer,
Rfc2131Addressing, src_port 67}` and decorates (option 43, boot fields). REQUEST or INFORM on 4011: the policy returns
`Reply{Ack, PacketSource, src_port 4011}`; the core then sends to `rx.src` instead of running section 4.1
(current L621-671), after the generic source sanity check (unspecified, group, port 0: L621). Table 2 of the PXE spec
stays in pxekit's `info_only`; the core only enforces "InfoOnly never sets yiaddr or touches the lease table".

### How pxekit maps onto it

| pxekit today | becomes |
|---|---|
| `ClientInfo` L199 | `PxeClass { kind: ClientKind, archs: Vec<Arch>, ipxe: bool }`, built by `classify` |
| `BootTable`, `ArchRule`, `IpxeScript` | fields of `PxePolicy`, unchanged types |
| `ProxyConfig{answer_http, menu}`, `MenuConfig` | `PxePolicy` fields; the checks at L237-257 move into `PxePolicy::new` returning `ConfigError` |
| `v4::Server`, `ServerConfig`, `Mode` public API | a facade in `pxekit-dhcp`: `Mode::Full` maps to `Leasing`, `Mode::Proxy` to `InfoOnly` plus `PxePolicy` |
| `V6BootTable`, v6 boot options | `PxePolicy6::decorate` for ADVERTISE/REPLY, gated on the ORO |

## 3. Migration, step by step

Rule: nothing in `D:\code\pxekit` changes before `mig.gate` is `[ok]`. Steps 1 to 3 happen in dhcpkit against copies.

1. **Core with `NoPolicy`.** Copy the generic parts of `handle`, `handle_full`, `send`, `base_reply`. Guard: the
   non-boot tests of `tests/v4_flows.rs` (L176-530: leases, NAK, INIT-REBOOT, relay, release, decline, inform, size,
   `config_validation`), plus `hostile_v4.rs` and `hostile_amplify.rs` ported.
2. **Boot fields through `decorate`.** `maybe_boot`, `classify`, `add_boot_fields`, `echo_identity` become `PxePolicy`
   in a scratch copy. Guard: `v4_flows.rs` L22-175, `tests/ipxe_chainload.rs` (13 tests), `hostile_pxe.rs`
   (parsers, unaffected, runs as a canary).
3. **`InfoOnly`.** `handle_proxy` and `boot_service_ack` become `info_only`. Guard: `v4_flows.rs` L556-960 (proxy,
   menu, 4011, layers, over-long boot file), `hostile_amplify.rs`.
4. **v6.** Split `build` L154-203: generic skeleton, ids, `NoAddrsAvail` stay; options 59-61 go to `decorate`. Guard:
   `v6_flows.rs`, `hostile_v6.rs`, `sweep_v6.rs`.
5. **pxekit switches** to the facade. Guard: pxeserve `tests/full_dhcp.rs`, `server_loopback.rs`, `dhcp6_loopback.rs`,
   `simclient.rs`, `limits.rs`, then the pxekit end-to-end suite unchanged.

**Byte-identical in every step:** the encoded payload of every reply, the `Datagram` destination, `dst_hw` and `src_port`
for every input in `sweep_v4.rs`, `sweep_v6.rs` and `fuzz.rs`. Enforce it with a differential test (old server copy
against new, same input stream) before step 1. Behaviour changes from section 4 are separate commits after step 5;
mixing them into the move would break the guarantee that the move is a move.

## 4. Generic behaviour the rows call wrong or unverified

1. **State changes before the addressing check.** `allocate` (L450) and `bind` (L492) run before `send` can return
   empty for a group-address `giaddr` or `ciaddr` (L378-383, L391-393) or an encode failure (L408). The lease is held
   with no reply. Rows: `dhcp4.server.fsm`, `dhcp4.reply.addressing`. pxeserve's `no_answer` text mentions the case.
2. **Server identifier and subnet are fixed config.** `base_reply` L329 uses `cfg.server_ip` and INIT-REBOOT L478 compares
   against it, not against the interface or `giaddr`. Row `dhcp4.relay` says the identifier should follow the interface.
   pxeserve avoids this with one core per socket address (`server.rs` L345-364).
3. **No BOOTP.** L275 drops a message with no magic cookie and L278 drops one with no option 53. Row `dhcp4.bootp`
   wants optional, off-by-default BOOTP service. Silence matches "off", but the row's other rules are untestable.
4. **Port not checked.** `handle` L271 never examines `rx.local_port` in `Full` mode, and `send` L404 always uses
   source port 67. `dhcp4.bootp`: anything to port 68 is discarded.
5. **INFORM with `ciaddr` 0** falls to the broadcast branch (L395-396). The row says an INFORM reply goes to `ciaddr`; a
   zero `ciaddr` has no stated rule. Unverified.
6. **SELECTING wrong or expired offer gets a NAK** (L465-471, `_ => Err`). The row calls NAK a SHOULD for INIT-REBOOT
   (4.3.2) and is silent on SELECTING. Verify before copying.
7. **Decline quarantine is a constant 300 s** (L21, L509) and `Leases::decline` (lease.rs L132) re-inserts a timed entry.
   The row says "marks the address not available". Unverified whether a timed hold satisfies it.
8. **Request naming another server** (L459-461) calls `release(&key)`, which also frees an existing bound lease for that
   client. The row calls reuse of the offer implied, not stated.
9. **v6 `handle` L137** drops Confirm, Renew, Rebind, Release and Decline unconditionally. `dhcp6.validate` lists only what
   to discard when invalid. Whether a valid one needs a reply is not decided by the row. Also no Relay-forward handling
   and `dst` is always port 546 (L149): the row `dhcp6.relay.server` is unmet.
10. **v6 `handle(data, src)` L99 has no destination-address input.** If RFC 9915 requires discarding some messages sent
    to a unicast address, the core cannot implement it. I did not confirm that requirement; check in 9915 section 18.
11. **v6 `NoAddrsAvail` placement** (L166-181) is inside each IA only. Whether a message-level status is also required was
    not checked against 9915 18.3.

Matches the rows: INFORM ACK to `ciaddr` with no lease time (L520-526), RELEASE frees and requires `ciaddr` to match
(L515), NAK broadcast with `giaddr` zero (L389), NAK sets the broadcast bit via a relay (L384-386), flags and `giaddr`
preserved in `reply_skeleton` (message.rs L315-323), v6 discard rules (L111-137).

## 5. Open questions for the pxekit owner

1. May `pxekit-dhcp::v4::Server` become a facade over `dhcpkit::v4::Server<PxePolicy>`, keeping its public types, or must
   `ServerConfig` and `Mode` keep their exact field sets?
2. `Class` must be created for every request in `Leasing` mode, yet `classify` returns `None` for "not a PXE client"
   (L305). Should a non-PXE client in `Leasing` mode get a plain lease with `classify` returning `None` (as today,
   `maybe_boot` skips) or should `None` mean "do not answer" as D3 says? The proxy needs the second, the leasing server
   the first: do you accept `Verdict::{Skip, Reject}`?
3. Is the NAK stage (`Stage::Nak`) of any use to you, or does pxekit never decorate a NAK?
4. `pxeserve` guesses why `handle` was silent (`no_answer`, `no_answer_reason`). Do you want `handle` to return the
   reason (a `Silence` enum) so the guessing goes away? That changes the return type pxeserve consumes.
5. Do you accept that the section 4 fixes land after the migration as separate, intentionally non-identical commits?
6. The `describe` log helper reads options 60 and 93 itself in `dhcp.rs`. Should `Policy` expose `describe(&Class)`?
