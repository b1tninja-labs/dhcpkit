# Migration: pxekit-dhcp depends on dhcpkit

Written 2026-12-05 for the pxekit session, which does the switchover. `dhcpkit` is local only: no remote, no tag,
`publish = false`. Nothing in `D:\code\pxekit` was edited by this extraction. The switchover below was **tried in a
scratch copy** of pxekit main (full workspace build, tests, clippy, fmt) before it was written down.

## Where the split is, and why it is not further

dhcpkit holds what is generic: the error types, the DHCPv4 message and option codecs, a bounded lease pool, and the
DHCPv6 message codec. pxekit-dhcp keeps everything that knows a boot protocol:

| Stays in `pxekit-dhcp` | Why it did not move |
|---|---|
| `pxe.rs` (options 43, 60, 93, 94, 97, `Arch`, `Ndi`, `ClientKind`, `VendorClass`, discovery bits, boot menu) | PXE and UEFI HTTP Boot (`PLAN.md` boundary table) |
| `user_class.rs` | RFC 3004 parsing is generic, but the file is mostly iPXE detection; moving only half would split a 200-line file for nothing |
| `v4/server.rs` (685 lines) | `classify`, `add_boot_fields`, `handle_proxy`, `boot_service_ack`, `BootTable`, `IpxeScript`, `MenuConfig` and `ProxyConfig` are woven through every handler. A generic leasing server with hooks needs the seam of `ROADMAP.md` row `kit.seam` designed against these call sites first; that is the next step, not this one |
| `v6/server.rs` | `V6BootTable` and `Arch` throughout; same seam |

So the smallest honest split is **codec and pool in dhcpkit, servers and PXE in pxekit-dhcp**. The server API that
`pxeserve` uses (`v4::Server`, `ServerConfig`, `Mode`, `ProxyConfig`, `PoolConfig`, `MenuConfig`, `Received`,
`Datagram`, `ArchRule`, `BootTable`, `IpxeScript`, `v6::Server`, `V6BootTable`) is untouched.

## What moved (copied with its unit tests; the source files are still in pxekit until you delete them)

| dhcpkit path | From `crates/pxekit-dhcp/src` |
|---|---|
| `dhcpkit::error::{DecodeError, EncodeError, ConfigError}` | `error.rs` |
| `dhcpkit::v4::{Message, MessageType, Op, Options, code, FIXED_LEN, HEADER_LEN, MAGIC_COOKIE, MIN_PACKET}` | `v4/message.rs`, `v4/options.rs` |
| `dhcpkit::v4::options::parse_area` (now `pub`) | `v4/options.rs` |
| `dhcpkit::v4::Leases` (now `pub`) | `v4/lease.rs` |
| `dhcpkit::v6::{IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code, parse_bootfile_params}` | `v6/message.rs` |
| `dhcpkit::v6::{Nii, parse_arch_types, encode_arch_types}` | new: the generic form of `pxe::Ndi` and `parse_arch_list` for DHCPv6 |

Differences in the v6 `Message`: `client_arch() -> Vec<Arch>` became `client_arch_types() -> Vec<u16>`,
`set_client_arch(&[Arch])` became `set_client_arch_types(&[u16])`, and `nii()` returns `dhcpkit::v6::Nii` (same three
fields as `pxe::Ndi`). Nothing else changed in a signature.

## What pxekit must change

1. **`crates/pxekit-dhcp/Cargo.toml`**, under `[dependencies]` (currently empty):

       dhcpkit = { path = "../../../dhcpkit/crates/dhcpkit" }

   The path is relative to `D:\code\pxekit\crates\pxekit-dhcp`. The scratch trial used an equivalent path. No other
   manifest changes: `pxeserve` keeps depending on `pxekit-dhcp` only. dhcpkit's own workspace metadata resolves as a
   path dependency without edits.

2. **Delete** from `crates/pxekit-dhcp/src`: `error.rs`, `v4/message.rs`, `v4/options.rs`, `v4/lease.rs`,
   `v6/message.rs`.

3. **Re-exports**, so every existing public path keeps resolving.

   `src/lib.rs`: replace `pub mod error;` and the `pub use error::...` line with

       pub mod error {
           //! Re-exported from `dhcpkit`.
           pub use dhcpkit::error::{ConfigError, DecodeError, EncodeError};
       }
       // ... the other `pub mod` lines stay
       pub use dhcpkit::error::{ConfigError, DecodeError, EncodeError};

   `src/v4/mod.rs`: drop `mod lease; mod message; pub(crate) mod options;`, keep `mod server;`, and add

       pub use dhcpkit::v4::{
           FIXED_LEN, HEADER_LEN, MAGIC_COOKIE, MIN_PACKET, Message, MessageType, Op, Options, code,
       };

   `src/v6/mod.rs`: drop `mod message;`, add `mod arch_ext;`, and use

       mod arch_ext;
       mod server;

       pub use arch_ext::MessageArchExt;
       pub use dhcpkit::v6::{
           IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code, parse_bootfile_params,
       };
       pub use server::{Datagram, Server, ServerConfig, V6BootTable};

4. **New file `src/v6/arch_ext.rs`**, the `Arch`-typed accessors over dhcpkit's `u16` ones:

       //! Typed accessors for the architecture option, over `dhcpkit`'s raw `u16` ones.

       use dhcpkit::error::DecodeError;
       use dhcpkit::v6::Message;

       use crate::pxe::Arch;

       /// [`Arch`]-typed access to `OPTION_CLIENT_ARCH_TYPE` (RFC 5970 section 3.3).
       pub trait MessageArchExt {
           /// The client architecture types.
           ///
           /// # Errors
           /// A [`DecodeError`] if the option is present but malformed.
           fn client_arch(&self) -> Result<Option<Vec<Arch>>, DecodeError>;

           /// Set the architecture option.
           fn set_client_arch(&mut self, archs: &[Arch]);
       }

       impl MessageArchExt for Message {
           fn client_arch(&self) -> Result<Option<Vec<Arch>>, DecodeError> {
               Ok(self
                   .client_arch_types()?
                   .map(|v| v.into_iter().map(Arch).collect()))
           }

           fn set_client_arch(&mut self, archs: &[Arch]) {
               let raw: Vec<u16> = archs.iter().map(|a| a.0).collect();
               self.set_client_arch_types(&raw);
           }
       }

   `nii()` needs no trait: dhcpkit's inherent `Message::nii()` returns `Nii`, and every existing caller only checks
   `.is_ok()`. `pxe::Ndi` stays for the v4 side.

5. **In-crate imports.**
   - `v4/server.rs` lines 6 to 8: `use super::lease::Leases;` becomes `use dhcpkit::v4::Leases;`;
     `use super::message::{Message, MessageType, Op};` becomes `use super::{Message, MessageType, Op};`;
     `use super::options::code;` becomes `use super::code;`.
   - `v6/server.rs` line 10: `use super::message::{IaNa, Message, MessageType, Opt, StatusCode, code};` becomes
     `use super::{IaNa, Message, MessageArchExt, MessageType, Opt, StatusCode, code};`.
   - `pxe.rs` line 15: `use crate::v4::options::parse_area;` becomes `use dhcpkit::v4::options::parse_area;`.
     **This was the one blocker of the trial**: `parse_area` was private in dhcpkit. It is `pub` in dhcpkit from the commit
     that follows `a06e173`, so no private copy is needed.

6. **One import line** `use pxekit_dhcp::v6::MessageArchExt;` in each file that calls `client_arch` or
   `set_client_arch` on a v6 message: `crates/pxeserve/src/server/dhcp6.rs`, `crates/pxeserve/tests/dhcp6_loopback.rs`,
   `crates/pxekit-dhcp/tests/fuzz.rs`, `crates/pxekit-dhcp/tests/hostile_v6.rs`, `crates/pxekit-dhcp/tests/v6_flows.rs`.
   No other test or `pxeserve` body edit was needed. pxekit's files are CRLF; keep that.

## Evidence from the scratch trial (copy of pxekit main, 2026-12-05)

| Run | `cargo test --workspace` |
|---|---|
| Baseline, unmodified copy | 656 passed, 0 failed, 39 ignored |
| After the switchover | 621 passed, 0 failed, 39 ignored |

The 35-test difference is the `pxekit-dhcp` lib unit tests (63 before, 28 after): they lived in the deleted files and
now run in dhcpkit (`cargo test -p dhcpkit`, 36 lib tests). Every integration-test binary has the same count as before.
`cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check` were clean in the copy after one doc fix
(backticks round `OPTION_CLIENT_ARCH_TYPE`, already in the trait text above).

## Test coverage that moved, and what did not

- Moved with the code: the 36 unit tests of the five files, plus new dhcpkit integration tests ported from pxekit's
  `hostile_v4`, `sweep_v4`, the v4 parts of `fuzz`, `hostile_v6`, `fuzz` (v6 codec parts) and a new `sweep_v6`. The v4
  hostile tests lost their server-feeding halves; three `Leases` tests replace the server-level collision and
  repeat-offer tests.
- Stay in pxekit and are unaffected: `v4_flows`, `v6_flows`, `ipxe_chainload`, `hostile_pxe`, `hostile_amplify`,
  `sweep_*` server parts, and the fuzz tests that drive servers. Their duplicates of the codec tests may be deleted once
  you are satisfied; nothing requires it.
- Mutation checks run on the ported tests are listed in `ROADMAP.md` "Progress log".

## After the switchover

- Delete nothing else. The next dhcpkit steps are `kit.seam.design` and `kit.seam` (a generic leasing server with the
  three hooks of `PLAN.md`), after which `v4/server.rs` and `v6/server.rs` shrink to the PXE policy.
- If pxekit later wants the `Arch` extension trait gone, dhcpkit would need to carry the IANA architecture table; that is
  decision D2 and was left with pxekit.
- Replace the path dependency with a version once dhcpkit is published (D6); that is not now.
