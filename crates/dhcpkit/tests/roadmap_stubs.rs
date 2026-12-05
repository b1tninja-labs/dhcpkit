//! One `#[ignore]` stub per obligation row of `ROADMAP.md`, named as the row's Test cell says.
//!
//! A stub is deleted from here only when the row is built and its tests live in a named test file;
//! a pointer stays in `ROADMAP.md`. `kit_stubs` fails when a row names a stub that is missing.

use std::fs;
use std::path::Path;

#[test]
fn kit_stubs() {
    let roadmap =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ROADMAP.md"))
            .expect("read ROADMAP.md");
    let me =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/roadmap_stubs.rs"))
            .expect("read roadmap_stubs.rs");
    let mut missing = Vec::new();
    let mut seen = 0;
    for part in roadmap.split("roadmap_stubs.rs::").skip(1) {
        let name: String = part
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        seen += 1;
        if !me.contains(&format!("fn {name}()")) {
            missing.push(name);
        }
    }
    assert!(seen > 40, "only {seen} stub names found in ROADMAP.md");
    assert_eq!(missing.len(), 0, "rows without a stub: {missing:?}");
}

#[test]
#[ignore = "src.recheck: not built"]
fn src_recheck() {}

#[test]
#[ignore = "src.openspecs: not built"]
fn src_openspecs() {}

#[test]
#[ignore = "src.iana: not built"]
fn src_iana() {}

#[test]
#[ignore = "dhcp4.header: not built"]
fn dhcp4_header() {}

#[test]
#[ignore = "dhcp4.options.codec: not built"]
fn dhcp4_options_codec() {}

#[test]
#[ignore = "dhcp4.options.overload: not built"]
fn dhcp4_options_overload() {}

#[test]
#[ignore = "dhcp4.options.long: not built"]
fn dhcp4_options_long() {}

#[test]
#[ignore = "dhcp4.msgtype: not built"]
fn dhcp4_msgtype() {}

#[test]
#[ignore = "dhcp4.options.core: not built"]
fn dhcp4_options_core() {}

#[test]
#[ignore = "dhcp4.options.opaque: not built"]
fn dhcp4_options_opaque() {}

#[test]
#[ignore = "dhcp4.options.classless: not built"]
fn dhcp4_options_classless() {}

#[test]
#[ignore = "dhcp4.interop.windows: not built"]
fn dhcp4_interop_windows() {}

#[test]
#[ignore = "dhcp4.clientid: not built"]
fn dhcp4_clientid() {}

#[test]
#[ignore = "dhcp4.relayinfo: not built"]
fn dhcp4_relayinfo() {}

#[test]
#[ignore = "dhcp4.bootp: not built"]
fn dhcp4_bootp() {}

#[test]
#[ignore = "dhcp4.server.fsm: not built"]
fn dhcp4_server_fsm() {}

#[test]
#[ignore = "dhcp4.lease.pool: not built"]
fn dhcp4_lease_pool() {}

#[test]
#[ignore = "dhcp4.reply.addressing: not built"]
fn dhcp4_reply_addressing() {}

#[test]
#[ignore = "dhcp4.relay: not built"]
fn dhcp4_relay() {}

#[test]
#[ignore = "dhcp4.boot-fields: not built"]
fn dhcp4_boot_fields() {}

#[test]
#[ignore = "kit.seam: not built"]
fn kit_seam() {}

#[test]
#[ignore = "dhcp6.message: not built"]
fn dhcp6_message() {}

#[test]
#[ignore = "dhcp6.options.framing: not built"]
fn dhcp6_options_framing() {}

#[test]
#[ignore = "dhcp6.relay: not built"]
fn dhcp6_relay() {}

#[test]
#[ignore = "dhcp6.duid: not built"]
fn dhcp6_duid() {}

#[test]
#[ignore = "dhcp6.ia: not built"]
fn dhcp6_ia() {}

#[test]
#[ignore = "dhcp6.status: not built"]
fn dhcp6_status() {}

#[test]
#[ignore = "dhcp6.oro: not built"]
fn dhcp6_oro() {}

#[test]
#[ignore = "dhcp6.options.dns: not built"]
fn dhcp6_options_dns() {}

#[test]
#[ignore = "dhcp6.vendor: not built"]
fn dhcp6_vendor() {}

#[test]
#[ignore = "dhcp6.obsolete: not built"]
fn dhcp6_obsolete() {}

#[test]
#[ignore = "dhcp6.bootopts: not built"]
fn dhcp6_bootopts() {}

#[test]
#[ignore = "dhcp6.validate: not built"]
fn dhcp6_validate() {}

#[test]
#[ignore = "dhcp6.exchange.stateless: not built"]
fn dhcp6_exchange_stateless() {}

#[test]
#[ignore = "dhcp6.exchange.stateful: not built"]
fn dhcp6_exchange_stateful() {}

#[test]
#[ignore = "dhcp6.relay.server: not built"]
fn dhcp6_relay_server() {}

#[test]
#[ignore = "dhcp6.ports: not built"]
fn dhcp6_ports() {}

#[test]
#[ignore = "kit.hostile.truncate: not built"]
fn kit_hostile_truncate() {}

#[test]
#[ignore = "kit.hostile.alloc: not built"]
fn kit_hostile_alloc() {}

#[test]
#[ignore = "kit.hostile.noio: not built"]
fn kit_hostile_noio() {}

#[test]
#[ignore = "kit.hostile.fuzz: not built"]
fn kit_hostile_fuzz() {}

#[test]
#[ignore = "kit.hostile.amplify: not built"]
fn kit_hostile_amplify() {}
