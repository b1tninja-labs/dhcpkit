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
    assert!(seen > 0, "no stub names found in ROADMAP.md");
    for part in roadmap.split("`crates/dhcpkit/tests/").skip(1) {
        let file = part.split('`').next().unwrap_or_default();
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(file);
        assert!(
            file.contains("::") || path.is_file(),
            "ROADMAP.md names a missing test file: {file}"
        );
    }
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
#[ignore = "dhcp4.options.core: not built"]
fn dhcp4_options_core() {}

#[test]
#[ignore = "dhcp4.interop.windows: not built"]
fn dhcp4_interop_windows() {}

#[test]
#[ignore = "dhcp4.bootp: not built"]
fn dhcp4_bootp() {}

#[test]
#[ignore = "dhcp4.server.fsm: not built"]
fn dhcp4_server_fsm() {}

#[test]
#[ignore = "dhcp4.reply.addressing: not built"]
fn dhcp4_reply_addressing() {}

#[test]
#[ignore = "dhcp4.relay: not built"]
fn dhcp4_relay() {}

#[test]
#[ignore = "kit.seam: not built"]
fn kit_seam() {}

#[test]
#[ignore = "dhcp6.obsolete: not built"]
fn dhcp6_obsolete() {}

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
