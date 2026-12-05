//! dhcpkit: a sans-I/O `DHCPv4` and `DHCPv6` codec.
//!
//! Nothing in this crate touches a socket, a file or a clock, and it contains no
//! boot-protocol logic: PXE, `ProxyDHCP` and boot-file selection belong to the
//! caller. See `PLAN.md` and `ROADMAP.md` for scope, sources and what is built.

pub mod error;
pub mod v4;
pub mod v6;

pub use error::{ConfigError, DecodeError, EncodeError};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "dhcpkit");
    }
}
