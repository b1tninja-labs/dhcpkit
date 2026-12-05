// The crate docs are the README, whose prose names protocols (DHCPv4, ProxyDHCP) that doc_markdown would want in backticks.
#![allow(clippy::doc_markdown)]
#![doc = include_str!("../README.md")]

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
