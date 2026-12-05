//! `DHCPv4`: the message codec, options and a bounded lease pool.
//!
//! Nothing here knows a boot protocol. A server built on these pieces decides
//! what to answer and which options to add.

mod lease;
mod message;
pub mod options;

pub use lease::Leases;
pub use message::{FIXED_LEN, HEADER_LEN, MAGIC_COOKIE, MIN_PACKET, Message, MessageType, Op};
pub use options::{Options, code};
