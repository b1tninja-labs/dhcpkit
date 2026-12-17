//! `DHCPv6` (RFC 9915, which obsoletes RFC 8415): the message and option codec.

pub mod duid;
mod message;
pub mod opts;
pub mod relay;
pub mod relay_server;
pub mod stateless;
pub mod validate;

pub use message::{
    IaAddr, IaNa, Message, MessageType, Nii, Opt, StatusCode, code, encode_arch_types,
    parse_arch_types, parse_bootfile_params,
};
