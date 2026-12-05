//! Relay Agent Information (option 82): the sub-option container and the
//! server-side echo (RFC 3046 sections 2.0 and 2.2, RFC 6607 section 8).
//!
//! Sub-options are opaque to this module: it keeps `(code, value)` pairs in
//! wire order and never interprets a value (RFC 3046 section 3.1 says the
//! Circuit ID SHOULD be treated as an opaque value). The VSS rules of
//! RFC 6607 are not implemented; a caller that supports VSS lists the
//! VSS-Control sub-option code in [`EchoPolicy`].

use std::fmt;

use crate::error::DecodeError;
use crate::v4::message::{FIXED_LEN, Message};
use crate::v4::options::code;

/// The option code of Relay Agent Information (RFC 3046 section 2.0).
pub const OPTION_CODE: u8 = 82;
/// Agent Circuit ID sub-option code (RFC 3046 section 3.1).
pub const SUBOPT_CIRCUIT_ID: u8 = 1;
/// Agent Remote ID sub-option code (RFC 3046 section 2.0 table).
pub const SUBOPT_REMOTE_ID: u8 = 2;

/// A sub-option could not be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubOptionError {
    /// Code 0 (pad) or 255 (end): RFC 3046 section 2.0 defines no pad and
    /// forbids terminating the field with 255.
    ReservedCode(u8),
    /// The value is longer than the one-octet sub-option length can carry.
    ValueTooLong(usize),
}

impl fmt::Display for SubOptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservedCode(c) => write!(f, "relay agent sub-option code {c} is reserved"),
            Self::ValueTooLong(n) => write!(f, "relay agent sub-option value of {n} octets"),
        }
    }
}

impl std::error::Error for SubOptionError {}

/// The Agent Information field: an ordered list of opaque sub-options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayAgentInfo {
    subs: Vec<(u8, Vec<u8>)>,
}

impl RelayAgentInfo {
    /// An empty list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decode the value of option 82 (the Agent Information field).
    ///
    /// The whole value is consumed as SubOpt/Length/Value tuples
    /// (RFC 3046 section 2.0). A zero-length sub-option is accepted. Sub-option
    /// codes may repeat and need not be sorted; order is kept.
    ///
    /// # Errors
    /// [`DecodeError::InvalidValue`] for an empty field (at least one
    /// sub-option is required) or a pad (0) or end (255) sub-option code;
    /// [`DecodeError::Truncated`] when a length octet is missing;
    /// [`DecodeError::OptionTruncated`] when a sub-option length runs past
    /// the end of the field.
    pub fn decode(value: &[u8]) -> Result<Self, DecodeError> {
        if value.is_empty() {
            return Err(DecodeError::InvalidValue("empty relay agent information"));
        }
        let mut subs = Vec::new();
        let mut i = 0;
        while i < value.len() {
            let c = value[i];
            if c == code::PAD || c == code::END {
                return Err(DecodeError::InvalidValue("relay agent sub-option code"));
            }
            let len = usize::from(
                *value
                    .get(i + 1)
                    .ok_or(DecodeError::Truncated("relay agent sub-option"))?,
            );
            let start = i + 2;
            let data = value
                .get(start..start + len)
                .ok_or(DecodeError::OptionTruncated(c.into()))?;
            subs.push((c, data.to_vec()));
            i = start + len;
        }
        Ok(Self { subs })
    }

    /// Append a sub-option.
    ///
    /// # Errors
    /// [`SubOptionError`] for code 0 or 255, or a value over 255 octets.
    pub fn push(&mut self, code: u8, value: impl Into<Vec<u8>>) -> Result<(), SubOptionError> {
        let value = value.into();
        if code == 0 || code == 255 {
            return Err(SubOptionError::ReservedCode(code));
        }
        if value.len() > 255 {
            return Err(SubOptionError::ValueTooLong(value.len()));
        }
        self.subs.push((code, value));
        Ok(())
    }

    /// The sub-options in wire order.
    pub fn iter(&self) -> impl Iterator<Item = (u8, &[u8])> {
        self.subs.iter().map(|(c, v)| (*c, v.as_slice()))
    }

    /// The first sub-option with `code`.
    #[must_use]
    pub fn get(&self, code: u8) -> Option<&[u8]> {
        self.iter().find(|(c, _)| *c == code).map(|(_, v)| v)
    }

    /// Number of sub-options.
    #[must_use]
    pub fn len(&self) -> usize {
        self.subs.len()
    }

    /// Whether there are no sub-options.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.subs.is_empty()
    }

    /// The Agent Information field: every tuple, no pad, no 255. May exceed
    /// 255 octets; the options packer then splits it (RFC 3396).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (c, v) in &self.subs {
            out.push(*c);
            // `push` and `decode` guarantee v.len() <= 255.
            out.push(u8::try_from(v.len()).unwrap_or(255));
            out.extend_from_slice(v);
        }
        out
    }

    /// A copy without the sub-options whose code is listed in `exclude`.
    #[must_use]
    pub fn without(&self, exclude: &[u8]) -> Self {
        Self {
            subs: self
                .subs
                .iter()
                .filter(|(c, _)| !exclude.contains(c))
                .cloned()
                .collect(),
        }
    }
}

/// Server policy for the echo: which sub-options are not copied.
///
/// RFC 3046 section 2.2 says all contents are echoed; RFC 6607 section 8
/// adds "except if otherwise specified in the definition of specific Relay
/// Agent Information sub-options" (for example VSS-Control, section 7.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EchoPolicy {
    /// Sub-option codes that are left out of the echo.
    pub exclude: Vec<u8>,
}

impl EchoPolicy {
    /// Echo everything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Leave out the listed sub-option codes.
    #[must_use]
    pub fn excluding(codes: &[u8]) -> Self {
        Self {
            exclude: codes.to_vec(),
        }
    }
}

/// What [`echo_into`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoOutcome {
    /// Option 82 was added as the last option in the options field.
    Echoed,
    /// The request carried no option 82, or the policy left nothing to copy.
    /// Nothing was added.
    Nothing,
    /// The request's option 82 could not be decoded; nothing was added.
    Malformed,
    /// The option could not be placed as the last option of the options
    /// field without overload or splitting; the reply is left without it
    /// (RFC 3046 section 2.2). The caller SHOULD count this.
    DoesNotFit,
}

impl EchoOutcome {
    /// Whether option 82 is now in the reply.
    #[must_use]
    pub fn echoed(self) -> bool {
        self == Self::Echoed
    }
}

/// Copy the request's Relay Agent Information into `reply`.
///
/// Call this after every other option of the reply is set: it removes any
/// option 82 already in `reply`, appends the echo so it is the last option,
/// and checks by trial encoding with `max_len` (the datagram size limit the
/// caller will pass to [`Message::encode`]) that the option lands whole in
/// the options field, never in overloaded `sname` or `file`
/// (RFC 3046 section 2.2). If it does not, option 82 is removed again and
/// [`EchoOutcome::DoesNotFit`] is returned. A reply that already needs
/// overload for its other options also yields `DoesNotFit`, because the
/// current packer would place the last option in the overflow areas.
#[must_use]
pub fn echo_into(
    reply: &mut Message,
    request: &Message,
    policy: &EchoPolicy,
    max_len: usize,
) -> EchoOutcome {
    reply.options.remove(OPTION_CODE);
    let Some(raw) = request.options.get(OPTION_CODE) else {
        return EchoOutcome::Nothing;
    };
    let Ok(info) = RelayAgentInfo::decode(raw) else {
        return EchoOutcome::Malformed;
    };
    let info = info.without(&policy.exclude);
    if info.is_empty() {
        return EchoOutcome::Nothing;
    }
    let value = info.encode();
    reply.options.set(OPTION_CODE, value.clone());
    if lands_last_in_main_area(reply, &value, max_len) {
        EchoOutcome::Echoed
    } else {
        reply.options.remove(OPTION_CODE);
        EchoOutcome::DoesNotFit
    }
}

/// Trial-encode `reply` and report whether `value` is the final option of the
/// options field, in one piece, with no overload option present.
fn lands_last_in_main_area(reply: &Message, value: &[u8], max_len: usize) -> bool {
    let Ok(wire) = reply.encode(max_len) else {
        return false;
    };
    let area = &wire[FIXED_LEN..];
    let mut last: Option<(u8, &[u8])> = None;
    let mut i = 0;
    while i < area.len() {
        match area[i] {
            code::PAD => i += 1,
            code::END => break,
            c => {
                let Some(&len) = area.get(i + 1) else {
                    return false;
                };
                let Some(data) = area.get(i + 2..i + 2 + usize::from(len)) else {
                    return false;
                };
                if c == code::OVERLOAD {
                    return false;
                }
                last = Some((c, data));
                i += 2 + usize::from(len);
            }
        }
    }
    last == Some((OPTION_CODE, value))
}
