//! Per-message validation for a `DHCPv6` server (RFC 9915 section 16).
//!
//! [`validate`], [`validate_raw`] and [`validate_datagram`] say what a server does with one
//! received message before it looks at the contents: process it, treat it as invalid, or
//! discard it. They never panic and never allocate beyond a decode of the input.
//!
//! The three outcomes of [`Decision`]:
//!
//! - [`Decision::Discard`]: a rule of sections 16.2 to 16.14 that says a server MUST discard.
//!   A server drops the message and sends nothing.
//! - [`Decision::Invalid`]: a known option appears in a message type where it does not belong
//!   (section 16 opening, with the table of Appendix B). Section 16 lets the recipient either
//!   extract what it needs or discard, and lets a server answer with a Status Code of
//!   `UnspecFail` ([`Decision::unspec_fail_eligible`]). Nothing here makes either choice.
//! - [`Decision::Accept`]: nothing in this module objects.
//!
//! Unknown options never cause a discard (section 16): only options this crate knows by code are
//! looked at, and an unknown option code is passed over. The obsolete `IA_TA` and Server
//! Unicast options are ignored too (Appendix A).
//!
//! The Relay-forward message (type 12) is accepted here: it is the envelope, and the message it
//! carries is validated on its own after unwrapping (see [`crate::v6::relay`]). Section 16.13
//! only tells clients to discard it.
//!
//! Not covered: the SHOULD of section 16 that a server not accept unicast traffic from clients
//! is a property of how the datagram arrived, which a message does not carry, so a caller
//! applies it itself.

use crate::v6::message::{IaNa, Message, MessageType, Opt, code};
use crate::v6::relay::{
    OPTION_INTERFACE_ID, OPTION_RELAY_MSG, RELAY_FORW as RELAY_FORW_TYPE, RELAY_REPL,
};

/// `OPTION_RECONF_MSG` (RFC 9915 section 21.19).
const RECONF_MSG: u16 = 19;
/// `OPTION_RECONF_ACCEPT` (RFC 9915 section 21.20).
const RECONF_ACCEPT: u16 = 20;

/// Why a server must discard a message (RFC 9915 sections 16 to 16.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardReason {
    /// The message type is not one this protocol defines (section 16: "MUST discard any
    /// received DHCP messages with an unknown message type"). Holds the type octet.
    UnknownMessageType(u8),
    /// A message type a server never accepts: Advertise (16.3), Reply (16.10), Reconfigure
    /// (16.11) or Relay-reply (16.14). Holds the type octet.
    NotForServers(u8),
    /// No Client Identifier option where one is required (16.2, 16.4 to 16.9).
    MissingClientId,
    /// No Server Identifier option in a Request, Renew, Decline or Release (16.4, 16.6, 16.8,
    /// 16.9).
    MissingServerId,
    /// A Server Identifier option in a Solicit, Confirm or Rebind (16.2, 16.5, 16.7).
    UnexpectedServerId,
    /// The Server Identifier option does not hold this server's DUID (16.4, 16.6, 16.8, 16.9,
    /// 16.12).
    ServerIdMismatch,
    /// An IA option in an Information-request (16.12).
    IaInInformationRequest,
    /// [`validate_datagram`] only: the datagram is shorter than a header or its options run
    /// past its end, so there is no message to judge.
    Malformed,
}

/// A known option that does not belong in this message type, or is malformed (section 16
/// opening; Appendix B is informational and the text of sections 16.x is authoritative).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// Appendix B shows no "*" for this option in this message type. Holds the option code.
    OptionNotAllowed(u16),
    /// An `IA_NA` or `IA_PD` option too short or with malformed nested options. Holds the
    /// option code.
    MalformedIa(u16),
}

/// What a server does with a received message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Nothing here objects; process the message.
    Accept,
    /// The message is invalid: extract what is useful or discard it, and optionally answer
    /// `UnspecFail` (section 16).
    Invalid(Violation),
    /// A server MUST discard the message and send nothing.
    Discard(DiscardReason),
}

impl Decision {
    /// Whether the message may be processed as is.
    #[must_use]
    pub fn is_accept(self) -> bool {
        matches!(self, Self::Accept)
    }

    /// Whether a server must drop the message without a reply.
    #[must_use]
    pub fn is_discard(self) -> bool {
        matches!(self, Self::Discard(_))
    }

    /// Whether section 16 allows an `UnspecFail` reply: only for an invalid message, never for
    /// one a server MUST discard.
    #[must_use]
    pub fn unspec_fail_eligible(self) -> bool {
        matches!(self, Self::Invalid(_))
    }
}

/// Validate a decoded client/server message for a server whose DUID is `server_duid`.
#[must_use]
pub fn validate(msg: &Message, server_duid: &[u8]) -> Decision {
    validate_raw(msg.msg_type.to_u8(), &msg.options, server_duid)
}

/// Validate a datagram payload: decodes the header and options, then applies [`validate_raw`].
/// A relay-forward (type 12) is accepted without looking inside; Relay-reply (13) is discarded.
#[must_use]
pub fn validate_datagram(buf: &[u8], server_duid: &[u8]) -> Decision {
    match buf.first() {
        None => return Decision::Discard(DiscardReason::Malformed),
        Some(&RELAY_FORW_TYPE) => return Decision::Accept,
        Some(&RELAY_REPL) => return Decision::Discard(DiscardReason::NotForServers(RELAY_REPL)),
        Some(_) => {}
    }
    match Message::decode_raw(buf) {
        Ok((t, _, opts)) => validate_raw(t, &opts, server_duid),
        Err(_) => Decision::Discard(DiscardReason::Malformed),
    }
}

/// Validate a message given as a raw type octet and its options, so an unknown message type can
/// be judged as well.
#[must_use]
pub fn validate_raw(msg_type: u8, options: &[Opt], server_duid: &[u8]) -> Decision {
    use MessageType as T;
    if msg_type == RELAY_FORW_TYPE {
        return Decision::Accept;
    }
    if msg_type == RELAY_REPL {
        return Decision::Discard(DiscardReason::NotForServers(msg_type));
    }
    let Some(kind) = MessageType::from_wire(msg_type) else {
        return Decision::Discard(DiscardReason::UnknownMessageType(msg_type));
    };
    let first = |c: u16| options.iter().find(|o| o.code == c);
    let client_id = first(code::CLIENTID);
    let server_id = first(code::SERVERID);

    // Which identifiers the message must or must not carry (16.2 to 16.12).
    let (needs_client, server_rule) = match kind {
        T::Advertise | T::Reply | T::Reconfigure => {
            return Decision::Discard(DiscardReason::NotForServers(msg_type));
        }
        T::Solicit | T::Confirm | T::Rebind => (true, ServerIdRule::Forbidden),
        T::Request | T::Renew | T::Decline | T::Release => (true, ServerIdRule::Required),
        // 16.12: no Client ID requirement; a Server ID is a discard only when it differs.
        T::InformationRequest => (false, ServerIdRule::MatchIfPresent),
    };
    if needs_client && client_id.is_none() {
        return Decision::Discard(DiscardReason::MissingClientId);
    }
    match (server_rule, server_id) {
        (ServerIdRule::Forbidden, Some(_)) => {
            return Decision::Discard(DiscardReason::UnexpectedServerId);
        }
        (ServerIdRule::Required, None) => {
            return Decision::Discard(DiscardReason::MissingServerId);
        }
        (ServerIdRule::Required | ServerIdRule::MatchIfPresent, Some(o))
            if o.data != server_duid =>
        {
            return Decision::Discard(DiscardReason::ServerIdMismatch);
        }
        _ => {}
    }
    if kind == T::InformationRequest
        && options
            .iter()
            .any(|o| matches!(o.code, code::IA_NA | code::IA_PD))
    {
        return Decision::Discard(DiscardReason::IaInInformationRequest);
    }

    // Past the MUST-discard rules: known options out of place, and malformed IAs.
    for o in options {
        if !allowed(kind, o.code) {
            return Decision::Invalid(Violation::OptionNotAllowed(o.code));
        }
        if matches!(o.code, code::IA_NA | code::IA_PD) && !ia_well_formed(&o.data) {
            return Decision::Invalid(Violation::MalformedIa(o.code));
        }
    }
    Decision::Accept
}

#[derive(Clone, Copy)]
enum ServerIdRule {
    Forbidden,
    Required,
    MatchIfPresent,
}

fn ia_well_formed(data: &[u8]) -> bool {
    IaNa::decode(data).is_ok()
}

/// Appendix B tables 4 and 5, client-sent message types only. Elapsed Time is allowed in every client message, so it falls under the
/// catch-all. Option codes the tables do not
/// list (unknown options, vendor and class options, obsolete ones) are never objected to.
fn allowed(kind: MessageType, option: u16) -> bool {
    use MessageType as T;
    match option {
        code::IA_NA => kind != T::InformationRequest,
        code::IA_PD => !matches!(kind, T::InformationRequest | T::Confirm),
        code::ORO => matches!(
            kind,
            T::Solicit | T::Request | T::Renew | T::Rebind | T::InformationRequest
        ),
        code::RAPID_COMMIT => kind == T::Solicit,
        RECONF_ACCEPT => matches!(
            kind,
            T::Solicit | T::Request | T::Renew | T::Rebind | T::InformationRequest
        ),
        code::PREFERENCE
        | code::STATUS_CODE
        | code::INFORMATION_REFRESH_TIME
        | OPTION_RELAY_MSG
        | OPTION_INTERFACE_ID
        | RECONF_MSG => false,
        _ => true,
    }
}
