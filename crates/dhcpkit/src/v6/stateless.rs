//! Stateless DHCPv6 exchange: Information-request and Reply (RFC 9915).
//!
//! [`respond`] answers one Information-request for a server that assigns no leases. It runs
//! [`validate`] first and builds a Reply only for a message that
//! passes (section 16.12), following section 18.3.6:
//!
//! - the Reply copies the transaction ID and carries the Server Identifier;
//! - the Client Identifier is copied when the request had one;
//! - a request without a Client Identifier is answered, unless the caller turned that off, with
//!   only the parameters not tied to a client identity ([`ConfigOption::client_specific`]);
//! - Information Refresh Time (section 21.23) is added when requested and configured, and never
//!   below [`IRT_MINIMUM`];
//! - SOL_MAX_RT and INF_MAX_RT (sections 21.24, 21.25) are added as top-level options, only to a
//!   client that requested their option codes, with a value inside 60 to 86400.
//!
//! The server's parameters (DNS servers, domain list and so on) are caller-supplied data in
//! [`StatelessConfig`]. Nothing here reads a clock or a socket, and no lease state is kept.

use crate::v6::message::{Message, MessageType, Opt, code};
use crate::v6::opts::{MessageOptions, ORO_FORBIDDEN, select_reply_options};
use crate::v6::validate::{Decision, DiscardReason, Violation, validate, validate_datagram};

/// `OPTION_SOL_MAX_RT` (RFC 9915 section 21.24).
pub const OPTION_SOL_MAX_RT: u16 = 82;
/// `OPTION_INF_MAX_RT` (RFC 9915 section 21.25).
pub const OPTION_INF_MAX_RT: u16 = 83;
/// `IRT_DEFAULT`: the refresh time a client assumes when a Reply lacks the option, 86400 seconds
/// (RFC 9915 section 7.6, Table 1).
pub const IRT_DEFAULT: u32 = 86400;
/// `IRT_MINIMUM`: the smallest Information Refresh Time a server may send, 600 seconds (RFC 9915
/// section 7.6, Table 1).
pub const IRT_MINIMUM: u32 = 600;
/// Smallest valid SOL_MAX_RT or INF_MAX_RT value (RFC 9915 sections 21.24, 21.25).
pub const MAX_RT_MIN: u32 = 60;
/// Largest valid SOL_MAX_RT or INF_MAX_RT value, one day (RFC 9915 sections 21.24, 21.25).
pub const MAX_RT_MAX: u32 = 86400;

/// One configured option for a Reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOption {
    /// The option as sent.
    pub opt: Opt,
    /// Whether the value depends on the client's identity. Such an option is left out of a Reply
    /// to an Information-request without a Client Identifier (section 18.3.6).
    pub client_specific: bool,
}

impl ConfigOption {
    /// An option that is the same for every client.
    #[must_use]
    pub fn general(opt: Opt) -> Self {
        Self {
            opt,
            client_specific: false,
        }
    }

    /// An option whose value depends on who the client is.
    #[must_use]
    pub fn for_client(opt: Opt) -> Self {
        Self {
            opt,
            client_specific: true,
        }
    }
}

/// What a stateless server is configured to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatelessConfig {
    /// The server's DUID, sent as the Server Identifier.
    pub server_duid: Vec<u8>,
    /// Parameters to return, in order. Options this module builds itself (Information Refresh
    /// Time, SOL_MAX_RT, INF_MAX_RT) and codes an Option Request may not list (section 21.7,
    /// which includes the identifiers and Status Code) are skipped.
    pub options: Vec<ConfigOption>,
    /// Information Refresh Time in seconds, sent only when the client requested it. A value under
    /// [`IRT_MINIMUM`] is raised to it; `u32::MAX` means infinity (section 21.23).
    pub information_refresh_time: Option<u32>,
    /// SOL_MAX_RT in seconds, sent only when requested; clamped into 60 to 86400.
    pub sol_max_rt: Option<u32>,
    /// INF_MAX_RT in seconds, sent only when requested; clamped into 60 to 86400.
    pub inf_max_rt: Option<u32>,
    /// Whether to answer an Information-request that has no Client Identifier. Section 18.3.6
    /// says a server SHOULD; `true` in [`StatelessConfig::new`].
    pub answer_anonymous: bool,
}

impl StatelessConfig {
    /// A configuration with nothing to offer yet.
    #[must_use]
    pub fn new(server_duid: impl Into<Vec<u8>>) -> Self {
        Self {
            server_duid: server_duid.into(),
            options: Vec::new(),
            information_refresh_time: None,
            sol_max_rt: None,
            inf_max_rt: None,
            answer_anonymous: true,
        }
    }
}

/// What to do with a received message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Send this Reply.
    Reply(Message),
    /// A rule of section 16 says the server MUST discard the message: send nothing.
    Discard(DiscardReason),
    /// A known option is out of place (section 16): this module sends nothing; the caller may
    /// still answer `UnspecFail` ([`Decision::unspec_fail_eligible`]).
    Invalid(Violation),
    /// A valid message, but not an Information-request: another module's business.
    NotInformationRequest,
    /// An Information-request without a Client Identifier, and the configuration declines to
    /// answer it ([`StatelessConfig::answer_anonymous`]): send nothing.
    Declined,
}

/// Answer a received datagram payload (a client message, not a relay envelope).
#[must_use]
pub fn respond_datagram(buf: &[u8], config: &StatelessConfig) -> Answer {
    match validate_datagram(buf, &config.server_duid) {
        Decision::Accept => match Message::decode(buf) {
            Ok(m) => respond_accepted(&m, config),
            // A relay envelope is accepted by validation but is not this module's message.
            Err(_) => Answer::NotInformationRequest,
        },
        Decision::Invalid(v) => Answer::Invalid(v),
        Decision::Discard(d) => Answer::Discard(d),
    }
}

/// Answer a decoded message: validate it, then build the Reply of section 18.3.6 if it is an
/// Information-request.
#[must_use]
pub fn respond(msg: &Message, config: &StatelessConfig) -> Answer {
    match validate(msg, &config.server_duid) {
        Decision::Accept => respond_accepted(msg, config),
        Decision::Invalid(v) => Answer::Invalid(v),
        Decision::Discard(d) => Answer::Discard(d),
    }
}

fn respond_accepted(msg: &Message, config: &StatelessConfig) -> Answer {
    if msg.msg_type != MessageType::InformationRequest {
        return Answer::NotInformationRequest;
    }
    let client_id = msg.client_id();
    if client_id.is_none() && !config.answer_anonymous {
        return Answer::Declined;
    }
    // A malformed Option Request is treated as requesting nothing.
    let requested = msg.option_request().ok().flatten().unwrap_or_default();

    let mut reply = Message::new(MessageType::Reply, msg.xid);
    reply
        .options
        .push(Opt::new(code::SERVERID, config.server_duid.clone()));
    if let Some(id) = client_id {
        reply.options.push(Opt::new(code::CLIENTID, id));
    }

    let configured: Vec<Opt> = config
        .options
        .iter()
        .filter(|c| client_id.is_some() || !c.client_specific)
        .map(|c| &c.opt)
        .filter(|o| !is_built_here(o.code))
        .cloned()
        .collect();
    reply
        .options
        .extend(select_reply_options(&configured, &requested));

    if let (Some(t), true) = (
        config.information_refresh_time,
        requested.contains(&code::INFORMATION_REFRESH_TIME),
    ) {
        reply.options.push(u32_option(
            code::INFORMATION_REFRESH_TIME,
            t.max(IRT_MINIMUM),
        ));
    }
    for (option, value) in [
        (OPTION_SOL_MAX_RT, config.sol_max_rt),
        (OPTION_INF_MAX_RT, config.inf_max_rt),
    ] {
        if let (Some(v), true) = (value, requested.contains(&option)) {
            reply
                .options
                .push(u32_option(option, v.clamp(MAX_RT_MIN, MAX_RT_MAX)));
        }
    }
    Answer::Reply(reply)
}

fn is_built_here(option: u16) -> bool {
    ORO_FORBIDDEN.contains(&option)
        || matches!(
            option,
            code::INFORMATION_REFRESH_TIME | OPTION_SOL_MAX_RT | OPTION_INF_MAX_RT
        )
}

fn u32_option(option: u16, value: u32) -> Opt {
    Opt::new(option, value.to_be_bytes())
}
