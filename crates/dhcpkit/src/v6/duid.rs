//! DHCP Unique Identifiers (RFC 9915 section 11).
//!
//! A [`Duid`] is the raw bytes of the identifier: a 2-octet type in network
//! byte order followed by 1 to 128 octets (11.1). RFC 9915 section 11 says
//! clients and servers "MUST treat DUIDs as opaque values and MUST only
//! compare DUIDs for equality" and "MUST NOT restrict DUIDs to the types
//! defined", so equality and hashing look at the raw bytes only and a type
//! this crate does not know is kept. The types of the IANA DUID registry
//! (1 LLT, 2 EN, 3 LL, 4 UUID, file updated 2026-09-01) are offered as an
//! optional [`DuidView`] over the same bytes.

use super::message::{Message, code};
use crate::error::{DecodeError, EncodeError};

/// Most octets a DUID may hold after its 2-octet type (11.1).
pub const MAX_BODY: usize = 128;

/// DUID-LLT type code (Table 2).
pub const TYPE_LLT: u16 = 1;
/// DUID-EN type code (Table 2).
pub const TYPE_EN: u16 = 2;
/// DUID-LL type code (Table 2).
pub const TYPE_LL: u16 = 3;
/// DUID-UUID type code (Table 2).
pub const TYPE_UUID: u16 = 4;

/// A DHCP Unique Identifier, held as its raw wire bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Duid {
    raw: Vec<u8>,
}

/// A typed reading of a [`Duid`]. It never affects identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuidView<'a> {
    /// Link-layer address plus time (11.2, Figure 4): a 16-bit hardware
    /// type, a 32-bit time in seconds since 2000-01-01 UTC modulo 2^32, then
    /// the link-layer address.
    Llt {
        /// Hardware type.
        hardware_type: u16,
        /// Time value.
        time: u32,
        /// Link-layer address.
        link_layer: &'a [u8],
    },
    /// Vendor-assigned (11.3, Figure 5): a 32-bit enterprise number then the
    /// identifier.
    En {
        /// Private Enterprise Number.
        enterprise: u32,
        /// Vendor identifier.
        identifier: &'a [u8],
    },
    /// Link-layer address (11.4, Figure 7): a 16-bit hardware type then the
    /// link-layer address.
    Ll {
        /// Hardware type.
        hardware_type: u16,
        /// Link-layer address.
        link_layer: &'a [u8],
    },
    /// UUID (11.5, Figure 8): 16 octets.
    Uuid(&'a [u8; 16]),
}

impl Duid {
    /// Build from complete raw bytes (type then body), validating the length
    /// of 11.1: the body is 1 to 128 octets.
    ///
    /// # Errors
    /// `Truncated` when fewer than 2 octets are given, `BadLength` when the
    /// body is empty or over 128 octets.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, DecodeError> {
        let body = raw
            .len()
            .checked_sub(2)
            .ok_or(DecodeError::Truncated("duid type"))?;
        if body == 0 || body > MAX_BODY {
            return Err(DecodeError::BadLength {
                what: "duid",
                len: body,
            });
        }
        Ok(Self { raw: raw.to_vec() })
    }

    /// Build from a type code and a body (any type, including unknown ones).
    ///
    /// # Errors
    /// `ValueTooLong` when the body is empty or over 128 octets.
    pub fn from_parts(duid_type: u16, body: &[u8]) -> Result<Self, EncodeError> {
        if body.is_empty() || body.len() > MAX_BODY {
            return Err(EncodeError::ValueTooLong("duid"));
        }
        let mut raw = Vec::with_capacity(2 + body.len());
        raw.extend_from_slice(&duid_type.to_be_bytes());
        raw.extend_from_slice(body);
        Ok(Self { raw })
    }

    /// A DUID-LLT (11.2).
    ///
    /// # Errors
    /// `ValueTooLong` when the body would exceed 128 octets.
    pub fn llt(hardware_type: u16, time: u32, link_layer: &[u8]) -> Result<Self, EncodeError> {
        let mut body = Vec::with_capacity(6 + link_layer.len());
        body.extend_from_slice(&hardware_type.to_be_bytes());
        body.extend_from_slice(&time.to_be_bytes());
        body.extend_from_slice(link_layer);
        Self::from_parts(TYPE_LLT, &body)
    }

    /// A DUID-EN (11.3).
    ///
    /// # Errors
    /// `ValueTooLong` when the body would exceed 128 octets.
    pub fn en(enterprise: u32, identifier: &[u8]) -> Result<Self, EncodeError> {
        let mut body = Vec::with_capacity(4 + identifier.len());
        body.extend_from_slice(&enterprise.to_be_bytes());
        body.extend_from_slice(identifier);
        Self::from_parts(TYPE_EN, &body)
    }

    /// A DUID-LL (11.4).
    ///
    /// # Errors
    /// `ValueTooLong` when the body would exceed 128 octets.
    pub fn ll(hardware_type: u16, link_layer: &[u8]) -> Result<Self, EncodeError> {
        let mut body = Vec::with_capacity(2 + link_layer.len());
        body.extend_from_slice(&hardware_type.to_be_bytes());
        body.extend_from_slice(link_layer);
        Self::from_parts(TYPE_LL, &body)
    }

    /// A DUID-UUID (11.5).
    #[must_use]
    pub fn uuid(uuid: [u8; 16]) -> Self {
        let mut raw = Vec::with_capacity(18);
        raw.extend_from_slice(&TYPE_UUID.to_be_bytes());
        raw.extend_from_slice(&uuid);
        Self { raw }
    }

    /// Decode the data of a Client or Server Identifier option (21.2, 21.3:
    /// option-len is the length of the DUID).
    ///
    /// # Errors
    /// As [`Duid::from_bytes`].
    pub fn decode(option_data: &[u8]) -> Result<Self, DecodeError> {
        Self::from_bytes(option_data)
    }

    /// The option data for a Client or Server Identifier: the raw bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.raw.clone()
    }

    /// The raw bytes, type included.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The 2-octet type code.
    #[must_use]
    pub fn duid_type(&self) -> u16 {
        u16::from_be_bytes([self.raw[0], self.raw[1]])
    }

    /// The octets after the type code (1 to 128).
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.raw[2..]
    }

    /// The typed view, or `None` for an unknown type or a body too short
    /// (or, for UUID, not exactly 16 octets) for its type. The DUID is
    /// unchanged either way.
    #[must_use]
    pub fn view(&self) -> Option<DuidView<'_>> {
        let b = self.body();
        match self.duid_type() {
            TYPE_LLT if b.len() >= 6 => Some(DuidView::Llt {
                hardware_type: u16::from_be_bytes([b[0], b[1]]),
                time: u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
                link_layer: &b[6..],
            }),
            TYPE_EN if b.len() >= 4 => Some(DuidView::En {
                enterprise: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                identifier: &b[4..],
            }),
            TYPE_LL if b.len() >= 2 => Some(DuidView::Ll {
                hardware_type: u16::from_be_bytes([b[0], b[1]]),
                link_layer: &b[2..],
            }),
            TYPE_UUID => b.try_into().ok().map(DuidView::Uuid),
            _ => None,
        }
    }
}

/// Typed access to the identifiers of a [`Message`]. The inherent
/// `Message::client_id` and `server_id` return raw option bytes and win name
/// resolution, so these are named `client_duid` and `server_duid`.
pub trait MessageDuid {
    /// The Client Identifier as a DUID; `Ok(None)` when absent.
    ///
    /// # Errors
    /// When the option data is not a valid DUID.
    fn client_duid(&self) -> Result<Option<Duid>, DecodeError>;
    /// The Server Identifier as a DUID; `Ok(None)` when absent.
    ///
    /// # Errors
    /// When the option data is not a valid DUID.
    fn server_duid(&self) -> Result<Option<Duid>, DecodeError>;
    /// Set the Client Identifier.
    fn set_client_duid(&mut self, duid: &Duid);
    /// Set the Server Identifier.
    fn set_server_duid(&mut self, duid: &Duid);
}

impl MessageDuid for Message {
    fn client_duid(&self) -> Result<Option<Duid>, DecodeError> {
        self.get(code::CLIENTID).map(Duid::decode).transpose()
    }
    fn server_duid(&self) -> Result<Option<Duid>, DecodeError> {
        self.get(code::SERVERID).map(Duid::decode).transpose()
    }
    fn set_client_duid(&mut self, duid: &Duid) {
        self.set(code::CLIENTID, duid.encode());
    }
    fn set_server_duid(&mut self, duid: &Duid) {
        self.set(code::SERVERID, duid.encode());
    }
}
