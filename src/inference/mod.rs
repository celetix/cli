//! Supported text-generation DTOs. No provider dispatch enum or HTTP client.
pub mod anthropic;
#[cfg(test)]
mod model_tests;
pub mod openai;
pub mod reply;
pub mod stream;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;

pub const LIMIT: usize = 1024 * 1024;

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// Preserve the distinction between omission and an explicitly nullable field when forwarding.
#[derive(Default)]
pub enum Field<T> {
    #[default]
    Absent,
    Present(Option<T>),
}

impl<T> Field<T> {
    pub fn absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
    pub fn get(&self) -> Option<&T> {
        match self {
            Self::Absent => None,
            Self::Present(v) => v.as_ref(),
        }
    }
    pub fn get_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Absent => None,
            Self::Present(v) => v.as_mut(),
        }
    }
    pub fn value(self) -> Option<T> {
        match self {
            Self::Absent => None,
            Self::Present(v) => v,
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Field<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::Present(Option::deserialize(d)?))
    }
}
impl<T: Serialize> Serialize for Field<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.get().serialize(s)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
}

#[derive(Clone, Copy)]
pub struct Slot {
    pub role: Role,
    pub message: usize,
    pub block: usize,
    pub array: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamOptions {
    pub include_usage: bool,
}

pub struct Options<'a> {
    pub model: &'a str,
    pub max: Option<NonZeroU32>,
    pub stream: bool,
    pub usage: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    #[error("Invalid generation input.")]
    Invalid,
    #[error("Protected input exceeds size limit.")]
    TooLarge,
    #[error("Input encryption failed.")]
    Crypto,
}

pub trait ConfidentialInput: Serialize {
    fn reply(&self) -> Box<dyn reply::ResponseAdapter>;
    fn options(&self) -> Options<'_>;
    fn valid(&self) -> bool;
    /// Visit logical engine slots before any plaintext-only normalization.
    /// # Errors
    /// Returns the first visitor error without visiting later slots.
    fn visit_text_mut<E>(
        &mut self,
        visit: impl FnMut(Slot, &mut String) -> Result<(), E>,
    ) -> Result<(), E>;
}

/// # Errors
/// Refuses malformed or unsupported requests before CA work or submission.
pub fn validate<R: ConfidentialInput>(body: &R) -> Result<(), InputError> {
    let o = body.options();
    if o.model.trim().is_empty() || o.max.is_some_and(|n| n.get() > 32768) || !body.valid() {
        return Err(InputError::Invalid);
    }
    Ok(())
}

/// Check the packed text shape without a key. Not AEAD authentication.
/// # Errors
/// Rejects noncanonical or truncated v1 records, duplicate nonces or too many slots.
pub fn validate_ciphertext_format<R: ConfidentialInput>(body: &mut R) -> Result<(), InputError> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    validate(body)?;
    let mut nonces = std::collections::HashSet::new();
    body.visit_text_mut(|_, text| {
        if text.len() > LIMIT || nonces.len() >= 4096 {
            return Err(InputError::TooLarge);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| InputError::Invalid)?;
        if raw.len() < 49
            || raw[0] != 1
            || !nonces.insert(<[u8; 32]>::try_from(&raw[1..33]).map_err(|_| InputError::Invalid)?)
        {
            return Err(InputError::Invalid);
        }
        Ok(())
    })
}

pub struct EncryptedInput<R> {
    body: R,
    wire: Vec<u8>,
    decoder: reply::Decoder,
}

impl<R> EncryptedInput<R> {
    #[must_use]
    pub fn into_wire(self) -> (Vec<u8>, reply::Decoder) {
        (self.wire, self.decoder)
    }

    #[must_use]
    pub fn into_body(self) -> (R, reply::Decoder) {
        (self.body, self.decoder)
    }
}

/// Protect all text values without reserializing between passes. Retain the reply context locally.
/// # Errors
/// Rejects invalid, oversized or unsealable input.
pub fn encrypt_input<R: ConfidentialInput>(
    mut body: R,
    session: &[u8; 32],
    key: &[u8; 32],
) -> Result<EncryptedInput<R>, InputError> {
    use nodekit::session::input::{Encoder, Position};
    validate(&body)?;
    let original = body.reply();
    let mut slots = Vec::new();
    let mut size = 0usize;
    body.visit_text_mut(|s, text| {
        size = size.saturating_add((49 + text.len()).saturating_mul(4).div_ceil(3));
        if size > LIMIT || slots.len() >= 4096 {
            return Err(InputError::TooLarge);
        }
        slots.push(Position {
            role: match s.role {
                Role::System => 0,
                Role::User => 1,
                Role::Assistant => 2,
            },
            message: u32::try_from(s.message).map_err(|_| InputError::Invalid)?,
            block: u32::try_from(s.block).map_err(|_| InputError::Invalid)?,
            array: s.array,
        });
        Ok(())
    })?;
    let o = body.options();
    let mut plan = Encoder::new(
        session,
        o.model,
        o.max.map_or(1024, NonZeroU32::get),
        o.stream,
        o.usage,
        &slots,
    )
    .map_err(|_| InputError::Crypto)?;
    body.visit_text_mut(|_, text| {
        *text = plan
            .encrypt_next(key, text.as_bytes())
            .map_err(|_| InputError::Crypto)?;
        Ok(())
    })?;
    if !plan.complete() {
        return Err(InputError::Crypto);
    }
    let bytes = serde_json::to_vec(&body).map_err(|_| InputError::Invalid)?;
    if bytes.len() > LIMIT {
        return Err(InputError::TooLarge);
    }
    let decoder = reply::Decoder {
        context: plan.finish().map_err(|_| InputError::Crypto)?,
        plain: original,
        sealed: body.reply(),
    };
    Ok(EncryptedInput {
        body,
        wire: bytes,
        decoder,
    })
}
