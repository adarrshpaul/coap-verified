//! Owned messages for hosts with an allocator.

use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{CoapEncoder, CoapPacket};
use crate::error::ParseResult;
use crate::message::{Code, MessageId, Type};
use crate::option::{encode_uint, CoapOption, OptionNumber, OptionsIter};

/// Option number and value.
pub type OwnedOption = (u16, Vec<u8>);

/// An owned CoAP datagram. Options can be in any order; encoding sorts them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub msg_type: Type,
    pub code: Code,
    pub message_id: MessageId,
    pub token: Vec<u8>,
    pub options: Vec<OwnedOption>,
    pub payload: Vec<u8>,
}

impl Message {
    pub fn new(msg_type: Type, code: Code, message_id: u16) -> Self {
        Self {
            msg_type,
            code,
            message_id: MessageId(message_id),
            token: Vec::new(),
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    pub fn token(mut self, token: &[u8]) -> Self {
        self.token = token.to_vec();
        self
    }

    pub fn option(mut self, number: u16, value: &[u8]) -> Self {
        self.options.push((number, value.to_vec()));
        self
    }

    pub fn option_uint(self, number: u16, value: u32) -> Self {
        self.option(number, encode_uint(value, &mut [0; 4]))
    }

    pub fn payload(mut self, payload: &[u8]) -> Self {
        self.payload = payload.to_vec();
        self
    }

    /// The type, message ID and token are not set.
    pub(crate) fn from_response(r: &crate::server::Response) -> Self {
        Self {
            options: r.options.clone(),
            payload: r.payload.clone(),
            ..Self::new(Type::NonConfirmable, r.code, 0)
        }
    }

    pub fn parse(bytes: &[u8]) -> ParseResult<Self> {
        CoapPacket::parse(bytes).map(|p| Self::from(&p))
    }

    pub fn to_vec(&self) -> ParseResult<Vec<u8>> {
        let options = sorted(&self.options);
        let mut out = vec![0; CoapEncoder::encoded_len(&self.token, &options, &self.payload)];
        let len = CoapEncoder::encode(
            self.msg_type,
            self.code,
            self.message_id,
            &self.token,
            &options,
            &self.payload,
            &mut out,
        )?;
        out.truncate(len);
        Ok(out)
    }
}

impl From<&CoapPacket<'_>> for Message {
    fn from(p: &CoapPacket<'_>) -> Self {
        Self {
            msg_type: p.msg_type,
            code: p.code,
            message_id: p.message_id,
            token: p.token.to_vec(),
            options: collect(p.options()),
            payload: p.payload.to_vec(),
        }
    }
}

/// Copies options that a parser has already checked.
pub(crate) fn collect(options: OptionsIter<'_>) -> Vec<OwnedOption> {
    options
        .flatten()
        .map(|o| (o.number, o.value.to_vec()))
        .collect()
}

/// Sorts by number and keeps the order of repeated options.
pub(crate) fn sorted(options: &[OwnedOption]) -> Vec<CoapOption<'_>> {
    let mut refs: Vec<_> = options
        .iter()
        .map(|(number, value)| CoapOption {
            number: *number,
            value,
        })
        .collect();
    refs.sort_by_key(|o| o.number);
    refs
}

/// `false` if a response has a critical option that the client does not know, or one with a bad
/// length or an extra occurrence (RFC 7252 sections 5.4.1, 5.4.3 and 5.4.5).
pub(crate) fn understands(options: &[OwnedOption], known: impl Fn(u16) -> bool) -> bool {
    options.iter().enumerate().all(|(i, (n, value))| {
        let range = OptionNumber::length_range(*n);
        let size_ok = range.is_none_or(|(min, max)| (min..=max).contains(&value.len()));
        let extra = range.is_some()
            && !OptionNumber::is_repeatable(*n)
            && options[..i].iter().any(|(earlier, _)| earlier == n);
        !OptionNumber::is_critical(*n) || known(*n) && size_ok && !extra
    })
}
