//! CoAP over reliable transports (RFC 8323): TCP framing and WebSocket messages.
//!
//! These transports have no message type and no message ID.

use crate::codec::{
    body_len, check_message, split_body, split_token, token_ext_len, token_len, Writer,
};
use crate::error::{CoapError, ParseResult};
use crate::message::Code;
use crate::option::{CoapOption, OptionsIter};

/// Zero-copy view over one message from a TCP stream or a WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPacket<'a> {
    pub code: Code,
    pub token: &'a [u8],
    options_slice: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> StreamPacket<'a> {
    /// Reads the content after the length field: code, token, options, payload.
    fn parse_content(first: u8, content: &'a [u8]) -> ParseResult<Self> {
        let (&code, rest) = content.split_first().ok_or(CoapError::UnexpectedEof)?;
        let (token, body) = split_token(first, rest)?;
        let (options_slice, payload) = split_body(body)?;
        Ok(Self {
            code: Code::from_u8(code),
            token,
            options_slice,
            payload,
        })
    }

    /// Parses one binary WebSocket message. The length field must be 0 (section 4.2).
    pub fn parse_ws(frame: &'a [u8]) -> ParseResult<Self> {
        let (&first, content) = frame.split_first().ok_or(CoapError::UnexpectedEof)?;
        if first >> 4 != 0 {
            return Err(CoapError::TooLong(usize::from(first >> 4)));
        }
        Self::parse_content(first, content)
    }

    /// Parses the first message of a TCP stream.
    ///
    /// Returns `Ok(None)` if more bytes are necessary, else the message and the number of
    /// bytes to remove from the stream. A message longer than `max_len` gives an error
    /// before its body arrives.
    pub fn parse_tcp(buf: &'a [u8], max_len: usize) -> ParseResult<Option<(Self, usize)>> {
        let Some((&first, rest)) = buf.split_first() else {
            return Ok(None);
        };
        let token_ext = token_ext_len(first)?;
        let (ext, base) = match first >> 4 {
            13 => (1, 13),
            14 => (2, 269),
            15 => (4, 65805),
            n => (0, u64::from(n)),
        };
        if rest.len() < ext {
            return Ok(None);
        }
        let (ext_bytes, content) = rest.split_at(ext);
        let body = ext_bytes.iter().fold(0, |n, &b| n << 8 | u64::from(b)) + base;
        // The extended token length comes after the code (RFC 8974 section 2.1).
        // Without it, the total is a lower limit, which is enough to refuse a huge message.
        let token_ext_bytes = content.get(1..1 + token_ext);
        let token = token_ext + token_len(first, token_ext_bytes.unwrap_or_default());
        let content_len = 1 + token as u64 + body;
        let total = 1 + ext as u64 + content_len;
        if total > max_len as u64 {
            return Err(CoapError::TooLong(
                usize::try_from(total).unwrap_or(usize::MAX),
            ));
        }
        if token_ext > 0 && token_ext_bytes.is_none() {
            return Ok(None);
        }
        let content_len = content_len as usize;
        if content.len() < content_len {
            return Ok(None);
        }
        let packet = Self::parse_content(first, &content[..content_len])?;
        Ok(Some((packet, total as usize)))
    }

    pub fn options(&self) -> OptionsIter<'a> {
        OptionsIter::new(self.options_slice)
    }
}

/// Writes one WebSocket message and returns its length.
pub fn encode_ws(
    code: Code,
    token: &[u8],
    options: &[CoapOption<'_>],
    payload: &[u8],
    out: &mut [u8],
) -> ParseResult<usize> {
    check_message(code, token, options, payload)?;
    let mut w = Writer::new(out);
    w.token(0, &[code.to_u8()], token)?;
    w.body(options, payload)?;
    Ok(w.len)
}

/// Writes one TCP message and returns its length.
pub fn encode_tcp(
    code: Code,
    token: &[u8],
    options: &[CoapOption<'_>],
    payload: &[u8],
    out: &mut [u8],
) -> ParseResult<usize> {
    check_message(code, token, options, payload)?;
    let len = body_len(options, payload);
    let (nibble, ext, ext_len) = match len {
        0..=12 => (len as u8, 0, 0),
        13..=268 => (13, len - 13, 1),
        269..=65804 => (14, len - 269, 2),
        _ => (15, len - 65805, 4),
    };
    let ext = u32::try_from(ext).map_err(|_| CoapError::TooLong(len))?;
    let mut w = Writer::new(out);
    let mut middle = [0; 5];
    middle[..ext_len].copy_from_slice(&ext.to_be_bytes()[4 - ext_len..]);
    middle[ext_len] = code.to_u8();
    w.token(nibble << 4, &middle[..=ext_len], token)?;
    w.body(options, payload)?;
    Ok(w.len)
}

/// Buffer size that is always enough for [`encode_ws`] and [`encode_tcp`].
pub fn max_encoded_len(token: &[u8], options: &[CoapOption<'_>], payload: &[u8]) -> usize {
    8 + token.len() + body_len(options, payload)
}
