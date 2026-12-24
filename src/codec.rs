use crate::error::{CoapError, ParseResult};
use crate::message::{Code, MessageId, Type};
use crate::option::{decode_uint, CoapOption, OptionsIter};

/// Zero-copy parsed view over a raw CoAP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoapPacket<'a> {
    pub msg_type: Type,
    pub code: Code,
    pub message_id: MessageId,
    pub token: &'a [u8],
    options_slice: &'a [u8],
    pub payload: &'a [u8],
}

/// Splits `options [0xFF payload]` and checks every option.
pub(crate) fn split_body(body: &[u8]) -> ParseResult<(&[u8], &[u8])> {
    let mut iter = OptionsIter::new(body);
    for option in iter.by_ref() {
        option?;
    }
    let rest = iter.remainder();
    let options = &body[..body.len() - rest.len()];
    match rest {
        [] => Ok((options, &[])),
        [_marker] => Err(CoapError::EmptyPayloadWithMarker),
        [_marker, payload @ ..] => Ok((options, payload)),
    }
}

/// Size of the extended token length field (RFC 8974 section 2.1).
pub(crate) fn token_ext_len(first: u8) -> ParseResult<usize> {
    match first & 0x0f {
        0..=8 => Ok(0),
        13 => Ok(1),
        14 => Ok(2),
        n => Err(CoapError::InvalidTokenLength(usize::from(n))),
    }
}

pub(crate) fn token_len(first: u8, ext: &[u8]) -> usize {
    match ext {
        [a] => usize::from(*a) + 13,
        [a, b] => usize::from(u16::from_be_bytes([*a, *b])) + 269,
        _ => usize::from(first & 0x0f),
    }
}

/// Splits `[extended length] token rest`.
pub(crate) fn split_token(first: u8, bytes: &[u8]) -> ParseResult<(&[u8], &[u8])> {
    let ext = token_ext_len(first)?;
    let (ext, rest) = bytes
        .split_at_checked(ext)
        .ok_or(CoapError::UnexpectedEof)?;
    rest.split_at_checked(token_len(first, ext))
        .ok_or(CoapError::UnexpectedEof)
}

/// The 4-bit token length and its extension bytes. `check_message` has checked the length.
fn token_field(len: usize) -> (u8, [u8; 2], usize) {
    match len {
        0..=8 => (len as u8, [0; 2], 0),
        9..=268 => (13, (len.saturating_sub(13) as u16).to_be_bytes(), 1),
        _ => (14, ((len - 269) as u16).to_be_bytes(), 2),
    }
}

impl<'a> CoapPacket<'a> {
    pub fn parse(buf: &'a [u8]) -> ParseResult<Self> {
        let Some((header, rest)) = buf.split_first_chunk::<4>() else {
            return Err(CoapError::UnexpectedEof);
        };
        let version = header[0] >> 6;
        if version != 1 {
            return Err(CoapError::InvalidVersion(version));
        }
        let msg_type = match (header[0] >> 4) & 0x03 {
            0 => Type::Confirmable,
            1 => Type::NonConfirmable,
            2 => Type::Acknowledgement,
            _ => Type::Reset,
        };
        let code = Code::from_u8(header[1]);
        if code.is_empty() && buf.len() > 4 {
            return Err(CoapError::EmptyMessageWithContent);
        }
        let (token, body) = split_token(header[0], rest)?;
        let (options_slice, payload) = split_body(body)?;

        Ok(Self {
            msg_type,
            code,
            message_id: MessageId(u16::from_be_bytes([header[2], header[3]])),
            token,
            options_slice,
            payload,
        })
    }

    pub fn options(&self) -> OptionsIter<'a> {
        OptionsIter::new(self.options_slice)
    }

    /// Values of every option with this number, in message order.
    pub fn option_values(&self, number: u16) -> impl Iterator<Item = &'a [u8]> {
        self.options()
            .flatten()
            .filter(move |o| o.number == number)
            .map(|o| o.value)
    }

    /// The first option with this number.
    pub fn option(&self, number: u16) -> Option<&'a [u8]> {
        self.option_values(number).next()
    }

    /// The first option with this number, read as an unsigned integer.
    pub fn option_uint(&self, number: u16) -> Option<u32> {
        self.option(number).and_then(decode_uint)
    }

    pub fn raw_options(&self) -> &'a [u8] {
        self.options_slice
    }
}

/// Bounds-checked writer over a caller-owned buffer.
pub(crate) struct Writer<'a> {
    out: &'a mut [u8],
    pub(crate) len: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0 }
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) -> ParseResult<()> {
        let end = self.len + bytes.len();
        self.out
            .get_mut(self.len..end)
            .ok_or(CoapError::BufferTooSmall)?
            .copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    /// Writes the byte with the 4-bit token length, `middle`, and then the token.
    pub(crate) fn token(&mut self, high: u8, middle: &[u8], token: &[u8]) -> ParseResult<()> {
        let (tkl, ext, ext_len) = token_field(token.len());
        self.put(&[high | tkl])?;
        self.put(middle)?;
        self.put(&ext[2 - ext_len..])?;
        self.put(token)
    }

    pub(crate) fn body(&mut self, options: &[CoapOption<'_>], payload: &[u8]) -> ParseResult<()> {
        let mut prev = 0;
        for opt in options {
            let delta = opt
                .number
                .checked_sub(prev)
                .ok_or(CoapError::OptionsOutOfOrder {
                    prev,
                    current: opt.number,
                })?;
            let (d, d_ext, d_len) = nibble(usize::from(delta))?;
            let (l, l_ext, l_len) = nibble(opt.value.len())?;
            self.put(&[d << 4 | l])?;
            self.put(&d_ext[2 - d_len..])?;
            self.put(&l_ext[2 - l_len..])?;
            self.put(opt.value)?;
            prev = opt.number;
        }
        if !payload.is_empty() {
            self.put(&[0xff])?;
            self.put(payload)?;
        }
        Ok(())
    }
}

/// Returns the 4-bit field, the extension bytes (right aligned) and their count.
fn nibble(value: usize) -> ParseResult<(u8, [u8; 2], usize)> {
    match value {
        0..=12 => Ok((value as u8, [0; 2], 0)),
        13..=268 => Ok((13, ((value - 13) as u16).to_be_bytes(), 1)),
        269..=65804 => Ok((14, ((value - 269) as u16).to_be_bytes(), 2)),
        _ => Err(CoapError::TooLong(value)),
    }
}

pub(crate) fn body_len(options: &[CoapOption<'_>], payload: &[u8]) -> usize {
    let ext = |v: usize| match v {
        0..=12 => 0,
        13..=268 => 1,
        _ => 2,
    };
    let mut prev = 0;
    let mut len = 0;
    for o in options {
        len += 1 + ext(usize::from(o.number.saturating_sub(prev))) + ext(o.value.len());
        len += o.value.len();
        prev = o.number;
    }
    len + if payload.is_empty() {
        0
    } else {
        1 + payload.len()
    }
}

pub(crate) fn check_message(
    code: Code,
    token: &[u8],
    options: &[CoapOption<'_>],
    payload: &[u8],
) -> ParseResult<()> {
    // 9 to 12 bytes have no encoding (RFC 8974 section 2.1).
    if matches!(token.len(), 9..=12 | 65805..) {
        return Err(CoapError::InvalidTokenLength(token.len()));
    }
    if Code::new(code.class, code.detail).is_none() {
        return Err(CoapError::InvalidCode {
            class: code.class,
            detail: code.detail,
        });
    }
    if code.is_empty() && !(token.is_empty() && options.is_empty() && payload.is_empty()) {
        return Err(CoapError::EmptyMessageWithContent);
    }
    Ok(())
}

/// Zero-alloc encoder for datagrams.
pub struct CoapEncoder;

impl CoapEncoder {
    /// Writes one message to `out` and returns its length.
    /// `options` must be sorted by number.
    pub fn encode(
        msg_type: Type,
        code: Code,
        message_id: MessageId,
        token: &[u8],
        options: &[CoapOption<'_>],
        payload: &[u8],
        out: &mut [u8],
    ) -> ParseResult<usize> {
        check_message(code, token, options, payload)?;
        let mut w = Writer::new(out);
        let mid = message_id.0.to_be_bytes();
        let first = 1 << 6 | (msg_type as u8) << 4;
        w.token(first, &[code.to_u8(), mid[0], mid[1]], token)?;
        w.body(options, payload)?;
        Ok(w.len)
    }

    /// Exact buffer size that [`CoapEncoder::encode`] needs for this content.
    pub fn encoded_len(token: &[u8], options: &[CoapOption<'_>], payload: &[u8]) -> usize {
        4 + token_field(token.len()).2 + token.len() + body_len(options, payload)
    }
}
