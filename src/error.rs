use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoapError {
    UnexpectedEof,
    InvalidVersion(u8),
    InvalidTokenLength(usize),
    EmptyPayloadWithMarker,
    DeltaReserved15,
    LengthReserved15,
    OptionsOutOfOrder {
        prev: u16,
        current: u16,
    },
    BufferTooSmall,
    /// The option deltas add up to more than 65535.
    OptionNumberOverflow,
    /// An option value or a message body is longer than the format can carry.
    TooLong(usize),
    /// Code 0.00 with a token, options or a payload (RFC 7252 section 4.1).
    EmptyMessageWithContent,
    /// A code class above 7 or a code detail above 31.
    InvalidCode {
        class: u8,
        detail: u8,
    },
    /// Block size exponent 7 is reserved (RFC 7959 section 2.2).
    InvalidBlock,
}

impl fmt::Display for CoapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("message ends too early"),
            Self::InvalidVersion(v) => write!(f, "unsupported CoAP version {v}"),
            Self::InvalidTokenLength(n) => write!(f, "token length {n} is not valid"),
            Self::EmptyPayloadWithMarker => f.write_str("payload marker without a payload"),
            Self::DeltaReserved15 => f.write_str("reserved option delta 15"),
            Self::LengthReserved15 => f.write_str("reserved option length 15"),
            Self::OptionsOutOfOrder { prev, current } => {
                write!(f, "option {current} comes after option {prev}")
            }
            Self::BufferTooSmall => f.write_str("output buffer is too small"),
            Self::OptionNumberOverflow => f.write_str("option number is above 65535"),
            Self::TooLong(n) => write!(f, "length {n} cannot be encoded"),
            Self::EmptyMessageWithContent => f.write_str("empty message carries content"),
            Self::InvalidCode { class, detail } => write!(f, "invalid code {class}.{detail:02}"),
            Self::InvalidBlock => f.write_str("invalid block option"),
        }
    }
}

impl core::error::Error for CoapError {}

pub type ParseResult<T> = Result<T, CoapError>;
