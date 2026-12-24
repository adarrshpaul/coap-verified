use crate::error::{CoapError, ParseResult};

/// Option numbers from the IANA CoRE Parameters registry.
#[expect(non_snake_case, reason = "it reads like an enum")]
pub mod OptionNumber {
    pub const IF_MATCH: u16 = 1;
    pub const URI_HOST: u16 = 3;
    pub const ETAG: u16 = 4;
    pub const IF_NONE_MATCH: u16 = 5;
    pub const OBSERVE: u16 = 6;
    pub const URI_PORT: u16 = 7;
    pub const LOCATION_PATH: u16 = 8;
    pub const OSCORE: u16 = 9;
    pub const URI_PATH: u16 = 11;
    pub const CONTENT_FORMAT: u16 = 12;
    pub const MAX_AGE: u16 = 14;
    pub const URI_QUERY: u16 = 15;
    pub const HOP_LIMIT: u16 = 16;
    pub const ACCEPT: u16 = 17;
    /// RFC 9177
    pub const Q_BLOCK1: u16 = 19;
    pub const LOCATION_QUERY: u16 = 20;
    /// RFC 9668
    pub const EDHOC: u16 = 21;
    pub const BLOCK2: u16 = 23;
    pub const BLOCK1: u16 = 27;
    pub const SIZE2: u16 = 28;
    /// RFC 9177
    pub const Q_BLOCK2: u16 = 31;
    pub const PROXY_URI: u16 = 35;
    pub const PROXY_SCHEME: u16 = 39;
    pub const SIZE1: u16 = 60;
    pub const ECHO: u16 = 252;
    pub const NO_RESPONSE: u16 = 258;
    pub const REQUEST_TAG: u16 = 292;

    /// The name in the IANA CoAP Option Numbers registry.
    pub const fn name(number: u16) -> Option<&'static str> {
        Some(match number {
            1 => "If-Match",
            3 => "Uri-Host",
            4 => "ETag",
            5 => "If-None-Match",
            6 => "Observe",
            7 => "Uri-Port",
            8 => "Location-Path",
            9 => "OSCORE",
            11 => "Uri-Path",
            12 => "Content-Format",
            14 => "Max-Age",
            15 => "Uri-Query",
            16 => "Hop-Limit",
            17 => "Accept",
            19 => "Q-Block1",
            20 => "Location-Query",
            21 => "EDHOC",
            23 => "Block2",
            27 => "Block1",
            28 => "Size2",
            31 => "Q-Block2",
            35 => "Proxy-Uri",
            39 => "Proxy-Scheme",
            60 => "Size1",
            235 => "Proxy-Cri",
            239 => "Proxy-Scheme-Number",
            252 => "Echo",
            258 => "No-Response",
            292 => "Request-Tag",
            2049 => "OCF-Accept-Content-Format-Version",
            2053 => "OCF-Content-Format-Version",
            2055 => "SCP82-Params",
            2056 => "X-Admin-Protocol",
            _ => return None,
        })
    }

    /// Bit 0 set: the receiver must understand the option (RFC 7252 section 5.4.1).
    pub const fn is_critical(number: u16) -> bool {
        number & 1 == 1
    }

    /// Bit 1 set: a proxy must understand the option to forward it (section 5.4.2).
    pub const fn is_unsafe(number: u16) -> bool {
        number & 2 == 2
    }

    /// Safe to forward, but not part of the cache key (section 5.4.6).
    pub const fn is_no_cache_key(number: u16) -> bool {
        number & 0x1e == 0x1c
    }

    /// Options that may occur more than one time (sections 5.10 and 5.4.5).
    pub const fn is_repeatable(number: u16) -> bool {
        matches!(
            number,
            IF_MATCH
                | ETAG
                | LOCATION_PATH
                | URI_PATH
                | URI_QUERY
                | LOCATION_QUERY
                | REQUEST_TAG
                | Q_BLOCK2
        )
    }

    /// Permitted value length, inclusive. `None` for options that this crate does not know.
    pub const fn length_range(number: u16) -> Option<(usize, usize)> {
        Some(match number {
            IF_MATCH => (0, 8),
            URI_HOST => (1, 255),
            ETAG => (1, 8),
            IF_NONE_MATCH => (0, 0),
            OBSERVE => (0, 3),
            URI_PORT => (0, 2),
            LOCATION_PATH | URI_PATH | URI_QUERY | LOCATION_QUERY => (0, 255),
            CONTENT_FORMAT | ACCEPT => (0, 2),
            MAX_AGE | SIZE1 | SIZE2 => (0, 4),
            HOP_LIMIT => (1, 1),
            BLOCK1 | BLOCK2 | Q_BLOCK1 | Q_BLOCK2 => (0, 3),
            OSCORE => (0, 255),
            EDHOC => (0, 0),
            PROXY_URI => (1, 1034),
            PROXY_SCHEME => (1, 255),
            ECHO => (1, 40),
            NO_RESPONSE => (0, 1),
            REQUEST_TAG => (0, 8),
            _ => return None,
        })
    }
}

/// Reads a `uint` option value (RFC 7252 section 3.2). Accepts leading zeros.
/// Returns `None` if the value is longer than 4 bytes.
pub fn decode_uint(value: &[u8]) -> Option<u32> {
    if value.len() > 4 {
        return None;
    }
    Some(value.iter().fold(0, |n, &b| n << 8 | u32::from(b)))
}

/// Writes the shortest `uint` form. Zero is the empty string.
pub fn encode_uint(value: u32, buf: &mut [u8; 4]) -> &[u8] {
    *buf = value.to_be_bytes();
    &buf[value.leading_zeros() as usize / 8..]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoapOption<'a> {
    pub number: u16,
    pub value: &'a [u8],
}

/// Zero-allocation lazy iterator over delta-encoded options.
///
/// It stops at the payload marker, at the end of the input, or after the first error.
#[derive(Debug, Clone)]
pub struct OptionsIter<'a> {
    rest: &'a [u8],
    number: u16,
}

impl<'a> OptionsIter<'a> {
    pub fn new(slice: &'a [u8]) -> Self {
        Self {
            rest: slice,
            number: 0,
        }
    }

    /// The bytes that are not read yet. After the last option, this is empty or
    /// starts with the payload marker.
    pub(crate) fn remainder(&self) -> &'a [u8] {
        self.rest
    }

    fn take(&mut self, n: usize) -> ParseResult<&'a [u8]> {
        if n > self.rest.len() {
            return Err(CoapError::UnexpectedEof);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// Resolves a 4-bit field and its extension bytes. The caller rejects 15 first.
    fn extended(&mut self, nibble: u8) -> ParseResult<usize> {
        Ok(match nibble {
            13 => usize::from(self.take(1)?[0]) + 13,
            14 => {
                let b = self.take(2)?;
                usize::from(u16::from_be_bytes([b[0], b[1]])) + 269
            }
            n => usize::from(n),
        })
    }

    fn read(&mut self) -> ParseResult<CoapOption<'a>> {
        let first = self.take(1)?[0];
        let (delta, len) = (first >> 4, first & 0x0f);
        if delta == 15 {
            return Err(CoapError::DeltaReserved15);
        }
        if len == 15 {
            return Err(CoapError::LengthReserved15);
        }
        // The largest delta is 65535 + 269. It must not wrap in 16 bits.
        let number = usize::from(self.number) + self.extended(delta)?;
        let number = u16::try_from(number).map_err(|_| CoapError::OptionNumberOverflow)?;
        let len = self.extended(len)?;
        let value = self.take(len)?;
        self.number = number;
        Ok(CoapOption { number, value })
    }
}

impl<'a> Iterator for OptionsIter<'a> {
    type Item = ParseResult<CoapOption<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        // 0xFF is a marker only where an option starts. Inside a value it is data.
        if matches!(self.rest.first(), None | Some(0xff)) {
            return None;
        }
        let item = self.read();
        if item.is_err() {
            self.rest = &[];
        }
        Some(item)
    }
}

impl core::iter::FusedIterator for OptionsIter<'_> {}
