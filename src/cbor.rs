//! CBOR (RFC 8949), the data format of most CoAP extensions.
//!
//! The reader is strict, because two programs that read the same bytes differently are a way
//! around access control. It refuses a map with two equal keys, text that is not UTF-8, bytes after
//! the end, and more than [`MAX_DEPTH`] levels.
//!
//! ```
//! use coap_verified::cbor::Value;
//!
//! let bytes = Value::Map(vec![(1.into(), "door".into())]).to_vec();
//! assert_eq!(bytes, [0xa1, 0x01, 0x64, b'd', b'o', b'o', b'r']);
//! assert_eq!(Value::parse(&bytes).unwrap().get(1).unwrap().as_text(), Some("door"));
//! ```

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Arrays, maps and tags inside each other. A deeper value would use too much of a small stack.
pub const MAX_DEPTH: usize = 16;

/// One CBOR data item.
///
/// In memory, a value can need about 60 times the space of its bytes, so limit the size of the
/// input.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// From -2^64 to 2^64 - 1. The writer cuts a number outside this range to the nearest one.
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Tag(u64, Box<Value>),
    Bool(bool),
    Null,
    /// Another simple value. 23 is `undefined`.
    Simple(u8),
    Float(f64),
}

/// The bytes are not one correct CBOR item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborError {
    /// More bytes are necessary.
    UnexpectedEnd,
    /// Reserved or impossible bytes.
    Invalid,
    /// Text that is not UTF-8.
    Utf8,
    /// A map with two equal keys.
    DuplicateKey,
    TooDeep,
    /// Bytes after the item.
    TrailingBytes,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedEnd => "CBOR ends too early",
            Self::Invalid => "invalid CBOR",
            Self::Utf8 => "CBOR text is not UTF-8",
            Self::DuplicateKey => "CBOR map has the same key two times",
            Self::TooDeep => "CBOR has too many levels",
            Self::TrailingBytes => "bytes after the CBOR item",
        })
    }
}

impl core::error::Error for CborError {}

impl Value {
    /// Reads exactly one item.
    pub fn parse(bytes: &[u8]) -> Result<Self, CborError> {
        match Self::parse_first(bytes)? {
            (value, []) => Ok(value),
            _ => Err(CborError::TrailingBytes),
        }
    }

    /// Reads the first item of a CBOR sequence (RFC 8742) and returns the rest.
    pub fn parse_first(bytes: &[u8]) -> Result<(Self, &[u8]), CborError> {
        let mut reader = Reader { rest: bytes };
        let value = reader.item(0)?;
        Ok((value, reader.rest))
    }

    /// Writes the shortest form of each number and length. Maps keep their order.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// The value of an integer key.
    pub fn get(&self, key: i128) -> Option<&Self> {
        let map = self.as_map()?;
        let found = map.iter().find(|(k, _)| *k == Self::Int(key));
        found.map(|(_, v)| v)
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Self, Self)]> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// An integer or a floating-point number.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(n) => Some(*n as f64),
            Self::Float(x) => Some(*x),
            _ => None,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(n) if *n >= 0 => head(out, 0, u64::try_from(*n).unwrap_or(u64::MAX)),
            Self::Int(n) => head(out, 1, u64::try_from(-1 - *n).unwrap_or(u64::MAX)),
            Self::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Self::Text(t) => {
                head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Self::Array(a) => {
                head(out, 4, a.len() as u64);
                a.iter().for_each(|v| v.write(out));
            }
            Self::Map(m) => {
                head(out, 5, m.len() as u64);
                for (k, v) in m {
                    k.write(out);
                    v.write(out);
                }
            }
            Self::Tag(n, v) => {
                head(out, 6, *n);
                v.write(out);
            }
            Self::Bool(b) => out.push(0xf4 + u8::from(*b)),
            Self::Null => out.push(0xf6),
            Self::Simple(n) if *n < 24 => out.push(0xe0 + n),
            Self::Simple(n) => out.extend([0xf8, *n]),
            Self::Float(x) => write_float(out, *x),
        }
    }
}

impl From<i128> for Value {
    fn from(n: i128) -> Self {
        Self::Int(n)
    }
}

impl From<&str> for Value {
    fn from(t: &str) -> Self {
        Self::Text(t.into())
    }
}

impl From<&[u8]> for Value {
    fn from(b: &[u8]) -> Self {
        Self::Bytes(b.into())
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    let bytes = n.to_be_bytes();
    match n {
        0..=23 => out.push(major | n as u8),
        24..=0xff => out.extend([major | 24, n as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&bytes[4..]);
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&bytes);
        }
    }
}

const SMALLEST_HALF: f64 = 1.0 / 16_777_216.0;

fn write_float(out: &mut Vec<u8>, x: f64) {
    let single = x as f32;
    if let Some(half) = to_half(x) {
        out.push(0xf9);
        out.extend(half.to_be_bytes());
    } else if f64::from(single) == x {
        out.push(0xfa);
        out.extend(single.to_be_bytes());
    } else {
        out.push(0xfb);
        out.extend(x.to_be_bytes());
    }
}

/// `None` if the number needs more than 16 bits.
fn to_half(x: f64) -> Option<u16> {
    if x.is_nan() {
        return Some(0x7e00);
    }
    let bits = x.to_bits();
    let sign = (bits >> 48) as u16 & 0x8000;
    let size = f64::from_bits(bits & !(1 << 63));
    if size.is_infinite() {
        return Some(sign | 0x7c00);
    }
    // Below 2^-14, the numbers are multiples of the smallest one.
    let steps = size / SMALLEST_HALF;
    if steps < 1024.0 {
        let whole = steps as u16;
        return (f64::from(whole) == steps).then_some(sign | whole);
    }
    let exponent = (bits >> 52 & 0x7ff) as i32 - 1023 + 15;
    let fraction = bits & ((1 << 52) - 1);
    let fits = exponent < 31 && fraction.trailing_zeros() >= 42;
    fits.then_some(sign | (exponent as u16) << 10 | (fraction >> 42) as u16)
}

fn from_half(half: u16) -> f64 {
    let sign = u64::from(half >> 15) << 63;
    let exponent = u64::from(half >> 10 & 31);
    let fraction = u64::from(half & 1023);
    let size = match exponent {
        0 => fraction as f64 * SMALLEST_HALF,
        31 if fraction != 0 => f64::NAN,
        31 => f64::INFINITY,
        _ => f64::from_bits((exponent + 1023 - 15) << 52 | fraction << 42),
    };
    f64::from_bits(size.to_bits() | sign)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], CborError> {
        let parts = self.rest.split_at_checked(len);
        let (taken, rest) = parts.ok_or(CborError::UnexpectedEnd)?;
        self.rest = rest;
        Ok(taken)
    }

    /// Major type and argument. `None`: the length is not known.
    fn head(&mut self) -> Result<(u8, u8, Option<u64>), CborError> {
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 31);
        let argument = match info {
            0..=23 => u64::from(info),
            24..=27 => {
                let bytes = self.take(1 << (info - 24))?;
                bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))
            }
            31 if !matches!(major, 0 | 1 | 6) => return Ok((major, info, None)),
            _ => return Err(CborError::Invalid),
        };
        Ok((major, info, Some(argument)))
    }

    /// `true` at the end of an item with an unknown length.
    fn at_break(&mut self) -> bool {
        let found = self.rest.first() == Some(&0xff);
        if found {
            self.rest = &self.rest[1..];
        }
        found
    }

    fn string(&mut self, major: u8, len: Option<u64>) -> Result<Vec<u8>, CborError> {
        let whole = |len: u64| usize::try_from(len).map_err(|_| CborError::UnexpectedEnd);
        if let Some(len) = len {
            return Ok(self.take(whole(len)?)?.to_vec());
        }
        let mut all = Vec::new();
        while !self.at_break() {
            // Each part has a known length and the same type, and text is complete in itself.
            let (part, _, Some(len)) = self.head()? else {
                return Err(CborError::Invalid);
            };
            if part != major {
                return Err(CborError::Invalid);
            }
            let bytes = self.take(whole(len)?)?;
            if major == 3 && core::str::from_utf8(bytes).is_err() {
                return Err(CborError::Utf8);
            }
            all.extend_from_slice(bytes);
        }
        Ok(all)
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        let (major, info, argument) = self.head()?;
        if major >= 4 && major != 7 && depth >= MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let number = i128::from(argument.unwrap_or(0));
        let mut left = argument;
        let mut more = |reader: &mut Self| match &mut left {
            None => !reader.at_break(),
            Some(0) => false,
            Some(n) => {
                *n -= 1;
                true
            }
        };
        Ok(match major {
            0 => Value::Int(number),
            1 => Value::Int(-1 - number),
            2 => Value::Bytes(self.string(2, argument)?),
            3 => {
                let bytes = self.string(3, argument)?;
                Value::Text(String::from_utf8(bytes).map_err(|_| CborError::Utf8)?)
            }
            4 => {
                // A false length costs nothing: the items must be there.
                let mut items = Vec::new();
                while more(self) {
                    items.push(self.item(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let (mut entries, mut keys) = (Vec::new(), BTreeSet::new());
                while more(self) {
                    let key = self.item(depth + 1)?;
                    // The written form, because one number can have several forms.
                    if !keys.insert(key.to_vec()) {
                        return Err(CborError::DuplicateKey);
                    }
                    entries.push((key, self.item(depth + 1)?));
                }
                Value::Map(entries)
            }
            6 => Value::Tag(number as u64, Box::new(self.item(depth + 1)?)),
            _ => match (info, argument.unwrap_or(0)) {
                (20, _) => Value::Bool(false),
                (21, _) => Value::Bool(true),
                (22, _) => Value::Null,
                (0..=23, n) => Value::Simple(n as u8),
                (24, n @ 32..) => Value::Simple(n as u8),
                (25, n) => Value::Float(from_half(n as u16)),
                (26, n) => Value::Float(f64::from(f32::from_bits(n as u32))),
                (27, n) => Value::Float(f64::from_bits(n)),
                // 24 with a value below 32, or a break outside of an item.
                _ => return Err(CborError::Invalid),
            },
        })
    }
}
