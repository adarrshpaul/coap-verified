//! Several representations in one message (RFC 8710), Content-Format 62.
//!
//! ```
//! use coap_verified::multipart::{parse, write, Part};
//!
//! let parts = [Part { format: 0, body: Some(b"22 C".to_vec()) }];
//! let bytes = write(&parts);
//! assert_eq!(bytes, *b"\x82\x00\x4422 C");
//! assert_eq!(parse(&bytes).unwrap(), parts);
//! ```

use alloc::vec::Vec;

use crate::cbor::{CborError, Value};

/// One representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// A Content-Format, see [`content_format`](crate::content_format).
    pub format: u16,
    /// `None`: there is no representation at this time. An observed resource can say with it that
    /// the value comes later.
    pub body: Option<Vec<u8>>,
}

/// Reads all parts, or none if one of them is wrong (section 2).
pub fn parse(bytes: &[u8]) -> Result<Vec<Part>, CborError> {
    let Value::Array(items) = Value::parse(bytes)? else {
        return Err(CborError::Invalid);
    };
    let mut parts = Vec::new();
    let mut items = items.into_iter();
    while let Some(format) = items.next() {
        let format = format.as_int().and_then(|n| u16::try_from(n).ok());
        parts.push(Part {
            format: format.ok_or(CborError::Invalid)?,
            body: match items.next() {
                Some(Value::Bytes(b)) => Some(b),
                Some(Value::Null) => None,
                _ => return Err(CborError::Invalid),
            },
        });
    }
    Ok(parts)
}

pub fn write(parts: &[Part]) -> Vec<u8> {
    let items = parts.iter().flat_map(|p| {
        let body = p.body.clone().map_or(Value::Null, Value::Bytes);
        [Value::Int(p.format.into()), body]
    });
    Value::Array(items.collect()).to_vec()
}
