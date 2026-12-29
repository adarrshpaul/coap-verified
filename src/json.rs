//! JSON (RFC 8259) for SenML, with the value type of `cbor`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cbor::{Value, MAX_DEPTH};

/// `None` if the text is not one JSON value.
pub(crate) fn parse(text: &[u8]) -> Option<Value> {
    let mut reader = Reader {
        text: core::str::from_utf8(text).ok()?,
    };
    let value = reader.value(0)?;
    reader.space();
    reader.text.is_empty().then_some(value)
}

struct Reader<'a> {
    text: &'a str,
}

impl Reader<'_> {
    fn space(&mut self) {
        self.text = self.text.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    fn skip(&mut self, token: &str) -> bool {
        self.space();
        let rest = self.text.strip_prefix(token);
        self.text = rest.unwrap_or(self.text);
        rest.is_some()
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.space();
        match self.text.as_bytes().first()? {
            b'"' => self.string().map(Value::Text),
            b'[' => {
                self.skip("[");
                let mut items = Vec::new();
                if self.skip("]") {
                    return Some(Value::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.skip("]") {
                        return Some(Value::Array(items));
                    }
                    self.skip(",").then_some(())?;
                }
            }
            b'{' => {
                self.skip("{");
                let mut entries = Vec::new();
                let mut keys = alloc::collections::BTreeSet::new();
                if self.skip("}") {
                    return Some(Value::Map(entries));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    keys.insert(key.clone()).then_some(())?;
                    self.skip(":").then_some(())?;
                    entries.push((Value::Text(key), self.value(depth + 1)?));
                    if self.skip("}") {
                        return Some(Value::Map(entries));
                    }
                    self.skip(",").then_some(())?;
                }
            }
            b't' => self.skip("true").then_some(Value::Bool(true)),
            b'f' => self.skip("false").then_some(Value::Bool(false)),
            b'n' => self.skip("null").then_some(Value::Null),
            _ => self.number(),
        }
    }

    fn number(&mut self) -> Option<Value> {
        let bytes = self.text.as_bytes();
        let digits = |from: usize| {
            let rest = bytes.get(from..).unwrap_or_default();
            rest.iter().take_while(|b| b.is_ascii_digit()).count()
        };
        let start = usize::from(bytes.first() == Some(&b'-'));
        let whole = digits(start);
        // A number has no zeros in front.
        if whole == 0 || whole > 1 && bytes[start] == b'0' {
            return None;
        }
        let mut end = start + whole;
        let mut integer = true;
        if bytes.get(end) == Some(&b'.') {
            let count = digits(end + 1);
            (count > 0).then_some(())?;
            end += 1 + count;
            integer = false;
        }
        if matches!(bytes.get(end), Some(b'e' | b'E')) {
            let sign = usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
            let count = digits(end + 1 + sign);
            (count > 0).then_some(())?;
            end += 1 + sign + count;
            integer = false;
        }
        let (number, rest) = self.text.split_at(end);
        self.text = rest;
        // Integers that CBOR can also write. Larger ones become a floating-point number.
        // `-0` keeps its sign as a floating-point number: the integer 0 has none.
        let minus_zero = |n: &i128| *n == 0 && number.starts_with('-');
        let exact = number
            .parse::<i128>()
            .ok()
            .filter(|n| integer && !minus_zero(n));
        if let Some(n) = exact.filter(|n| (-(1 << 64)..1 << 64).contains(n)) {
            return Some(Value::Int(n));
        }
        let x: f64 = number.parse().ok()?;
        x.is_finite().then_some(Value::Float(x))
    }

    fn string(&mut self) -> Option<String> {
        let mut chars = self.text.strip_prefix('"')?.chars();
        let mut out = String::new();
        let hex = |chars: &mut core::str::Chars<'_>| {
            (0..4).try_fold(0, |n, _| Some(n << 4 | chars.next()?.to_digit(16)?))
        };
        loop {
            match chars.next()? {
                '"' => break,
                '\\' => out.push(match chars.next()? {
                    c @ ('"' | '\\' | '/') => c,
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'u' => {
                        let mut code = hex(&mut chars)?;
                        if (0xd800..0xdc00).contains(&code) {
                            chars = chars.as_str().strip_prefix("\\u")?.chars();
                            let low = hex(&mut chars)?.checked_sub(0xdc00)?;
                            (low < 0x400).then_some(())?;
                            code = 0x10000 + ((code - 0xd800) << 10 | low);
                        }
                        char::from_u32(code)?
                    }
                    _ => return None,
                }),
                c if c < ' ' => return None,
                c => out.push(c),
            }
        }
        self.text = chars.as_str();
        Some(out)
    }
}

/// `None` for a value that JSON does not have.
pub(crate) fn write(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Int(n) => out.push_str(&format!("{n}")),
        Value::Float(x) if x.is_finite() => {
            let size = if *x < 0.0 { -*x } else { *x };
            // Without an exponent, 1e300 has 301 digits.
            if size != 0.0 && !(1e-5..1e17).contains(&size) {
                out.push_str(&format!("{x:e}"));
            } else {
                out.push_str(&format!("{x}"));
            }
        }
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Null => out.push_str("null"),
        Value::Text(t) => write_text(t, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out)?;
            }
            out.push(']');
        }
        Value::Map(entries) => {
            out.push('{');
            for (i, (key, item)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_text(key.as_text()?, out);
                out.push(':');
                write(item, out)?;
            }
            out.push('}');
        }
        _ => return None,
    }
    Some(())
}

fn write_text(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 with the URL alphabet and without padding (RFC 4648 section 5).
pub(crate) fn to_base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes(group);
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * i) & 63) as usize;
            out.push(char::from(ALPHABET[index]));
        }
    }
    out
}

/// `None` also for unused bits that are not zero: each text has only one form.
pub(crate) fn from_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let mut n = 0;
        for i in 0..4 {
            let index = match chunk.get(i) {
                Some(c) => ALPHABET.iter().position(|a| a == c)? as u32,
                None => 0,
            };
            n = n << 6 | index;
        }
        let bytes = &n.to_be_bytes()[1..];
        let len = chunk.len().checked_sub(1).filter(|len| *len > 0)?;
        bytes[len..].iter().all(|b| *b == 0).then_some(())?;
        out.extend_from_slice(&bytes[..len]);
    }
    Some(out)
}
