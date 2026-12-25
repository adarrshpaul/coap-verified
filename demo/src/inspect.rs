//! Shows each byte of a datagram, and which rule it breaks.
//!
//! The parser of the library decides if a datagram is valid. The walk here only finds the
//! positions, also in a damaged message, so that the page can mark the place.

use coap_verified::{
    decode_uint, BlockValue, CoapError, CoapPacket, Code, OptionNumber as N, Type,
};

use crate::quote;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub start: usize,
    pub end: usize,
    pub name: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// `error`: the parser refuses the datagram. `option`: a receiver must refuse or ignore an
    /// option. `note`: allowed, and worth to know.
    pub level: &'static str,
    pub rule: &'static str,
    pub text: String,
}

#[derive(Debug)]
pub struct Report {
    pub title: String,
    pub fields: Vec<Field>,
    pub problems: Vec<Problem>,
}

impl Report {
    pub fn valid(&self) -> bool {
        self.problems.iter().all(|p| p.level != "error")
    }

    pub fn to_json(&self) -> String {
        let fields: Vec<String> = self
            .fields
            .iter()
            .map(|f| {
                format!(
                    r#"{{"start":{},"end":{},"name":{},"text":{}}}"#,
                    f.start,
                    f.end,
                    quote(&f.name),
                    quote(&f.text)
                )
            })
            .collect();
        let problems: Vec<String> = self
            .problems
            .iter()
            .map(|p| {
                format!(
                    r#"{{"level":"{}","rule":"{}","text":{}}}"#,
                    p.level,
                    p.rule,
                    quote(&p.text)
                )
            })
            .collect();
        format!(
            r#"{{"title":{},"valid":{},"fields":[{}],"problems":[{}]}}"#,
            quote(&self.title),
            self.valid(),
            fields.join(","),
            problems.join(",")
        )
    }
}

fn rule(error: CoapError) -> &'static str {
    match error {
        CoapError::EmptyMessageWithContent => "RFC 7252, 4.1",
        CoapError::UnexpectedEof
        | CoapError::InvalidVersion(_)
        | CoapError::EmptyPayloadWithMarker => "RFC 7252, 3",
        CoapError::InvalidTokenLength(_) => "RFC 8974, 2.1",
        CoapError::InvalidBlock => "RFC 7959, 2.2",
        _ => "RFC 7252, 3.1",
    }
}

pub fn inspect(bytes: &[u8]) -> Report {
    let mut walk = Walk {
        bytes,
        at: 0,
        fields: Vec::new(),
    };
    let complete = walk.message().is_some();
    let rest = walk.at;
    let mut fields = walk.fields;
    if let Some(i) = fields.iter().position(|f| f.name == "Ciphertext") {
        if let Some(code) = fields[..i].iter_mut().find(|f| f.name == "Code") {
            code.text += ", the real one is encrypted";
        }
    }
    let mut problems = Vec::new();
    let title = match CoapPacket::parse(bytes) {
        Ok(p) => {
            check_options(&p, &mut problems);
            title(&p)
        }
        Err(e) => {
            problems.push(Problem {
                level: "error",
                rule: rule(e),
                text: e.to_string(),
            });
            "Not a valid CoAP message".into()
        }
    };
    if !complete && rest < bytes.len() {
        fields.push(Field {
            start: rest,
            end: bytes.len(),
            name: "Not readable".into(),
            text: "the parser stops here".into(),
        });
    }
    Report {
        title,
        fields,
        problems,
    }
}

fn title(p: &CoapPacket<'_>) -> String {
    let kind = match p.msg_type {
        Type::Confirmable => "Confirmable",
        Type::NonConfirmable => "Non-confirmable",
        Type::Acknowledgement => "Acknowledgement",
        Type::Reset => "Reset",
    };
    let secured = if p.option(N::OSCORE).is_some() {
        ", protected with OSCORE"
    } else {
        ""
    };
    if p.code.is_empty() {
        format!("{kind}, empty")
    } else {
        format!("{kind} {}{secured}", code(p.code))
    }
}

fn code(c: Code) -> String {
    match (c.name(), c.is_request()) {
        (Some(name), true) => name.to_string(),
        (Some(name), false) => format!("{c} {name}"),
        (None, _) => format!("{c}, unknown"),
    }
}

/// Section 5.4: a bad length or a repetition makes an option unknown. An unknown option is
/// refused if it is critical, and ignored if it is elective.
fn check_options(p: &CoapPacket<'_>, problems: &mut Vec<Problem>) {
    let mut earlier = None;
    for o in p.options().flatten() {
        let name = N::name(o.number).map_or(format!("Option {}", o.number), String::from);
        let effect = if N::is_critical(o.number) {
            "It is critical, so a receiver refuses the message"
        } else {
            "It is elective, so a receiver ignores the option"
        };
        let mut add = |rule, text: String| {
            problems.push(Problem {
                level: "option",
                rule,
                text: format!("{text}. {effect}."),
            });
        };
        match N::length_range(o.number) {
            None if N::name(o.number).is_none() => {
                add("RFC 7252, 5.4.1", format!("{name} is not known here"));
            }
            Some((min, max)) if !(min..=max).contains(&o.value.len()) => add(
                "RFC 7252, 5.4.3",
                format!(
                    "{name} has {} bytes, allowed are {min} to {max}",
                    o.value.len()
                ),
            ),
            _ if earlier == Some(o.number) && !N::is_repeatable(o.number) => {
                add("RFC 7252, 5.4.5", format!("{name} is here more than once"));
            }
            _ => {}
        }
        earlier = Some(o.number);
    }
}

struct Walk<'a> {
    bytes: &'a [u8],
    at: usize,
    fields: Vec<Field>,
}

impl<'a> Walk<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let part = self.bytes.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(part)
    }

    /// From `start` to the current position.
    fn field(&mut self, start: usize, name: impl Into<String>, text: impl Into<String>) {
        if start < self.at {
            self.fields.push(Field {
                start,
                end: self.at,
                name: name.into(),
                text: text.into(),
            });
        }
    }

    /// The value of a 4-bit field with its extension (sections 3 and 3.1).
    fn extended(&mut self, nibble: u8) -> Option<usize> {
        match nibble {
            0..=12 => Some(nibble.into()),
            13 => Some(usize::from(self.take(1)?[0]) + 13),
            14 => {
                let b = self.take(2)?;
                Some(usize::from(u16::from_be_bytes([b[0], b[1]])) + 269)
            }
            _ => None,
        }
    }

    /// `None`: the message is damaged at `self.at`.
    fn message(&mut self) -> Option<()> {
        let first = self.take(1)?[0];
        let kind = match first >> 4 & 3 {
            0 => "Confirmable: sent again until it is acknowledged",
            1 => "Non-confirmable: sent once",
            2 => "Acknowledgement",
            _ => "Reset",
        };
        let about = format!("version {}, {kind}", first >> 6);
        self.field(0, "Version, type, token length", about);
        let c = Code::from_u8(self.take(1)?[0]);
        self.field(
            1,
            "Code",
            if c.is_empty() {
                "0.00 Empty".into()
            } else {
                code(c)
            },
        );
        let id = self.take(2)?;
        let id = u16::from_be_bytes([id[0], id[1]]);
        self.field(2, "Message ID", format!("{id}, to recognize copies"));
        if first >> 6 != 1 {
            return None;
        }
        let start = self.at;
        let Some(len) = self.extended(first & 15) else {
            self.at = start;
            return None;
        };
        self.field(start, "Token length", format!("{len} bytes"));
        let start = self.at;
        self.take(len)?;
        self.field(start, "Token", "connects the answer to its question");

        let mut number = 0usize;
        let mut secured = false;
        while self.at < self.bytes.len() {
            let start = self.at;
            let b = self.take(1)?[0];
            if b == 0xff {
                if self.at == self.bytes.len() {
                    self.at = start;
                    return None;
                }
                self.field(start, "Payload marker", "always ff");
                let start = self.at;
                self.at = self.bytes.len();
                if secured && self.at - start > 8 {
                    self.at -= 8;
                    self.field(start, "Ciphertext", "the real code, options and content");
                    let start = self.at;
                    self.at = self.bytes.len();
                    self.field(start, "Authentication tag", "breaks if one bit changes");
                } else {
                    self.field(start, "Payload", text(&self.bytes[start..]));
                }
                return Some(());
            }
            let parts = (|| {
                let delta = self.extended(b >> 4)?;
                let len = self.extended(b & 15)?;
                let n = u16::try_from(number + delta).ok()?;
                Some((n, self.take(len)?))
            })();
            let Some((n, value)) = parts else {
                self.at = start;
                return None;
            };
            number = n.into();
            secured |= n == N::OSCORE;
            let name = N::name(n).map_or("Option".into(), String::from);
            self.field(start, format!("{name} (option {n})"), option_text(n, value));
        }
        Some(())
    }
}

fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) if !s.chars().any(char::is_control) => format!("\u{201c}{s}\u{201d}"),
        _ => format!("{} bytes", bytes.len()),
    }
}

fn option_text(number: u16, value: &[u8]) -> String {
    let uint = || decode_uint(value).map_or("not a number".into(), |n| n.to_string());
    match number {
        N::URI_PATH | N::URI_QUERY | N::URI_HOST | N::PROXY_URI | N::PROXY_SCHEME => text(value),
        N::OBSERVE => format!("number {}", uint()),
        N::CONTENT_FORMAT | N::ACCEPT => decode_uint(value)
            .and_then(|n| u16::try_from(n).ok())
            .and_then(coap_verified::content_format::media_type)
            .map_or(uint(), |(name, _)| name.into()),
        N::BLOCK1 | N::BLOCK2 => {
            BlockValue::decode(value).map_or("not a valid block".into(), |b| {
                let more = if b.more() {
                    "more follow"
                } else {
                    "the last one"
                };
                format!("block {}, {} bytes, {more}", b.num(), b.size())
            })
        }
        N::OSCORE => oscore_text(value),
        N::MAX_AGE => format!("{} seconds", uint()),
        _ if value.is_empty() => "no value".into(),
        _ => format!("{} bytes", value.len()),
    }
}

/// RFC 8613 section 6.1: flags, sequence number, context, key ID.
fn oscore_text(value: &[u8]) -> String {
    let Some((flags, rest)) = value.split_first() else {
        return "answers a protected request".into();
    };
    let n = usize::from(flags & 7);
    if n > 5 || rest.len() < n || flags & 0x10 != 0 {
        return format!("{} bytes", value.len());
    }
    let number = rest[..n].iter().fold(0u64, |a, b| a << 8 | u64::from(*b));
    if flags & 8 == 0 {
        format!("sequence number {number}")
    } else {
        format!("sequence number {number}, key ID {}", text(&rest[n..]))
    }
}
