//! DNS over CoAP (RFC 9953): a device asks for names with the encryption that it already has.
//!
//! The client uses [`query`], [`request`] and [`answer`]. The server uses [`question`], asks a DNS
//! server, and uses [`response`]. `examples/dns.rs` is a complete forwarder. Encrypt the messages,
//! for example with OSCORE: without it, others can read and change them.
//!
//! ```
//! use coap_verified::dns;
//! use coap_verified::server::{accept, Incoming, Policy};
//!
//! let query = dns::query("example.org", dns::AAAA).unwrap();
//! let sent = dns::request(&query).to_vec().unwrap();
//!
//! let Incoming::Request(r) = accept(&sent, &Policy::default()) else { panic!() };
//! assert_eq!(dns::question(&r).unwrap(), query);
//! // This DNS server does not answer.
//! let r = dns::response(&query, &[]);
//! assert_eq!(dns::answer(&query, &r).unwrap()[3] & 15, dns::SERVER_FAILURE);
//! ```

use alloc::vec;
use alloc::vec::Vec;

use crate::message::{Code, Type};
use crate::option::OptionNumber as N;
use crate::owned::Message;
use crate::server::{Request, Response};

/// `application/dns-message`
pub const DNS_MESSAGE: u16 = 553;
pub const A: u16 = 1;
pub const AAAA: u16 = 28;
pub const SERVER_FAILURE: u8 = 2;
pub const NOT_IMPLEMENTED: u8 = 4;
const SOA: u16 = 6;
/// Its "TTL" is not a time (RFC 6891 section 6.1.3).
const OPT: u16 = 41;
const HEADER: usize = 12;

/// A question for one name, for example [`AAAA`] of `example.org`. `None` if a part of the name is
/// empty or above 63 bytes, or the name is above 253 bytes.
pub fn query(name: &str, kind: u16) -> Option<Vec<u8>> {
    // ID 0, so that a cache sees equal questions. Recursion, one question.
    let mut out = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 {
        return None;
    }
    for label in name.split('.') {
        let len = u8::try_from(label.len()).ok()?;
        if !(1..=63).contains(&len) {
            return None;
        }
        out.push(len);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1]);
    Some(out)
}

/// The CoAP request for a DNS message. Its path is `/`. Add options for another one.
pub fn request(query: &[u8]) -> Message {
    let mut query = query.to_vec();
    query.iter_mut().take(2).for_each(|id| *id = 0);
    Message::new(Type::Confirmable, Code::FETCH, 0)
        .option_uint(N::CONTENT_FORMAT, DNS_MESSAGE.into())
        .option_uint(N::ACCEPT, DNS_MESSAGE.into())
        .payload(&query)
}

/// Server: the DNS question of a request. Send the response in `Err` as it is.
pub fn question(request: &Request) -> Result<&[u8], Response> {
    let fail = |code| Err(Response::new(code));
    let dns = |number| request.option_uint(number) == Some(DNS_MESSAGE.into());
    if request.method != Code::FETCH {
        return fail(Code::METHOD_NOT_ALLOWED);
    }
    if !dns(N::CONTENT_FORMAT) {
        return fail(Code::UNSUPPORTED_CONTENT_FORMAT);
    }
    if request.option(N::ACCEPT).is_some() && !dns(N::ACCEPT) {
        return fail(Code::NOT_ACCEPTABLE);
    }
    let query = &request.payload[..];
    let is_answer = query.get(2).is_some_and(|flags| flags & 0x80 != 0);
    if is_answer || Records::of(query).is_none() || query[4..6] != [0, 1] {
        return Err(Response::error(Code::BAD_REQUEST, "not a DNS query"));
    }
    if query[2] & 0x78 != 0 {
        return Err(failure(query, NOT_IMPLEMENTED));
    }
    Ok(query)
}

/// Server: the CoAP response for the answer of a DNS server.
///
/// A cache on the way keeps it only as long as all records are valid (section 4.3.2). If `answer`
/// is not a correct answer to `query`, also if it is empty, the client gets
/// [`SERVER_FAILURE`].
pub fn response(query: &[u8], answer: &[u8]) -> Response {
    let Some(times) = Records::of(answer).filter(|_| belongs(query, answer)) else {
        return failure(query, SERVER_FAILURE);
    };
    let age = times.iter().map(|t| t.valid).min().unwrap_or(0);
    let mut out = answer.to_vec();
    for time in &times {
        out[time.at..time.at + 4].copy_from_slice(&(time.ttl - age).to_be_bytes());
    }
    out[..2].copy_from_slice(&query[..2]);
    content(&out, age)
}

/// Client: the DNS answer, with the correct lifetimes. `None` if it does not belong to the query.
///
/// `response` must come from the server or a cache now: do not keep it for later.
pub fn answer(query: &[u8], response: &Response) -> Option<Vec<u8>> {
    let format = response.uint(N::CONTENT_FORMAT);
    let known = format.is_none_or(|f| f == DNS_MESSAGE.into());
    let mut out = response.payload.clone();
    if response.code != Code::CONTENT || !known || !belongs(query, &out) {
        return None;
    }
    let age = response.uint(N::MAX_AGE).unwrap_or(60);
    for time in Records::of(&out)? {
        let ttl = time.ttl.saturating_add(age).min(i32::MAX as u32);
        out[time.at..time.at + 4].copy_from_slice(&ttl.to_be_bytes());
    }
    out[..2].copy_from_slice(&query[..2]);
    Some(out)
}

fn content(dns: &[u8], age: u32) -> Response {
    Response::content(DNS_MESSAGE, dns).option_uint(N::MAX_AGE, age)
}

/// The question with an error, as a DNS server writes it.
fn failure(query: &[u8], code: u8) -> Response {
    let end = question_end(query).unwrap_or(0);
    let mut out = query[..end].to_vec();
    if end > 0 {
        out[2] = out[2] & 0x79 | 0x80;
        out[3] = 0x80 | code;
        out[6..HEADER].fill(0);
    }
    content(&out, 0)
}

/// True if this is an answer to the same question. DNS names have no difference between `a` and
/// `A`, and some servers change it.
fn belongs(query: &[u8], answer: &[u8]) -> bool {
    let end = question_end(query).unwrap_or(0);
    let same = |range: core::ops::Range<usize>| {
        let parts = query.get(range.clone()).zip(answer.get(range));
        parts.is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
    };
    end > 0 && answer.get(2).is_some_and(|f| f & 0x80 != 0) && same(4..6) && same(HEADER..end)
}

/// The end of the first question.
fn question_end(message: &[u8]) -> Option<usize> {
    let end = skip_name(message, HEADER)? + 4;
    (end <= message.len()).then_some(end)
}

fn skip_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *message.get(at)? {
            0 => return Some(at + 1),
            // The rest of the name is at an earlier place.
            0xc0.. => return (at + 2 <= message.len()).then_some(at + 2),
            len @ 1..=63 => at += 1 + usize::from(len),
            _ => return None,
        }
    }
}

/// The lifetime of one record, and where it is.
struct Records {
    at: usize,
    ttl: u32,
    /// How long the full answer is valid because of this record.
    valid: u32,
}

impl Records {
    /// `None` if the message is not correct up to its last byte.
    fn of(message: &[u8]) -> Option<Vec<Self>> {
        let word = |at: usize| {
            Some(u16::from_be_bytes([
                *message.get(at)?,
                *message.get(at + 1)?,
            ]))
        };
        let long = |at| Some(u32::from(word(at)?) << 16 | u32::from(word(at + 2)?));
        let mut at = HEADER;
        for _ in 0..word(4)? {
            at = skip_name(message, at)? + 4;
        }
        let (answers, authority, more) = (word(6)?, word(8)?, word(10)?);
        let mut all = Vec::new();
        for _ in 0..u32::from(answers) + u32::from(authority) + u32::from(more) {
            at = skip_name(message, at)?;
            let (kind, ttl, len) = (word(at)?, long(at + 4)?, word(at + 8)?);
            let data = at + 10;
            let end = data + usize::from(len);
            if kind != OPT {
                // RFC 2181 section 8: with the highest bit, it means 0.
                let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
                let mut valid = ttl;
                if kind == SOA && answers == 0 {
                    // RFC 2308 section 5: the last field says how long a name does not exist.
                    valid = valid.min(long(end.checked_sub(4).filter(|m| *m >= data)?)?);
                }
                let at = at + 4;
                all.push(Self { at, ttl, valid });
            }
            at = end;
        }
        (at == message.len()).then_some(all)
    }
}
