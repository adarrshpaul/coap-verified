//! The newer modules of the core with plain values in and out, for the TypeScript and Python
//! packages. Each package only has to translate a [`Value`], so both do exactly the same.
//!
//! [`call`] has the functions without a state. A [`Handle`] is one object with a state.

mod data;
#[cfg(feature = "dtls")]
mod dtls;
mod objects;

use coap_verified::cbor::{CborError, Value};
use coap_verified::oscore::OscoreError;
use coap_verified::senml::SenmlError;
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::{CoapError, Code, Message, MessageId, OptionNumber as N, Type};

pub use data::call;
#[cfg(feature = "dtls")]
pub use dtls::Dtls;
pub use objects::{algorithm, Handle};

/// The text for the user, and the response code that fits if the content came from a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub text: String,
    pub code: Option<&'static str>,
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn wrong(text: impl Into<String>) -> Error {
    Error {
        text: text.into(),
        code: None,
    }
}

pub fn bad_request(text: impl ToString) -> Error {
    Error {
        text: text.to_string(),
        code: Some("4.00"),
    }
}

impl From<CborError> for Error {
    fn from(e: CborError) -> Self {
        bad_request(e)
    }
}

impl From<CoapError> for Error {
    fn from(e: CoapError) -> Self {
        bad_request(e)
    }
}

impl From<SenmlError> for Error {
    fn from(e: SenmlError) -> Self {
        // RFC 8132 section 3.4.
        let code = match e {
            SenmlError::Syntax => "4.00",
            _ => "4.22",
        };
        Self {
            text: e.to_string(),
            code: Some(code),
        }
    }
}

impl From<OscoreError> for Error {
    fn from(e: OscoreError) -> Self {
        wrong(e.to_string())
    }
}

/// The arguments of one call. A missing one is the same as `Null`.
pub(crate) struct Args(std::vec::IntoIter<Value>);

impl Args {
    pub fn new(args: Value) -> Result<Self> {
        match args {
            Value::Array(a) => Ok(Self(a.into_iter())),
            _ => Err(wrong("the arguments must be a list")),
        }
    }

    pub fn value(&mut self) -> Value {
        self.0.next().unwrap_or(Value::Null)
    }

    pub fn bytes(&mut self) -> Result<Vec<u8>> {
        bytes(&self.value())
    }

    /// Random numbers and keys.
    pub fn exact<const N: usize>(&mut self) -> Result<[u8; N]> {
        let given = self.bytes()?;
        given
            .try_into()
            .map_err(|_| wrong(format!("{N} bytes are necessary")))
    }

    pub fn text(&mut self) -> Result<String> {
        text(&self.value())
    }

    pub fn number<T: TryFrom<i128>>(&mut self) -> Result<T> {
        number(&self.value())
    }

    pub fn numbers<T: TryFrom<i128>>(&mut self) -> Result<Vec<T>> {
        list(&self.value())?.iter().map(number).collect()
    }

    pub fn request(&mut self) -> Result<Request> {
        request_from(&self.value())
    }

    pub fn response(&mut self) -> Result<Response> {
        response_from(&self.value())
    }
}

pub(crate) fn bytes(v: &Value) -> Result<Vec<u8>> {
    let found = v.as_bytes().map(<[u8]>::to_vec);
    found.ok_or_else(|| wrong("bytes are necessary"))
}

pub(crate) fn text(v: &Value) -> Result<String> {
    let found = v.as_text().map(String::from);
    found.ok_or_else(|| wrong("a text is necessary"))
}

pub(crate) fn list(v: &Value) -> Result<&[Value]> {
    v.as_array().ok_or_else(|| wrong("a list is necessary"))
}

pub(crate) fn boolean(v: &Value) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(wrong("true or false is necessary")),
    }
}

/// JavaScript has one kind of number, so 5.0 is also a whole number.
pub(crate) fn number<T: TryFrom<i128>>(v: &Value) -> Result<T> {
    let whole = match v {
        Value::Float(x) if x.fract() == 0.0 && x.abs() < 9e15 => Some(*x as i128),
        _ => v.as_int(),
    };
    let found = whole.and_then(|n| T::try_from(n).ok());
    found.ok_or_else(|| wrong("a whole number in the correct range is necessary"))
}

pub(crate) fn float(v: &Value) -> Result<f64> {
    v.as_f64().ok_or_else(|| wrong("a number is necessary"))
}

/// The value of a text key. `Null` is the same as no value.
pub(crate) fn field<'a>(map: &'a Value, name: &str) -> Option<&'a Value> {
    let found = map
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(name));
    found.map(|(_, v)| v).filter(|v| **v != Value::Null)
}

pub(crate) fn optional<T>(
    map: &Value,
    name: &str,
    read: impl Fn(&Value) -> Result<T>,
) -> Result<Option<T>> {
    let named = |e: Error| Error {
        text: format!("{name}: {}", e.text),
        ..e
    };
    field(map, name).map(read).transpose().map_err(named)
}

pub(crate) fn needed<T>(map: &Value, name: &str, read: impl Fn(&Value) -> Result<T>) -> Result<T> {
    optional(map, name, read)?.ok_or_else(|| wrong(format!("{name} is necessary")))
}

/// Refuses a misspelled name: a setting without effect could open a door.
pub(crate) fn known_names(map: &Value, names: &[&str]) -> Result<()> {
    let all = map
        .as_map()
        .ok_or_else(|| wrong("named values are necessary"))?;
    for (key, _) in all {
        if !key.as_text().is_some_and(|k| names.contains(&k)) {
            return Err(wrong(format!("unknown name {key:?}")));
        }
    }
    Ok(())
}

/// Makes a map and leaves out what is `Null`.
pub(crate) fn map<const N: usize>(fields: [(&str, Value); N]) -> Value {
    let given = fields.into_iter().filter(|(_, v)| *v != Value::Null);
    Value::Map(given.map(|(k, v)| (k.into(), v)).collect())
}

pub(crate) fn int(n: impl Into<i128>) -> Value {
    Value::Int(n.into())
}

/// `u64::MAX` stands for "never".
pub(crate) fn time(at: Option<u64>) -> Value {
    at.filter(|t| *t != u64::MAX).map_or(Value::Null, int)
}

pub(crate) fn texts(all: impl IntoIterator<Item = String>) -> Value {
    Value::Array(all.into_iter().map(Value::Text).collect())
}

pub(crate) fn options_to(options: &[(u16, Vec<u8>)]) -> Value {
    let pair = |(n, v): &(u16, Vec<u8>)| Value::Array(vec![int(*n), v[..].into()]);
    Value::Array(options.iter().map(pair).collect())
}

pub(crate) fn options_from(v: &Value) -> Result<Vec<(u16, Vec<u8>)>> {
    let pair = |v: &Value| match list(v)? {
        [n, value] => Ok((number(n)?, bytes(value)?)),
        _ => Err(wrong("an option must be a number and bytes")),
    };
    list(v)?.iter().map(pair).collect()
}

pub(crate) fn request_to(r: &Request) -> Value {
    map([
        ("method", int(r.method.detail)),
        ("path", texts(r.path())),
        ("query", texts(r.query())),
        ("options", options_to(&r.options)),
        ("payload", r.payload[..].into()),
    ])
}

/// A request that the core accepted before, with all blocks joined.
pub(crate) fn request_from(v: &Value) -> Result<Request> {
    let mut m = Message::new(
        Type::Confirmable,
        Code::from_u8(needed(v, "method", number)?),
        0,
    );
    m.options = needed(v, "options", options_from)?;
    m.options
        .retain(|(n, _)| !matches!(*n, N::BLOCK1 | N::BLOCK2));
    m.payload = needed(v, "payload", bytes)?;
    let policy = Policy {
        recognize: m.options.iter().map(|(n, _)| *n).collect(),
        block_szx: None,
        ..Policy::default()
    };
    match accept(&m.to_vec()?, &policy) {
        Incoming::Request(r) => Ok(r),
        _ => Err(wrong("not a request")),
    }
}

pub(crate) fn response_to(r: &Response) -> Value {
    map([
        ("code", int(r.code.to_u8())),
        ("options", options_to(&r.options)),
        ("payload", r.payload[..].into()),
    ])
}

fn response_from(v: &Value) -> Result<Response> {
    Ok(Response {
        code: Code::from_u8(needed(v, "code", number)?),
        options: needed(v, "options", options_from)?,
        payload: needed(v, "payload", bytes)?,
    })
}

/// A message without an ID and a token: the client adds them.
pub(crate) fn message_to(m: &Message) -> Value {
    map([
        ("code", int(m.code.to_u8())),
        ("options", options_to(&m.options)),
        ("payload", m.payload[..].into()),
        ("confirmable", Value::Bool(m.msg_type == Type::Confirmable)),
    ])
}

pub(crate) fn message_from(v: &Value) -> Result<Message> {
    let confirmable = optional(v, "confirmable", boolean)?.unwrap_or(true);
    Ok(Message {
        msg_type: match confirmable {
            true => Type::Confirmable,
            false => Type::NonConfirmable,
        },
        code: Code::from_u8(needed(v, "code", number)?),
        message_id: MessageId(0),
        token: Vec::new(),
        options: needed(v, "options", options_from)?,
        payload: needed(v, "payload", bytes)?,
    })
}

/// Who pays for the memory of a peer of [`Endpoint`](coap_verified::endpoint::Endpoint) or
/// `DtlsServer`. A peer is a number, a space, and the name of the device or its address. The answer
/// is this name, or the network of this address. Then one client with many sessions or ports cannot
/// take the places of all others. Without a name, each peer is a different client.
pub fn owner(peer: &str) -> String {
    let name = peer.split_once(' ').map_or(peer, |(_, name)| name);
    let address = name.split('%').next().and_then(|a| a.parse().ok());
    match address {
        Some(a) => coap_verified::uri::network(a).to_string(),
        None if name.is_empty() => peer.into(),
        None => name.into(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn addresses_of_one_network_have_one_owner() {
        let owner = super::owner;
        assert_eq!(owner("1 2001:db8::1"), owner("2 2001:db8::2%en0"));
        assert_eq!(owner("1 192.0.2.1"), owner("192.0.2.1"));
        assert_ne!(owner("1 192.0.2.1"), owner("1 192.0.2.2"));
        assert_eq!(owner("7 the lamp"), owner("8 the lamp"));
        assert_ne!(owner("7 "), owner("8 "));
    }
}
