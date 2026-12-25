//! Error messages that a program can read (Concise Problem Details, RFC 9290).
//!
//! ```
//! use coap_verified::problem::Problem;
//! use coap_verified::Code;
//!
//! let problem = Problem {
//!     title: Some("The door is open".into()),
//!     detail: Some("Close it before you lock it.".into()),
//!     ..Problem::default()
//! };
//! let response = problem.response(Code::CONFLICT);
//! assert_eq!(Problem::parse(&response.payload).unwrap(), problem);
//! ```

use alloc::string::String;
use alloc::vec::Vec;

use crate::cbor::{CborError, Value};
use crate::content_format::PROBLEM_DETAILS;
use crate::message::Code;
use crate::server::Response;

/// Text, with its language if it is known.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Text {
    pub text: String,
    /// For example `en` or `pt-BR`.
    pub language: Option<String>,
    /// Use it only together with `language`.
    pub right_to_left: Option<bool>,
}

impl From<&str> for Text {
    fn from(text: &str) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }
}

/// Section 2. Each field is optional.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Problem {
    /// A short text that is the same each time.
    pub title: Option<Text>,
    /// What happened this time.
    pub detail: Option<Text>,
    /// A URI reference for this one problem.
    pub instance: Option<String>,
    /// The code of the first server, if a proxy changed it.
    pub response_code: Option<Code>,
    pub base_uri: Option<String>,
    pub base_language: Option<String>,
    pub base_right_to_left: Option<bool>,
    /// The numbers of the options that the server did not understand.
    pub unprocessed_options: Vec<u16>,
    /// Everything else: a registered number or a URI, and a map with details.
    pub more: Vec<(Value, Value)>,
}

impl Problem {
    /// Unknown entries go to [`more`](Self::more), as section 2 permits.
    pub fn parse(bytes: &[u8]) -> Result<Self, CborError> {
        let mut problem = Self::default();
        let Value::Map(entries) = Value::parse(bytes)? else {
            return Err(CborError::Invalid);
        };
        if entries.is_empty() {
            return Err(CborError::Invalid);
        }
        for (key, value) in entries {
            match key {
                Value::Int(-1) => problem.title = Some(read_text(value)?),
                Value::Int(-2) => problem.detail = Some(read_text(value)?),
                Value::Int(-3) => problem.instance = Some(string(value)?),
                Value::Int(-4) => {
                    let code = value.as_int().and_then(|n| u8::try_from(n).ok());
                    let code = code.ok_or(CborError::Invalid)?;
                    problem.response_code = Some(Code::from_u8(code));
                }
                Value::Int(-5) => problem.base_uri = Some(string(value)?),
                Value::Int(-6) => problem.base_language = Some(language(value)?),
                Value::Int(-7) => problem.base_right_to_left = direction(&value)?,
                Value::Int(-8) => {
                    let numbers = match &value {
                        Value::Array(a) if a.len() > 1 => a,
                        Value::Int(_) => core::slice::from_ref(&value),
                        _ => return Err(CborError::Invalid),
                    };
                    let number = |v: &Value| u16::try_from(v.as_int()?).ok();
                    let numbers = numbers.iter().map(number).collect::<Option<_>>();
                    problem.unprocessed_options = numbers.ok_or(CborError::Invalid)?;
                }
                key => problem.more.push((key, value)),
            }
        }
        Ok(problem)
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut map = Vec::new();
        let mut add = |key: i128, value: Option<Value>| {
            if let Some(value) = value {
                map.push((Value::Int(key), value));
            }
        };
        let string = |s: &Option<String>| s.as_deref().map(Value::from);
        add(-1, self.title.as_ref().map(write_text));
        add(-2, self.detail.as_ref().map(write_text));
        add(-3, string(&self.instance));
        let code = self.response_code.map(|c| Value::Int(c.to_u8().into()));
        add(-4, code);
        add(-5, string(&self.base_uri));
        add(-6, string(&self.base_language));
        add(-7, self.base_right_to_left.map(Value::Bool));
        let numbers = self.unprocessed_options.iter();
        let mut numbers: Vec<_> = numbers.map(|n| Value::Int((*n).into())).collect();
        if numbers.len() > 1 {
            add(-8, Some(Value::Array(numbers)));
        } else {
            add(-8, numbers.pop());
        }
        map.extend(self.more.iter().cloned());
        Value::Map(map).to_vec()
    }

    /// A response with this content. An empty problem gives an empty payload, because the format
    /// has no empty form.
    pub fn response(&self, code: Code) -> Response {
        if *self == Self::default() {
            return Response::new(code);
        }
        Response {
            code,
            ..Response::content(PROBLEM_DETAILS, &self.to_vec())
        }
    }
}

fn string(value: Value) -> Result<String, CborError> {
    match value {
        Value::Text(t) => Ok(t),
        _ => Err(CborError::Invalid),
    }
}

/// `[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})*` (appendix A.2).
fn language(value: Value) -> Result<String, CborError> {
    let tag = string(value)?;
    let good = tag.split('-').enumerate().all(|(i, part)| {
        let right = |b: u8| b.is_ascii_alphabetic() || i > 0 && b.is_ascii_digit();
        (1..=8).contains(&part.len()) && part.bytes().all(right)
    });
    good.then_some(tag).ok_or(CborError::Invalid)
}

fn direction(value: &Value) -> Result<Option<bool>, CborError> {
    match value {
        Value::Bool(b) => Ok(Some(*b)),
        Value::Null => Ok(None),
        _ => Err(CborError::Invalid),
    }
}

/// Text, or tag 38 with a language (appendix A).
fn read_text(value: Value) -> Result<Text, CborError> {
    let parts = match value {
        Value::Tag(38, parts) => *parts,
        other => return Ok(string(other)?.as_str().into()),
    };
    let Value::Array(parts) = parts else {
        return Err(CborError::Invalid);
    };
    let mut parts = parts.into_iter();
    let (Some(tag), Some(text), rtl, None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CborError::Invalid);
    };
    Ok(Text {
        text: string(text)?,
        language: Some(language(tag)?),
        right_to_left: direction(&rtl.unwrap_or(Value::Null))?,
    })
}

fn write_text(text: &Text) -> Value {
    let content = Value::from(text.text.as_str());
    let Some(language) = &text.language else {
        return content;
    };
    let mut parts = [Value::from(language.as_str()), content].to_vec();
    parts.extend(text.right_to_left.map(Value::Bool));
    Value::Tag(38, Value::Array(parts).into())
}
