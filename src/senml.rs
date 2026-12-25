//! Sensor readings (SenML, RFC 8428) in JSON and CBOR, and how to read or change some of them with
//! FETCH, PATCH and iPATCH (RFC 8790).
//!
//! ```
//! use coap_verified::senml::{self, Format, Reading, Selector};
//!
//! let text = br#"[{"bn":"dev:1/","n":"temp","u":"Cel","v":22.3},{"n":"door","vb":true}]"#;
//! let records = senml::parse(text, Format::Json).unwrap();
//! assert_eq!(records[1].name, "dev:1/door");
//! assert_eq!(records[1].value, Some(Reading::Bool(true)));
//! assert_eq!(senml::write(&records, Format::Json).unwrap(), text);
//!
//! // FETCH for one record.
//! let wanted = Selector { name: "dev:1/temp".into(), time: None, unit: None };
//! assert_eq!(senml::fetch(&records, &[wanted]).len(), 1);
//! ```

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::cbor::Value;
use crate::json;

/// The two encodings. XML and EXI are not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Cbor,
}

impl Format {
    /// From a Content-Format: 110 and 112, or 320 and 322 for FETCH and PATCH.
    pub fn from_content_format(number: u16) -> Option<Self> {
        match number {
            110 | 320 => Some(Self::Json),
            112 | 322 => Some(Self::Cbor),
            _ => None,
        }
    }
}

/// The value of a record.
#[derive(Debug, Clone, PartialEq)]
pub enum Reading {
    Number(f64),
    Text(String),
    Bool(bool),
    Data(Vec<u8>),
}

/// One record with the base values already applied (section 4.6).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Record {
    pub name: String,
    pub unit: Option<String>,
    /// `None` only if there is a sum.
    pub value: Option<Reading>,
    pub sum: Option<f64>,
    /// Seconds. From 2^28 it is Unix time, below it is relative to now. `None` is the same as 0.
    pub time: Option<f64>,
    /// The next value comes at the latest after this number of seconds.
    pub update_time: Option<f64>,
    /// Fields that RFC 8428 does not define.
    pub more: Vec<(String, Value)>,
}

/// Which records a FETCH wants.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Selector {
    pub name: String,
    /// `None`: each time.
    pub time: Option<f64>,
    /// `None`: each unit.
    pub unit: Option<String>,
}

/// One step of a PATCH.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    /// Replaces the record that matches, or adds a new one.
    Set(Record),
    Remove(Selector),
}

/// The content does not obey RFC 8428 or RFC 8790. RFC 8132 recommends 4.00 for bytes that are not
/// JSON or CBOR, and 4.22 for the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenmlError {
    /// Not JSON or CBOR, or not a list of maps.
    Syntax,
    /// A field has the wrong type, or a number is not finite.
    Field,
    /// No name, or a character that section 4.5.1 does not permit.
    Name,
    /// Not exactly one value.
    Value,
    /// A newer version than 10, or two versions.
    Version,
    /// A field that the reader must understand. Its label ends with `_`.
    MustUnderstand,
    /// The FETCH has no record, or a record with a field that is not a name, time or unit.
    Fetch,
    /// One change matches several records.
    Ambiguous,
}

impl fmt::Display for SenmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "not a SenML list",
            Self::Field => "invalid SenML field",
            Self::Name => "invalid SenML name",
            Self::Value => "a SenML record needs one value",
            Self::Version => "unknown SenML version",
            Self::MustUnderstand => "unknown SenML field that is necessary",
            Self::Fetch => "a FETCH record can have only name, time and unit",
            Self::Ambiguous => "one PATCH record matches several records",
        })
    }
}

impl core::error::Error for SenmlError {}

type Result<T> = core::result::Result<T, SenmlError>;

/// RFC 8428 table 4.
const LABELS: [(&str, i128); 15] = [
    ("bver", -1),
    ("bn", -2),
    ("bt", -3),
    ("bu", -4),
    ("bv", -5),
    ("bs", -6),
    ("n", 0),
    ("u", 1),
    ("v", 2),
    ("vs", 3),
    ("vb", 4),
    ("s", 5),
    ("t", 6),
    ("ut", 7),
    ("vd", 8),
];

/// A record before the last checks.
struct Raw {
    record: Record,
    /// `"v": null`
    remove: bool,
    /// It has a field that a FETCH must not have.
    extra: bool,
}

/// Reads a pack. The records keep their order.
pub fn parse(bytes: &[u8], format: Format) -> Result<Vec<Record>> {
    let raw = read(bytes, format)?;
    let records = raw.into_iter().map(|raw| {
        if raw.record.more.iter().any(|(l, _)| l.ends_with('_')) {
            return Err(SenmlError::MustUnderstand);
        }
        if raw.remove {
            return Err(SenmlError::Value);
        }
        with_value(raw.record)
    });
    records.collect()
}

/// Reads the payload of a FETCH (RFC 8790 section 3.1).
pub fn parse_fetch(bytes: &[u8], format: Format) -> Result<Vec<Selector>> {
    let raw = read(bytes, format)?;
    if raw.is_empty() || raw.iter().any(|r| r.extra) {
        return Err(SenmlError::Fetch);
    }
    Ok(raw.into_iter().map(|r| selector(r.record)).collect())
}

/// Reads the payload of a PATCH or iPATCH (RFC 8790 section 3.2).
pub fn parse_patch(bytes: &[u8], format: Format) -> Result<Vec<Change>> {
    let changes = read(bytes, format)?.into_iter().map(|raw| {
        if raw.remove {
            return Ok(Change::Remove(selector(raw.record)));
        }
        with_value(raw.record).map(Change::Set)
    });
    changes.collect()
}

/// The records for a FETCH, in the order of `records`, each at most once.
pub fn fetch(records: &[Record], wanted: &[Selector]) -> Vec<Record> {
    let found = records.iter().filter(|r| {
        let mut wanted = wanted.iter();
        wanted.any(|w| matches(r, &w.name, w.time, w.unit.as_deref()))
    });
    found.cloned().collect()
}

/// Applies all changes, or none if one of them is not possible.
///
/// A change without a time or unit matches a record with any time or unit, the same as in a FETCH.
/// It is an error if it matches more than one.
pub fn patch(records: &mut Vec<Record>, changes: &[Change]) -> Result<()> {
    let mut new = records.clone();
    for change in changes {
        let (name, time, unit) = match change {
            Change::Set(r) => (&r.name, r.time, &r.unit),
            Change::Remove(s) => (&s.name, s.time, &s.unit),
        };
        let all = new.iter().enumerate();
        let mut found = all.filter(|(_, r)| matches(r, name, time, unit.as_deref()));
        let at = found.next().map(|(i, _)| i);
        if found.next().is_some() {
            return Err(SenmlError::Ambiguous);
        }
        match (change, at) {
            (Change::Set(r), Some(i)) => new[i] = r.clone(),
            (Change::Set(r), None) => new.push(r.clone()),
            (Change::Remove(_), Some(i)) => {
                new.remove(i);
            }
            (Change::Remove(_), None) => {}
        }
    }
    *records = new;
    Ok(())
}

/// Writes a pack. The common start of the names goes into a base name.
pub fn write(records: &[Record], format: Format) -> Result<Vec<u8>> {
    let changes = records.iter().map(|r| (r.clone(), false));
    emit(changes.collect(), format)
}

/// Writes the payload of a FETCH.
pub fn write_fetch(wanted: &[Selector], format: Format) -> Result<Vec<u8>> {
    if wanted.is_empty() {
        return Err(SenmlError::Fetch);
    }
    let records = wanted.iter().map(|s| (bare(s), false));
    emit(records.collect(), format)
}

/// Writes the payload of a PATCH or iPATCH.
pub fn write_patch(changes: &[Change], format: Format) -> Result<Vec<u8>> {
    let records = changes.iter().map(|c| match c {
        Change::Set(r) => (r.clone(), false),
        Change::Remove(s) => (bare(s), true),
    });
    emit(records.collect(), format)
}

fn bare(s: &Selector) -> Record {
    Record {
        name: s.name.clone(),
        time: s.time,
        unit: s.unit.clone(),
        ..Record::default()
    }
}

fn selector(r: Record) -> Selector {
    Selector {
        name: r.name,
        time: r.time,
        unit: r.unit,
    }
}

fn matches(r: &Record, name: &str, time: Option<f64>, unit: Option<&str>) -> bool {
    r.name == name
        && time.is_none_or(|t| t == r.time.unwrap_or(0.0))
        && (unit.is_none() || unit == r.unit.as_deref())
}

fn with_value(record: Record) -> Result<Record> {
    let there = record.value.is_some() || record.sum.is_some();
    there.then_some(record).ok_or(SenmlError::Value)
}

/// Section 4.5.1.
fn good_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"-:./_".contains(&b))
}

fn finite(x: f64) -> Result<f64> {
    x.is_finite().then_some(x).ok_or(SenmlError::Field)
}

fn number(value: &Value) -> Result<f64> {
    if let Value::Tag(4, parts) = value {
        // A decimal fraction: 10^exponent * mantissa.
        let parts = match parts.as_array() {
            Some([e, m]) => e.as_int().zip(m.as_int()),
            _ => None,
        };
        let (exponent, mantissa) = parts.ok_or(SenmlError::Field)?;
        // The conversion from text has the correct rounding.
        let x = format!("{mantissa}e{exponent}").parse();
        return finite(x.map_err(|_| SenmlError::Field)?);
    }
    finite(value.as_f64().ok_or(SenmlError::Field)?)
}

fn text(value: Value) -> Result<String> {
    match value {
        Value::Text(t) => Ok(t),
        _ => Err(SenmlError::Field),
    }
}

/// Adds a base value. `None` if there is neither.
fn plus(base: Option<f64>, own: Option<f64>) -> Result<Option<f64>> {
    match (base, own) {
        (None, None) => Ok(None),
        (base, own) => finite(base.unwrap_or(0.0) + own.unwrap_or(0.0)).map(Some),
    }
}

fn read(bytes: &[u8], format: Format) -> Result<Vec<Raw>> {
    let pack = match format {
        Format::Json => json::parse(bytes),
        Format::Cbor => Value::parse(bytes).ok(),
    };
    let Some(Value::Array(items)) = pack else {
        return Err(SenmlError::Syntax);
    };
    let (mut base_name, mut base_unit) = (String::new(), None);
    let (mut base_time, mut base_value, mut base_sum) = (None, None, None);
    let mut version = None;
    let mut all = Vec::new();
    for item in items {
        let Value::Map(fields) = item else {
            return Err(SenmlError::Syntax);
        };
        let mut r = Record::default();
        let (mut name, mut own_number) = (String::new(), None);
        let (mut remove, mut extra, mut values) = (false, false, 0);
        for (key, value) in fields {
            let label = match (&key, format) {
                (Value::Text(l), _) => {
                    let known = LABELS.iter().find(|(name, _)| name == l);
                    match (known, format) {
                        (Some((_, n)), Format::Json) => *n,
                        // Two spellings of one field would be two answers to one question.
                        (Some(_), Format::Cbor) => return Err(SenmlError::Field),
                        (None, _) => {
                            r.more.push((l.clone(), value));
                            extra = true;
                            continue;
                        }
                    }
                }
                (Value::Int(n), Format::Cbor) => *n,
                _ => return Err(SenmlError::Syntax),
            };
            extra |= matches!(label, -6 | -5 | -1 | 2..=5 | 7..);
            match label {
                -1 => {
                    let v = value.as_int().filter(|v| (1..=10).contains(v));
                    let v = v.ok_or(SenmlError::Version)?;
                    if version.is_some_and(|old| old != v)
                        || version.is_none() && !all.is_empty() && v != 10
                    {
                        return Err(SenmlError::Version);
                    }
                    version = Some(v);
                }
                -2 => base_name = text(value)?,
                -3 => base_time = Some(number(&value)?),
                -4 => base_unit = Some(text(value)?),
                -5 => base_value = Some(number(&value)?),
                -6 => base_sum = Some(number(&value)?),
                0 => name = text(value)?,
                1 => r.unit = Some(text(value)?),
                2 if value == Value::Null => {
                    remove = true;
                    values += 1;
                }
                2 => {
                    own_number = Some(number(&value)?);
                    values += 1;
                }
                3 => {
                    r.value = Some(Reading::Text(text(value)?));
                    values += 1;
                }
                4 => {
                    let Value::Bool(b) = value else {
                        return Err(SenmlError::Field);
                    };
                    r.value = Some(Reading::Bool(b));
                    values += 1;
                }
                5 => r.sum = Some(number(&value)?),
                6 => r.time = Some(number(&value)?),
                7 => r.update_time = Some(number(&value)?),
                8 => {
                    let data = match value {
                        Value::Bytes(b) => Some(b),
                        Value::Text(t) if format == Format::Json => json::from_base64(&t),
                        _ => None,
                    };
                    r.value = Some(Reading::Data(data.ok_or(SenmlError::Field)?));
                    values += 1;
                }
                // The table of numbers is complete, so this field cannot have a meaning.
                _ => {}
            }
        }
        if values > 1 {
            return Err(SenmlError::Value);
        }
        r.name = format!("{base_name}{name}");
        if !good_name(&r.name) {
            return Err(SenmlError::Name);
        }
        r.unit = r.unit.or_else(|| base_unit.clone());
        r.time = plus(base_time, r.time)?;
        if !remove {
            r.sum = plus(base_sum, r.sum)?;
            if r.value.is_none() {
                r.value = plus(base_value, own_number)?.map(Reading::Number);
            }
        }
        all.push(Raw {
            record: r,
            remove,
            extra,
        });
    }
    Ok(all)
}

/// Whole numbers are shorter as integers, and have the same value.
fn shortest(x: f64) -> Result<Value> {
    let whole = finite(x)? as i64;
    let exact = whole.unsigned_abs() < 1 << 53 && (whole as f64).to_bits() == x.to_bits();
    Ok(if exact {
        Value::Int(whole.into())
    } else {
        Value::Float(x)
    })
}

/// The start that all names have in common.
fn common_start(records: &[(Record, bool)]) -> usize {
    let [(first, _), others @ ..] = records else {
        return 0;
    };
    if others.is_empty() {
        return 0;
    }
    let common = |r: &Record| {
        let pairs = first.name.bytes().zip(r.name.bytes());
        pairs.take_while(|(a, b)| a == b).count()
    };
    others.iter().map(|(r, _)| common(r)).min().unwrap_or(0)
}

fn emit(records: Vec<(Record, bool)>, format: Format) -> Result<Vec<u8>> {
    if records.iter().any(|(r, _)| !good_name(&r.name)) {
        return Err(SenmlError::Name);
    }
    let start = common_start(&records);
    let mut pack = Vec::new();
    for (i, (r, remove)) in records.into_iter().enumerate() {
        let mut fields = Vec::new();
        let mut add = |label: i128, value: Value| {
            let name = LABELS.iter().find(|(_, n)| *n == label).map(|(l, _)| *l);
            let key = match (format, name) {
                (Format::Json, Some(name)) => name.into(),
                _ => Value::Int(label),
            };
            fields.push((key, value));
        };
        let (base, name) = r.name.split_at(start);
        if i == 0 && start > 0 {
            add(-2, base.into());
        }
        if !name.is_empty() {
            add(0, name.into());
        }
        if let Some(unit) = &r.unit {
            add(1, unit.as_str().into());
        }
        if let Some(t) = r.time {
            add(6, shortest(t)?);
        }
        match r.value {
            _ if remove => add(2, Value::Null),
            None => {}
            Some(Reading::Number(x)) => add(2, shortest(x)?),
            Some(Reading::Text(t)) => add(3, Value::Text(t)),
            Some(Reading::Bool(b)) => add(4, Value::Bool(b)),
            Some(Reading::Data(d)) if format == Format::Json => {
                add(8, Value::Text(json::to_base64(&d)));
            }
            Some(Reading::Data(d)) => add(8, Value::Bytes(d)),
        }
        if let Some(s) = r.sum {
            add(5, shortest(s)?);
        }
        if let Some(t) = r.update_time {
            add(7, shortest(t)?);
        }
        let more = r.more.into_iter().map(|(l, v)| (Value::Text(l), v));
        fields.extend(more);
        pack.push(Value::Map(fields));
    }
    let pack = Value::Array(pack);
    match format {
        Format::Cbor => Ok(pack.to_vec()),
        Format::Json => {
            let mut text = String::new();
            json::write(&pack, &mut text).ok_or(SenmlError::Field)?;
            Ok(text.into_bytes())
        }
    }
}
