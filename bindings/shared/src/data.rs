//! Functions without a state.

use coap_verified::ace::{
    read_revoked, token_hash, write_revoked, Claims, Grant, Login, Rights, TokenFor, TokenKey,
    TokenRequest,
};
use coap_verified::cbor::Value;
use coap_verified::multipart::{self, Part};
use coap_verified::oscore::Material;
use coap_verified::problem::{Problem, Text};
use coap_verified::senml::{self, Change, Format, Reading, Record, Selector};
use coap_verified::uri::{is_internal, Uri};
use coap_verified::{dns, Code, OptionNumber as N};

use crate::*;

const METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "FETCH", "PATCH", "IPATCH"];
const CREATED: &str = "created:";

/// Runs one function. `args` is a list.
pub fn call(name: &str, args: Value) -> Result<Value> {
    let mut a = Args::new(args)?;
    Ok(match name {
        "cbor.decode" => Value::parse(&a.bytes()?)?,
        "cbor.encode" => Value::Bytes(a.value().to_vec()),

        "senml.parse" => records_to(&senml::parse(&a.bytes()?, format(&a.value())?)?),
        "senml.write" => {
            let records = records_from(&a.value())?;
            Value::Bytes(senml::write(&records, format(&a.value())?)?)
        }
        "senml.fetch" => {
            let (records, wanted) = (records_from(&a.value())?, a.bytes()?);
            let wanted = senml::parse_fetch(&wanted, format(&a.value())?)?;
            records_to(&senml::fetch(&records, &wanted))
        }
        "senml.patch" => {
            let (mut records, changes) = (records_from(&a.value())?, a.bytes()?);
            let changes = senml::parse_patch(&changes, format(&a.value())?)?;
            senml::patch(&mut records, &changes)?;
            records_to(&records)
        }
        "senml.write_fetch" => {
            let wanted = a.value();
            let wanted: Result<Vec<_>> = list(&wanted)?.iter().map(selector_from).collect();
            Value::Bytes(senml::write_fetch(&wanted?, format(&a.value())?)?)
        }
        "senml.write_patch" => {
            let changes = a.value();
            let changes: Result<Vec<_>> = list(&changes)?.iter().map(change_from).collect();
            Value::Bytes(senml::write_patch(&changes?, format(&a.value())?)?)
        }

        "multipart.parse" => {
            let parts = multipart::parse(&a.bytes()?)?.into_iter().map(|p| {
                let body = p.body.map_or(Value::Null, Value::Bytes);
                Value::Array(vec![int(p.format), body])
            });
            Value::Array(parts.collect())
        }
        "multipart.write" => {
            let part = |v: &Value| match list(v)? {
                [f, Value::Null] => Ok(Part {
                    format: number(f)?,
                    body: None,
                }),
                [f, body] => Ok(Part {
                    format: number(f)?,
                    body: Some(bytes(body)?),
                }),
                _ => Err(wrong("a part must be a format and bytes")),
            };
            let parts: Result<Vec<_>> = list(&a.value())?.iter().map(part).collect();
            Value::Bytes(multipart::write(&parts?))
        }
        "problem.parse" => problem_to(Problem::parse(&a.bytes()?)?),
        "problem.write" => Value::Bytes(problem_from(&a.value())?.to_vec()),

        "dns.query" => {
            let (name, kind) = (a.text()?, a.number()?);
            let query = dns::query(&name, kind);
            Value::Bytes(query.ok_or_else(|| wrong("not a possible DNS name"))?)
        }
        "dns.question" => match dns::question(&a.request()?) {
            Ok(query) => map([("query", query.into())]),
            Err(r) => map([("response", response_to(&r))]),
        },
        "dns.request" => message_to(&dns::request(&a.bytes()?)),
        "dns.response" => response_to(&dns::response(&a.bytes()?, &a.bytes()?)),
        "dns.answer" => {
            let query = a.bytes()?;
            dns::answer(&query, &a.response()?).map_or(Value::Null, Value::Bytes)
        }

        "ace.issue" => {
            let (key, claims) = (TokenKey::new(&a.exact()?), claims_from(&a.value())?);
            Value::Bytes(key.issue(&claims, &a.exact()?))
        }
        "ace.read" => {
            let (key, token) = (TokenKey::new(&a.exact()?), a.bytes()?);
            let claims = key.read(&token);
            claims_to(claims.map_err(|e| wrong(format!("not a valid token: {e:?}")))?)
        }
        "ace.hash" => Value::Bytes(token_hash(&a.bytes()?)),
        "ace.write_revoked" => {
            let hashes: Result<Vec<_>> = list(&a.value())?.iter().map(bytes).collect();
            Value::Bytes(write_revoked(&hashes?))
        }
        "ace.read_revoked" => {
            let all = read_revoked(&a.bytes()?).ok_or_else(|| bad("not a list of tokens"))?;
            Value::Array(all.into_iter().map(Value::Bytes).collect())
        }
        "ace.parse_request" => {
            let r = TokenRequest::parse(&a.bytes()?).ok_or_else(|| bad("not a token request"))?;
            map([
                ("audience", r.audience.map_or(Value::Null, Value::Text)),
                ("rights", r.rights.map_or(Value::Null, |r| rights_to(&r))),
                ("known", r.known.map_or(Value::Null, Value::Bytes)),
            ])
        }
        "ace.write_request" => {
            let v = a.value();
            known_names(&v, &["audience", "rights", "known"])?;
            let request = TokenRequest {
                audience: optional(&v, "audience", text)?,
                rights: optional(&v, "rights", rights_from)?,
                known: optional(&v, "known", bytes)?,
            };
            Value::Bytes(request.to_vec())
        }
        "ace.refusal" => response_to(&TokenRequest::refusal(a.number()?)),
        "ace.grant" => {
            let v = a.value();
            known_names(&v, &["token", "seconds", "key"])?;
            let grant = Grant {
                token: needed(&v, "token", bytes)?,
                expires_in: optional(&v, "seconds", number)?,
                material: optional(&v, "key", material_from)?,
            };
            response_to(&grant.response())
        }
        "ace.update" => message_to(&Login::update(&a.bytes()?)),
        "ace.only" => rights_to(&rights_from(&a.value())?.only(&rights_from(&a.value())?)),

        "uri.options" => {
            let path = a.text()?;
            if !path.starts_with('/') {
                return Err(wrong("a path starts with /"));
            }
            let uri = Uri::parse(&format!("coap://h{path}"));
            options_to(&target(&uri.map_err(|e| wrong(e.to_string()))?))
        }
        "uri.parse" => {
            let uri = Uri::parse(&a.text()?).map_err(|e| wrong(e.to_string()))?;
            map([
                ("scheme", Value::Text(uri.scheme.clone())),
                ("host", Value::Text(uri.host.clone())),
                ("port", uri.port_or_default().map_or(Value::Null, int)),
                ("options", options_to(&uri.options())),
            ])
        }
        "uri.proxy" => {
            let uri = Uri::parse(&a.text()?).map_err(|e| wrong(e.to_string()))?;
            options_to(&uri.proxy_options())
        }
        "uri.internal" => {
            let ip = a.text()?.parse();
            Value::Bool(is_internal(ip.map_err(|_| wrong("not an IP address"))?))
        }
        _ => return Err(wrong(format!("no function {name}"))),
    })
}

fn bad(text: &str) -> Error {
    bad_request(text)
}

fn target(uri: &Uri) -> Vec<(u16, Vec<u8>)> {
    let path = uri
        .path
        .iter()
        .map(|p| (N::URI_PATH, p.clone().into_bytes()));
    let query = uri
        .query
        .iter()
        .map(|q| (N::URI_QUERY, q.clone().into_bytes()));
    path.chain(query).collect()
}

fn format(v: &Value) -> Result<Format> {
    let found = Format::from_content_format(number(v)?);
    found.ok_or_else(|| Error {
        text: "not a Content-Format of SenML in JSON or CBOR".into(),
        code: Some("4.15"),
    })
}

fn records_to(records: &[Record]) -> Value {
    let float = |x: Option<f64>| x.map_or(Value::Null, Value::Float);
    let one = |r: &Record| {
        let more = r
            .more
            .iter()
            .map(|(k, v)| (Value::Text(k.clone()), v.clone()));
        map([
            ("name", Value::Text(r.name.clone())),
            ("unit", r.unit.clone().map_or(Value::Null, Value::Text)),
            (
                "value",
                match r.value.clone() {
                    None => Value::Null,
                    Some(Reading::Number(x)) => Value::Float(x),
                    Some(Reading::Text(t)) => Value::Text(t),
                    Some(Reading::Bool(b)) => Value::Bool(b),
                    Some(Reading::Data(b)) => Value::Bytes(b),
                },
            ),
            ("sum", float(r.sum)),
            ("time", float(r.time)),
            ("update_time", float(r.update_time)),
            (
                "more",
                match r.more.is_empty() {
                    true => Value::Null,
                    false => Value::Map(more.collect()),
                },
            ),
        ])
    };
    Value::Array(records.iter().map(one).collect())
}

fn records_from(v: &Value) -> Result<Vec<Record>> {
    list(v)?.iter().map(record_from).collect()
}

fn record_from(v: &Value) -> Result<Record> {
    let names = [
        "name",
        "unit",
        "value",
        "sum",
        "time",
        "update_time",
        "more",
    ];
    known_names(v, &names)?;
    let reading = |v: &Value| {
        Ok(match v {
            Value::Text(t) => Reading::Text(t.clone()),
            Value::Bool(b) => Reading::Bool(*b),
            Value::Bytes(b) => Reading::Data(b.clone()),
            v => Reading::Number(float(v)?),
        })
    };
    let more = |v: &Value| {
        let all = v
            .as_map()
            .ok_or_else(|| wrong("named values are necessary"))?;
        all.iter().map(|(k, v)| Ok((text(k)?, v.clone()))).collect()
    };
    Ok(Record {
        name: needed(v, "name", text)?,
        unit: optional(v, "unit", text)?,
        value: optional(v, "value", reading)?,
        sum: optional(v, "sum", float)?,
        time: optional(v, "time", float)?,
        update_time: optional(v, "update_time", float)?,
        more: optional(v, "more", more)?.unwrap_or_default(),
    })
}

fn selector_from(v: &Value) -> Result<Selector> {
    known_names(v, &["name", "time", "unit"])?;
    Ok(Selector {
        name: needed(v, "name", text)?,
        time: optional(v, "time", float)?,
        unit: optional(v, "unit", text)?,
    })
}

/// `{ remove: selector }` or a record.
fn change_from(v: &Value) -> Result<Change> {
    Ok(match field(v, "remove") {
        Some(selector) => Change::Remove(selector_from(selector)?),
        None => Change::Set(record_from(v)?),
    })
}

fn problem_to(p: Problem) -> Value {
    let string = |s: Option<String>| s.map_or(Value::Null, Value::Text);
    let flag = |b: Option<bool>| b.map_or(Value::Null, Value::Bool);
    let long = |t: Option<Text>| {
        t.map_or(Value::Null, |t| match (&t.language, t.right_to_left) {
            (None, None) => Value::Text(t.text),
            _ => map([
                ("text", Value::Text(t.text)),
                ("language", string(t.language)),
                ("right_to_left", flag(t.right_to_left)),
            ]),
        })
    };
    let options = p
        .unprocessed_options
        .into_iter()
        .map(int)
        .collect::<Vec<_>>();
    let empty = |all: Vec<Value>| match all.is_empty() {
        true => Value::Null,
        false => Value::Array(all),
    };
    let more = p.more.into_iter().map(|(k, v)| Value::Array(vec![k, v]));
    map([
        ("title", long(p.title)),
        ("detail", long(p.detail)),
        ("instance", string(p.instance)),
        (
            "response_code",
            p.response_code.map_or(Value::Null, |c| int(c.to_u8())),
        ),
        ("base_uri", string(p.base_uri)),
        ("base_language", string(p.base_language)),
        ("base_right_to_left", flag(p.base_right_to_left)),
        ("unprocessed_options", empty(options)),
        ("more", empty(more.collect())),
    ])
}

fn problem_from(v: &Value) -> Result<Problem> {
    let names = [
        "title",
        "detail",
        "instance",
        "response_code",
        "base_uri",
        "base_language",
        "base_right_to_left",
        "unprocessed_options",
        "more",
    ];
    known_names(v, &names)?;
    let long = |v: &Value| match v {
        Value::Text(t) => Ok(t.as_str().into()),
        v => {
            known_names(v, &["text", "language", "right_to_left"])?;
            Ok(Text {
                text: needed(v, "text", text)?,
                language: optional(v, "language", text)?,
                right_to_left: optional(v, "right_to_left", boolean)?,
            })
        }
    };
    let pair = |v: &Value| match list(v)? {
        [k, v] => Ok((k.clone(), v.clone())),
        _ => Err(wrong("a key and a value are necessary")),
    };
    let code = optional(v, "response_code", number)?;
    let options = |v: &Value| list(v)?.iter().map(number).collect();
    let more = |v: &Value| list(v)?.iter().map(pair).collect();
    let problem = Problem {
        title: optional(v, "title", long)?,
        detail: optional(v, "detail", long)?,
        instance: optional(v, "instance", text)?,
        response_code: code.map(Code::from_u8),
        base_uri: optional(v, "base_uri", text)?,
        base_language: optional(v, "base_language", text)?,
        base_right_to_left: optional(v, "base_right_to_left", boolean)?,
        unprocessed_options: optional(v, "unprocessed_options", options)?.unwrap_or_default(),
        more: optional(v, "more", more)?.unwrap_or_default(),
    };
    match problem == Problem::default() {
        true => Err(wrong("a problem needs at least one field")),
        false => Ok(problem),
    }
}

/// `{ "/lamp": ["GET", "created:DELETE"] }`
fn rights_to(rights: &Rights) -> Value {
    let one = |(path, bits): (&str, u64)| {
        let names = |shift: usize, prefix: &'static str| {
            let set = METHODS
                .iter()
                .enumerate()
                .filter(move |(i, _)| bits >> (shift + i) & 1 == 1);
            set.map(move |(_, m)| format!("{prefix}{m}"))
        };
        (path.into(), texts(names(0, "").chain(names(32, CREATED))))
    };
    Value::Map(rights.iter().map(one).collect())
}

pub(crate) fn rights_from(v: &Value) -> Result<Rights> {
    let mut rights = Rights::default();
    for (path, methods) in v.as_map().ok_or_else(|| wrong("paths are necessary"))? {
        let path = text(path)?;
        if !path.starts_with('/') || Uri::parse(&format!("coap://h{path}")).is_err() {
            return Err(wrong(format!("not a path: {path}")));
        }
        for method in list(methods)? {
            let method = text(method)?;
            let (name, created) = match method.strip_prefix(CREATED) {
                Some(name) => (name, true),
                None => (method.as_str(), false),
            };
            let at = METHODS.iter().position(|m| *m == name);
            let at = at.ok_or_else(|| wrong(format!("no method {method}")))?;
            let code = [Code::from_u8(at as u8 + 1)];
            rights = match created {
                true => rights.allow_created(&path, &code),
                false => rights.allow(&path, &code),
            };
        }
    }
    Ok(rights)
}

fn material_from(v: &Value) -> Result<Material> {
    known_names(v, &["id", "secret"])?;
    let secret = needed(v, "secret", bytes)?;
    if secret.len() < 16 {
        return Err(wrong("the secret needs 16 random bytes"));
    }
    Ok(Material::new(&needed(v, "id", bytes)?, &secret))
}

const CLAIMS: [&str; 9] = [
    "issuer",
    "audience",
    "expires",
    "not_before",
    "issued",
    "id",
    "rights",
    "key",
    "known",
];

fn claims_from(v: &Value) -> Result<Claims> {
    known_names(v, &CLAIMS)?;
    let new = optional(v, "key", material_from)?.map(TokenFor::New);
    let known = optional(v, "known", bytes)?.map(TokenFor::Known);
    let ((Some(key), None) | (None, Some(key))) = (new, known) else {
        return Err(wrong("either key or known is necessary"));
    };
    Ok(Claims {
        issuer: optional(v, "issuer", text)?,
        audience: optional(v, "audience", text)?,
        expires: needed(v, "expires", number)?,
        not_before: optional(v, "not_before", number)?,
        issued: optional(v, "issued", number)?,
        id: optional(v, "id", bytes)?,
        rights: needed(v, "rights", rights_from)?,
        key,
    })
}

fn claims_to(c: Claims) -> Value {
    let string = |s: Option<String>| s.map_or(Value::Null, Value::Text);
    let (key, known) = match c.key {
        TokenFor::New(m) => {
            let key = map([("id", m.id[..].into()), ("secret", m.secret[..].into())]);
            (key, Value::Null)
        }
        TokenFor::Known(id) => (Value::Null, Value::Bytes(id)),
    };
    map([
        ("issuer", string(c.issuer)),
        ("audience", string(c.audience)),
        ("expires", int(c.expires)),
        ("not_before", c.not_before.map_or(Value::Null, int)),
        ("issued", c.issued.map_or(Value::Null, int)),
        ("id", c.id.map_or(Value::Null, Value::Bytes)),
        ("rights", rights_to(&c.rights)),
        ("key", key),
        ("known", known),
    ])
}
