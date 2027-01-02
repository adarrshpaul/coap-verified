//! Objects with a state.

use std::collections::BTreeMap;

use coap_verified::ace::{Access, Grant, Guard, Login, Settings as GuardSettings, TokenKey};
use coap_verified::cbor::Value;
use coap_verified::client::{Client, ClientEvent, RequestId};
use coap_verified::connection::{
    Connection, ConnectionEvent, Limits, RequestId as ConnRequestId, Ticket,
};
use coap_verified::endpoint::ExchangeId;
use coap_verified::oscore::{Algorithm, Binding, Context, State};
use coap_verified::proxy::{Action, Proxy, Settings as ProxySettings};
use coap_verified::rd::{
    Answer, Directory, Registrant, Sender, Settings as DirectorySettings, Simple,
};
use coap_verified::renew;
use coap_verified::server::{Policy, Request};
use coap_verified::stateless::Tokens;
use coap_verified::uri::network;

use crate::data::rights_from;
use crate::*;

/// Things that the other language names with a number. It must `forget` each one.
struct Kept<T> {
    all: BTreeMap<u64, T>,
    next: u64,
}

impl<T> Default for Kept<T> {
    fn default() -> Self {
        Self {
            all: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<T> Kept<T> {
    fn add(&mut self, item: T) -> Value {
        self.next += 1;
        self.all.insert(self.next, item);
        int(self.next)
    }

    fn get(&mut self, id: u64) -> Result<&mut T> {
        self.all
            .get_mut(&id)
            .ok_or_else(|| wrong("this request is over"))
    }
}

enum Kind {
    Client(Client),
    Directory(Directory, Kept<Simple>),
    Registrant(Registrant),
    Guard(Guard, Kept<Access>),
    Login(Option<Login>, Option<Context>, Kept<Binding>),
    RenewClient(renew::Client, Kept<renew::Binding>),
    RenewServer(renew::Server, Kept<renew::Binding>),
    Proxy(Box<Proxy<String, String>>, BTreeMap<u64, Request>),
    Connection(Box<Connection>),
    Tokens(Tokens),
    #[cfg(feature = "dtls")]
    Dtls(crate::Dtls),
}

/// One object.
pub struct Handle(Kind);

impl Handle {
    pub fn new(kind: &str, args: Value) -> Result<Self> {
        #[cfg(feature = "dtls")]
        if kind.starts_with("dtls.") {
            return Ok(Self(Kind::Dtls(crate::Dtls::new(kind, args)?)));
        }
        let mut a = Args::new(args)?;
        Ok(Self(match kind {
            "client" => {
                let client = Client::new(u64::from_be_bytes(a.exact()?), a.number()?);
                Kind::Client(client.recognize(&a.numbers()?))
            }
            "directory" => {
                let (v, seed) = (a.value(), u64::from_be_bytes(a.exact()?));
                let names = [
                    "max_registrations",
                    "max_per_owner",
                    "max_bytes",
                    "keep_ms",
                    "fresh",
                ];
                known_names(&v, &names)?;
                let d = DirectorySettings::default();
                let or = |name, other| Ok::<_, Error>(optional(&v, name, number)?.unwrap_or(other));
                let settings = DirectorySettings {
                    max_registrations: or("max_registrations", d.max_registrations)?,
                    max_per_owner: or("max_per_owner", d.max_per_owner)?,
                    max_bytes: or("max_bytes", d.max_bytes)?,
                    keep_ms: optional(&v, "keep_ms", number)?.unwrap_or(d.keep_ms),
                    fresh: optional(&v, "fresh", boolean)?.unwrap_or(d.fresh),
                };
                Kind::Directory(Directory::new(settings, seed), Kept::default())
            }
            "registrant" => {
                let mut device = Registrant::new(&a.text()?, a.number()?, &a.text()?);
                for parameter in list(&a.value())? {
                    device = device.parameter(&text(parameter)?);
                }
                Kind::Registrant(device)
            }
            "guard" => {
                let (key, v) = (TokenKey::new(&a.exact()?), a.value());
                let names = [
                    "audience",
                    "issuer",
                    "token_address",
                    "public",
                    "max_logins",
                    "max_revoked",
                ];
                known_names(&v, &names)?;
                let d = GuardSettings::default();
                let settings = GuardSettings {
                    audience: needed(&v, "audience", text)?,
                    issuer: optional(&v, "issuer", text)?,
                    token_address: optional(&v, "token_address", text)?,
                    public: optional(&v, "public", rights_from)?.unwrap_or_default(),
                    max_logins: optional(&v, "max_logins", number)?.unwrap_or(d.max_logins),
                    max_revoked: optional(&v, "max_revoked", number)?.unwrap_or(d.max_revoked),
                };
                Kind::Guard(Guard::new(settings, key), Kept::default())
            }
            "login" => {
                let grant = Grant::parse(&a.bytes()?);
                let grant = grant.ok_or_else(|| wrong("not an answer with a token"))?;
                let login = Login::new(&grant, &a.bytes()?, a.exact()?);
                let login = login.ok_or_else(|| wrong("no key, or an ID above 7 bytes"))?;
                Kind::Login(Some(login), None, Kept::default())
            }
            "oscore" => {
                let (secret, salt) = (secret(&mut a)?, a.bytes()?);
                let (own, other) = (a.bytes()?, a.bytes()?);
                // This side is only a client, so the replay window of a server has no meaning.
                let state = State {
                    sender_sequence: a.number()?,
                    ..State::default()
                };
                let chosen = algorithm_of(&mut a)?;
                let mut context =
                    Context::with_algorithm(chosen, &secret, &salt, &own, &other, None)?;
                context.restore(state, [0; 8]);
                Kind::Login(None, Some(context), Kept::default())
            }
            "renew.client" => {
                let (keys, random) = (keys(&mut a)?, a.exact()?);
                let client = renew::Client::new(keys.algorithm(algorithm_of(&mut a)?), random)?;
                Kind::RenewClient(client, Kept::default())
            }
            "renew.server" => {
                let (keys, random) = (keys(&mut a)?, a.exact()?);
                let server = renew::Server::new(keys.algorithm(algorithm_of(&mut a)?), random)?;
                Kind::RenewServer(server, Kept::default())
            }
            "proxy" => Kind::Proxy(
                Box::new(Proxy::new(
                    proxy_settings(&a.value())?,
                    u128::from_be_bytes(a.exact()?),
                )),
                BTreeMap::new(),
            ),
            "connection.tcp" => Kind::Connection(new_connection(Connection::new, &a.value())?),
            "connection.ws" => Kind::Connection(new_connection(Connection::new_ws, &a.value())?),
            "tokens" => Kind::Tokens(Tokens::new(&a.exact()?, a.number()?)),
            _ => return Err(wrong(format!("no object {kind}"))),
        }))
    }

    pub fn call(&mut self, name: &str, args: Value) -> Result<Value> {
        let a = Args::new(args)?;
        match &mut self.0 {
            Kind::Client(c) => client(c, name, a),
            Kind::Directory(d, kept) => directory(d, kept, name, a),
            Kind::Registrant(r) => registrant(r, name, a),
            Kind::Guard(g, kept) => guard(g, kept, name, a),
            Kind::Login(l, context, kept) => login(l, context, kept, name, a),
            Kind::RenewClient(c, kept) => renew_client(c, kept, name, a),
            Kind::RenewServer(s, kept) => renew_server(s, kept, name, a),
            Kind::Proxy(p, open) => proxy(p, open, name, a),
            Kind::Connection(c) => connection(c, name, a),
            Kind::Tokens(t) => tokens(t, name, a),
            #[cfg(feature = "dtls")]
            Kind::Dtls(d) => d.run(name, a),
        }
    }
}

fn unknown(name: &str) -> Result<Value> {
    Err(wrong(format!("no function {name}")))
}

fn secret(a: &mut Args) -> Result<Vec<u8>> {
    let secret = a.bytes()?;
    match secret.len() {
        0..16 => Err(wrong("the secret needs 16 random bytes")),
        _ => Ok(secret),
    }
}

/// The names of the COSE registry. No name is the mandatory one.
pub fn algorithm(name: Option<&str>) -> Result<Algorithm> {
    Ok(match name.unwrap_or("AES-CCM-16-64-128") {
        "AES-CCM-16-64-128" => Algorithm::AesCcm16_64_128,
        "AES-CCM-16-64-256" => Algorithm::AesCcm16_64_256,
        "AES-CCM-16-128-128" => Algorithm::AesCcm16_128_128,
        "AES-CCM-16-128-256" => Algorithm::AesCcm16_128_256,
        "A128GCM" => Algorithm::A128Gcm,
        "A256GCM" => Algorithm::A256Gcm,
        "ChaCha20/Poly1305" => Algorithm::ChaCha20Poly1305,
        other => return Err(wrong(format!("unknown algorithm {other:?}"))),
    })
}

fn algorithm_of(a: &mut Args) -> Result<Algorithm> {
    match a.value() {
        Value::Null | Value::Simple(23) => algorithm(None),
        name => algorithm(Some(&text(&name)?)),
    }
}

fn keys(a: &mut Args) -> Result<renew::Keys> {
    let (secret, salt, own, other) = (secret(a)?, a.bytes()?, a.bytes()?, a.bytes()?);
    Ok(renew::Keys::new(&secret, &salt, &own, &other))
}

fn policy(recognize: Vec<u16>) -> Policy {
    Policy {
        recognize,
        ..Policy::default()
    }
}

/// Each function returns what to do now: `{ send, events, at }`.
fn client(c: &mut Client, name: &str, mut a: Args) -> Result<Value> {
    let mut id = Value::Null;
    match name {
        "send" => {
            let message = message_from(&a.value())?;
            id = int(c.send(message, a.number()?).0);
        }
        "receive" => c.receive(&a.bytes()?, a.number()?),
        "cancel" => c.cancel(RequestId(a.number()?), a.number()?),
        "poll" => c.poll(a.number()?),
        _ => return unknown(name),
    }
    let mut send = Vec::new();
    while let Some(bytes) = c.transmit() {
        send.push(Value::Bytes(bytes));
    }
    let mut events = Vec::new();
    while let Some(event) = c.event() {
        let (id, kind, response) = match event {
            ClientEvent::Response(id, r) => (id, "response", response_to(&r)),
            ClientEvent::Rejected(id) => (id, "rejected", Value::Null),
            ClientEvent::TimedOut(id) => (id, "timeout", Value::Null),
            ClientEvent::Failed(id) => (id, "failed", Value::Null),
            ClientEvent::Stale(id) => (id, "stale", Value::Null),
        };
        events.push(map([
            ("id", int(id.0)),
            ("kind", kind.into()),
            ("response", response),
        ]));
    }
    Ok(map([
        ("id", id),
        ("send", Value::Array(send)),
        ("events", Value::Array(events)),
        ("at", time(c.next_deadline())),
    ]))
}

fn directory(d: &mut Directory, kept: &mut Kept<Simple>, name: &str, mut a: Args) -> Result<Value> {
    // `handle` answers a request. `finish` ends a simple registration with the links of the device.
    if name == "handle" || name == "finish" {
        let what = a.value();
        let (owner, base) = (a.bytes()?, a.text()?);
        let link = match a.value() {
            Value::Null => None,
            v => Some(number(&v)?),
        };
        let sender = Sender {
            owner: &owner,
            base: &base,
            link,
        };
        let now = a.number()?;
        if name == "finish" {
            let simple = kept.all.remove(&number(&what)?);
            let simple = simple.ok_or_else(|| wrong("this request is over"))?;
            let response = d.finish(simple, &a.bytes()?, &sender, now);
            return Ok(response_to(&response));
        }
        return Ok(match d.handle(&request_from(&what)?, &sender, now) {
            Answer::NotHere => Value::Null,
            Answer::Response(r) => map([("response", response_to(&r))]),
            Answer::Fetch(simple) => map([("fetch", kept.add(simple))]),
        });
    }
    Ok(match name {
        "forget" => {
            kept.all.remove(&a.number()?);
            Value::Null
        }
        "links" => Directory::LINKS.into(),
        "version" => int(d.version()),
        "size" => int(d.len() as u64),
        "deadline" => time(d.next_deadline(a.number()?)),
        "poll" => Value::Bool(d.poll(a.number()?, a.number()?)),
        _ => return unknown(name),
    })
}

fn tokens(t: &mut Tokens, name: &str, mut a: Args) -> Result<Value> {
    let (server, data, now) = (a.bytes()?, a.bytes()?, a.number()?);
    let result = match name {
        "seal" => t.seal(&server, &data, now),
        "open" => t.open(&server, &data, now),
        _ => return unknown(name),
    };
    Ok(result.map_or(Value::Null, Value::Bytes))
}

fn registrant(r: &mut Registrant, name: &str, mut a: Args) -> Result<Value> {
    match name {
        "request" => {
            let request = r.request(a.number()?);
            return Ok(request.map_or(Value::Null, |m| message_to(&m)));
        }
        "response" => r.response(&a.response()?, a.number()?),
        "failed" => r.failed(a.number()?),
        "links" => r.set_links(&a.text()?),
        "registered" => return Ok(Value::Bool(r.is_registered())),
        "deadline" => return Ok(time(Some(r.next_deadline()))),
        _ => return unknown(name),
    }
    Ok(Value::Null)
}

fn guard(g: &mut Guard, kept: &mut Kept<Access>, name: &str, mut a: Args) -> Result<Value> {
    Ok(match name {
        "login" => response_to(&g.login(&a.request()?, a.exact()?, a.number()?)),
        "open" => {
            let (request, recognize) = (a.request()?, a.numbers()?);
            match g.open(&request, &policy(recognize), a.number()?) {
                Ok((inner, access)) => {
                    let client = format!("login-{}", access.login());
                    let (request, id) = (request_to(&inner), kept.add(access));
                    map([
                        ("request", request),
                        ("id", id),
                        ("client", Value::Text(client)),
                    ])
                }
                Err(r) => map([("refusal", response_to(&r))]),
            }
        }
        "seal" => {
            let access = kept.get(a.number()?)?;
            response_to(&g.seal(access, &a.response()?, a.number()?))
        }
        "forget" => {
            kept.all.remove(&a.number()?);
            Value::Null
        }
        "revoke" => {
            let hashes: Result<Vec<_>> = list(&a.value())?.iter().map(bytes).collect();
            Value::Bool(g.revoke(&hashes?))
        }
        "poll" => Value::Bool(g.poll(a.number()?)),
        "deadline" => time(g.next_deadline()),
        "size" => int(g.len() as u64),
        _ => return unknown(name),
    })
}

fn login(
    login: &mut Option<Login>,
    context: &mut Option<Context>,
    kept: &mut Kept<Binding>,
    name: &str,
    mut a: Args,
) -> Result<Value> {
    if name == "forget" {
        kept.all.remove(&a.number()?);
        return Ok(Value::Null);
    }
    match (name, login.as_ref(), context) {
        ("request", Some(l), _) => Ok(message_to(&l.request())),
        ("finish", Some(l), context) => {
            *context = Some(l.clone().finish(&a.response()?)?);
            *login = None;
            Ok(Value::Null)
        }
        // Save the result before the next message.
        ("reserve", _, Some(c)) => Ok(int(c.reserve(a.number()?).sender_sequence)),
        ("protect", _, Some(c)) => {
            let (message, binding) = c.protect_request(&message_from(&a.value())?)?;
            Ok(map([
                ("message", message_to(&message)),
                ("id", kept.add(binding)),
            ]))
        }
        ("unprotect", _, Some(c)) => {
            let binding = kept.get(a.number()?)?;
            let message = c.unprotect_response(binding, &a.response()?.into())?;
            Ok(map([("response", message_to(&message))]))
        }
        ("protect" | "unprotect", _, None) => Err(wrong("log in first")),
        ("request" | "finish", None, _) => Err(wrong("the login is complete")),
        _ => unknown(name),
    }
}

fn renew_client(
    c: &mut renew::Client,
    kept: &mut Kept<renew::Binding>,
    name: &str,
    mut a: Args,
) -> Result<Value> {
    Ok(match name {
        "protect" => {
            let (message, binding) = c.protect_request(&message_from(&a.value())?)?;
            map([("message", message_to(&message)), ("id", kept.add(binding))])
        }
        "unprotect" => {
            let binding = kept.get(a.number()?)?;
            let response = a.response()?.into();
            match c.unprotect_response(binding, &response, a.exact()?)? {
                renew::Answer::Response(m) => map([("response", message_to(&m))]),
                renew::Answer::SendAgain => map([("again", Value::Bool(true))]),
            }
        }
        "forget" => {
            kept.all.remove(&a.number()?);
            Value::Null
        }
        _ => return unknown(name),
    })
}

fn renew_server(
    s: &mut renew::Server,
    kept: &mut Kept<renew::Binding>,
    name: &str,
    mut a: Args,
) -> Result<Value> {
    Ok(match name {
        "open" => {
            let (request, recognize) = (a.request()?, a.numbers()?);
            match s.open(&request, &policy(recognize), a.exact()?) {
                Ok((inner, binding)) => {
                    map([("request", request_to(&inner)), ("id", kept.add(binding))])
                }
                Err(r) => map([("refusal", response_to(&r))]),
            }
        }
        "seal" => {
            let binding = kept.get(a.number()?)?;
            let sealed = s.seal(binding, &a.response()?);
            sealed.map_or(Value::Null, |r| response_to(&r))
        }
        "forget" => {
            kept.all.remove(&a.number()?);
            Value::Null
        }
        _ => return unknown(name),
    })
}

fn proxy_settings(v: &Value) -> Result<ProxySettings> {
    let names = [
        "name",
        "hosts",
        "hop_limit",
        "max_cache_entries",
        "max_cache_bytes",
        "timeout_ms",
        "max_servers",
        "reverse",
        "max_body",
        "verify_addresses",
    ];
    known_names(v, &names)?;
    let mut s = ProxySettings::default();
    let hosts = |v: &Value| list(v)?.iter().map(text).collect();
    s.name = optional(v, "name", text)?.unwrap_or(s.name);
    s.hosts = optional(v, "hosts", hosts)?.unwrap_or_default();
    s.hop_limit = optional(v, "hop_limit", number)?.unwrap_or(s.hop_limit);
    s.max_cache_entries = optional(v, "max_cache_entries", number)?.unwrap_or(s.max_cache_entries);
    s.max_cache_bytes = optional(v, "max_cache_bytes", number)?.unwrap_or(s.max_cache_bytes);
    s.timeout_ms = optional(v, "timeout_ms", number)?.unwrap_or(s.timeout_ms);
    s.max_servers = optional(v, "max_servers", number)?.unwrap_or(s.max_servers);
    s.reverse = optional(v, "reverse", boolean)?.unwrap_or(s.reverse);
    s.endpoint.max_body = optional(v, "max_body", number)?.unwrap_or(s.endpoint.max_body);
    s.endpoint.verify_addresses = needed(v, "verify_addresses", boolean)?;
    Ok(s)
}

/// Each function returns what to do now: `{ actions, at }`.
fn proxy(
    p: &mut Proxy<String, String>,
    open: &mut BTreeMap<u64, Request>,
    name: &str,
    mut a: Args,
) -> Result<Value> {
    let now: u64 = a.number()?;
    match name {
        "client" => p.receive_client(a.text()?, &a.bytes()?, now),
        "server" => p.receive_server(a.text()?, &a.bytes()?, now),
        "forward" => {
            let (id, server) = (a.number()?, a.text()?);
            let request = open
                .remove(&id)
                .ok_or_else(|| wrong("this request is over"))?;
            p.forward(ExchangeId(id), &request, server, now);
        }
        "complete" => {
            let id = a.number()?;
            open.remove(&id);
            p.complete(ExchangeId(id), &a.response()?, now);
        }
        "poll" => p.poll(now),
        _ => return unknown(name),
    }
    let mut actions = Vec::new();
    while let Some(action) = p.action() {
        actions.push(match action {
            Action::ToClient(to, b) => {
                map([("client", Value::Text(to)), ("bytes", Value::Bytes(b))])
            }
            Action::ToServer(to, b) => {
                map([("server", Value::Text(to)), ("bytes", Value::Bytes(b))])
            }
            Action::Request(id, request, uri) => {
                let from = p.endpoint().peer(id).map_or("", String::as_str);
                let from = from.rsplit(' ').next().unwrap_or(from);
                // The languages limit the work for each client with this name.
                let from = match from.split('%').next().unwrap_or(from).parse() {
                    Ok(ip) => network(ip).to_string(),
                    Err(_) => from.into(),
                };
                let action = map([
                    ("from", Value::Text(from)),
                    ("id", int(id.0)),
                    ("request", request_to(&request)),
                    (
                        "host",
                        uri.as_ref()
                            .map_or(Value::Null, |u| Value::Text(u.host.clone())),
                    ),
                    (
                        "port",
                        uri.and_then(|u| u.port_or_default())
                            .map_or(Value::Null, int),
                    ),
                ]);
                open.insert(id.0, request);
                action
            }
        });
    }
    Ok(map([
        ("actions", Value::Array(actions)),
        ("at", time(p.next_deadline())),
    ]))
}

fn new_connection(make: fn(Policy, Limits) -> Connection, v: &Value) -> Result<Box<Connection>> {
    let d = Limits::default();
    if matches!(v, Value::Null | Value::Simple(23)) {
        return Ok(Box::new(make(Policy::default(), d)));
    }
    let names = [
        "recognize",
        "max_message",
        "max_body",
        "max_requests",
        "max_observers",
        "max_output",
        "max_send",
    ];
    known_names(v, &names)?;
    let recognize: Vec<u16> =
        optional(v, "recognize", |v| list(v)?.iter().map(number).collect())?.unwrap_or_default();
    let or = |name, other| Ok::<_, Error>(optional(v, name, number)?.unwrap_or(other));
    let limits = Limits {
        max_message: or("max_message", d.max_message)?,
        max_body: or("max_body", d.max_body)?,
        max_requests: or("max_requests", d.max_requests)?,
        max_observers: or("max_observers", d.max_observers)?,
        max_output: or("max_output", d.max_output)?,
    };
    let mut c = make(policy(recognize), limits);
    c.set_max_send(or("max_send", usize::MAX)?);
    Ok(Box::new(c))
}

fn connection_event(event: ConnectionEvent) -> Value {
    match event {
        ConnectionEvent::Request(ticket, r) => map([
            ("kind", "request".into()),
            ("id", int(ticket.0)),
            ("request", request_to(&r)),
        ]),
        ConnectionEvent::Response(id, r) => map([
            ("kind", "response".into()),
            ("id", int(id.0)),
            ("response", response_to(&r)),
        ]),
        ConnectionEvent::Failed(id) => map([("kind", "failed".into()), ("id", int(id.0))]),
        ConnectionEvent::Pong(token) => {
            map([("kind", "pong".into()), ("token", Value::Bytes(token))])
        }
        ConnectionEvent::Released { hold_off } => map([
            ("kind", "released".into()),
            (
                "hold_off",
                hold_off.map_or(Value::Null, |n| int(u64::from(n))),
            ),
        ]),
        ConnectionEvent::Closed(reason) => {
            map([("kind", "closed".into()), ("reason", Value::Text(reason))])
        }
    }
}

/// Each call returns `{ id, accepted, send, events, progress, finished, wants_read }`, except `observers`.
fn connection(c: &mut Connection, name: &str, mut a: Args) -> Result<Value> {
    if name == "observers" {
        let all = c
            .observers()
            .map(|(t, r)| Value::Array(vec![int(t.0), request_to(r)]))
            .collect();
        return Ok(Value::Array(all));
    }
    let (mut id, mut accepted, mut early) = (Value::Null, Value::Null, None);
    match name {
        "poll" => {}
        "receive" => c.receive(&a.bytes()?),
        "request" => id = int(c.request(message_from(&a.value())?)?.0),
        "cancel" => c.cancel(ConnRequestId(a.number()?)),
        "respond" => accepted = Value::Bool(c.respond(Ticket(a.number()?), &a.response()?)),
        "notify" => accepted = Value::Bool(c.notify(Ticket(a.number()?), &a.response()?)),
        "ping" => c.ping(&a.bytes()?),
        "release" => c.release(),
        "abort" => early = Some(c.abort(&a.text()?)),
        _ => return unknown(name),
    }
    let mut events: Vec<Value> = early.into_iter().map(connection_event).collect();
    while let Some(event) = c.event() {
        events.push(connection_event(event));
    }
    let send = c.take_frames().into_iter().map(Value::Bytes).collect();
    Ok(map([
        ("id", id),
        ("accepted", accepted),
        ("send", Value::Array(send)),
        ("events", Value::Array(events)),
        (
            "progress",
            Value::Array(c.take_progress().into_iter().map(|id| int(id.0)).collect()),
        ),
        ("finished", Value::Bool(c.is_finished())),
        ("wants_read", Value::Bool(c.wants_read())),
    ]))
}
