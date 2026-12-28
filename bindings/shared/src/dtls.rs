//! DTLS (`coaps`) for the other languages. Each call returns `{ send, events, at }`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use coap_verified::cbor::Value;
use coap_verified::dtls::{
    Certificate, ClientEvent, DtlsClient, DtlsError, DtlsServer, Limits, Roots, ServerEvent,
    SessionId, MIN_KEY,
};

use crate::*;

impl From<DtlsError> for Error {
    fn from(e: DtlsError) -> Self {
        wrong(e.to_string())
    }
}

/// `{ chain, key }` with PEM text.
fn certificate(v: &Value) -> Result<Certificate> {
    let (chain, key) = (needed(v, "chain", text)?, needed(v, "key", text)?);
    Ok(Certificate::from_pem(chain.as_bytes(), key.as_bytes())?)
}

fn roots(v: &Value) -> Result<Roots> {
    Ok(Roots::from_pem(text(v)?.as_bytes())?)
}

fn new_client(a: &mut Args) -> Result<DtlsClient> {
    let (v, now) = (a.value(), a.number()?);
    if let Some(identity) = optional(&v, "identity", text)? {
        known_names(&v, &["identity", "key"])?;
        let key = needed(&v, "key", bytes)?;
        return Ok(DtlsClient::new(identity.as_bytes(), &key, now)?);
    }
    known_names(&v, &["server", "ca", "certificate"])?;
    let own = optional(&v, "certificate", certificate)?;
    let (server, ca) = (needed(&v, "server", text)?, needed(&v, "ca", roots)?);
    let client = DtlsClient::with_certificate(&server, &ca, own.as_ref(), now)?;
    Ok(client)
}

fn client(c: &mut DtlsClient, name: &str, mut a: Args) -> Result<Value> {
    let bytes = match name {
        "receive" | "send" => a.bytes()?,
        _ => Vec::new(),
    };
    let now = a.number()?;
    match name {
        "receive" => c.receive(&bytes, now),
        "send" => {
            c.send(&bytes, now);
        }
        "poll" => c.poll(now),
        "close" => c.close(now),
        _ => return Err(wrong(format!("no function {name}"))),
    }
    let send = std::iter::from_fn(|| c.transmit()).map(Value::Bytes);
    let send = send.collect();
    let mut events = Vec::new();
    while let Some(event) = c.event() {
        let (kind, detail) = match event {
            ClientEvent::Connected => ("connected", Value::Null),
            ClientEvent::Message(m) => ("message", Value::Bytes(m)),
            ClientEvent::Closed => ("closed", c.failure().map_or(Value::Null, Into::into)),
        };
        events.push(map([("kind", kind.into()), ("detail", detail)]));
    }
    Ok(map([
        ("send", Value::Array(send)),
        ("events", Value::Array(events)),
        ("at", time(c.next_deadline())),
    ]))
}

enum Side {
    Client(Box<DtlsClient>),
    Server(Box<Server>),
}

/// The objects "dtls.client" and "dtls.server".
pub struct Dtls(Side);

impl Dtls {
    pub fn new(kind: &str, args: Value) -> Result<Self> {
        let mut a = Args::new(args)?;
        Ok(Self(match kind {
            "dtls.client" => Side::Client(Box::new(new_client(&mut a)?)),
            "dtls.server" => Side::Server(Box::new(Server::new(&mut a)?)),
            _ => return Err(wrong(format!("no object {kind}"))),
        }))
    }

    pub fn call(&mut self, name: &str, args: Value) -> Result<Value> {
        self.run(name, Args::new(args)?)
    }

    pub(crate) fn run(&mut self, name: &str, a: Args) -> Result<Value> {
        match &mut self.0 {
            Side::Client(c) => client(c, name, a),
            Side::Server(s) => s.call(name, a),
        }
    }
}

type Keys = Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>>;

fn locked(keys: &Keys) -> MutexGuard<'_, BTreeMap<Vec<u8>, Vec<u8>>> {
    keys.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The address of a device is a text: the port, a space, and the IP address.
struct Server {
    dtls: DtlsServer<String>,
    keys: Keys,
}

impl Server {
    fn new(a: &mut Args) -> Result<Self> {
        let (v, now) = (a.value(), a.number()?);
        known_names(&v, &["certificate", "client_ca", "max_sessions", "idle_ms"])?;
        let d = Limits::default();
        let limits = Limits {
            sessions: optional(&v, "max_sessions", number)?.unwrap_or(d.sessions),
            idle: optional(&v, "idle_ms", number)?.unwrap_or(d.idle),
            ..d
        };
        let keys = Keys::default();
        let list = keys.clone();
        let mut dtls = DtlsServer::new(limits, move |id| locked(&list).get(id).cloned(), now)?;
        dtls.set_owner(|address: &String| crate::owner(address));
        let ca = optional(&v, "client_ca", roots)?;
        match optional(&v, "certificate", certificate)? {
            Some(own) => dtls = dtls.with_certificate(&own, ca.as_ref())?,
            None if ca.is_some() => return Err(wrong("the server needs its own certificate too")),
            None => {}
        }
        Ok(Self { dtls, keys })
    }

    fn call(&mut self, name: &str, mut a: Args) -> Result<Value> {
        match name {
            "receive" => {
                let (from, bytes) = (a.text()?, a.bytes()?);
                self.dtls.receive(from, &bytes, a.number()?);
            }
            "send" => {
                let (id, bytes) = (SessionId(a.number()?), a.bytes()?);
                self.dtls.send(id, &bytes, a.number()?);
            }
            "poll" => self.dtls.poll(a.number()?),
            "close" => self.dtls.close(SessionId(a.number()?)),
            "address" => {
                let address = self.dtls.address(SessionId(a.number()?));
                return Ok(address.map_or(Value::Null, |a| a.as_str().into()));
            }
            "add" => {
                let (id, key) = (a.text()?.into_bytes(), a.bytes()?);
                if key.len() < MIN_KEY {
                    return Err(DtlsError::WeakKey.into());
                }
                let old = locked(&self.keys).insert(id.clone(), key.clone());
                if old.is_some_and(|old| old != key) {
                    self.dtls.revoke(&id);
                }
            }
            // Also for a device with a certificate, but that one can connect again.
            "remove" => {
                let id = a.text()?.into_bytes();
                locked(&self.keys).remove(&id);
                self.dtls.revoke(&id);
            }
            _ => return Err(wrong(format!("no function {name}"))),
        }
        Ok(self.result())
    }

    fn result(&mut self) -> Value {
        let mut events = Vec::new();
        while let Some(event) = self.dtls.event() {
            let (kind, id, detail) = match event {
                ServerEvent::Connected(id, who) => {
                    let who = String::from_utf8_lossy(&who).into_owned();
                    ("connected", id, Value::Text(who))
                }
                ServerEvent::Message(id, m) => ("message", id, Value::Bytes(m)),
                ServerEvent::Moved(id) => ("moved", id, Value::Null),
                ServerEvent::Closed(id) => ("closed", id, Value::Null),
            };
            let version = self.dtls.version(id).filter(|_| kind == "connected");
            events.push(map([
                ("kind", kind.into()),
                ("session", int(id.0)),
                ("version", version.map_or(Value::Null, int)),
                ("detail", detail),
                ("proven", Value::Bool(self.dtls.is_proven(id))),
            ]));
        }
        let send = std::iter::from_fn(|| self.dtls.transmit());
        let send = send.map(|(to, b)| Value::Array(vec![Value::Text(to), Value::Bytes(b)]));
        let send = send.collect();
        map([
            ("send", Value::Array(send)),
            ("events", Value::Array(events)),
            ("at", time(self.dtls.next_deadline())),
        ])
    }
}
