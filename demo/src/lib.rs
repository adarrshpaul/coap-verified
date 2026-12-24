//! The phone and the door lock of the demo page. The page itself is the network between them.
//!
//! `World` has no JavaScript types, so `cargo test -p coap-demo` can run the same attacks.

use std::collections::HashMap;

use coap_verified::client::{Client, ClientEvent, RequestId};
use coap_verified::endpoint::{Config, Endpoint, Event, ObserverId};
use coap_verified::oscore::{Binding, Context};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{decode_uint, BlockValue, CoapPacket, Code, Message, OptionNumber as N, Type};
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    Phone,
    You,
    Lock,
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub from: Place,
    pub to: Place,
    pub bytes: Vec<u8>,
}

struct Phone {
    client: Client,
    oscore: Option<Context>,
    bindings: HashMap<u64, Binding>,
    /// What the phone knows from notifications.
    sees: Option<bool>,
    last: String,
}

struct Lock {
    endpoint: Endpoint<Place>,
    oscore: Option<Context>,
    policy: Policy,
    observers: HashMap<ObserverId, (Request, Binding)>,
    locked: bool,
    /// How many times the PUT handler ran.
    runs: u32,
    refused: u32,
}

#[wasm_bindgen]
pub struct World {
    phone: Phone,
    lock: Lock,
    out: Vec<Packet>,
    /// Ciphertext and its meaning. Only the two ends could know it.
    inside: HashMap<Vec<u8>, String>,
}

/// One part of a packet for the inspector.
#[derive(Debug, Clone)]
pub struct Field {
    pub start: usize,
    pub end: usize,
    pub name: String,
    pub text: String,
}

impl Lock {
    /// The application. The rest of this file is wiring.
    fn handle(&mut self, request: &Request) -> Response {
        let state = |locked| Response::content(0, if locked { b"1" } else { b"0" });
        match (request.method, request.path().join("/").as_str()) {
            (Code::GET, "lock") => state(self.locked).option(N::OBSERVE, &[]),
            (Code::PUT, "lock") if matches!(&request.payload[..], b"0" | b"1") => {
                self.locked = request.payload == b"1";
                self.runs += 1;
                Response::new(Code::CHANGED)
            }
            (Code::PUT, "lock") => Response::error(Code::BAD_REQUEST, "send 0 or 1"),
            _ => Response::error(Code::NOT_FOUND, "only /lock is here"),
        }
    }

    fn answer(&mut self, request: &Request) -> (Response, String, Option<(Request, Binding)>) {
        let Some(mut oscore) = self.oscore.take() else {
            return (self.handle(request), String::new(), None);
        };
        let result = match oscore.open(request, &self.policy) {
            Ok((inner, mut binding)) => {
                let response = self.handle(&inner);
                let sealed = oscore.seal(&mut binding, &response);
                (sealed, describe(&response), Some((inner, binding)))
            }
            Err(response) => {
                self.refused += 1;
                (response, String::new(), None)
            }
        };
        self.oscore = Some(oscore);
        result
    }
}

fn describe(r: &Response) -> String {
    let body = String::from_utf8_lossy(&r.payload);
    let name = r.code.name().unwrap_or_default();
    format!("{} {name} {body}", r.code).trim_end().to_string()
}

impl World {
    /// `random`: 40 random bytes.
    pub fn create(random: &[u8; 40], secure: bool) -> Self {
        let word = |i: usize| {
            let mut w = [0; 8];
            w.copy_from_slice(&random[i..i + 8]);
            u64::from_be_bytes(w)
        };
        let keys = |me: &[u8], other: &[u8]| {
            let context = Context::new(&random[16..32], &random[32..], me, other, None);
            secure.then(|| context.expect("the IDs are valid"))
        };
        let policy = Policy {
            recognize: if secure { vec![N::OSCORE] } else { vec![] },
            ..Policy::default()
        };
        let config = Config {
            policy: policy.clone(),
            max_observers: 4,
            // One phone and one lock: the page is about loss and replay, not false addresses.
            verify_addresses: false,
            ..Config::default()
        };
        World {
            phone: Phone {
                client: Client::new(word(0), 4096),
                oscore: keys(b"p", b"l"),
                bindings: HashMap::new(),
                sees: None,
                last: String::new(),
            },
            lock: Lock {
                endpoint: Endpoint::new(config, u128::from(word(8))),
                oscore: keys(b"l", b"p"),
                policy,
                observers: HashMap::new(),
                locked: true,
                runs: 0,
                refused: 0,
            },
            out: Vec::new(),
            inside: HashMap::new(),
        }
    }

    pub fn is_locked(&self) -> bool {
        self.lock.locked
    }

    pub fn runs(&self) -> u32 {
        self.lock.runs
    }

    pub fn refused(&self) -> u32 {
        self.lock.refused
    }

    pub fn phone_sees(&self) -> Option<bool> {
        self.phone.sees
    }

    fn ask(&mut self, code: Code, body: &[u8], observe: bool, now: u64) {
        let mut m = Message::new(Type::Confirmable, code, 0)
            .option(N::URI_PATH, b"lock")
            .payload(body);
        if observe {
            m = m.option(N::OBSERVE, &[]);
        }
        let mut binding = None;
        if let Some(oscore) = &mut self.phone.oscore {
            let text = format!(
                "{} /lock {}",
                code.name().unwrap_or_default(),
                String::from_utf8_lossy(body)
            );
            let Ok((protected, b)) = oscore.protect_request(&m) else {
                return;
            };
            self.inside
                .insert(protected.payload.clone(), text.trim_end().to_string());
            m = protected;
            binding = Some(b);
        }
        let RequestId(id) = self.phone.client.send(m, now);
        self.phone.bindings.extend(binding.map(|b| (id, b)));
        self.collect();
    }

    pub fn watch_lock(&mut self, now: u64) {
        self.ask(Code::GET, b"", true, now);
    }

    pub fn set_lock(&mut self, locked: bool, now: u64) {
        self.phone.last = "waiting for the lock".into();
        self.ask(Code::PUT, if locked { b"1" } else { b"0" }, false, now);
    }

    /// Moves everything that the phone wants to send, and reads its results.
    fn collect(&mut self) {
        while let Some(bytes) = self.phone.client.transmit() {
            self.send(Place::Phone, Place::Lock, bytes);
        }
        while let Some(event) = self.phone.client.event() {
            let (id, response) = match event {
                ClientEvent::Response(RequestId(id), r) => (id, r),
                ClientEvent::Stale(_) => {
                    self.phone.last = "no news from the lock: state unknown".into();
                    continue;
                }
                ClientEvent::TimedOut(_) => {
                    self.phone.last = "no answer, gave up".into();
                    continue;
                }
                _ => {
                    self.phone.last = "the lock refused".into();
                    continue;
                }
            };
            let mut m = Message::new(Type::Confirmable, response.code, 0);
            m.options = response.options;
            m.payload = response.payload;
            if let (Some(oscore), Some(binding)) =
                (&mut self.phone.oscore, self.phone.bindings.get_mut(&id))
            {
                match oscore.unprotect_response(binding, &m) {
                    Ok(inner) => m = inner,
                    // Not from the lock: a real phone also ignores it.
                    Err(_) => continue,
                }
            }
            match (m.code, &m.payload[..]) {
                (Code::CONTENT, [state]) => self.phone.sees = Some(*state == b'1'),
                (Code::CHANGED, _) => self.phone.last = "the lock confirmed".into(),
                (code, _) => self.phone.last = format!("the lock answered {code}"),
            }
        }
    }

    fn send(&mut self, from: Place, to: Place, bytes: Vec<u8>) {
        self.out.push(Packet { from, to, bytes });
    }

    pub fn deliver(&mut self, from: Place, to: Place, bytes: &[u8], now: u64) {
        if to == Place::Phone {
            self.phone.client.receive(bytes, now);
            return self.collect();
        }
        match self.lock.endpoint.receive(from, bytes, now) {
            Event::None => {}
            Event::Send(reply) => self.send(Place::Lock, from, reply),
            Event::Request(id, request) => {
                let before = self.lock.locked;
                let (response, meaning, opened) = self.lock.answer(&request);
                if !meaning.is_empty() {
                    self.inside.insert(response.payload.clone(), meaning);
                }
                if let Some((peer, reply)) = self.lock.endpoint.complete(id, &response, now) {
                    self.send(Place::Lock, peer, reply);
                }
                let token = request.context.token();
                let observer = self
                    .lock
                    .endpoint
                    .observers()
                    .find(|(_, p, r)| **p == from && r.context.token() == token)
                    .map(|(id, _, _)| id);
                if let (Some(id), Some(opened)) = (observer, opened) {
                    self.lock.observers.insert(id, opened);
                }
                if self.lock.locked != before {
                    self.notify(now);
                }
            }
        }
    }

    fn notify(&mut self, now: u64) {
        let open: Vec<_> = self
            .lock
            .endpoint
            .observers()
            .map(|(id, _, r)| (id, r.clone()))
            .collect();
        self.lock
            .observers
            .retain(|id, _| open.iter().any(|(o, _)| o == id));
        for (id, outer) in open {
            let secure = self.lock.observers.remove(&id);
            let request = secure.as_ref().map_or(&outer, |(inner, _)| inner);
            let mut response = self.lock.handle(request);
            if let (Some((inner, mut binding)), Some(oscore)) = (secure, &mut self.lock.oscore) {
                let meaning = describe(&response);
                response = oscore.seal(&mut binding, &response);
                self.inside.insert(response.payload.clone(), meaning);
                self.lock.observers.insert(id, (inner, binding));
            }
            if let Some((peer, bytes)) = self.lock.endpoint.notify(id, &response, now) {
                self.send(Place::Lock, peer, bytes);
            }
        }
    }

    pub fn run_timers(&mut self, now: u64) {
        self.phone.client.poll(now);
        self.collect();
        for (peer, bytes) in self.lock.endpoint.poll(now) {
            self.send(Place::Lock, peer, bytes);
        }
    }

    pub fn outbox(&mut self) -> Vec<Packet> {
        std::mem::take(&mut self.out)
    }

    pub fn deadline(&self) -> Option<u64> {
        let both = [
            self.phone.client.next_deadline(),
            self.lock.endpoint.next_deadline(),
        ];
        both.into_iter().flatten().min()
    }

    fn title(&self, p: &CoapPacket<'_>) -> String {
        let kind = match p.msg_type {
            Type::Confirmable => "CON",
            Type::NonConfirmable => "NON",
            Type::Acknowledgement => "ACK",
            Type::Reset => "RST",
        };
        if p.code.is_empty() {
            return format!("{kind} empty");
        }
        let name = p.code.name().unwrap_or("unknown code");
        let mut title = if p.code.is_request() {
            format!("{kind} {name}")
        } else {
            format!("{kind} {} {name}", p.code)
        };
        if p.option(N::OSCORE).is_some() {
            return title + ", encrypted";
        }
        for segment in p.option_values(N::URI_PATH) {
            title = title + " /" + &String::from_utf8_lossy(segment);
        }
        if !p.payload.is_empty() {
            title = title + " " + &String::from_utf8_lossy(p.payload);
        }
        title
    }

    /// Title, fields and hidden meaning. The parser of the library finds the positions.
    pub fn explain(&self, bytes: &[u8]) -> (String, Vec<Field>, Option<&str>) {
        let p = match CoapPacket::parse(bytes) {
            Ok(p) => p,
            Err(e) => {
                let field = Field {
                    start: 0,
                    end: bytes.len(),
                    name: "Not valid CoAP".into(),
                    text: e.to_string(),
                };
                return ("Broken packet".into(), vec![field], None);
            }
        };
        let mut fields = Vec::new();
        let mut at = 0;
        let mut add = |end: usize, name: &str, text: String| {
            fields.push(Field {
                start: at,
                end,
                name: name.into(),
                text,
            });
            at = end;
        };
        let kind = match p.msg_type {
            Type::Confirmable => "Confirmable: repeat until it is acknowledged",
            Type::NonConfirmable => "Non-confirmable: send one time",
            Type::Acknowledgement => "Acknowledgement",
            Type::Reset => "Reset: I do not know this",
        };
        add(1, "Version, type, token length", kind.into());
        let name = p.code.name().unwrap_or("empty");
        add(2, "Code", format!("{} {name}", p.code));
        add(
            4,
            "Message ID",
            format!("{}, finds duplicates", p.message_id.0),
        );
        if !p.token.is_empty() {
            let text = "connects the answer to its question".into();
            add(4 + p.token.len(), "Token", text);
        }
        for o in p.options().flatten() {
            let end = o.value.as_ptr() as usize - bytes.as_ptr() as usize + o.value.len();
            let name = N::name(o.number).map_or(format!("Option {}", o.number), String::from);
            let number = decode_uint(o.value).unwrap_or(0);
            let text = match o.number {
                N::URI_PATH => String::from_utf8_lossy(o.value).into_owned(),
                N::OBSERVE if p.code.is_request() => "tell me about every change".into(),
                N::OBSERVE => format!("change number {number}"),
                N::CONTENT_FORMAT => coap_verified::content_format::media_type(number as u16)
                    .map_or(number.to_string(), |(name, _)| name.into()),
                N::BLOCK1 | N::BLOCK2 => BlockValue::decode(o.value)
                    .map_or("invalid".into(), |b| format!("block {}", b.num())),
                N::OSCORE if o.value.is_empty() => "encrypted, answers a request".into(),
                N::OSCORE => "encrypted, with a sequence number".into(),
                N::MAX_AGE => format!("{number} seconds"),
                _ => String::new(),
            };
            add(end, &name, text);
        }
        let mut inside = None;
        if !p.payload.is_empty() {
            let start = bytes.len() - p.payload.len();
            add(start, "Payload marker", "always FF".into());
            if p.option(N::OSCORE).is_some() {
                inside = self.inside.get(p.payload).map(String::as_str);
                add(
                    bytes.len() - 8,
                    "Ciphertext",
                    "method, path and body".into(),
                );
                add(
                    bytes.len(),
                    "Authentication tag",
                    "breaks if one bit changes".into(),
                );
            } else {
                let text = String::from_utf8_lossy(p.payload).into_owned();
                add(bytes.len(), "Payload", text);
            }
        }
        (self.title(&p), fields, inside)
    }
}

fn place(name: &str) -> Place {
    match name {
        "phone" => Place::Phone,
        "lock" => Place::Lock,
        _ => Place::You,
    }
}

fn place_name(place: Place) -> &'static str {
    match place {
        Place::Phone => "phone",
        Place::You => "you",
        Place::Lock => "lock",
    }
}

fn object(pairs: &[(&str, JsValue)]) -> JsValue {
    let o = js_sys::Object::new();
    for (key, value) in pairs {
        // `Reflect::set` fails only on frozen objects and proxies. This object is new.
        let _ = js_sys::Reflect::set(&o, &(*key).into(), value);
    }
    o.into()
}

#[wasm_bindgen]
impl World {
    #[wasm_bindgen(constructor)]
    pub fn new_js(random: &[u8], secure: bool) -> Result<World, JsError> {
        let random = random
            .try_into()
            .map_err(|_| JsError::new("40 random bytes are necessary"))?;
        Ok(Self::create(random, secure))
    }

    #[wasm_bindgen(js_name = watch)]
    pub fn watch_js(&mut self, now: f64) {
        self.watch_lock(now as u64);
    }

    #[wasm_bindgen(js_name = setLock)]
    pub fn set_lock_js(&mut self, locked: bool, now: f64) {
        self.set_lock(locked, now as u64);
    }

    #[wasm_bindgen(js_name = deliver)]
    pub fn deliver_js(&mut self, from: &str, to: &str, bytes: &[u8], now: f64) {
        self.deliver(place(from), place(to), bytes, now as u64);
    }

    #[wasm_bindgen(js_name = poll)]
    pub fn poll_js(&mut self, now: f64) {
        self.run_timers(now as u64);
    }

    #[wasm_bindgen(js_name = nextDeadline)]
    pub fn deadline_js(&self) -> Option<f64> {
        self.deadline().map(|t| t as f64)
    }

    /// Returns `{ from, to, bytes }[]` and empties the list.
    #[wasm_bindgen(js_name = outbox)]
    pub fn outbox_js(&mut self) -> js_sys::Array {
        let packets = self.outbox().into_iter().map(|p| {
            object(&[
                ("from", place_name(p.from).into()),
                ("to", place_name(p.to).into()),
                ("bytes", js_sys::Uint8Array::from(&p.bytes[..]).into()),
            ])
        });
        packets.collect()
    }

    #[wasm_bindgen(js_name = status)]
    pub fn status_js(&self) -> JsValue {
        object(&[
            ("locked", self.lock.locked.into()),
            ("runs", self.lock.runs.into()),
            ("refused", self.lock.refused.into()),
            (
                "phoneSees",
                self.phone.sees.map_or(JsValue::NULL, JsValue::from),
            ),
            ("phoneLast", self.phone.last.as_str().into()),
        ])
    }

    #[wasm_bindgen(js_name = explain)]
    pub fn explain_js(&self, bytes: &[u8]) -> JsValue {
        let (title, fields, inside) = self.explain(bytes);
        let fields: js_sys::Array = fields
            .into_iter()
            .map(|f| {
                object(&[
                    ("start", (f.start as u32).into()),
                    ("end", (f.end as u32).into()),
                    ("name", f.name.into()),
                    ("text", f.text.into()),
                ])
            })
            .collect();
        object(&[
            ("title", title.into()),
            ("fields", fields.into()),
            ("inside", inside.map_or(JsValue::NULL, JsValue::from)),
        ])
    }
}
