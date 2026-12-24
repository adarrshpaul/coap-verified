//! Small WebAssembly interface. The TypeScript package gives it a friendly shape.

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId, ObserverId};
use coap_verified::server::{self, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, MessageId, Type};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

fn set(target: &Object, key: &str, value: impl Into<JsValue>) {
    // `Reflect::set` fails only on frozen objects and proxies. This object is new.
    let _ = Reflect::set(target, &key.into(), &value.into());
}

fn options_to_js(options: &[(u16, Vec<u8>)]) -> Array {
    options
        .iter()
        .map(|(n, v)| Array::of2(&(*n).into(), &Uint8Array::from(v.as_slice())))
        .collect()
}

fn options_from_js(options: &Array) -> Result<Vec<(u16, Vec<u8>)>, JsError> {
    let bad = || JsError::new("an option must be [number, Uint8Array]");
    options
        .iter()
        .map(|pair| {
            let pair: Array = pair.dyn_into().map_err(|_| bad())?;
            let number = pair.get(0).as_f64().ok_or_else(bad)?;
            if !(0.0..=65535.0).contains(&number) || number.fract() != 0.0 {
                return Err(JsError::new("option number must be 0 to 65535"));
            }
            let value: Uint8Array = pair.get(1).dyn_into().map_err(|_| bad())?;
            Ok((number as u16, value.to_vec()))
        })
        .collect()
}

fn response(code: u8, options: &Array, payload: Vec<u8>) -> Result<Response, JsError> {
    Ok(Response {
        code: Code::from_u8(code),
        options: options_from_js(options)?,
        payload,
    })
}

fn request_to_js(r: &Request) -> Object {
    let strings = |v: Vec<String>| v.into_iter().map(JsValue::from).collect::<Array>();
    let o = Object::new();
    set(&o, "kind", "request");
    set(&o, "method", r.method.detail);
    set(&o, "path", strings(r.path()));
    set(&o, "query", strings(r.query()));
    set(&o, "options", options_to_js(&r.options));
    set(&o, "payload", Uint8Array::from(r.payload.as_slice()));
    o
}

fn simple(kind: &str, bytes: Option<&[u8]>) -> Object {
    let o = Object::new();
    set(&o, "kind", kind);
    if let Some(b) = bytes {
        set(&o, "bytes", Uint8Array::from(b));
    }
    o
}

const HTTP: u8 = 1;
const WEBSOCKET: u8 = 2;

fn policy(mode: u8, recognize: Vec<u16>) -> Policy {
    Policy {
        recognize,
        block_szx: (mode != HTTP).then_some(6),
    }
}

fn run(bytes: &[u8], mode: u8, policy: &Policy) -> Incoming {
    if mode == WEBSOCKET {
        server::accept_ws(bytes, policy)
    } else {
        server::accept(bytes, policy)
    }
}

/// Stateless rules. `mode`: 0 datagram, 1 HTTP body, 2 WebSocket message.
#[wasm_bindgen]
pub fn accept(bytes: &[u8], mode: u8, recognize: Vec<u16>) -> Object {
    match run(bytes, mode, &policy(mode, recognize)) {
        Incoming::Request(r) => request_to_js(&r),
        Incoming::Reply(b) => simple("reply", Some(&b)),
        Incoming::Ignore => simple("ignore", None),
        Incoming::Close => simple("close", None),
    }
}

/// Writes the response to `request`, which must be the bytes that `accept` got.
#[wasm_bindgen]
pub fn respond(
    request: &[u8],
    mode: u8,
    recognize: Vec<u16>,
    code: u8,
    options: &Array,
    payload: Vec<u8>,
    message_id: u16,
) -> Result<Vec<u8>, JsError> {
    let policy = policy(mode, recognize);
    let response = response(code, options, payload)?;
    match run(request, mode, &policy) {
        Incoming::Request(r) => Ok(r.context.reply(&response, &policy, message_id)),
        _ => Err(JsError::new("not a request")),
    }
}

#[wasm_bindgen]
pub fn ws_hello() -> Vec<u8> {
    server::ws_hello()
}

#[wasm_bindgen]
pub fn encode(
    msg_type: u8,
    code: u8,
    message_id: u16,
    token: Vec<u8>,
    options: &Array,
    payload: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    let message = Message {
        msg_type: Type::from_u8(msg_type).ok_or_else(|| JsError::new("type must be 0 to 3"))?,
        code: Code::from_u8(code),
        message_id: MessageId(message_id),
        token,
        options: options_from_js(options)?,
        payload,
    };
    Ok(message.to_vec()?)
}

#[wasm_bindgen]
pub fn decode(bytes: &[u8]) -> Result<Object, JsError> {
    let m = Message::parse(bytes)?;
    let o = Object::new();
    set(&o, "type", m.msg_type as u8);
    set(&o, "code", m.code.to_u8());
    set(&o, "messageId", m.message_id.0);
    set(&o, "token", Uint8Array::from(m.token.as_slice()));
    set(&o, "options", options_to_js(&m.options));
    set(&o, "payload", Uint8Array::from(m.payload.as_slice()));
    Ok(o)
}

fn datagram(peer: &str, bytes: &[u8]) -> JsValue {
    let o = Object::new();
    set(&o, "peer", peer);
    set(&o, "bytes", Uint8Array::from(bytes));
    o.into()
}

/// Stateful UDP rules. `peer` is any string that identifies the client.
#[wasm_bindgen]
pub struct UdpEndpoint(Endpoint<String>);

#[wasm_bindgen]
impl UdpEndpoint {
    #[wasm_bindgen(constructor)]
    /// `secret`: 16 random bytes.
    pub fn new(
        secret: &[u8],
        recognize: Vec<u16>,
        max_body: usize,
        verify_addresses: bool,
    ) -> Result<UdpEndpoint, JsError> {
        let secret = secret
            .try_into()
            .map_err(|_| JsError::new("16 random bytes are necessary"))?;
        let config = Config {
            policy: Policy {
                recognize,
                ..Policy::default()
            },
            max_body,
            max_observers: 10_000,
            verify_addresses,
            ..Config::default()
        };
        Ok(Self(Endpoint::new(config, u128::from_be_bytes(secret))))
    }

    /// A request has an extra `id` for `complete`.
    pub fn receive(&mut self, peer: String, bytes: &[u8], now: f64) -> Object {
        match self.0.receive(peer, bytes, now as u64) {
            Event::None => simple("ignore", None),
            Event::Send(b) => simple("reply", Some(&b)),
            Event::Request(id, r) => {
                let o = request_to_js(&r);
                set(&o, "id", id.0 as f64);
                o
            }
        }
    }

    /// Returns `{ peer, bytes }`, or `undefined` if the request expired.
    pub fn complete(
        &mut self,
        id: f64,
        code: u8,
        options: &Array,
        payload: Vec<u8>,
        now: f64,
    ) -> Result<JsValue, JsError> {
        let response = response(code, options, payload)?;
        let sent = self
            .0
            .complete(ExchangeId(id as u64), &response, now as u64);
        Ok(sent.map_or(JsValue::UNDEFINED, |(peer, b)| datagram(&peer, &b)))
    }

    /// Returns the request of each open observation, with an `id` for `notify`.
    pub fn observers(&self) -> Array {
        let requests = self.0.observers().map(|(id, _, r)| {
            let o = request_to_js(r);
            set(&o, "id", id.0 as f64);
            JsValue::from(o)
        });
        requests.collect()
    }

    /// Returns `{ peer, bytes }`, or `undefined` if there is nothing to send now.
    pub fn notify(
        &mut self,
        id: f64,
        code: u8,
        options: &Array,
        payload: Vec<u8>,
        now: f64,
    ) -> Result<JsValue, JsError> {
        let response = response(code, options, payload)?;
        let sent = self.0.notify(ObserverId(id as u64), &response, now as u64);
        Ok(sent.map_or(JsValue::UNDEFINED, |(peer, b)| datagram(&peer, &b)))
    }

    pub fn next_deadline(&self) -> Option<f64> {
        self.0.next_deadline().map(|t| t as f64)
    }

    /// Returns `{ peer, bytes }[]`.
    pub fn poll(&mut self, now: f64) -> Array {
        let sent = self.0.poll(now as u64);
        sent.iter().map(|(peer, b)| datagram(peer, b)).collect()
    }
}
