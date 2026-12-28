//! Small WebAssembly interface. The TypeScript package gives it a friendly shape.

mod values;

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId, ObserverId};
use coap_verified::oscore::{self, Context, State};
use coap_verified::route::{routing_key, RouteKey};
use coap_verified::server::{self, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, MessageId, OptionNumber, Type};
use coap_verified_shared as shared;
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

/// See `coap_verified_shared::call`.
#[wasm_bindgen]
pub fn call(name: &str, args: &Array) -> Result<JsValue, JsValue> {
    let result = shared::call(name, values::from_js(args, 0)?);
    values::to_js(result.map_err(values::failed)?)
}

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
    set(&o, "token", Uint8Array::from(r.context.token()));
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
        ..Policy::default()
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

/// Writes a response as a WebSocket message (RFC 8323), also if no request is in memory.
#[wasm_bindgen]
pub fn ws_response(
    token: &[u8],
    code: u8,
    options: &Array,
    payload: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    let r = response(code, options, payload)?;
    Ok(server::ws_response(token, &r)?)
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

/// Stateful UDP rules. `peer` is a number, a space, and the address or the name of the device. All
/// peers with the same last part are one client if the memory is full.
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
        let mut endpoint = Endpoint::new(config, u128::from_be_bytes(secret));
        endpoint.set_owner(|peer: &String| match peer.split_once(' ') {
            Some((_, name)) if !name.is_empty() => shared::owner(name),
            _ => peer.clone(),
        });
        Ok(Self(endpoint))
    }

    /// The peer proved its address with a DTLS handshake.
    pub fn trust(&mut self, peer: String, now: f64) {
        self.0.trust(peer, now as u64);
    }

    /// The peer has a new address.
    pub fn distrust(&mut self, peer: String) {
        self.0.distrust(&peer);
    }

    /// The peer is gone: ends its observations.
    pub fn end_peer(&mut self, peer: String) {
        self.0.end_peer(&peer);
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
        let requests = self.0.observers().map(|(id, peer, r)| {
            let o = request_to_js(r);
            set(&o, "peer", peer.as_str());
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

/// The identifier of the device in a datagram: `{ cid }`, `{ kid, kidContext? }` or `undefined`.
#[wasm_bindgen]
pub fn route(datagram: &[u8], cid_len: usize) -> JsValue {
    let o = Object::new();
    match routing_key(datagram, cid_len) {
        None => return JsValue::UNDEFINED,
        Some(RouteKey::ConnectionId(id)) => set(&o, "cid", Uint8Array::from(id)),
        Some(RouteKey::Oscore { kid, kid_context }) => {
            set(&o, "kid", Uint8Array::from(kid));
            if let Some(c) = kid_context {
                set(&o, "kidContext", Uint8Array::from(c));
            }
        }
    }
    o.into()
}

fn response_to_js(r: &Response) -> Object {
    let o = Object::new();
    set(&o, "code", r.code.to_u8());
    set(&o, "options", options_to_js(&r.options));
    set(&o, "payload", Uint8Array::from(r.payload.as_slice()));
    o
}

/// Connects a response to its request.
#[wasm_bindgen]
pub struct OscoreBinding(oscore::Binding);

#[wasm_bindgen]
impl OscoreBinding {
    /// The response is one encrypted message, also if it is large.
    pub fn one_message(&mut self) {
        self.0.one_message();
    }
}

/// Encrypts what `SecureApp` keeps in the store.
#[wasm_bindgen]
pub struct StoreCipher(oscore::StoreCipher);

#[wasm_bindgen]
impl StoreCipher {
    #[wasm_bindgen(constructor)]
    pub fn new(secret: &[u8], salt: &[u8], device_id: &[u8]) -> StoreCipher {
        Self(oscore::StoreCipher::new(secret, salt, device_id))
    }

    /// `nonce`: 13 new random bytes.
    pub fn seal(&self, nonce: &[u8], place: &str, data: &[u8]) -> Result<Vec<u8>, JsError> {
        let nonce = nonce
            .try_into()
            .map_err(|_| JsError::new("the nonce needs 13 bytes"))?;
        self.0
            .seal(nonce, place.as_bytes(), data)
            .ok_or_else(|| JsError::new("too much data"))
    }

    /// `undefined`: damaged, or from a different place.
    pub fn open(&self, place: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        self.0.open(place.as_bytes(), sealed)
    }
}

/// OSCORE keys of one device, for servers that share the state in a store.
#[wasm_bindgen]
pub struct OscoreKeys(Context);

#[wasm_bindgen]
impl OscoreKeys {
    #[wasm_bindgen(constructor)]
    pub fn new(
        secret: &[u8],
        salt: &[u8],
        server_id: &[u8],
        device_id: &[u8],
        id_context: Option<Vec<u8>>,
        algorithm: Option<String>,
    ) -> Result<OscoreKeys, JsError> {
        if secret.len() < 16 {
            return Err(JsError::new("the master secret needs 16 random bytes"));
        }
        let algorithm =
            shared::algorithm(algorithm.as_deref()).map_err(|e| JsError::new(&e.text))?;
        let c = Context::with_algorithm(
            algorithm,
            secret,
            salt,
            server_id,
            device_id,
            id_context.as_deref(),
        )?;
        Ok(Self(c))
    }

    /// `state`: the stored bytes, or `undefined` for new keys. Returns `{ save?, request, binding }`
    /// or `{ save?, refusal }`. If there is a `save`, store it on the condition that the old bytes
    /// did not change, before you use the rest.
    pub fn open(
        &mut self,
        state: Option<Vec<u8>>,
        method: u8,
        options: &Array,
        payload: Vec<u8>,
        recognize: Vec<u16>,
    ) -> Result<Object, JsError> {
        let state = match state {
            None => State::default(),
            Some(b) => b
                .try_into()
                .ok()
                .and_then(|b| State::from_bytes(&b))
                .ok_or_else(|| JsError::new("the stored state is damaged"))?,
        };
        let mut outer = Message::new(Type::Confirmable, Code::from_u8(method), 0);
        outer.options = options_from_js(options)?;
        // The server outside joined the blocks.
        outer
            .options
            .retain(|(n, _)| !matches!(*n, OptionNumber::BLOCK1 | OptionNumber::BLOCK2));
        outer.payload = payload;
        let policy = Policy {
            recognize: vec![OptionNumber::OSCORE],
            block_szx: None,
            ..Policy::default()
        };
        let Incoming::Request(outer) = server::accept(&outer.to_vec()?, &policy) else {
            return Err(JsError::new("not a request"));
        };
        let policy = Policy {
            recognize,
            ..Policy::default()
        };
        self.0.accept_blocks();
        let claim = self.0.open_shared(state, &outer, &policy, 1);
        let o = Object::new();
        if let Some(s) = claim.save {
            set(&o, "save", Uint8Array::from(&s.to_bytes()[..]));
        }
        match claim.result {
            Ok((inner, binding)) => {
                set(&o, "request", request_to_js(&inner));
                if let Some(b) = inner.block1() {
                    let block = Object::new();
                    set(&block, "num", b.num());
                    set(&block, "more", b.more());
                    set(&block, "size", b.size() as u32);
                    set(&o, "block1", block);
                }
                set(&o, "piv", Uint8Array::from(binding.piv()));
                set(&o, "binding", OscoreBinding(binding));
            }
            Err(r) => set(&o, "refusal", response_to_js(&r)),
        }
        Ok(o)
    }

    /// Claims the number of one notification. `piv`, `method`, `options` and `payload` are those of
    /// the request that started the observation. Store `save` as for `open`, then run the handler.
    /// `undefined`: no numbers are left.
    pub fn notification(
        &mut self,
        state: &[u8],
        piv: &[u8],
        method: u8,
        options: &Array,
        payload: Vec<u8>,
        recognize: Vec<u16>,
    ) -> Result<Option<Object>, JsError> {
        let state = state
            .try_into()
            .ok()
            .and_then(State::from_bytes)
            .ok_or_else(|| JsError::new("the stored state is damaged"))?;
        let mut m = Message::new(Type::Confirmable, Code::from_u8(method), 0);
        m.options = options_from_js(options)?;
        m.payload = payload;
        let policy = Policy {
            recognize,
            ..Policy::default()
        };
        let Incoming::Request(request) = server::accept(&m.to_vec()?, &policy) else {
            return Err(JsError::new("not a request"));
        };
        let claim = self.0.claim_notification(state, piv, &request);
        Ok(claim.map(|(state, binding)| {
            let o = Object::new();
            set(&o, "save", Uint8Array::from(&state.to_bytes()[..]));
            set(&o, "request", request_to_js(&request));
            set(&o, "binding", OscoreBinding(binding));
            o
        }))
    }

    pub fn seal(
        &mut self,
        binding: &mut OscoreBinding,
        code: u8,
        options: &Array,
        payload: Vec<u8>,
    ) -> Result<Object, JsError> {
        let r = response(code, options, payload)?;
        Ok(response_to_js(&self.0.seal(&mut binding.0, &r)))
    }

    /// Client side, for tests and simulations. The keys must start with a new `state`.
    pub fn request(&mut self, message: &[u8]) -> Result<Object, JsError> {
        let (m, binding) = self.0.protect_request(&Message::parse(message)?)?;
        let o = Object::new();
        set(&o, "bytes", Uint8Array::from(m.to_vec()?.as_slice()));
        set(&o, "binding", OscoreBinding(binding));
        Ok(o)
    }

    /// Client side: decrypts a response to [`OscoreKeys::request`].
    pub fn response(
        &mut self,
        binding: &mut OscoreBinding,
        message: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let m = Message::parse(message)?;
        Ok(self.0.unprotect_response(&mut binding.0, &m)?.to_vec()?)
    }
}
