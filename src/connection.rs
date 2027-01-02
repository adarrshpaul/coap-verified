//! CoAP over TCP, TLS, and WebSocket (RFC 8323), for both sides of a connection. No socket and no clock.
//!
//! Each side can send requests, so there is one type for the client and the server.
//!
//! Give received bytes to [`Connection::receive`]. Then call [`Connection::event`] until it returns
//! `None`, and write [`Connection::output`] (or [`Connection::take_frames`] for WebSocket) to the
//! socket. Repeat both after each successful write, because a full output stops the reading. Close
//! the socket when [`Connection::is_finished`].
//!
//! - **Memory:** all buffers have a limit in [`Limits`]. Read from the socket only while
//!   [`Connection::wants_read`]. Then a peer that sends and never reads gets no memory from you.
//! - **Time:** your program needs a limit for silent peers. [`Connection::ping`] asks if one is there.
//! - **Encryption:** give the bytes of a TLS stream (`coaps+tcp`). TCP alone is plain text.
//!
//! ```
//! use coap_verified::connection::{Connection, ConnectionEvent, Limits};
//! use coap_verified::server::{Policy, Response};
//! use coap_verified::{Code, Message, OptionNumber, Type};
//!
//! let mut client = Connection::new(Policy::default(), Limits::default());
//! let mut server = Connection::new(Policy::default(), Limits::default());
//!
//! let get = Message::new(Type::Confirmable, Code::GET, 0).option(OptionNumber::URI_PATH, b"temperature");
//! let id = client.request(get).unwrap();
//! server.receive(&client.take_output());
//! let Some(ConnectionEvent::Request(ticket, request)) = server.event() else { panic!() };
//! assert_eq!(request.path(), ["temperature"]);
//! server.respond(ticket, &Response::content(0, b"22.3 C"));
//!
//! client.receive(&server.take_output());
//! let Some(ConnectionEvent::Response(answered, response)) = client.event() else { panic!() };
//! assert_eq!((answered, &response.payload[..]), (id, &b"22.3 C"[..]));
//! ```

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::block::BlockValue;
use crate::endpoint::transfer_key;
use crate::error::{CoapError, ParseResult};
use crate::message::Code;
use crate::option::{decode_uint, encode_uint, OptionNumber as N};
use crate::owned::{collect, sorted, understands, Message, OwnedOption};
use crate::server::{check_request, Policy, ReplyContext, Request, Response, Transport};
use crate::stream::{encode_tcp, encode_ws, max_encoded_len, StreamPacket};

/// The largest message of a peer that did not say a different size (RFC 8323 section 5.3.1).
pub const BASE_MESSAGE_SIZE: usize = 1152;

/// Uploads in progress, and large responses that the peer reads in blocks.
const MAX_TRANSFERS: usize = 4;

/// Numbers of the signaling options. Each signaling code has its own numbers.
const MAX_MESSAGE_SIZE: u16 = 2;
const BLOCK_WISE: u16 = 4;
const BAD_CSM_OPTION: u16 = 2;
const HOLD_OFF: u16 = 4;

/// Limits for one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// The largest message that the peer can send. At least [`BASE_MESSAGE_SIZE`].
    /// A larger message ends the connection. Some servers send an observed resource in one message
    /// and ignore this limit, so a client of such a server needs a larger value.
    pub max_message: usize,
    /// The largest body that arrives in blocks. All uploads in progress share this space.
    pub max_body: usize,
    /// Requests that wait for your response. More of them get 5.03.
    pub max_requests: usize,
    /// Open observations (RFC 7641). The default is 0: set it only if your program calls
    /// [`Connection::notify`].
    pub max_observers: usize,
    /// While this many bytes wait in the output, the connection reads no message.
    pub max_output: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message: 8 * 1024 + 256,
            max_body: 1 << 20,
            max_requests: 64,
            max_observers: 0,
            max_output: 64 * 1024,
        }
    }
}

/// A request of the peer that waits for your response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticket(pub u64);

/// One of your requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Tcp,
    WebSocket,
}

enum FrameIn {
    Data(Vec<u8>),
    TooLarge,
}

/// What the peer did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionEvent {
    /// Answer with [`Connection::respond`], now or later, in any order.
    Request(Ticket, Request),
    /// The complete response. For an observation, more can follow.
    Response(RequestId, Response),
    /// The response is damaged, above the limit, or has a critical option that is not known.
    Failed(RequestId),
    /// The answer to [`Connection::ping`].
    Pong(Vec<u8>),
    /// The peer wants to end the connection. Answer the open requests, then close. Do not connect
    /// again for this number of seconds.
    Released { hold_off: Option<u32> },
    /// The connection is over, with the reason. No open request gets an answer. Write the output,
    /// then close the socket.
    Closed(String),
}

/// A request that waits for the application.
struct Waiting {
    context: ReplyContext,
    /// Each block option of the request that had the size exponent 7.
    bert: Bert,
    method: Code,
    options: Vec<OwnedOption>,
    /// Only for a request to observe.
    observe: Option<Request>,
}

/// Size exponent 7 means several blocks of 1024 bytes in one message (RFC 8323 section 6).
#[derive(Debug, Clone, Copy, Default)]
struct Bert {
    block1: bool,
    block2: bool,
}

type Key = ((), Code, Vec<OwnedOption>);

struct Upload {
    key: Key,
    body: Vec<u8>,
}

struct Exchange {
    request: Message,
    /// Position in the payload, while it goes in blocks.
    sent: Option<usize>,
    szx: u8,
    /// The payload goes in BERT blocks. Some peers cannot follow a change during an upload.
    bert: bool,
    token: u64,
    /// Notifications have the token of the registration.
    observe_token: Option<u64>,
    observing: bool,
    body: Vec<u8>,
    etag: Option<Vec<u8>>,
    /// A message for it went out since the last `take_progress`.
    moved: bool,
}

/// One side of a connection.
pub struct Connection {
    framing: Framing,
    policy: Policy,
    limits: Limits,
    inbox: Vec<u8>,
    read: usize,
    in_frames: VecDeque<FrameIn>,
    outbox: Vec<u8>,
    out_frames: VecDeque<Vec<u8>>,
    /// The largest message to send. The peer can want a smaller one.
    max_send: usize,
    peer_max: usize,
    peer_blocks: bool,
    /// The settings of the peer arrived.
    greeted: bool,
    released: bool,
    closed: bool,
    waiting: BTreeMap<u64, Waiting>,
    observers: BTreeMap<u64, Request>,
    uploads: Vec<Upload>,
    bodies: Vec<(Key, Response)>,
    exchanges: BTreeMap<u64, Exchange>,
    next: u64,
}

impl Connection {
    /// Starts a TCP/TLS connection and writes the settings that must be first.
    pub fn new(policy: Policy, limits: Limits) -> Self {
        Self::with_framing(policy, limits, Framing::Tcp)
    }

    /// Starts a WebSocket connection (RFC 8323 section 4) and writes the settings that must be first.
    pub fn new_ws(policy: Policy, limits: Limits) -> Self {
        Self::with_framing(policy, limits, Framing::WebSocket)
    }

    fn with_framing(policy: Policy, limits: Limits, framing: Framing) -> Self {
        let max_message = limits.max_message.clamp(BASE_MESSAGE_SIZE, 1 << 30);
        let mut c = Self {
            framing,
            policy,
            limits: Limits {
                max_message,
                ..limits
            },
            inbox: Vec::new(),
            read: 0,
            in_frames: VecDeque::new(),
            outbox: Vec::new(),
            out_frames: VecDeque::new(),
            max_send: usize::MAX,
            peer_max: BASE_MESSAGE_SIZE,
            peer_blocks: false,
            greeted: false,
            released: false,
            closed: false,
            waiting: BTreeMap::new(),
            observers: BTreeMap::new(),
            uploads: Vec::new(),
            bodies: Vec::new(),
            exchanges: BTreeMap::new(),
            next: 0,
        };
        let size = encode_uint(max_message as u32, &mut [0; 4]).to_vec();
        c.signal(
            Code::CSM,
            &[],
            &[(MAX_MESSAGE_SIZE, size), (BLOCK_WISE, Vec::new())],
            b"",
        );
        c
    }

    /// Bytes for the socket. Call [`Connection::written`] after you wrote some of them.
    pub fn output(&self) -> &[u8] {
        &self.outbox
    }

    pub fn written(&mut self, count: usize) {
        self.outbox.drain(..count.min(self.outbox.len()));
    }

    /// All bytes for the socket. The limit for the output cannot see bytes that you keep.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outbox)
    }

    /// Outbound messages separated into one item per WebSocket frame (or one chunk for TCP).
    pub fn take_frames(&mut self) -> Vec<Vec<u8>> {
        match self.framing {
            Framing::Tcp => {
                if self.outbox.is_empty() {
                    Vec::new()
                } else {
                    vec![core::mem::take(&mut self.outbox)]
                }
            }
            Framing::WebSocket => self.out_frames.drain(..).collect(),
        }
    }

    fn out_bytes(&self) -> usize {
        match self.framing {
            Framing::Tcp => self.outbox.len(),
            Framing::WebSocket => self.out_frames.iter().map(Vec::len).sum(),
        }
    }

    fn push_output(&mut self, bytes: Vec<u8>) {
        match self.framing {
            Framing::Tcp => self.outbox.extend(bytes),
            Framing::WebSocket => self.out_frames.push_back(bytes),
        }
    }

    /// `false` while the connection has a full message to process, or is over.
    pub fn wants_read(&self) -> bool {
        !self.closed
            && match self.framing {
                Framing::Tcp => self.inbox.len() - self.read < self.limits.max_message,
                Framing::WebSocket => self.in_frames.is_empty(),
            }
    }

    /// Sends no message larger than this, also if the peer takes larger ones. Larger bodies go in
    /// more blocks. Some peers announce more than they can take. At least [`BASE_MESSAGE_SIZE`].
    pub fn set_max_send(&mut self, bytes: usize) {
        self.max_send = bytes.max(BASE_MESSAGE_SIZE);
        self.peer_max = self.peer_max.min(self.max_send);
    }

    /// Takes bytes from the socket. In TCP mode they can hold a part of a message, or many
    /// messages. In WebSocket mode each call must be one complete binary frame.
    pub fn receive(&mut self, bytes: &[u8]) {
        if self.closed {
            return;
        }
        match self.framing {
            Framing::Tcp => {
                self.inbox.drain(..self.read);
                self.read = 0;
                self.inbox.extend_from_slice(bytes);
            }
            Framing::WebSocket => {
                if bytes.len() > self.limits.max_message {
                    self.in_frames.push_back(FrameIn::TooLarge);
                } else {
                    self.in_frames.push_back(FrameIn::Data(bytes.to_vec()));
                }
            }
        }
    }

    /// The output is written, and one side ended the connection: close the socket.
    pub fn is_finished(&self) -> bool {
        self.out_bytes() == 0 && (self.closed || self.released && self.waiting.is_empty())
    }

    /// Processes received messages until one of them is for you.
    pub fn event(&mut self) -> Option<ConnectionEvent> {
        while !self.closed && self.out_bytes() < self.limits.max_output {
            let result = match self.framing {
                Framing::Tcp => {
                    let inbox = core::mem::take(&mut self.inbox);
                    let parsed =
                        StreamPacket::parse_tcp(&inbox[self.read..], self.limits.max_message);
                    let result = match parsed {
                        Ok(Some((packet, used))) => {
                            self.read += used;
                            Ok(self.message(&packet))
                        }
                        Ok(None) => Err(None),
                        Err(CoapError::TooLong(_)) => Err(Some("message too large")),
                        Err(_) => Err(Some("invalid message")),
                    };
                    self.inbox = inbox;
                    result
                }
                Framing::WebSocket => {
                    let frame = self.in_frames.pop_front()?;
                    match frame {
                        FrameIn::TooLarge => Err(Some("message too large")),
                        FrameIn::Data(bytes) => match StreamPacket::parse_ws(&bytes) {
                            Ok(packet) => Ok(self.message(&packet)),
                            Err(CoapError::TooLong(_)) => Err(Some("wrong length field")),
                            Err(_) => Err(Some("invalid message")),
                        },
                    }
                }
            };
            match result {
                Ok(None) => {}
                Ok(event) => return event,
                Err(Some(reason)) => return Some(self.abort(reason)),
                Err(None) => return None,
            }
        }
        None
    }

    fn message(&mut self, p: &StreamPacket<'_>) -> Option<ConnectionEvent> {
        let option = |number| {
            let mut all = p.options().flatten();
            all.find(|o| o.number == number).map(|o| o.value)
        };
        match p.code {
            Code::EMPTY => return None,
            Code::ABORT => {
                self.end();
                let reason = String::from_utf8_lossy(p.payload).into_owned();
                return Some(ConnectionEvent::Closed(reason));
            }
            Code::CSM => {}
            _ if !self.greeted => return Some(self.abort("the first message must be CSM")),
            c if c.is_request() => return self.incoming(p),
            c if c.is_response() => return self.response(p),
            c if !c.is_signaling() => return Some(self.abort("unknown code")),
            _ => {}
        }
        // No critical signaling option is known.
        let critical = p.options().flatten().find(|o| N::is_critical(o.number));
        if let Some(o) = critical {
            let bad = (p.code == Code::CSM).then_some(o.number);
            return Some(self.abort_with("unknown signaling option", bad));
        }
        match p.code {
            Code::CSM => {
                self.greeted = true;
                if let Some(size) = option(MAX_MESSAGE_SIZE).and_then(decode_uint) {
                    let size = usize::try_from(size).unwrap_or(usize::MAX);
                    self.peer_max = size.min(self.max_send);
                }
                self.peer_blocks |= option(BLOCK_WISE).is_some();
            }
            // Custody is elective. We do not promise it, so the answer does not have it.
            Code::PING => self.signal(Code::PONG, p.token, &[], b""),
            Code::PONG => return Some(ConnectionEvent::Pong(p.token.to_vec())),
            Code::RELEASE => {
                self.released = true;
                let hold_off = option(HOLD_OFF).and_then(decode_uint);
                return Some(ConnectionEvent::Released { hold_off });
            }
            _ => {}
        }
        None
    }

    /// Asks the peer for a [`ConnectionEvent::Pong`] with this token.
    pub fn ping(&mut self, token: &[u8]) {
        self.signal(Code::PING, token, &[], b"");
    }

    /// Asks the peer to close the connection after it answered your requests. Send no more requests.
    pub fn release(&mut self) {
        self.signal(Code::RELEASE, &[], &[], b"");
    }

    /// Ends the connection at once. Write the output, then close the socket.
    pub fn abort(&mut self, reason: &str) -> ConnectionEvent {
        self.abort_with(reason, None)
    }

    fn abort_with(&mut self, reason: &str, bad_option: Option<u16>) -> ConnectionEvent {
        let value = |n| encode_uint(u32::from(n), &mut [0; 4]).to_vec();
        let options: Vec<_> = bad_option
            .map(|n| (BAD_CSM_OPTION, value(n)))
            .into_iter()
            .collect();
        self.signal(Code::ABORT, &[], &options, reason.as_bytes());
        self.end();
        ConnectionEvent::Closed(reason.into())
    }

    fn end(&mut self) {
        self.closed = true;
        self.inbox = Vec::new();
        self.read = 0;
        self.in_frames = VecDeque::new();
        self.waiting.clear();
        self.observers.clear();
        self.uploads.clear();
        self.bodies.clear();
        self.exchanges.clear();
    }

    fn signal(&mut self, code: Code, token: &[u8], options: &[OwnedOption], payload: &[u8]) {
        if !self.closed {
            if let Ok(bytes) = encode(self.framing, code, token, options, payload) {
                self.push_output(bytes);
            }
        }
    }

    fn peer_bert(&self) -> bool {
        self.peer_blocks && self.peer_max > BASE_MESSAGE_SIZE
    }

    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    /// TCP keeps the order, so the number has no meaning and can be empty (section 7.1). But some
    /// clients, such as aiocoap 0.4.18, ignore a notification without a larger number.
    fn sequence(&mut self) -> OwnedOption {
        let number = self.number() as u32 & 0x00ff_ffff;
        (N::OBSERVE, encode_uint(number, &mut [0; 4]).to_vec())
    }

    // The server side.

    fn incoming(&mut self, p: &StreamPacket<'_>) -> Option<ConnectionEvent> {
        let mut options = collect(p.options());
        let bert = Bert {
            block1: plain_block(&mut options, N::BLOCK1),
            block2: plain_block(&mut options, N::BLOCK2),
        };
        let context = ReplyContext::new(Transport::Stream, p.token);
        let mut request = match check_request(p.code, options, p.payload, context, &self.policy) {
            Ok(request) => request,
            Err((context, response)) => {
                self.answer(&context, bert, None, response);
                return None;
            }
        };
        // A new request with the token of an observation ends or replaces the observation.
        self.observers.retain(|_, r| r.context.token() != p.token);
        for w in self.waiting.values_mut() {
            if w.context.token() == p.token {
                w.observe = None;
            }
        }
        let ((), method, options) = transfer_key(&(), request.method, &request.options);
        let key = ((), method, options);
        if let Err(response) = self.upload(&mut request, bert, &key) {
            self.answer(&request.context, bert, None, response);
            return None;
        }
        // The last block of an upload is a new request.
        let later = request.context.block2.is_some_and(|b| b.num() > 0)
            && request.context.block1.is_none_or(|b| b.num() == 0);
        if later {
            if let Some(i) = self.bodies.iter().position(|(k, _)| *k == key) {
                let (_, response) = self.bodies.swap_remove(i);
                self.answer(&request.context, bert, Some(key), response);
                return None;
            }
            // Only GET is safe to run again and complete without the payload of the first request.
            if request.method != Code::GET {
                let r = Response::error(Code::REQUEST_ENTITY_INCOMPLETE, "start again");
                self.answer(&request.context, bert, None, r);
                return None;
            }
        }
        if self.waiting.len() >= self.limits.max_requests {
            let r = Response::error(Code::SERVICE_UNAVAILABLE, "too many open requests")
                .option_uint(N::MAX_AGE, 1);
            self.answer(&request.context, bert, None, r);
            return None;
        }
        let observe = request.context.observe == Some(0)
            && !later
            && matches!(request.method, Code::GET | Code::FETCH);
        let id = self.number();
        let waiting = Waiting {
            context: request.context.clone(),
            bert,
            method: key.1,
            options: key.2,
            observe: observe.then(|| request.clone()),
        };
        self.waiting.insert(id, waiting);
        Some(ConnectionEvent::Request(Ticket(id), request))
    }

    /// Joins the blocks of an upload. `Ok`: the request has its full payload.
    fn upload(&mut self, request: &mut Request, bert: Bert, key: &Key) -> Result<(), Response> {
        let Some(block) = request.context.block1 else {
            return Ok(());
        };
        let len = request.payload.len();
        let size_ok = match (block.more(), bert.block1) {
            (true, true) => len > 0 && len.is_multiple_of(block.size()),
            (true, false) => len == block.size(),
            (false, true) => true,
            // RFC 7959 section 2.3: without M, the block size does not limit the payload.
            (false, false) => block.num() == 0 || len <= block.size(),
        };
        if !size_ok {
            return Err(Response::error(Code::BAD_REQUEST, "wrong block size"));
        }
        let found = self.uploads.iter().position(|u| u.key == *key);
        let mut body = match found.map(|i| self.uploads.remove(i)) {
            _ if block.num() == 0 => Vec::new(),
            Some(u) if u.body.len() == block.offset() => u.body,
            _ => {
                return Err(Response::error(
                    Code::REQUEST_ENTITY_INCOMPLETE,
                    "a block is missing",
                ))
            }
        };
        let others: usize = self.uploads.iter().map(|u| u.body.len()).sum();
        let announced = request.option_uint(N::SIZE1).unwrap_or(0) as usize;
        if announced > self.limits.max_body || others + body.len() + len > self.limits.max_body {
            return Err(Response::new(Code::REQUEST_ENTITY_TOO_LARGE)
                .option_uint(N::SIZE1, self.limits.max_body.min(1 << 30) as u32));
        }
        body.extend_from_slice(&request.payload);
        if !block.more() {
            request.payload = body;
            return Ok(());
        }
        if self.uploads.len() >= MAX_TRANSFERS {
            self.uploads.remove(0);
        }
        let key = key.clone();
        self.uploads.push(Upload { key, body });
        Err(Response::new(Code::CONTINUE))
    }

    /// Answers a request. `false`: the connection is over, or the request has its answer.
    ///
    /// To accept an observation, add an empty Observe option. Then the ticket is in
    /// [`Connection::observers`].
    pub fn respond(&mut self, ticket: Ticket, response: &Response) -> bool {
        let Some(w) = self.waiting.remove(&ticket.0) else {
            return false;
        };
        let mut response = response.clone();
        let wanted = response.options.iter().any(|(n, _)| *n == N::OBSERVE);
        response.options.retain(|(n, _)| *n != N::OBSERVE);
        if let Some(request) = w.observe {
            let space = self.observers.len() < self.limits.max_observers;
            if wanted && space && w.context.final_code(&response).class == 2 {
                response.options.push(self.sequence());
                self.observers.insert(ticket.0, request);
            }
        }
        let key = ((), w.method, w.options);
        self.answer(&w.context, w.bert, Some(key), response);
        true
    }

    /// Open observations and their requests.
    pub fn observers(&self) -> impl Iterator<Item = (Ticket, &Request)> {
        self.observers.iter().map(|(id, r)| (Ticket(*id), r))
    }

    /// Sends the new state to an observer. An error response ends the observation.
    ///
    /// `false`: nothing was sent, because the observation is over or the peer reads too slowly. In
    /// the second case, the observation stays: send the newest state after the next write.
    pub fn notify(&mut self, observer: Ticket, response: &Response) -> bool {
        if self.out_bytes() >= self.limits.max_output {
            return false;
        }
        let Some(request) = self.observers.get(&observer.0) else {
            return false;
        };
        let context = request.context.clone();
        let key = transfer_key(&(), request.method, &request.options);
        let mut response = response.clone();
        response.options.retain(|(n, _)| *n != N::OBSERVE);
        if context.final_code(&response).class == 2 {
            response.options.push(self.sequence());
        } else {
            self.observers.remove(&observer.0);
        }
        self.answer(&context, Bert::default(), Some(key), response);
        true
    }

    /// Writes a response, in blocks if it does not fit. `key`: later blocks can ask for the rest.
    fn answer(&mut self, context: &ReplyContext, bert: Bert, key: Option<Key>, r: Response) {
        if self.closed || context.is_unwanted(context.final_code(&r)) {
            return;
        }
        if let Some(key) = &key {
            self.bodies.retain(|(k, _)| k != key);
        }
        let (bytes, more) = match self.fit(context, bert, &r) {
            Some(found) => found,
            // An option that cannot be encoded, or options that are larger than a message.
            None => {
                let error = Response::new(Code::INTERNAL_SERVER_ERROR);
                match self.fit(context, bert, &error) {
                    Some(found) => found,
                    None => {
                        self.abort("Max-Message-Size is too small");
                        return;
                    }
                }
            }
        };
        self.push_output(bytes);
        if let (true, Some(key)) = (more, key) {
            if self.bodies.len() >= MAX_TRANSFERS {
                self.bodies.remove(0);
            }
            self.bodies.push((key, r));
        }
    }

    /// The largest part of a response that the peer accepts, and if there is more.
    fn fit(&self, context: &ReplyContext, bert: Bert, r: &Response) -> Option<(Vec<u8>, bool)> {
        let write = |mut r: Response| {
            if let (true, Some(value)) = (bert.block1, find(&mut r.options, N::BLOCK1)) {
                to_bert(value);
            }
            let bytes = encode(
                self.framing,
                r.code,
                context.token(),
                &r.options,
                &r.payload,
            )
            .ok()?;
            (bytes.len() <= self.peer_max).then_some(bytes)
        };
        let cut = |szx| {
            let policy = Policy {
                block_szx: szx,
                ..Policy::default()
            };
            let r = context.shape(r, &policy);
            let block = r.options.iter().find(|(n, _)| *n == N::BLOCK2);
            let more = block
                .and_then(|(_, v)| BlockValue::decode(v).ok())
                .is_some_and(|b| b.more());
            (r, more)
        };
        let asked = context.block2.is_some();
        let several = bert.block2 || !asked && self.peer_bert();
        if !asked && r.payload.len() < self.peer_max {
            if let Some(bytes) = write(cut(None).0) {
                return Some((bytes, false));
            }
        }
        for szx in (0..=6).rev() {
            let (mut part, more) = cut(Some(szx));
            if part.payload.len() >= self.peer_max {
                continue;
            }
            if several && szx == 6 && more {
                // The first block showed the size of everything else.
                let offset = context.block2.map_or(0, BlockValue::offset);
                let Some(used) = write(part.clone()).map(|b| b.len() - part.payload.len()) else {
                    continue;
                };
                // The length field can grow by 4 bytes.
                let blocks = self.peer_max.saturating_sub(used + 4) >> 10;
                let end = r.payload.len().min(offset + (blocks.max(1) << 10));
                let more = end < r.payload.len();
                part.payload = r.payload[offset..end].to_vec();
                if let Some(value) = find(&mut part.options, N::BLOCK2) {
                    let block = BlockValue::new((offset >> 10) as u32, more, 6).ok()?;
                    *value = block.encode(&mut [0; 4]).to_vec();
                    to_bert(value);
                }
                return write(part).map(|bytes| (bytes, more));
            }
            if let Some(bytes) = write(part) {
                return Some((bytes, more));
            }
        }
        None
    }

    // The client side.

    /// Your requests that moved on since the last call: a message went out for them, for example
    /// the next block of a large body. A program with a clock can give only these more time.
    pub fn take_progress(&mut self) -> Vec<RequestId> {
        let moved = self.exchanges.iter_mut();
        moved
            .filter_map(|(&id, x)| core::mem::take(&mut x.moved).then_some(RequestId(id)))
            .collect()
    }

    /// Sends a request. The type, message ID and token of `request` are not used.
    pub fn request(&mut self, request: Message) -> ParseResult<RequestId> {
        if self.closed || self.released {
            return Err(CoapError::UnexpectedEof);
        }
        if !request.code.is_request() {
            return Err(CoapError::InvalidCode {
                class: request.code.class,
                detail: request.code.detail,
            });
        }
        let id = self.number();
        let exchange = Exchange {
            request,
            sent: None,
            szx: 6,
            bert: false,
            token: 0,
            observe_token: None,
            observing: false,
            body: Vec::new(),
            etag: None,
            moved: false,
        };
        self.issue(id, exchange, None)?;
        Ok(RequestId(id))
    }

    /// Forgets a request. For an observation, this also tells the server.
    pub fn cancel(&mut self, id: RequestId) {
        let Some(x) = self.exchanges.remove(&id.0) else {
            return;
        };
        let Some(token) = x.observe_token else { return };
        let mut options = x.request.options;
        options.retain(|(n, _)| *n != N::OBSERVE);
        options.push((N::OBSERVE, vec![1]));
        let token = token.to_be_bytes();
        let write =
            |payload: &[u8]| encode(self.framing, x.request.code, &token, &options, payload).ok();
        // A payload that went in blocks does not fit. The token is enough to find the observation.
        let fits = |bytes: &Vec<u8>| bytes.len() <= self.peer_max;
        let bytes = write(&x.request.payload).filter(fits);
        if let Some(bytes) = bytes.or_else(|| write(b"").filter(fits)) {
            self.push_output(bytes);
        }
    }

    /// Sends the request, its next block, or a request for the next part of the response.
    fn issue(&mut self, id: u64, mut x: Exchange, part: Option<Vec<u8>>) -> ParseResult<()> {
        x.token = self.number();
        let token = x.token.to_be_bytes();
        let mut options = x.request.options.clone();
        let code = x.request.code;
        if let Some(block2) = part {
            options.retain(|(n, _)| !matches!(*n, N::BLOCK2 | N::OBSERVE | N::SIZE2));
            options.push((N::BLOCK2, block2));
        }
        let observes = |(n, v): &OwnedOption| *n == N::OBSERVE && decode_uint(v) == Some(0);
        if options.iter().any(observes) {
            x.observe_token = Some(x.token);
        }
        let all = &x.request.payload;
        let whole = encode(self.framing, code, &token, &options, all)?;
        let bytes = if x.sent.is_none() && whole.len() <= self.peer_max {
            whole
        } else {
            let start = x.sent.unwrap_or(0);
            // Space for Block1, Size1, the payload marker and a longer length field.
            let used = encode(self.framing, code, &token, &options, b"")?.len() + 24;
            let space = self.peer_max.saturating_sub(used);
            while x.szx > 0 && 16 << x.szx > space {
                x.szx -= 1;
            }
            let size = 16usize << x.szx;
            if size > space {
                return Err(CoapError::TooLong(whole.len()));
            }
            let same = start == 0 || x.bert;
            let several = same && x.szx == 6 && self.peer_bert() && space >= 2 * size;
            x.bert = several;
            let step = if several { space / size * size } else { size };
            let end = all.len().min(start + step);
            let num = u32::try_from(start / size).map_err(|_| CoapError::InvalidBlock)?;
            let block = BlockValue::new(num, end < all.len(), x.szx)?;
            let mut value = block.encode(&mut [0; 4]).to_vec();
            if several {
                to_bert(&mut value);
            }
            options.push((N::BLOCK1, value));
            if start == 0 {
                let size1 = u32::try_from(all.len()).map_err(|_| CoapError::TooLong(all.len()))?;
                options.push((N::SIZE1, encode_uint(size1, &mut [0; 4]).to_vec()));
            }
            let bytes = encode(self.framing, code, &token, &options, &all[start..end])?;
            x.sent = Some(end);
            bytes
        };
        self.push_output(bytes);
        x.moved = true;
        self.exchanges.insert(id, x);
        Ok(())
    }

    fn response(&mut self, p: &StreamPacket<'_>) -> Option<ConnectionEvent> {
        let token = u64::from_be_bytes(p.token.try_into().ok()?);
        let mut all = self.exchanges.iter();
        let (&id, _) = all.find(|(_, x)| x.token == token || x.observe_token == Some(token))?;
        let x = self.exchanges.remove(&id)?;
        match self.part(id, x, token, p) {
            Ok(event) => event,
            Err(()) => Some(ConnectionEvent::Failed(RequestId(id))),
        }
    }

    /// `Err`: the exchange failed.
    fn part(
        &mut self,
        id: u64,
        mut x: Exchange,
        token: u64,
        p: &StreamPacket<'_>,
    ) -> Result<Option<ConnectionEvent>, ()> {
        let mut options = collect(p.options());
        let known = |n| matches!(n, N::BLOCK1 | N::BLOCK2) || self.policy.recognize.contains(&n);
        if !understands(&options, known) {
            return Err(());
        }
        let bert = plain_block(&mut options, N::BLOCK2);
        plain_block(&mut options, N::BLOCK1);
        let mut value = |number| find(&mut options, number).cloned();
        let block = |v: Option<Vec<u8>>| v.map(|v| BlockValue::decode(&v)).transpose();
        if let Some(sent) = x.sent {
            if p.code == Code::CONTINUE {
                // The server can ask for smaller blocks.
                let block1 = block(value(N::BLOCK1)).map_err(drop)?;
                x.szx = block1.map_or(x.szx, |b| b.szx().min(x.szx));
                if sent >= x.request.payload.len() {
                    return Err(());
                }
                return self.issue(id, x, None).map(|()| None).map_err(drop);
            }
            // The server has the payload. Later requests ask only for parts of the response.
            x.sent = None;
            x.request.payload.clear();
        } else if p.code == Code::CONTINUE {
            return Err(());
        }
        let etag = value(N::ETAG);
        let payload = if p.code.has_payload() { p.payload } else { &[] };
        let block2 = block(value(N::BLOCK2)).map_err(drop)?;
        let first = block2.is_none_or(|b| b.num() == 0);
        if x.observe_token == Some(token) && first {
            x.observing = value(N::OBSERVE).is_some() && p.code.class == 2;
            if !x.observing {
                x.observe_token = None;
            }
        }
        if first {
            x.body.clear();
        }
        if let Some(b) = block2.filter(|_| p.code.class == 2) {
            let len = payload.len();
            let size_ok = match (b.more(), bert) {
                (true, true) => len > 0 && len.is_multiple_of(b.size()),
                (true, false) => len == b.size(),
                // The size does not limit the last block (RFC 7959 section 2.3).
                (false, _) => true,
            };
            let changed = !first && x.etag != etag;
            if !size_ok || changed || b.offset() != x.body.len() {
                return Err(());
            }
            if x.body.len() + len > self.limits.max_body {
                return Err(());
            }
            x.etag = etag;
            x.body.extend_from_slice(payload);
            if b.more() {
                let num = u32::try_from(x.body.len() / b.size()).map_err(drop)?;
                let next = BlockValue::new(num, false, b.szx()).map_err(drop)?;
                let mut next = next.encode(&mut [0; 4]).to_vec();
                if bert {
                    to_bert(&mut next);
                }
                return self.issue(id, x, Some(next)).map(|()| None).map_err(drop);
            }
        } else {
            x.body = payload.to_vec();
        }
        let mut response = Response::new(p.code);
        response.payload = core::mem::take(&mut x.body);
        options.retain(|(n, _)| !matches!(*n, N::BLOCK1 | N::BLOCK2 | N::OBSERVE));
        response.options = options;
        if x.observing {
            response.options.push((N::OBSERVE, Vec::new()));
            self.exchanges.insert(id, x);
        }
        Ok(Some(ConnectionEvent::Response(RequestId(id), response)))
    }
}

fn find(options: &mut [OwnedOption], number: u16) -> Option<&mut Vec<u8>> {
    let mut all = options.iter_mut();
    all.find(|(n, _)| *n == number).map(|(_, v)| v)
}

/// Changes a block option from size exponent 6 to 7.
fn to_bert(value: &mut [u8]) {
    if let Some(last) = value.last_mut() {
        *last |= 1;
    }
}

/// Changes size exponent 7 to 6, which has the same block size. Returns `true` if it was 7.
fn plain_block(options: &mut [OwnedOption], number: u16) -> bool {
    let value = find(options, number).filter(|v| v.len() <= 3);
    match value.and_then(|v| v.last_mut()) {
        Some(last) if *last & 7 == 7 => {
            *last &= !1;
            true
        }
        _ => false,
    }
}

fn encode(
    framing: Framing,
    code: Code,
    token: &[u8],
    options: &[OwnedOption],
    payload: &[u8],
) -> ParseResult<Vec<u8>> {
    let options = sorted(options);
    let mut out = vec![0; max_encoded_len(token, &options, payload)];
    let len = match framing {
        Framing::Tcp => encode_tcp(code, token, &options, payload, &mut out)?,
        Framing::WebSocket => encode_ws(code, token, &options, payload, &mut out)?,
    };
    out.truncate(len);
    Ok(out)
}
