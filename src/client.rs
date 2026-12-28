//! Client rules without a socket or a clock.
//!
//! Give a request to [`Client::send`]. Then repeat: send everything from
//! [`Client::transmit`], give received datagrams to [`Client::receive`], call
//! [`Client::poll`] at [`Client::next_deadline`], and read [`Client::event`].
//!
//! The client retransmits, joins Block2 responses, splits long payloads into Block1, answers
//! an Echo challenge (RFC 9175) and keeps observations (RFC 7641). One client talks to one
//! server. The caller must check that datagrams come from that server.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::block::BlockValue;
use crate::endpoint::{ACK_TIMEOUT_MS, EXCHANGE_LIFETIME_MS, MAX_RETRANSMIT};
use crate::hash::fingerprint;
use crate::message::{Code, MessageId, Type};
use crate::option::{decode_uint, encode_uint, OptionNumber as N};
use crate::owned::{understands, Message, OwnedOption};
use crate::server::{empty, Response};

/// Time to wait for the response after an acknowledgement or a Non-confirmable request.
pub const RESPONSE_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

/// A request answers at most this many address challenges.
const MAX_CHALLENGES: u8 = 4;

/// Large bodies at the same time. With more, new requests wait: each body needs up to `max_body` bytes here
/// and a place at the server.
const MAX_BODIES: usize = 4;

/// Result of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// The complete response. For an observation, more can follow.
    Response(RequestId, Response),
    /// The server sent a Reset: it does not know this request.
    Rejected(RequestId),
    /// No answer after all retransmissions.
    TimedOut(RequestId),
    /// The body changed between two blocks, it is above the limit, or the response has a
    /// critical option that the client does not know.
    Failed(RequestId),
    /// The last notification is older than its Max-Age (60 seconds if it has none). The state
    /// is unknown, for example because an attacker or a fault blocks the notifications. The
    /// observation stays open.
    Stale(RequestId),
}

struct Pending {
    /// The request as the caller gave it, with the full payload.
    request: Message,
    mid: u16,
    /// Each message has a fresh token, so that a late response to an earlier one does not match
    /// (RFC 9175 section 4.2). `None`: not sent yet, so no response can match.
    token: Option<u64>,
    /// Notifications have the token of the registration.
    observe_token: Option<u64>,
    stale_at: Option<u64>,
    bytes: Vec<u8>,
    at: u64,
    timeout: u64,
    sent: u8,
    acked: bool,
    /// Start and size exponent of the Block1 block on its way.
    upload: Option<(usize, u8)>,
    /// The part of the response that the newest message asks for.
    block2: Option<BlockValue>,
    body: Vec<u8>,
    /// More blocks follow, up or down.
    in_parts: bool,
    etag: Option<Vec<u8>>,
    /// Sequence and time of the newest notification.
    observed: Option<(u32, u64)>,
    waiting: bool,
    /// How often this request answered a challenge.
    echoed: u8,
}

impl Pending {
    /// This body must end before the `other` request starts. The server can have one place for uploads, or no
    /// Request-Tag, and then it mixes the blocks of two requests for one resource (RFC 7959 section 2.5).
    fn stops(&self, other: &Self) -> bool {
        let (own, new) = (&self.request.options, &other.request.options);
        // Encrypted requests are different, and their address is not visible.
        self.upload.is_some() && other.upload.is_some()
            || encrypted(own).is_none() && address(own).eq(address(new))
    }
}

/// See the [module documentation](self).
pub struct Client {
    pending: BTreeMap<u64, Pending>,
    out: VecDeque<Vec<u8>>,
    events: VecDeque<ClientEvent>,
    /// The received Confirmable responses, to answer duplicates the same way, and when the server can
    /// use each message ID again.
    seen: VecDeque<([u8; 8], u64)>,
    /// Confirmable requests that wait for their turn, or for the turn of their next block.
    queue: VecDeque<u64>,
    /// The request of the newest message.
    last: u64,
    /// Proof of our address for the next request.
    echo: Option<Vec<u8>>,
    nstart: usize,
    recognize: Vec<u16>,
    max_body: usize,
    /// The requests come from others, see [`Client::relay`].
    relay: bool,
    /// Requests that got 4.29, the response, and the end of the wait.
    slow_down: VecDeque<(Code, Vec<OwnedOption>, Response, u64)>,
    /// Size exponent of the largest block.
    szx: u8,
    next: u64,
    next_mid: u16,
    random: u64,
}

impl Client {
    /// `seed` must be a random number: tokens come from it.
    pub fn new(seed: u64, max_body: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            out: VecDeque::new(),
            events: VecDeque::new(),
            seen: VecDeque::new(),
            queue: VecDeque::new(),
            last: 0,
            echo: None,
            nstart: 1,
            recognize: Vec::new(),
            max_body,
            relay: false,
            slow_down: VecDeque::new(),
            szx: 6,
            next: seed >> 8,
            next_mid: seed as u16,
            random: seed | 1,
        }
    }

    /// Permits more Confirmable requests without an answer at the same time. The default is 1,
    /// as RFC 7252 section 4.7 requires. Use a higher number only if you control congestion.
    pub fn nstart(mut self, count: usize) -> Self {
        self.nstart = count.max(1);
        self
    }

    /// Splits bodies in both directions into blocks of at most `size` bytes: 16, 32, 64, 128,
    /// 256, 512 or 1024 (the default). Other values become the next smaller one. Use 64 or less
    /// for a radio link with 127-byte frames (6LoWPAN), so that the link does not have to split
    /// a message.
    pub fn block_size(mut self, size: usize) -> Self {
        self.szx = (size.clamp(16, 1024).ilog2() - 4) as u8;
        self
    }

    /// Critical options that your program reads in responses. A response with a different
    /// critical option gives [`ClientEvent::Failed`] (RFC 7252 section 5.4.1). The client knows
    /// Block1 and Block2, and OSCORE if the request had it.
    pub fn recognize(mut self, options: &[u16]) -> Self {
        self.recognize.extend(options);
        self
    }

    /// For a proxy: an Echo option goes to the client of the proxy, because only that client can
    /// say that its request is new (RFC 9175 section 2.3). Only if a large answer comes in small parts, or
    /// to observe, the proxy uses the option itself, to prove its address. A critical option in a response is
    /// correct if it is safe to forward, and each unknown unsafe one is a failure (RFC 7252
    /// section 5.7.1).
    pub(crate) fn relay(mut self) -> Self {
        self.relay = true;
        self
    }

    /// No request is open.
    pub fn is_idle(&self) -> bool {
        self.pending.is_empty() && self.out.is_empty() && self.events.is_empty()
    }

    fn understands(&self, id: u64, response: &Message) -> bool {
        let strange = |n: u16| N::is_unsafe(n) && N::length_range(n).is_none();
        if self.relay && response.options.iter().any(|(n, _)| strange(*n)) {
            return false;
        }
        understands(&response.options, |number| {
            let encrypted = || {
                let p = self.pending.get(&id);
                p.is_some_and(|p| p.request.options.iter().any(|(n, _)| *n == N::OSCORE))
            };
            matches!(number, N::BLOCK1 | N::BLOCK2)
                || self.relay && !N::is_unsafe(number)
                || number == N::OSCORE && encrypted()
                || self.recognize.contains(&number)
        })
    }

    /// Sends what waits, when there is room. An alarm does not wait for the end of a large file, and the file
    /// also ends if there are always other requests: the oldest body gets every second message.
    fn start(&mut self, now: u64) {
        while !self.queue.is_empty() {
            let open = self.pending.values().filter(|p| p.waiting && !p.acked);
            if open.count() >= self.nstart {
                return;
            }
            let body = |p: &Pending| p.in_parts && p.request.msg_type == Type::Confirmable;
            let bodies: Vec<_> = self.pending.iter().filter(|(_, p)| body(p)).collect();
            let oldest = bodies.first().map(|(id, _)| *id);
            let its_turn = |id: &&u64| oldest == Some(*id) && self.last != **id;
            // The server refuses an upload after a request with a number that is 32 higher (RFC 8613 section
            // 7.4). So also the uploads that wait here must arrive before that.
            let uploads = self.pending.values().filter(|p| p.upload.is_some());
            let uploads: Vec<_> = uploads
                .filter_map(|p| encrypted(&p.request.options))
                .collect();
            let too_new = |p: &Pending| {
                encrypted(&p.request.options).is_some_and(|(key, number)| {
                    uploads
                        .iter()
                        .any(|(other, n)| *other == key && number >= n + 32)
                })
            };
            let may_go = |id: &&u64| {
                self.pending.get(*id).is_none_or(|p| {
                    let stopped = || bodies.iter().filter(|(_, b)| b.stops(p)).count();
                    let room = bodies.len() < MAX_BODIES.max(self.nstart);
                    p.in_parts || room && stopped() < self.nstart && !too_new(p)
                })
            };
            let turn = self.queue.iter().find(its_turn);
            let Some(&id) = turn.or_else(|| self.queue.iter().find(may_go)) else {
                return;
            };
            let block2 = self.pending.get(&id).and_then(|p| p.block2);
            self.issue(id, block2, now);
        }
    }

    /// Asks for the next block, or sends it, when it is its turn.
    fn next_block(&mut self, id: u64, block2: Option<BlockValue>, now: u64) {
        let Some(p) = self.pending.get_mut(&id) else {
            return;
        };
        if p.request.msg_type != Type::Confirmable {
            return self.issue(id, block2, now);
        }
        // Until then, no answer can match.
        (p.token, p.waiting) = (None, false);
        (p.block2, p.in_parts) = (block2, true);
        self.queue.push_back(id);
    }

    /// The next datagram to send.
    pub fn transmit(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front()
    }

    pub fn event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    /// Starts a request. A Confirmable request can wait until the message before it has an answer. It goes
    /// between two blocks of a large body, but not if both are uploads or have the same address.
    /// The client sets the message ID and the token. To observe, add an
    /// Observe option with value 0.
    ///
    /// After a 4.29 (Too Many Requests), the client answers the same method and address by itself
    /// with this 4.29, until its Max-Age is over (RFC 8516).
    pub fn send(&mut self, mut request: Message, now: u64) -> RequestId {
        self.next = self.next.wrapping_add(1);
        let id = self.next;
        self.slow_down.retain(|(.., until)| *until > now);
        let slow = self.slow_down.iter().find(|(code, other, ..)| {
            *code == request.code && other.iter().eq(address(&request.options))
        });
        if let Some((_, _, response, until)) = slow {
            let mut response = response.clone();
            response.options.retain(|(n, _)| *n != N::MAX_AGE);
            let seconds = (until - now).div_ceil(1000) as u32;
            let response = response.option_uint(N::MAX_AGE, seconds);
            let event = ClientEvent::Response(RequestId(id), response);
            self.events.push_back(event);
            return RequestId(id);
        }
        let upload = (request.payload.len() > 16 << self.szx).then_some((0, self.szx));
        let proved = request.options.iter().any(|(n, _)| *n == N::ECHO);
        if let Some(echo) = self.echo.take().filter(|_| !proved) {
            request = request.option(N::ECHO, &echo);
        }
        let tagged = request.options.iter().any(|(n, _)| *n == N::REQUEST_TAG);
        if upload.is_some() && !tagged {
            // The server cannot mix the blocks of two uploads (RFC 9175 section 3.5.1). The
            // tag is also in the requests for the parts of the response.
            request = request.option(N::REQUEST_TAG, &(id as u32).to_be_bytes());
        }
        let pending = Pending {
            request,
            mid: 0,
            token: None,
            observe_token: None,
            stale_at: None,
            bytes: Vec::new(),
            at: 0,
            timeout: 0,
            sent: 0,
            acked: false,
            upload,
            block2: None,
            body: Vec::new(),
            in_parts: false,
            etag: None,
            observed: None,
            waiting: false,
            echoed: 0,
        };
        let confirmable = pending.request.msg_type == Type::Confirmable;
        self.pending.insert(id, pending);
        if confirmable {
            self.queue.push_back(id);
            self.start(now);
        } else {
            self.issue(id, None, now);
        }
        RequestId(id)
    }

    /// Stops a request. Tells the server if it is an observation.
    pub fn cancel(&mut self, id: RequestId, now: u64) {
        self.queue.retain(|queued| *queued != id.0);
        let Some(p) = self.pending.remove(&id.0) else {
            return;
        };
        if p.observed.is_some() {
            let mut request = p.request;
            request.options.retain(|(n, _)| *n != N::OBSERVE);
            request.msg_type = Type::NonConfirmable;
            request.message_id = MessageId(self.message_id());
            let token = p.observe_token.or(p.token).unwrap_or_default();
            request.token = token.to_be_bytes().to_vec();
            let request = request.option(N::OBSERVE, &[1]);
            self.out.extend(request.to_vec().ok());
        }
        self.start(now);
    }

    fn message_id(&mut self) -> u16 {
        self.next_mid = self.next_mid.wrapping_add(1);
        self.next_mid
    }

    fn jitter(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % (ACK_TIMEOUT_MS / 2 + 1)
    }

    /// Sends the request, its current Block1 block, or a request for one Block2 block.
    fn issue(&mut self, id: u64, block2: Option<BlockValue>, now: u64) {
        self.queue.retain(|queued| *queued != id);
        self.last = id;
        let mid = self.message_id();
        let jitter = self.jitter();
        self.next = self.next.wrapping_add(1);
        let token = self.next;
        let Some(p) = self.pending.get_mut(&id) else {
            return;
        };
        p.block2 = block2;
        p.in_parts = block2.is_some();
        let mut m = p.request.clone();
        m.message_id = MessageId(mid);
        m.token = token.to_be_bytes().to_vec();
        if let Some(block) = block2 {
            m.options
                .retain(|(n, _)| !matches!(*n, N::BLOCK2 | N::OBSERVE | N::SIZE2));
            m = m.option(N::BLOCK2, block.encode(&mut [0; 4]));
        }
        if let Some((start, szx)) = p.upload {
            let size = 16usize << szx;
            let end = m.payload.len().min(start + size);
            let block = BlockValue::new((start / size) as u32, end < m.payload.len(), szx);
            let Ok(block) = block else {
                // More than 2^20 blocks: the server asked for blocks that are too small.
                return self.finish(id, ClientEvent::Failed(RequestId(id)));
            };
            p.in_parts = block.more();
            if start == 0 {
                m = m.option_uint(N::SIZE1, p.request.payload.len() as u32);
            }
            m.payload = p.request.payload[start..end].to_vec();
            m = m.option(N::BLOCK1, block.encode(&mut [0; 4]));
        }
        // Only the last block of an upload gets the response.
        let gets_response = p
            .upload
            .is_none_or(|(start, szx)| start + (16 << szx) >= p.request.payload.len());
        let asked = m.options.iter().any(|(n, _)| *n == N::BLOCK2);
        if self.szx < 6 && gets_response && !asked {
            if let Ok(block) = BlockValue::new(0, false, self.szx) {
                m = m.option(N::BLOCK2, block.encode(&mut [0; 4]));
            }
        }
        let Ok(bytes) = m.to_vec() else {
            self.pending.remove(&id);
            self.events.push_back(ClientEvent::Failed(RequestId(id)));
            return;
        };
        p.mid = mid;
        p.token = Some(token);
        if gets_response && m.options.iter().any(|(n, _)| *n == N::OBSERVE) {
            p.observe_token = Some(token);
        }
        p.acked = p.request.msg_type != Type::Confirmable;
        p.sent = 0;
        p.waiting = true;
        p.timeout = if p.acked {
            RESPONSE_TIMEOUT_MS
        } else {
            ACK_TIMEOUT_MS + jitter
        };
        p.at = now + p.timeout;
        p.bytes.clone_from(&bytes);
        self.out.push_back(bytes);
    }

    pub fn next_deadline(&self) -> Option<u64> {
        let waiting = self.pending.values().filter(|p| p.waiting).map(|p| p.at);
        let stale = self.pending.values().filter_map(|p| p.stale_at);
        waiting.chain(stale).min()
    }

    /// Retransmits and finds requests that got no answer.
    pub fn poll(&mut self, now: u64) {
        let mut lost = Vec::new();
        for (&id, p) in &mut self.pending {
            if p.stale_at.is_some_and(|at| at <= now) {
                p.stale_at = None;
                self.events.push_back(ClientEvent::Stale(RequestId(id)));
            }
            if !p.waiting || p.at > now {
                continue;
            }
            if p.acked || p.sent == MAX_RETRANSMIT {
                lost.push(id);
                continue;
            }
            p.sent += 1;
            p.timeout *= 2;
            p.at = now + p.timeout;
            self.out.push_back(p.bytes.clone());
        }
        for id in lost {
            self.pending.remove(&id);
            self.events.push_back(ClientEvent::TimedOut(RequestId(id)));
        }
        self.start(now);
    }

    /// Processes one datagram from the server.
    pub fn receive(&mut self, bytes: &[u8], now: u64) {
        self.process(bytes, now);
        self.start(now);
    }

    fn process(&mut self, bytes: &[u8], now: u64) {
        let Ok(mut m) = Message::parse(bytes) else {
            return;
        };
        if !m.code.has_payload() {
            m.payload.clear();
        }
        let mid = m.message_id.0;
        if matches!(m.msg_type, Type::Acknowledgement | Type::Reset) {
            let found = self
                .pending
                .iter_mut()
                .find(|(_, p)| p.waiting && p.mid == mid);
            let Some((&id, p)) = found else {
                return;
            };
            if m.msg_type == Type::Reset {
                self.pending.remove(&id);
                self.events.push_back(ClientEvent::Rejected(RequestId(id)));
                return;
            }
            if m.code.is_empty() {
                if !p.acked {
                    p.acked = true;
                    p.at = now + RESPONSE_TIMEOUT_MS;
                }
                return;
            }
            // A piggybacked response must also have the correct token.
            if p.token.is_none_or(|token| m.token != token.to_be_bytes()) {
                return;
            }
        }
        // The caller knows that this is the server. So no secret is necessary.
        let same = fingerprint(&[0; 16], bytes);
        if m.msg_type == Type::Confirmable {
            self.seen.retain(|(_, until)| *until > now);
            if self.seen.iter().any(|(seen, _)| *seen == same) {
                self.out.push_back(empty(Type::Acknowledgement, mid));
                return;
            }
        }
        let id = <[u8; 8]>::try_from(&m.token[..]).map(u64::from_be_bytes);
        let id = id.ok().and_then(|token| {
            let mut all = self.pending.iter();
            let found = all.find(|(_, p)| p.token == Some(token) || p.observe_token == Some(token));
            found.map(|(id, _)| *id)
        });
        let id = id.filter(|_| m.code.is_response());
        let refused = id.filter(|id| !self.understands(*id, &m));
        let id = id.filter(|_| refused.is_none());
        if m.msg_type == Type::Confirmable {
            // A Reset also ends an observation that we do not know (RFC 7641 section 3.6). Nobody
            // keeps it: else a stray message could make us refuse a real one with the same ID.
            let reply = if id.is_some() {
                self.seen.push_back((same, now + EXCHANGE_LIFETIME_MS));
                Type::Acknowledgement
            } else {
                Type::Reset
            };
            self.out.push_back(empty(reply, mid));
            if self.seen.len() > 64 {
                self.seen.pop_front();
            }
        }
        if let Some(id) = refused {
            self.finish(id, ClientEvent::Failed(RequestId(id)));
        }
        if let Some(id) = id {
            self.response(id, m, now);
        }
    }

    fn response(&mut self, id: u64, m: Message, now: u64) {
        let Some(p) = self.pending.get_mut(&id) else {
            return;
        };
        let value = |number| {
            let found = m.options.iter().find(|(n, _)| *n == number);
            found.map(|(_, v)| v.as_slice())
        };
        // A server that restarts asks again. The limit stops an endless loop.
        let can_prove = p.echoed < MAX_CHALLENGES;
        // Prove our address and send again.
        if let (Code::UNAUTHORIZED, Some(echo), true) =
            (m.code, value(N::ECHO), can_prove && !self.relay)
        {
            p.echoed += 1;
            p.request.options.retain(|(n, _)| *n != N::ECHO);
            p.request.options.push((N::ECHO, echo.to_vec()));
            // Between two parts of a response, the payload of the request is already gone. So
            // ask again for the same part, and never for the full request.
            let part = p.block2;
            return self.issue(id, part, now);
        }
        // The server limits its answers until it knows our address (RFC 9175 section 2.3). A proxy asks for the
        // parts and observes itself, so this is also its question: the server did not ask if the request is new.
        let in_parts = value(N::BLOCK2)
            .and_then(|v| BlockValue::decode(v).ok())
            .is_some_and(|b| b.num() == 0 && b.more());
        let observe = p.request.options.iter().any(|(n, _)| *n == N::OBSERVE);
        let refused = observe && value(N::OBSERVE).is_none();
        let can_prove = can_prove && (in_parts || refused || !self.relay);
        if let (Some(echo), true, 2) = (value(N::ECHO), can_prove, m.code.class) {
            p.echoed += 1;
            p.request.options.retain(|(n, _)| *n != N::ECHO);
            p.request.options.push((N::ECHO, echo.to_vec()));
            // An encrypted request that is sent again is a replay for the server.
            let encrypted = p.request.options.iter().any(|(n, _)| *n == N::OSCORE);
            if encrypted && !self.relay {
                self.echo = Some(echo.to_vec());
            }
            let safe = matches!(p.request.code, Code::GET | Code::FETCH) && !encrypted;
            if safe && (refused || in_parts) {
                return self.issue(id, None, now);
            }
        }
        // Next part of an upload. The server can ask for smaller blocks.
        if let Some((start, szx)) = p.upload {
            let block = value(N::BLOCK1).and_then(|v| BlockValue::decode(v).ok());
            if m.code == Code::CONTINUE {
                let sent = 16usize << szx;
                let szx = block.map_or(szx, |b| b.szx().min(szx));
                if start + sent < p.request.payload.len() {
                    p.upload = Some((start + sent, szx));
                    return self.next_block(id, None, now);
                }
                return;
            }
            p.upload = None;
            // The first Block2 follow-up must not send the payload again.
            p.request.payload.clear();
        } else if m.code == Code::CONTINUE {
            // Not the end of a request (RFC 7959 section 2.9.1).
            return self.finish(id, ClientEvent::Failed(RequestId(id)));
        }
        // Without our own request to observe, the option has no meaning.
        let asked = |(n, v): &(u16, Vec<u8>)| *n == N::OBSERVE && decode_uint(v) == Some(0);
        let sequence = value(N::OBSERVE).filter(|_| p.request.options.iter().any(asked));
        if let Some(sequence) = sequence.and_then(decode_uint) {
            // An older notification can arrive late (RFC 7641 section 3.4).
            if let Some((last, at)) = p.observed {
                let newer = (last < sequence && sequence - last < 1 << 23)
                    || (last > sequence && last - sequence > 1 << 23)
                    || now > at + 128_000;
                if !newer {
                    return;
                }
            }
            p.observed = Some((sequence, now));
            p.body.clear();
        }
        let etag = value(N::ETAG).map(<[u8]>::to_vec);
        if let Some(block) = value(N::BLOCK2).filter(|_| m.code.class == 2) {
            // Without this, a part could look like the full body.
            let block = BlockValue::decode(block).ok();
            let whole = |b: &BlockValue| !b.more() || m.payload.len() == b.size();
            let Some(block) = block.filter(whole) else {
                return self.finish(id, ClientEvent::Failed(RequestId(id)));
            };
            if block.offset() != p.body.len() {
                // A repeated block, or a body that we did not ask for.
                return;
            }
            let changed = block.num() > 0 && p.etag != etag;
            if changed || p.body.len() + m.payload.len() > self.max_body {
                return self.finish(id, ClientEvent::Failed(RequestId(id)));
            }
            p.etag = etag;
            p.body.extend_from_slice(&m.payload);
            if block.more() {
                let next = BlockValue::new(block.num() + 1, false, block.szx());
                return match next {
                    Ok(next) => self.next_block(id, Some(next), now),
                    Err(_) => self.finish(id, ClientEvent::Failed(RequestId(id))),
                };
            }
        } else {
            p.body = m.payload;
        }
        let max_age = m.options.iter().find(|(n, _)| *n == N::MAX_AGE);
        let max_age = u64::from(max_age.and_then(|(_, v)| decode_uint(v)).unwrap_or(60));
        let mut response = Response::new(m.code).payload(&core::mem::take(&mut p.body));
        response.options = m.options;
        response
            .options
            .retain(|(n, _)| !matches!(*n, N::BLOCK1 | N::BLOCK2 | N::OBSERVE));
        // Give the observe number also if the last block did not have it.
        let observing = p.observed.filter(|_| m.code.class == 2);
        if let Some((sequence, _)) = observing {
            let value = encode_uint(sequence, &mut [0; 4]).to_vec();
            response.options.push((N::OBSERVE, value));
        }
        if m.code == Code::TOO_MANY_REQUESTS && max_age > 0 {
            if self.slow_down.len() >= 16 {
                self.slow_down.pop_front();
            }
            let until = now + max_age * 1000;
            let address = address(&p.request.options).cloned().collect();
            self.slow_down
                .push_back((p.request.code, address, response.clone(), until));
        }
        let event = ClientEvent::Response(RequestId(id), response);
        if observing.is_some() {
            // Also if a block of the state before this one waits for its turn.
            self.queue.retain(|queued| *queued != id);
            (p.in_parts, p.waiting) = (false, false);
            p.token = p.observe_token.or(p.token);
            p.stale_at = Some(now + max_age * 1000);
            self.events.push_back(event);
        } else {
            self.finish(id, event);
        }
    }

    fn finish(&mut self, id: u64, event: ClientEvent) {
        self.pending.remove(&id);
        self.events.push_back(event);
    }
}

/// The key ID and the sequence number of an encrypted request (RFC 8613 section 6.1).
fn encrypted(options: &[OwnedOption]) -> Option<(&[u8], u64)> {
    let (_, value) = options.iter().find(|(n, _)| *n == N::OSCORE)?;
    let (flags, rest) = value.split_first()?;
    let (number, key) = rest.split_at_checked(usize::from(flags & 7))?;
    Some((key, number.iter().fold(0, |n, b| n << 8 | u64::from(*b))))
}

fn address(options: &[OwnedOption]) -> impl Iterator<Item = &OwnedOption> {
    let uri = |n| matches!(n, N::URI_HOST | N::URI_PORT | N::URI_PATH | N::URI_QUERY);
    let part = move |n| uri(n) || matches!(n, N::PROXY_URI | N::PROXY_SCHEME);
    options.iter().filter(move |(n, _)| part(*n))
}
