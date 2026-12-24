//! Stateful UDP server rules, still without a socket or a clock.
//!
//! On top of [`crate::server`], an [`Endpoint`]:
//!
//! - runs a request one time, also if the network repeats it (RFC 7252 section 4.5);
//! - acknowledges a slow request before the client gives up, then sends a separate
//!   response and retransmits it with exponential back-off (sections 4.2 and 5.2.2);
//! - joins Block1 uploads into one body (RFC 7959);
//! - keeps a large response to POST, PUT, PATCH or DELETE so that later blocks do not run
//!   the request again;
//! - keeps observers and sends them notifications (RFC 7641): see [`Endpoint::notify`];
//! - can ask a new peer to prove its address before it runs a request (RFC 9175).
//!
//! All memory has a limit. Call [`Endpoint::poll`] when [`Endpoint::next_deadline`] passes.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::hash::{Hash, Hasher};

use crate::block::BlockValue;
use crate::codec::CoapPacket;
use crate::message::{Code, Type};
use crate::option::OptionNumber as N;
use crate::owned::OwnedOption;
use crate::server::{classify, empty, Incoming, Policy, ReplyContext, Request, Response};

/// Transmission parameters from RFC 7252 section 4.8, in milliseconds.
pub const ACK_TIMEOUT_MS: u64 = 2_000;
pub const MAX_RETRANSMIT: u8 = 4;
/// How long a message ID of a Confirmable request stays reserved.
pub const EXCHANGE_LIFETIME_MS: u64 = 247_000;
/// The same for a Non-confirmable request.
pub const NON_LIFETIME_MS: u64 = 145_000;

/// Limits and timers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub policy: Policy,
    /// Remembered requests, for deduplication.
    pub max_exchanges: usize,
    /// Largest joined Block1 body.
    pub max_body: usize,
    /// Uploads in progress, and separately stored large responses.
    pub max_transfers: usize,
    /// Total bytes in uploads in progress, and separately in stored large responses.
    pub max_transfer_bytes: usize,
    /// Wait before an empty acknowledgement. Must be below the client's 2 s timeout.
    pub ack_delay_ms: u64,
    /// How long an idle block-wise transfer stays in memory.
    pub transfer_lifetime_ms: u64,
    /// Open observations (RFC 7641). The default is 0: set it only if your program calls
    /// [`Endpoint::notify`], or clients wait for changes that never come.
    pub max_observers: usize,
    /// A random secret. With it, a new peer first gets 4.01 with an Echo option and must
    /// repeat the request (RFC 9175 section 2.4). Use it without DTLS, so that a false
    /// sender address cannot direct large responses at a victim.
    pub echo_secret: Option<[u8; 16]>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            max_exchanges: 10_000,
            max_body: 1024 * 1024,
            max_transfers: 256,
            max_transfer_bytes: 32 * 1024 * 1024,
            ack_delay_ms: 1_000,
            transfer_lifetime_ms: EXCHANGE_LIFETIME_MS,
            max_observers: 0,
            echo_secret: None,
        }
    }
}

/// Identifies a request between [`Endpoint::receive`] and [`Endpoint::complete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeId(pub u64);

/// Identifies one observation (RFC 7641).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObserverId(pub u64);

/// Result of [`Endpoint::receive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Nothing to do.
    None,
    /// Send these bytes to the peer.
    Send(Vec<u8>),
    /// Run the handler, then call [`Endpoint::complete`] with this ID.
    Request(ExchangeId, Request),
}

enum State {
    Processing {
        context: ReplyContext,
        acked: bool,
        /// Kept if the client wants to observe.
        observe: Option<Request>,
    },
    Done {
        reply: Option<Vec<u8>>,
    },
}

struct Exchange<P> {
    peer: P,
    mid: u16,
    ack_at: Option<u64>,
    expires: u64,
    /// Where to store a large response for later blocks.
    store_as: Option<TransferKey<P>>,
    state: State,
}

struct Outgoing<P> {
    peer: P,
    mid: u16,
    bytes: Vec<u8>,
    at: u64,
    timeout: u64,
    sent: u8,
}

struct Observer<P> {
    peer: P,
    request: Request,
    /// The newest state, if an earlier notification has no acknowledgement yet.
    next: Option<Response>,
}

/// Peer, method and all options that select the resource (RFC 7959 section 2.4).
type TransferKey<P> = (P, Code, Vec<OwnedOption>);

struct Transfer<T> {
    value: T,
    size: usize,
    expires: u64,
}

/// A map with a count limit, a byte limit and expiry.
struct Transfers<P, T> {
    map: BTreeMap<TransferKey<P>, Transfer<T>>,
    bytes: usize,
}

impl<P: Ord + Clone, T> Transfers<P, T> {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            bytes: 0,
        }
    }

    fn remove(&mut self, key: &TransferKey<P>) -> Option<T> {
        let t = self.map.remove(key)?;
        self.bytes -= t.size;
        Some(t.value)
    }

    fn expire(&mut self, now: u64) {
        let bytes = &mut self.bytes;
        self.map.retain(|_, t| {
            let keep = t.expires > now;
            if !keep {
                *bytes -= t.size;
            }
            keep
        });
    }

    /// Returns false if there is no space.
    fn insert(&mut self, key: TransferKey<P>, t: Transfer<T>, config: &Config, now: u64) -> bool {
        self.remove(&key);
        if self.is_full(t.size, config) {
            self.expire(now);
        }
        if self.is_full(t.size, config) {
            return false;
        }
        self.bytes += t.size;
        self.map.insert(key, t);
        true
    }

    fn is_full(&self, size: usize, config: &Config) -> bool {
        self.map.len() >= config.max_transfers || self.bytes + size > config.max_transfer_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    Ack(u64),
    Expire(u64),
    Retransmit(u64),
}

/// A CoAP server for many peers. `P` is the peer address.
pub struct Endpoint<P> {
    config: Config,
    exchanges: BTreeMap<u64, Exchange<P>>,
    by_mid: BTreeMap<(P, u16), u64>,
    finished: VecDeque<u64>,
    outgoing: BTreeMap<u64, Outgoing<P>>,
    outgoing_by_mid: BTreeMap<(P, u16), u64>,
    timers: BTreeSet<(u64, Timer)>,
    uploads: Transfers<P, Vec<u8>>,
    responses: Transfers<P, Response>,
    observers: BTreeMap<u64, Observer<P>>,
    observer_by_token: BTreeMap<(P, Vec<u8>), u64>,
    /// Peers that proved their address, and until when.
    verified: BTreeMap<P, u64>,
    observe_seq: u32,
    next_id: u64,
    next_mid: u16,
    random: u64,
}

impl<P: Ord + Clone + Hash> Endpoint<P> {
    /// `seed` sets the first message ID and the timer jitter. Use a random number.
    pub fn new(config: Config, seed: u64) -> Self {
        Self {
            config,
            exchanges: BTreeMap::new(),
            by_mid: BTreeMap::new(),
            finished: VecDeque::new(),
            outgoing: BTreeMap::new(),
            outgoing_by_mid: BTreeMap::new(),
            timers: BTreeSet::new(),
            uploads: Transfers::new(),
            responses: Transfers::new(),
            observers: BTreeMap::new(),
            observer_by_token: BTreeMap::new(),
            verified: BTreeMap::new(),
            observe_seq: 0,
            next_id: 0,
            next_mid: (seed >> 16) as u16,
            random: seed | 1,
        }
    }

    /// Requests in memory, including finished requests kept for deduplication.
    pub fn len(&self) -> usize {
        self.exchanges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exchanges.is_empty()
    }

    /// Processes one datagram. `now` is a monotonic time in milliseconds.
    pub fn receive(&mut self, peer: P, bytes: &[u8], now: u64) -> Event {
        let header = CoapPacket::parse(bytes).ok();
        if let Some(p) = &header {
            let key = (peer.clone(), p.message_id.0);
            if matches!(p.msg_type, Type::Acknowledgement | Type::Reset) {
                let Some(&id) = self.outgoing_by_mid.get(&key) else {
                    return Event::None;
                };
                self.drop_outgoing(id);
                if p.msg_type == Type::Reset {
                    self.cancel(ObserverId(id));
                }
                // Send the state that changed while the last notification was on its way.
                let next = self.observers.get_mut(&id).and_then(|o| o.next.take());
                return next
                    .and_then(|r| self.notify(ObserverId(id), &r, now))
                    .map_or(Event::None, |(_, bytes)| Event::Send(bytes));
            }
            if let Some(event) = self.duplicate(&key, now) {
                return event;
            }
        }
        match classify(bytes, &self.config.policy) {
            Incoming::Request(request) => {
                let mid = header.map_or(0, |p| p.message_id.0);
                self.admit(peer, mid, request, now)
            }
            Incoming::Reply(bytes) => Event::Send(bytes),
            Incoming::Ignore | Incoming::Close => Event::None,
        }
    }

    fn duplicate(&mut self, key: &(P, u16), now: u64) -> Option<Event> {
        let id = *self.by_mid.get(key)?;
        let exchange = self.exchanges.get_mut(&id)?;
        if exchange.expires <= now {
            self.forget(id);
            return None;
        }
        Some(match &mut exchange.state {
            State::Done { reply: Some(reply) } => Event::Send(reply.clone()),
            State::Done { reply: None } => Event::None,
            State::Processing { context, acked, .. } => {
                if !context.is_confirmable() {
                    return Some(Event::None);
                }
                // The client is already repeating: acknowledge now.
                *acked = true;
                if let Some(at) = exchange.ack_at.take() {
                    self.timers.remove(&(at, Timer::Ack(id)));
                }
                Event::Send(empty(Type::Acknowledgement, key.1))
            }
        })
    }

    fn admit(&mut self, peer: P, mid: u16, mut request: Request, now: u64) -> Event {
        if let Some(challenge) = self.challenge(&peer, &request, now) {
            return challenge;
        }
        // Cancel, or replace an observation with the same token (RFC 7641 section 4.1).
        if request.context.observe.is_some() {
            let key = (peer.clone(), request.context.token().to_vec());
            if let Some(&id) = self.observer_by_token.get(&key) {
                self.cancel(ObserverId(id));
            }
        }
        let block1 = request.context.block1;
        let block2 = request.context.block2;
        let key = transfer_key(&peer, &request);

        // A later block of a response that is already made.
        if block2.is_some_and(|b| b.num() > 0) && block1.is_none_or(|b| b.num() == 0) {
            if let Some(t) = self.responses.map.get_mut(&key) {
                if t.expires > now {
                    t.expires = now + self.config.transfer_lifetime_ms;
                    let response = t.value.clone();
                    return self.answer(peer, mid, request.context, &response, now);
                }
            }
            if !matches!(request.method, Code::GET | Code::FETCH) {
                let r = Response::error(
                    Code::REQUEST_ENTITY_INCOMPLETE,
                    "response is no longer stored",
                );
                request.context.block2 = None;
                return self.answer(peer, mid, request.context, &r, now);
            }
        }

        if let Some(block) = block1.filter(|b| b.more() || b.num() > 0) {
            match self.join(&key, block, &request.payload, now) {
                Ok(Some(body)) => request.payload = body,
                Ok(None) => {
                    let r = Response::new(Code::CONTINUE);
                    return self.answer(peer, mid, request.context, &r, now);
                }
                Err(r) => return self.answer(peer, mid, request.context, &r, now),
            }
        }

        let confirmable = request.context.is_confirmable();
        let ack_at = confirmable.then_some(now + self.config.ack_delay_ms);
        let state = State::Processing {
            context: request.context.clone(),
            acked: false,
            observe: (request.context.observe == Some(0)
                && matches!(request.method, Code::GET | Code::FETCH))
            .then(|| request.clone()),
        };
        match self.remember(peer, mid, confirmable, ack_at, Some(key), state, now) {
            Some(id) => Event::Request(ExchangeId(id), request),
            // Every slot holds a request in progress. The client will try again.
            None => Event::None,
        }
    }

    /// Adds a Block1 block. `Ok(Some(body))` means that the body is complete.
    fn join(
        &mut self,
        key: &TransferKey<P>,
        block: BlockValue,
        payload: &[u8],
        now: u64,
    ) -> Result<Option<Vec<u8>>, Response> {
        let mut body = if block.num() == 0 {
            Vec::new()
        } else {
            let stored = self.uploads.map.get(key);
            if !stored.is_some_and(|t| t.expires > now && t.value.len() == block.offset()) {
                return Err(Response::error(
                    Code::REQUEST_ENTITY_INCOMPLETE,
                    "missing block",
                ));
            }
            self.uploads.remove(key).unwrap_or_default()
        };
        let size_ok = if block.more() {
            payload.len() == block.size()
        } else {
            payload.len() <= block.size()
        };
        if !size_ok {
            return Err(Response::error(Code::BAD_REQUEST, "wrong block length"));
        }
        if body.len() + payload.len() > self.config.max_body {
            return Err(Response::new(Code::REQUEST_ENTITY_TOO_LARGE)
                .option_uint(N::SIZE1, self.config.max_body as u32));
        }
        body.extend_from_slice(payload);
        if !block.more() {
            return Ok(Some(body));
        }
        let transfer = Transfer {
            size: body.len(),
            value: body,
            expires: now + self.config.transfer_lifetime_ms,
        };
        if self
            .uploads
            .insert(key.clone(), transfer, &self.config, now)
        {
            Ok(None)
        } else {
            Err(Response::error(
                Code::SERVICE_UNAVAILABLE,
                "too many uploads",
            ))
        }
    }

    /// Replies without a handler and remembers the reply for duplicates.
    fn answer(
        &mut self,
        peer: P,
        mid: u16,
        context: ReplyContext,
        response: &Response,
        now: u64,
    ) -> Event {
        let fresh = self.message_id();
        let bytes = context.reply(response, &self.config.policy, fresh);
        let confirmable = context.is_confirmable();
        let state = State::Done {
            reply: (confirmable && !bytes.is_empty()).then(|| bytes.clone()),
        };
        self.remember(peer, mid, confirmable, None, None, state, now);
        if bytes.is_empty() {
            return Event::None;
        }
        Event::Send(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn remember(
        &mut self,
        peer: P,
        mid: u16,
        confirmable: bool,
        ack_at: Option<u64>,
        store_as: Option<TransferKey<P>>,
        state: State,
        now: u64,
    ) -> Option<u64> {
        while self.exchanges.len() >= self.config.max_exchanges {
            let oldest = self.finished.pop_front()?;
            self.forget(oldest);
        }
        let id = self.next_id;
        self.next_id += 1;
        let lifetime = if confirmable {
            EXCHANGE_LIFETIME_MS
        } else {
            NON_LIFETIME_MS
        };
        let expires = now + lifetime;
        self.timers.insert((expires, Timer::Expire(id)));
        if let Some(at) = ack_at {
            self.timers.insert((at, Timer::Ack(id)));
        }
        if matches!(state, State::Done { .. }) {
            self.finished.push_back(id);
        }
        self.by_mid.insert((peer.clone(), mid), id);
        self.exchanges.insert(
            id,
            Exchange {
                peer,
                mid,
                ack_at,
                expires,
                store_as,
                state,
            },
        );
        Some(id)
    }

    fn forget(&mut self, id: u64) {
        let Some(e) = self.exchanges.remove(&id) else {
            return;
        };
        self.timers.remove(&(e.expires, Timer::Expire(id)));
        if let Some(at) = e.ack_at {
            self.timers.remove(&(at, Timer::Ack(id)));
        }
        let key = (e.peer, e.mid);
        if self.by_mid.get(&key) == Some(&id) {
            self.by_mid.remove(&key);
        }
        self.drop_outgoing(id);
    }

    /// Finishes a request. Returns the peer and the bytes to send.
    ///
    /// Returns `None` if the request is unknown, already finished or expired, or if the client
    /// does not want this response (RFC 7967).
    ///
    /// To accept an observation, put an Observe option with any value in a 2.xx response. The
    /// endpoint writes the correct value. Then use [`Endpoint::observers`] and
    /// [`Endpoint::notify`].
    pub fn complete(
        &mut self,
        id: ExchangeId,
        response: &Response,
        now: u64,
    ) -> Option<(P, Vec<u8>)> {
        let fresh = self.message_id();
        let exchange = self.exchanges.get_mut(&id.0)?;
        let State::Processing {
            context,
            acked,
            observe,
        } = &mut exchange.state
        else {
            return None;
        };
        let accepted = response.code.class == 2
            && response.options.iter().any(|(n, _)| *n == N::OBSERVE)
            && self.observers.len() < self.config.max_observers;
        let observe = observe.take().filter(|_| accepted);
        let mut response = response.clone();
        response.options.retain(|(n, _)| *n != N::OBSERVE);
        if let Some(request) = observe {
            self.observe_seq = (self.observe_seq + 1) & 0x00ff_ffff;
            response = response.option_uint(N::OBSERVE, self.observe_seq);
            let observer = Observer {
                peer: exchange.peer.clone(),
                next: None,
                request,
            };
            let key = (exchange.peer.clone(), context.token().to_vec());
            self.observer_by_token.insert(key, self.next_id);
            self.observers.insert(self.next_id, observer);
            self.next_id += 1;
        }
        let response = &response;
        let separate = *acked;
        let peer = exchange.peer.clone();
        let policy = &self.config.policy;
        let cut = context.is_cut(response, policy);
        let (bytes, reply) = if separate {
            let bytes = context.reply_as(response, policy, Type::Confirmable, fresh);
            (bytes, Some(empty(Type::Acknowledgement, exchange.mid)))
        } else {
            let bytes = context.reply(response, policy, fresh);
            let reply = (context.is_confirmable() && !bytes.is_empty()).then(|| bytes.clone());
            (bytes, reply)
        };
        if let Some(at) = exchange.ack_at.take() {
            self.timers.remove(&(at, Timer::Ack(id.0)));
        }
        exchange.state = State::Done { reply };
        // A GET or FETCH can run again for each block. Other methods must not.
        let key = exchange.store_as.take();
        if let Some(key) = key.filter(|k| cut && !matches!(k.1, Code::GET | Code::FETCH)) {
            let transfer = Transfer {
                size: response.payload.len(),
                value: response.clone(),
                expires: now + self.config.transfer_lifetime_ms,
            };
            self.responses.insert(key, transfer, &self.config, now);
        }
        self.finished.push_back(id.0);
        if bytes.is_empty() {
            return None;
        }
        if separate {
            self.send_reliably(id.0, peer.clone(), fresh, bytes.clone(), now);
        }
        Some((peer, bytes))
    }

    fn send_reliably(&mut self, id: u64, peer: P, mid: u16, bytes: Vec<u8>, now: u64) {
        let timeout = ACK_TIMEOUT_MS + self.jitter();
        let at = now + timeout;
        self.timers.insert((at, Timer::Retransmit(id)));
        self.outgoing_by_mid.insert((peer.clone(), mid), id);
        let outgoing = Outgoing {
            peer,
            mid,
            bytes,
            at,
            timeout,
            sent: 0,
        };
        self.outgoing.insert(id, outgoing);
    }

    /// Open observations with the request that started each one.
    pub fn observers(&self) -> impl Iterator<Item = (ObserverId, &P, &Request)> {
        self.observers
            .iter()
            .map(|(id, o)| (ObserverId(*id), &o.peer, &o.request))
    }

    /// Ends an observation without a message to the client.
    pub fn cancel(&mut self, id: ObserverId) {
        if let Some(o) = self.observers.remove(&id.0) {
            let key = (o.peer, o.request.context.token().to_vec());
            self.observer_by_token.remove(&key);
            self.drop_outgoing(id.0);
        }
    }

    /// Sends a new state to one observer. Returns the peer and the bytes to send.
    ///
    /// Each notification is Confirmable, so a client that has gone is found. Only one is on
    /// its way at a time (RFC 7641 section 4.5.1). If the state changes before the
    /// acknowledgement, this returns `None`, and the newest state follows by itself. A
    /// response that is not 2.xx ends the observation.
    pub fn notify(
        &mut self,
        id: ObserverId,
        response: &Response,
        now: u64,
    ) -> Option<(P, Vec<u8>)> {
        let observer = self.observers.get_mut(&id.0)?;
        if self.outgoing.contains_key(&id.0) {
            observer.next = Some(response.clone());
            return None;
        }
        let mut response = response.clone();
        response.options.retain(|(n, _)| *n != N::OBSERVE);
        let last = response.code.class != 2;
        if !last {
            self.observe_seq = (self.observe_seq + 1) & 0x00ff_ffff;
            response = response.option_uint(N::OBSERVE, self.observe_seq);
        }
        let peer = observer.peer.clone();
        let context = observer.request.context.clone();
        let mid = self.message_id();
        let bytes = context.reply_as(&response, &self.config.policy, Type::Confirmable, mid);
        if last {
            self.cancel(id);
        }
        if bytes.is_empty() {
            return None;
        }
        self.send_reliably(id.0, peer.clone(), mid, bytes.clone(), now);
        Some((peer, bytes))
    }

    /// The answer to a peer that did not prove its address yet. It uses no memory, so a flood
    /// with false addresses costs nothing.
    fn challenge(&mut self, peer: &P, request: &Request, now: u64) -> Option<Event> {
        const VERIFIED_MS: u64 = 300_000;
        let secret = self.config.echo_secret?;
        if self.verified.get(peer).is_some_and(|until| *until > now) {
            return None;
        }
        // The value changes each 65 seconds. The value before it is also valid.
        let period = now >> 16;
        let given = request.option(N::ECHO);
        let valid = |period: u64| given == Some(&echo_value(&secret, peer, period)[..]);
        if valid(period) || period > 0 && valid(period - 1) {
            if self.verified.len() >= self.config.max_exchanges {
                self.verified.retain(|_, until| *until > now);
            }
            if self.verified.len() < self.config.max_exchanges {
                self.verified.insert(peer.clone(), now + VERIFIED_MS);
            }
            return None;
        }
        let mut context = request.context.clone();
        context.no_response = 0;
        context.block1 = None;
        let r =
            Response::new(Code::UNAUTHORIZED).option(N::ECHO, &echo_value(&secret, peer, period));
        let mid = self.message_id();
        Some(Event::Send(context.reply(&r, &self.config.policy, mid)))
    }

    /// The time at which [`Endpoint::poll`] has work.
    pub fn next_deadline(&self) -> Option<u64> {
        self.timers.first().map(|(at, _)| *at)
    }

    /// Runs expired timers and returns the datagrams to send.
    pub fn poll(&mut self, now: u64) -> Vec<(P, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(&(at, timer)) = self.timers.first() {
            if at > now {
                break;
            }
            self.timers.pop_first();
            match timer {
                Timer::Expire(id) => self.forget(id),
                Timer::Ack(id) => {
                    if let Some(e) = self.exchanges.get_mut(&id) {
                        e.ack_at = None;
                        if let State::Processing { acked, .. } = &mut e.state {
                            *acked = true;
                            out.push((e.peer.clone(), empty(Type::Acknowledgement, e.mid)));
                        }
                    }
                }
                Timer::Retransmit(id) => {
                    let Some(o) = self.outgoing.get_mut(&id) else {
                        continue;
                    };
                    if o.sent == MAX_RETRANSMIT {
                        self.drop_outgoing(id);
                        self.cancel(ObserverId(id));
                        continue;
                    }
                    o.sent += 1;
                    o.timeout *= 2;
                    o.at = now + o.timeout;
                    self.timers.insert((o.at, Timer::Retransmit(id)));
                    out.push((o.peer.clone(), o.bytes.clone()));
                }
            }
        }
        // Finished IDs whose exchange has expired are at the front.
        while let Some(id) = self.finished.front() {
            if self.exchanges.contains_key(id) {
                break;
            }
            self.finished.pop_front();
        }
        out
    }

    fn drop_outgoing(&mut self, id: u64) {
        if let Some(o) = self.outgoing.remove(&id) {
            self.timers.remove(&(o.at, Timer::Retransmit(id)));
            self.outgoing_by_mid.remove(&(o.peer, o.mid));
        }
    }

    fn message_id(&mut self) -> u16 {
        self.next_mid = self.next_mid.wrapping_add(1);
        self.next_mid
    }

    /// 0 to 1000 ms: ACK_RANDOM_FACTOR is 1.5. The generator is xorshift64.
    fn jitter(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % (ACK_TIMEOUT_MS / 2 + 1)
    }
}

/// SipHash-2-4 of the peer and the period, with a secret key.
fn echo_value<P: Hash>(secret: &[u8; 16], peer: &P, period: u64) -> [u8; 8] {
    let word = |i: usize| {
        let mut w = [0; 8];
        w.copy_from_slice(&secret[i..i + 8]);
        u64::from_le_bytes(w)
    };
    // The replacement in `std` has no keys, and this crate has no dependencies.
    #[allow(deprecated)]
    let mut h = core::hash::SipHasher::new_with_keys(word(0), word(8));
    peer.hash(&mut h);
    period.hash(&mut h);
    h.finish().to_be_bytes()
}

fn transfer_key<P: Clone>(peer: &P, request: &Request) -> TransferKey<P> {
    let options = request
        .options
        .iter()
        .filter(|(n, _)| {
            !matches!(
                *n,
                N::BLOCK1 | N::BLOCK2 | N::OBSERVE | N::ECHO | N::NO_RESPONSE
            ) && !N::is_no_cache_key(*n)
        })
        .cloned()
        .collect();
    (peer.clone(), request.method, options)
}
