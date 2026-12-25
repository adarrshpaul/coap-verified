//! CoAP over DTLS 1.2 with shared keys (`coaps`, RFC 7252 section 9), for clients and servers.
//!
//! The handshake and the encryption are the work of the [`dimpl`] crate. This module keeps the
//! sessions of many devices, with limits, so that false addresses and one bad device cannot
//! hurt the others. It has no socket: datagrams and the time in milliseconds go in, and
//! datagrams and decrypted messages come out. Use [`crate::endpoint`] or [`crate::client`]
//! for the messages.
//!
//! The suite is `TLS_PSK_WITH_AES_128_CCM_8`, which RFC 7252 requires, or
//! `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`. Certificates, DTLS 1.3 and Connection IDs
//! are not here yet.

use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;
use core::hash::Hash;
use core::panic::AssertUnwindSafe;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use dimpl::{Config, Dtls, Output, PskResolver};

/// The shortest key that this module accepts. A shorter one can be guessed.
pub const MIN_KEY: usize = 16;

/// Fits in an IPv6 packet of 1280 bytes.
const MTU: usize = 1200;
/// Room for the largest record.
const BUFFER: usize = (1 << 14) + 512;

/// The settings are not correct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtlsError {
    /// The key has less than [`MIN_KEY`] bytes.
    WeakKey,
    /// The DTLS crate refused the settings or the message.
    Refused(String),
}

impl fmt::Display for DtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WeakKey => write!(f, "a key needs at least {MIN_KEY} bytes"),
            Self::Refused(why) => write!(f, "DTLS: {why}"),
        }
    }
}

impl core::error::Error for DtlsError {}

impl From<dimpl::Error> for DtlsError {
    fn from(e: dimpl::Error) -> Self {
        Self::Refused(e.to_string())
    }
}

type Lookup = dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync;

/// Finds the key of a device, and remembers which device asked.
struct Keys {
    lookup: AssertUnwindSafe<alloc::boxed::Box<Lookup>>,
    asked: Mutex<Option<Vec<u8>>>,
}

impl Keys {
    fn new(lookup: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            lookup: AssertUnwindSafe(alloc::boxed::Box::new(lookup)),
            asked: Mutex::new(None),
        })
    }

    fn take_asked(&self) -> Option<Vec<u8>> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

impl PskResolver for Keys {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        let key = (self.lookup)(identity).filter(|k| k.len() >= MIN_KEY)?;
        *self.asked.lock().unwrap_or_else(PoisonError::into_inner) = Some(identity.to_vec());
        Some(key)
    }
}

/// Changes the milliseconds of the caller into the type that the DTLS crate needs. The time
/// never goes back.
struct Clock {
    base: Instant,
    zero: u64,
    now: u64,
}

impl Clock {
    fn new(now: u64) -> Self {
        Self {
            base: Instant::now(),
            zero: now,
            now,
        }
    }

    fn set(&mut self, now: u64) -> Instant {
        self.now = self.now.max(now);
        let passed = Duration::from_millis(self.now - self.zero);
        self.base.checked_add(passed).unwrap_or(self.base)
    }

    /// Rounds up, so that the timer has passed at the time that this returns.
    fn millis(&self, at: Instant) -> u64 {
        let passed = at.saturating_duration_since(self.base).as_nanos();
        let millis = u64::try_from(passed.div_ceil(1_000_000)).unwrap_or(u64::MAX);
        self.zero.saturating_add(millis)
    }
}

/// What came out of one connection.
#[derive(Default)]
struct Drained {
    datagrams: Vec<Vec<u8>>,
    messages: Vec<Vec<u8>>,
    connected: bool,
    closed: bool,
}

struct Link {
    dtls: Dtls,
    deadline: Option<Instant>,
}

impl Link {
    fn new(config: &Arc<Config>, client: bool, now: Instant) -> Self {
        let mut dtls = Dtls::new_12_psk(config.clone(), now);
        dtls.set_active(client);
        Self {
            dtls,
            deadline: None,
        }
    }

    fn step(
        &mut self,
        now: Instant,
        action: impl FnOnce(&mut Dtls) -> Result<(), dimpl::Error>,
    ) -> (Drained, Result<(), dimpl::Error>) {
        let mut result = self.dtls.handle_timeout(now);
        if result.is_ok() {
            result = action(&mut self.dtls);
        }
        (self.drain(), result)
    }

    fn drain(&mut self) -> Drained {
        let mut out = Drained::default();
        let mut buffer = alloc::vec![0; BUFFER];
        loop {
            let size = buffer.len();
            match self.dtls.poll_output(&mut buffer) {
                Output::Packet(p) => out.datagrams.push(p.to_vec()),
                Output::ApplicationData(m) => out.messages.push(m.to_vec()),
                Output::Connected => out.connected = true,
                Output::CloseNotify => out.closed = true,
                Output::BufferTooSmall { needed } if needed > size => {
                    buffer.resize(needed, 0);
                }
                Output::Timeout(at) => {
                    self.deadline = Some(at);
                    return out;
                }
                _ => {}
            }
        }
    }

    fn is_due(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|at| at <= now)
    }
}

fn config() -> dimpl::ConfigBuilder {
    // CoAP does not use the keys for SRTP.
    Config::builder().mtu(MTU).srtp_profiles(&[])
}

/// What happened to a [`DtlsClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// The server has the same key. Messages from [`DtlsClient::send`] now go out.
    Connected,
    /// A decrypted message from the server.
    Message(Vec<u8>),
    /// The session is over, or the handshake failed. Make a new client to try again.
    Closed,
}

/// One device that talks to one server.
pub struct DtlsClient {
    link: Link,
    clock: Clock,
    connected: bool,
    closed: bool,
    waiting: Vec<Vec<u8>>,
    datagrams: VecDeque<Vec<u8>>,
    events: VecDeque<ClientEvent>,
}

impl fmt::Debug for DtlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsClient")
            .field("connected", &self.connected)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl DtlsClient {
    /// Starts a handshake. Send what [`DtlsClient::transmit`] gives.
    ///
    /// # Errors
    /// The key is too short.
    pub fn new(identity: &[u8], key: &[u8], now: u64) -> Result<Self, DtlsError> {
        if key.len() < MIN_KEY {
            return Err(DtlsError::WeakKey);
        }
        let key = key.to_vec();
        let keys = Keys::new(move |_| Some(key.clone()));
        let config = Arc::new(config().with_psk_client(identity.to_vec(), keys).build()?);
        let mut clock = Clock::new(now);
        let start = clock.set(now);
        let mut client = Self {
            link: Link::new(&config, true, start),
            clock,
            connected: false,
            closed: false,
            waiting: Vec::new(),
            datagrams: VecDeque::new(),
            events: VecDeque::new(),
        };
        client.step(now, |_| Ok(()));
        Ok(client)
    }

    fn step(&mut self, now: u64, action: impl FnOnce(&mut Dtls) -> Result<(), dimpl::Error>) {
        if self.closed {
            return;
        }
        let at = self.clock.set(now);
        let (out, result) = self.link.step(at, action);
        self.datagrams.extend(out.datagrams);
        if out.connected {
            self.connected = true;
            self.events.push_back(ClientEvent::Connected);
        }
        self.events
            .extend(out.messages.into_iter().map(ClientEvent::Message));
        if out.closed || result.is_err() {
            self.closed = true;
            self.events.push_back(ClientEvent::Closed);
        }
    }

    /// Sends what waited for the end of the handshake.
    fn flush(&mut self, now: u64) {
        if self.connected {
            for message in core::mem::take(&mut self.waiting) {
                self.step(now, |d| d.send_application_data(&message).map(|_| ()));
            }
        }
    }

    /// A datagram from the server.
    pub fn receive(&mut self, datagram: &[u8], now: u64) {
        self.step(now, |d| d.handle_packet(datagram));
        self.flush(now);
    }

    /// Encrypts a message. Before [`ClientEvent::Connected`], the message waits.
    /// Returns `false` if the session is over.
    pub fn send(&mut self, message: &[u8], now: u64) -> bool {
        if self.connected {
            self.step(now, |d| d.send_application_data(message).map(|_| ()));
        } else if !self.closed {
            self.waiting.push(message.to_vec());
        }
        !self.closed
    }

    /// Repeats lost handshake messages. Call it at [`DtlsClient::next_deadline`].
    pub fn poll(&mut self, now: u64) {
        self.step(now, |_| Ok(()));
    }

    /// Tells the server that the session is over.
    pub fn close(&mut self, now: u64) {
        self.step(now, Dtls::close);
        self.closed = true;
    }

    /// The next datagram for the server.
    pub fn transmit(&mut self) -> Option<Vec<u8>> {
        self.datagrams.pop_front()
    }

    /// The next event.
    pub fn event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    /// When to call [`DtlsClient::poll`].
    pub fn next_deadline(&self) -> Option<u64> {
        let at = self.link.deadline.filter(|_| !self.closed)?;
        Some(self.clock.millis(at))
    }
}

/// Limits of a [`DtlsServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// If a new device comes and this number is reached, the device with the most sessions
    /// loses its oldest one.
    pub sessions: usize,
    /// Handshakes at the same time. Addresses that did not answer yet are removed first.
    pub handshakes: usize,
    /// A session ends after this time without a message from the device, in milliseconds.
    pub idle: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: 10_000,
            handshakes: 1000,
            idle: 24 * 60 * 60 * 1000,
        }
    }
}

/// A session with a device. A new handshake always gets a new number, so an answer never goes to
/// a different device that has the same address later. Use it as the peer of an
/// [`Endpoint`](crate::endpoint::Endpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub u64);

/// What happened at a [`DtlsServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// A device with this identity proved its key and its address. So
    /// [`Endpoint::trust`](crate::endpoint::Endpoint::trust) is correct for this session.
    Connected(SessionId, Vec<u8>),
    /// A decrypted message.
    Message(SessionId, Vec<u8>),
    /// The session is over.
    Closed(SessionId),
}

struct Handshake {
    link: Link,
    started: u64,
    /// The device returned the cookie, so it receives at its address.
    verified: bool,
    identity: Option<Vec<u8>>,
}

struct Session<P> {
    link: Link,
    address: P,
    identity: Vec<u8>,
    last_used: u64,
}

/// A server for many devices. `P` is the address of a device.
pub struct DtlsServer<P> {
    config: Arc<Config>,
    keys: Arc<Keys>,
    limits: Limits,
    clock: Clock,
    handshakes: HashMap<P, Handshake>,
    sessions: HashMap<SessionId, Session<P>>,
    by_address: HashMap<P, SessionId>,
    next_id: u64,
    datagrams: VecDeque<(P, Vec<u8>)>,
    events: VecDeque<ServerEvent>,
}

impl<P> fmt::Debug for DtlsServer<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsServer")
            .field("sessions", &self.sessions.len())
            .field("handshakes", &self.handshakes.len())
            .finish_non_exhaustive()
    }
}

/// The start of a first ClientHello: a plain handshake record with message 0 from its first byte.
fn is_first_hello(datagram: &[u8]) -> bool {
    is_hello(datagram) && datagram.get(17..22) == Some(&[0; 5])
}

fn is_hello(datagram: &[u8]) -> bool {
    datagram.first() == Some(&22)
        && datagram.get(3..5) == Some(&[0, 0])
        && datagram.get(13) == Some(&1)
}

/// A server sends anything except a HelloVerifyRequest only after a correct cookie.
fn shows_cookie(datagram: &[u8]) -> bool {
    datagram.first() == Some(&22) && datagram.get(13).is_some_and(|kind| *kind != 3)
}

impl<P: Clone + Eq + Hash> DtlsServer<P> {
    /// `key` finds the key for the identity of a device. Without a key, or with one that has less
    /// than [`MIN_KEY`] bytes, the device sees the same failure as with a wrong key.
    ///
    /// # Errors
    /// The DTLS crate refused the settings.
    pub fn new(
        limits: Limits,
        key: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
        now: u64,
    ) -> Result<Self, DtlsError> {
        let keys = Keys::new(key);
        let config = config().with_psk_server(None, keys.clone()).build()?;
        Ok(Self {
            config: Arc::new(config),
            keys,
            limits,
            clock: Clock::new(now),
            handshakes: HashMap::new(),
            sessions: HashMap::new(),
            by_address: HashMap::new(),
            next_id: 0,
            datagrams: VecDeque::new(),
            events: VecDeque::new(),
        })
    }

    /// Open sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// No session is open.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Who the device of this session is.
    pub fn identity(&self, id: SessionId) -> Option<&[u8]> {
        self.sessions.get(&id).map(|s| &s.identity[..])
    }

    /// A datagram from a device.
    pub fn receive(&mut self, from: P, datagram: &[u8], now: u64) {
        let Some(epoch) = datagram.get(3..5) else {
            return;
        };
        let pending = self.handshakes.contains_key(&from);
        if is_hello(datagram) || pending {
            // A device that restarts can use its old port. Its old session stays until the new
            // handshake is complete (RFC 6347 section 4.2.8), because a false sender address
            // could otherwise close the sessions of others.
            self.handshake(from.clone(), datagram, now);
        }
        // An encrypted record can also belong to the old session.
        if !is_hello(datagram) && (!pending || epoch != [0, 0]) {
            if let Some(id) = self.by_address.get(&from).copied() {
                self.step(id, now, |d| d.handle_packet(datagram));
            }
        }
    }

    fn handshake(&mut self, from: P, datagram: &[u8], now: u64) {
        let at = self.clock.set(now);
        // The remains of an earlier attempt, or of a false sender, must not block this device.
        if is_first_hello(datagram) && self.handshakes.get(&from).is_some_and(|h| !h.verified) {
            self.handshakes.remove(&from);
        }
        if !self.handshakes.contains_key(&from) {
            if self.handshakes.len() >= self.limits.handshakes.max(1) {
                let oldest = self
                    .handshakes
                    .iter()
                    .min_by_key(|(_, h)| (h.verified, h.started))
                    .map(|(address, _)| address.clone());
                if let Some(address) = oldest {
                    self.handshakes.remove(&address);
                }
            }
            let new = Handshake {
                link: Link::new(&self.config, false, at),
                started: now,
                verified: false,
                identity: None,
            };
            self.handshakes.insert(from.clone(), new);
        }
        let Some(h) = self.handshakes.get_mut(&from) else {
            return;
        };
        self.keys.take_asked();
        let (out, result) = h.link.step(at, |d| d.handle_packet(datagram));
        h.identity = self.keys.take_asked().or(h.identity.take());
        h.verified |= out.datagrams.iter().any(|d| shows_cookie(d));
        for d in out.datagrams {
            self.datagrams.push_back((from.clone(), d));
        }
        if result.is_err() || out.closed {
            self.handshakes.remove(&from);
            return;
        }
        if !out.connected {
            return;
        }
        let Some(h) = self.handshakes.remove(&from) else {
            return;
        };
        let Some(identity) = h.identity else {
            return;
        };
        if let Some(old) = self.by_address.get(&from).copied() {
            self.remove(old);
        }
        self.make_room();
        let id = SessionId(self.next_id);
        self.next_id += 1;
        self.by_address.insert(from.clone(), id);
        self.events
            .push_back(ServerEvent::Connected(id, identity.clone()));
        let session = Session {
            link: h.link,
            address: from,
            identity,
            last_used: now,
        };
        self.sessions.insert(id, session);
        for m in out.messages {
            self.events.push_back(ServerEvent::Message(id, m));
        }
    }

    /// The device with the most sessions loses its oldest one. So one device, or one stolen key,
    /// cannot end the sessions of all others.
    fn make_room(&mut self) {
        while self.sessions.len() >= self.limits.sessions.max(1) {
            let mut count: HashMap<&[u8], usize> = HashMap::new();
            for s in self.sessions.values() {
                *count.entry(&s.identity).or_default() += 1;
            }
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(id, s)| (Reverse(count.get(&s.identity[..])), s.last_used, **id))
                .map(|(id, _)| *id);
            let Some(id) = oldest else {
                return;
            };
            self.close(id);
        }
    }

    fn remove(&mut self, id: SessionId) {
        if let Some(s) = self.sessions.remove(&id) {
            if self.by_address.get(&s.address) == Some(&id) {
                self.by_address.remove(&s.address);
            }
            self.events.push_back(ServerEvent::Closed(id));
        }
    }

    fn step(
        &mut self,
        id: SessionId,
        now: u64,
        action: impl FnOnce(&mut Dtls) -> Result<(), dimpl::Error>,
    ) -> bool {
        let at = self.clock.set(now);
        let Some(s) = self.sessions.get_mut(&id) else {
            return false;
        };
        let (out, result) = s.link.step(at, action);
        // Only a message that passed the integrity check keeps a session alive.
        if !out.messages.is_empty() {
            s.last_used = now;
        }
        for d in out.datagrams {
            self.datagrams.push_back((s.address.clone(), d));
        }
        for m in out.messages {
            self.events.push_back(ServerEvent::Message(id, m));
        }
        if out.closed || result.is_err() {
            self.remove(id);
            return false;
        }
        true
    }

    /// Encrypts a message for the device. Returns `false` if the session is over.
    pub fn send(&mut self, id: SessionId, message: &[u8], now: u64) -> bool {
        self.step(id, now, |d| d.send_application_data(message).map(|_| ()))
    }

    /// Ends a session and tells the device.
    pub fn close(&mut self, id: SessionId) {
        let now = self.clock.now;
        self.step(id, now, Dtls::close);
        self.remove(id);
    }

    /// Ends all sessions of a device, for example because its key was stolen. Also change the
    /// function that finds the keys, or the device can connect again.
    pub fn revoke(&mut self, identity: &[u8]) {
        self.handshakes
            .retain(|_, h| h.identity.as_deref() != Some(identity));
        let ids: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.identity == identity)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.close(id);
        }
    }

    /// Repeats lost handshake messages and ends old sessions. Call it at
    /// [`DtlsServer::next_deadline`].
    pub fn poll(&mut self, now: u64) {
        let at = self.clock.set(now);
        let datagrams = &mut self.datagrams;
        self.handshakes.retain(|address, h| {
            // The crate repeats the cookie too. An address that never answered can be false, so it
            // gets one datagram for each datagram that it sends, and nothing by time.
            if !h.verified || !h.link.is_due(at) {
                return true;
            }
            let (out, result) = h.link.step(at, |_| Ok(()));
            datagrams.extend(out.datagrams.into_iter().map(|d| (address.clone(), d)));
            result.is_ok()
        });
        // A handshake that never got a complete hello has no timer of its own.
        self.handshakes
            .retain(|_, h| now.saturating_sub(h.started) < HANDSHAKE_TIME);
        let idle = self.limits.idle;
        let ids: Vec<_> = self
            .sessions
            .iter()
            .map(|(id, s)| (*id, now.saturating_sub(s.last_used) >= idle, s))
            .filter(|(_, is_old, s)| *is_old || s.link.is_due(at))
            .map(|(id, is_old, _)| (id, is_old))
            .collect();
        for (id, is_old) in ids {
            if is_old {
                self.close(id);
            } else {
                self.step(id, now, |_| Ok(()));
            }
        }
    }

    /// The next datagram, and where to send it.
    pub fn transmit(&mut self) -> Option<(P, Vec<u8>)> {
        self.datagrams.pop_front()
    }

    /// The next event.
    pub fn event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front()
    }

    /// When to call [`DtlsServer::poll`].
    pub fn next_deadline(&self) -> Option<u64> {
        let timer = |l: &Link| l.deadline.map(|at| self.clock.millis(at));
        let handshakes = self.handshakes.values().map(|h| {
            let end = h.started.saturating_add(HANDSHAKE_TIME);
            let timer = timer(&h.link).filter(|_| h.verified);
            timer.map_or(end, |at| at.min(end))
        });
        let sessions = self.sessions.values().map(|s| {
            let end = s.last_used.saturating_add(self.limits.idle);
            timer(&s.link).map_or(end, |at| at.min(end))
        });
        handshakes.chain(sessions).min()
    }
}

/// A handshake that takes longer than this ends, in milliseconds.
const HANDSHAKE_TIME: u64 = 40_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_weak_key_counts_as_no_key() {
        let keys = Keys::new(|id| Some(alloc::vec![7; id.len()]));
        assert_eq!(keys.resolve(&[0; MIN_KEY - 1]), None);
        assert_eq!(keys.take_asked(), None);
        assert_eq!(keys.resolve(&[0; MIN_KEY]), Some(alloc::vec![7; MIN_KEY]));
        assert_eq!(keys.take_asked(), Some(alloc::vec![0; MIN_KEY]));
    }
}
