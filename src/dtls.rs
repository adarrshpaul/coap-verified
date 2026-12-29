//! CoAP over DTLS 1.2 and 1.3 (`coaps`, RFC 7252 section 9), for clients and servers.
//!
//! The handshake and the encryption are the work of the [`dimpl`] crate. This module keeps the
//! sessions of many devices, with limits, so that false addresses and one bad device cannot
//! hurt the others. It has no socket: datagrams and the time in milliseconds go in, and
//! datagrams and decrypted messages come out. Use [`crate::endpoint`] or [`crate::client`]
//! for the messages.
//!
//! - Shared keys, with DTLS 1.2: `TLS_PSK_WITH_AES_128_CCM_8`, which RFC 7252 requires, or
//!   `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`.
//! - Certificates with ECDSA, with DTLS 1.2 and 1.3. The two sides take the newest version that
//!   both have. RFC 7252 requires `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`, which is here too.
//! - Connection IDs (RFC 9146 and RFC 9147), so a session continues after a device gets a new
//!   address. Both classes use them if the other side can.
//!
//! Not here: shared keys with DTLS 1.3, raw public keys, RSA, and the names of servers in the
//! handshake (SNI).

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

use dimpl::{Config, Dtls, Output, ProtocolVersion, PskResolver};
use web_time::Instant;

mod certificates;

use crate::hello::Hello;
use certificates::Checker;
pub use certificates::{Certificate, Roots};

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
    /// A certificate, a private key or the name of a server is not usable.
    Certificate(String),
    /// The DTLS crate refused the settings or the message.
    Refused(String),
}

impl fmt::Display for DtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WeakKey => write!(f, "a key needs at least {MIN_KEY} bytes"),
            Self::Certificate(why) => write!(f, "certificate: {why}"),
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

    /// The next timer of a connection. The DTLS crate says "in ten years" for "never".
    fn timer(&self, link: &Link) -> Option<u64> {
        const YEAR: u64 = 365 * 24 * 60 * 60 * 1000;
        let at = self.millis(link.deadline?);
        Some(at).filter(|at| at.saturating_sub(self.now) < YEAR)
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
    /// Without a certificate, only shared keys are possible.
    fn new(config: Config, own: Option<&Certificate>, client: bool, now: Instant) -> Self {
        let config = Arc::new(config);
        let mut dtls = match own {
            Some(own) => Dtls::new_auto(config, own.own.clone(), now),
            None => Dtls::new_12_psk(config, now),
        };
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

fn version(dtls: &Dtls) -> Option<u8> {
    match dtls.protocol_version()? {
        ProtocolVersion::DTLS1_2 => Some(12),
        ProtocolVersion::DTLS1_3 => Some(13),
        _ => None,
    }
}

/// What happened to a [`DtlsClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// The server proved its key or its certificate. Messages from [`DtlsClient::send`] now go out.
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
    failure: Option<String>,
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
        let key = zeroize::Zeroizing::new(key.to_vec());
        let keys = Keys::new(move |_| Some(key.to_vec()));
        let config = config().with_psk_client(identity.to_vec(), keys).build()?;
        Ok(Self::start(config, None, now))
    }

    /// Starts a handshake with a server that has a certificate for `server`, from one of `roots`.
    /// `server` is a DNS name or an IP address. `own` is for servers that ask who we are.
    ///
    /// # Errors
    /// `server` is not a name.
    pub fn with_certificate(
        server: &str,
        roots: &Roots,
        own: Option<&Certificate>,
        now: u64,
    ) -> Result<Self, DtlsError> {
        let own = own.cloned().map_or_else(Certificate::none, Ok)?;
        let config = config()
            .certificate_verifier(Checker::of_server(roots.clone(), server)?)
            .certificate_chain(own.chain.clone())
            .build()?;
        Ok(Self::start(config, Some(&own), now))
    }

    fn start(config: Config, own: Option<&Certificate>, now: u64) -> Self {
        // Empty: we use the ID of the server, but need none. One socket has one session.
        let config = config.with_connection_id(Some(&[]));
        let mut clock = Clock::new(now);
        let start = clock.set(now);
        let mut client = Self {
            link: Link::new(config, own, true, start),
            clock,
            connected: false,
            closed: false,
            failure: None,
            waiting: Vec::new(),
            datagrams: VecDeque::new(),
            events: VecDeque::new(),
        };
        client.step(now, |_| Ok(()));
        client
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
            self.failure = result.err().map(|e| e.to_string());
            self.events.push_back(ClientEvent::Closed);
        }
    }

    /// Why the session failed. `None` if it is open or if one side closed it.
    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// The version of DTLS: 12 or 13. `None` before the first answer of the server.
    pub fn version(&self) -> Option<u8> {
        version(&self.link.dtls)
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
        self.clock.timer(&self.link).filter(|_| !self.closed)
    }
}

/// Limits of a [`DtlsServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// If a new device comes and this number is reached, the device with the most sessions
    /// loses its oldest one.
    pub sessions: usize,
    /// Handshakes at the same time. Addresses that did not answer yet are removed first, then those
    /// that take longer than 5 seconds. Else a new device must try again.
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
    /// A device with this identity proved its key or its certificate, and its address. So
    /// [`Endpoint::trust`](crate::endpoint::Endpoint::trust) is correct for this session.
    ///
    /// The identity is the one of the shared key, or the name in the certificate: the first DNS
    /// name or URI, or else the common name. It is empty if the server does not ask for
    /// certificates.
    Connected(SessionId, Vec<u8>),
    /// A decrypted message.
    Message(SessionId, Vec<u8>),
    /// The device has a new address, and the server sends to it from now on. The device did not
    /// prove that it receives there, and somebody can have copied its datagram. So call
    /// [`Endpoint::distrust`](crate::endpoint::Endpoint::distrust): then no large answer goes to
    /// the address until the device proves it. See [`DtlsServer::is_proven`].
    Moved(SessionId),
    /// The session is over.
    Closed(SessionId),
}

struct Handshake {
    link: Link,
    started: u64,
    /// From the hello. A device that restarts has a new one. Empty before the first piece of a hello
    /// in pieces arrives.
    random: Vec<u8>,
    /// Number of the hello.
    number: u16,
    /// The device returned the cookie, so it receives at its address.
    verified: bool,
    /// Bytes that the address can get before that: three times what came from there (RFC 9147
    /// section 5.1).
    credit: usize,
    identity: Option<Vec<u8>>,
}

struct Session<P> {
    link: Link,
    /// From the hello.
    random: Vec<u8>,
    address: P,
    /// The address of the handshake.
    proven: P,
    /// If the device uses it.
    connection_id: Option<ConnectionId>,
    identity: Vec<u8>,
    last_used: u64,
}

type ConnectionId = [u8; 8];

/// A server for many devices. `P` is the address of a device.
pub struct DtlsServer<P> {
    config: Config,
    /// For the cookies.
    secret: [u8; 32],
    keys: Arc<Keys>,
    own: Option<Certificate>,
    checker: Option<Arc<Checker>>,
    limits: Limits,
    owner: fn(&P) -> P,
    clock: Clock,
    handshakes: HashMap<P, Handshake>,
    sessions: HashMap<SessionId, Session<P>>,
    by_connection_id: HashMap<ConnectionId, SessionId>,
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

fn is_hello(datagram: &[u8]) -> bool {
    datagram.first() == Some(&22)
        && datagram.get(3..5) == Some(&[0, 0])
        && datagram.get(13) == Some(&1)
}

/// Takes the same time for each wrong cookie.
fn is_same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |all, (a, b)| all | (a ^ b)) == 0
}

/// The version of DTLS, if this is the question for a cookie: a HelloVerifyRequest, or for DTLS 1.3
/// a ServerHello with a fixed "random" value (RFC 8446 section 4.1.3).
fn question(datagram: &[u8]) -> Option<u8> {
    const RETRY: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    match datagram.get(13) {
        _ if datagram.first() != Some(&22) => None,
        Some(3) => Some(12),
        _ => (datagram.get(27..59) == Some(&RETRY)).then_some(13),
    }
}

/// The Connection ID of an encrypted record. It is only a number until the record is decrypted.
fn connection_id(datagram: &[u8]) -> Option<ConnectionId> {
    let start = match *datagram.first()? {
        25 => 11,
        first if first & 0xf0 == 0x30 => 1,
        _ => return None,
    };
    datagram.get(start..)?.first_chunk().copied()
}

/// A record of DTLS 1.3 with its short header, or one of an epoch with keys.
fn is_encrypted(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|b| b & 0xe0 == 0x20) || datagram.get(3..5) != Some(&[0, 0])
}

/// Shows the hellos before this one to a new server, because it counts the messages. The device has
/// the answers. Here, they show which cookie is correct. With DTLS 1.3, the cookie is enough.
fn recall(h: &mut Handshake, hello: &Hello, now: Instant) {
    h.random = hello.random.to_vec();
    h.number = hello.number;
    if hello.number == 1 && hello.cookie.is_empty() {
        h.link.dtls.expect_second_hello();
    }
    for earlier in hello.before() {
        let (out, _) = h.link.step(now, |d| d.handle_packet(&earlier));
        let mut questions = out.datagrams.iter().filter_map(|d| d.get(28..));
        h.verified |= questions.any(|c| is_same(c, hello.cookie));
    }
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
        let mut secret = [0; 32];
        let random = config.crypto_provider().secure_random;
        random
            .fill(&mut secret)
            .map_err(|_| DtlsError::Refused("no random numbers".to_string()))?;
        Ok(Self {
            config,
            secret,
            keys,
            own: None,
            checker: None,
            limits,
            owner: P::clone,
            clock: Clock::new(now),
            handshakes: HashMap::new(),
            sessions: HashMap::new(),
            by_connection_id: HashMap::new(),
            by_address: HashMap::new(),
            next_id: 0,
            datagrams: VecDeque::new(),
            events: VecDeque::new(),
        })
    }

    /// Also accepts devices that use certificates, with DTLS 1.2 and 1.3. With `clients`, each of
    /// them needs a certificate from one of these authorities, with a name in it. Without
    /// `clients`, the server does not ask, and everybody can connect.
    ///
    /// The names in certificates and the identities of shared keys are in one list. So do not
    /// give the same name to two devices.
    ///
    /// # Errors
    /// The DTLS crate refused the settings.
    pub fn with_certificate(
        mut self,
        own: &Certificate,
        clients: Option<&Roots>,
    ) -> Result<Self, DtlsError> {
        let mut settings = config()
            .with_psk_server(None, self.keys.clone())
            .certificate_chain(own.chain.clone())
            .require_client_certificate(clients.is_some());
        self.checker = clients.cloned().map(Checker::of_clients);
        if let Some(checker) = &self.checker {
            settings = settings.certificate_verifier(checker.clone());
        }
        self.config = settings.build()?;
        self.own = Some(own.clone());
        Ok(self)
    }

    /// Says which addresses are the same client, see [`Endpoint::set_owner`](crate::endpoint::Endpoint::set_owner).
    pub fn set_owner(&mut self, owner: fn(&P) -> P) {
        self.owner = owner;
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

    /// The address where this session sends.
    pub fn address(&self, id: SessionId) -> Option<&P> {
        self.sessions.get(&id).map(|s| &s.address)
    }

    /// The device proved that it receives at its present address. This is `false` after
    /// [`ServerEvent::Moved`], until the device has its first address again.
    pub fn is_proven(&self, id: SessionId) -> bool {
        self.sessions
            .get(&id)
            .is_some_and(|s| s.address == s.proven)
    }

    /// The version of DTLS of a session: 12 or 13.
    pub fn version(&self, id: SessionId) -> Option<u8> {
        version(&self.sessions.get(&id)?.link.dtls)
    }

    /// A datagram from a device.
    pub fn receive(&mut self, from: P, datagram: &[u8], now: u64) {
        if datagram.len() < 5 {
            return;
        }
        let known = connection_id(datagram).and_then(|id| self.by_connection_id.get(&id));
        if let Some(id) = known.copied() {
            self.step(id, Some(from), now, |d| d.handle_packet(datagram));
            return;
        }
        let session = self.by_address.get(&from).copied();
        if is_hello(datagram) {
            let hello = Hello::parse(datagram);
            let open = session.and_then(|id| self.sessions.get(&id));
            // A late copy of the hello of this session must not start a new handshake. It would take
            // the last messages of the old one, if the device must repeat them. Some devices restart
            // with the same random numbers, so this is only for the first seconds.
            let is_new = |s: &Session<P>| now.saturating_sub(s.last_used) < HANDSHAKE_IS_SLOW;
            let copy = |(s, h): (&Session<P>, Hello)| is_new(s) && s.random == h.random;
            if open.zip(hello).is_some_and(copy) {
                return;
            }
            // A device that restarts can use its old port. Its old session stays until the new
            // handshake is complete (RFC 6347 section 4.2.8), because a false sender address
            // could otherwise close the sessions of others.
            self.handshake(from, datagram, now);
            return;
        }
        // Before the cookie, a device sends only its hello.
        let pending = self.handshakes.get(&from).is_some_and(|h| h.verified);
        if pending {
            self.handshake(from, datagram, now);
        }
        // An encrypted record can also belong to the old session.
        if let Some(id) = session.filter(|_| !pending || is_encrypted(datagram)) {
            self.step(id, None, now, |d| d.handle_packet(datagram));
        }
    }

    /// Proves that a device receives at its address. The number of the period is in it, so a
    /// recorded one soon has no use (RFC 6347 section 4.2.1).
    fn cookie_secret(&self, from: &P, period: u64) -> Option<[u8; 32]> {
        /// The bytes of an address, for all types.
        struct Bytes(Vec<u8>);
        impl core::hash::Hasher for Bytes {
            fn finish(&self) -> u64 {
                0
            }
            fn write(&mut self, bytes: &[u8]) {
                self.0.extend(bytes);
            }
        }
        let mut bytes = Bytes(period.to_be_bytes().to_vec());
        from.hash(&mut bytes);
        let hmac = self.config.crypto_provider().hmac_provider;
        hmac.hmac_sha256(&self.secret, &bytes.0).ok()
    }

    /// The cookie that the DTLS crate makes with this secret for a hello of DTLS 1.2.
    fn cookie(&self, from: &P, period: u64, hello: &Hello) -> Option<[u8; 32]> {
        let secret = self.cookie_secret(from, period)?;
        let hmac = self.config.crypto_provider().hmac_provider;
        hmac.hmac_sha256(&secret, hello.random).ok()
    }

    /// This server made the cookie of this hello, in this period or in the one before.
    fn is_cookie(&self, from: &P, hello: &Hello) -> bool {
        let period = self.clock.now / COOKIE_PERIOD;
        let made = |p| self.cookie(from, p, hello);
        let mut periods = [period, period.saturating_sub(1)].into_iter();
        periods.any(|p| made(p).is_some_and(|c| is_same(&c, hello.cookie)))
    }

    fn begin(&self, from: &P, period: u64, now: Instant) -> Handshake {
        let mut id = ConnectionId::default();
        let random = self.config.crypto_provider().secure_random;
        let id = random.fill(&mut id).is_ok().then_some(id);
        let mut config = self.config.with_connection_id(id.as_ref().map(|i| &i[..]));
        if let Some(secret) = self.cookie_secret(from, period) {
            let old = self.cookie_secret(from, period.saturating_sub(1));
            config = config.with_cookie_secret(secret, old);
        }
        Handshake {
            link: Link::new(config, self.own.as_ref(), false, now),
            started: self.clock.now,
            random: Vec::new(),
            number: 0,
            verified: false,
            credit: 0,
            identity: None,
        }
    }

    /// One datagram for one handshake. Remembers which device asks.
    fn advance(&self, h: &mut Handshake, datagram: &[u8], now: Instant) -> (Drained, bool) {
        self.keys.take_asked();
        if let Some(checker) = &self.checker {
            checker.take_found();
        }
        let (out, result) = h.link.step(now, |d| d.handle_packet(datagram));
        let name = self.checker.as_ref().and_then(|c| c.take_found());
        let found = self.keys.take_asked().or(name.map(String::into_bytes));
        h.identity = found.or(h.identity.take());
        // All other messages of a handshake come after a correct cookie.
        let mut messages = out.datagrams.iter().filter(|d| d.first() == Some(&22));
        h.verified |= messages.any(|d| question(d).is_none());
        let failed = result.is_err() || out.closed;
        (out, failed)
    }

    /// Makes place for one more handshake. A young one of a device that returned its cookie stays:
    /// when many devices connect at the same moment, else none of them would ever finish.
    /// The client with the most handshakes gives a place to one with fewer.
    fn has_place(&mut self, from: &P) -> bool {
        if self.handshakes.len() < self.limits.handshakes.max(1) {
            return true;
        }
        let oldest = self
            .handshakes
            .iter()
            .min_by_key(|(_, h)| (h.verified, h.started));
        if let Some((false_one, _)) = oldest.filter(|(_, h)| !h.verified) {
            let false_one = false_one.clone();
            return self.handshakes.remove(&false_one).is_some();
        }
        let mut used = HashMap::new();
        for address in self.handshakes.keys() {
            *used.entry((self.owner)(address)).or_insert(0) += 1;
        }
        let own = used.get(&(self.owner)(from)).copied().unwrap_or(0);
        let most = used.iter().max_by_key(|(_, count)| **count);
        let most = most.filter(|(_, count)| **count > own + 1);
        let of_most = most.and_then(|(owner, _)| {
            let all = self.handshakes.iter();
            let its = all.filter(|(address, _)| (self.owner)(address) == *owner);
            its.min_by_key(|(_, h)| h.started)
        });
        let slow =
            oldest.filter(|(_, h)| self.clock.now.saturating_sub(h.started) >= HANDSHAKE_IS_SLOW);
        let ends = of_most.or(slow).map(|(address, _)| address.clone());
        ends.is_some_and(|a| self.handshakes.remove(&a).is_some())
    }

    fn handshake(&mut self, from: P, datagram: &[u8], now: u64) {
        let at = self.clock.set(now);
        let hello = Hello::parse(datagram);
        // A whole hello needs nothing from before: it gets a question, or it has the cookie.
        let whole = hello.as_ref().is_some_and(|new| new.whole);
        let goes_on = |h: &Handshake| match &hello {
            None => true,
            // The other pieces were faster than this one, or it got lost the first time.
            Some(_) if h.random.is_empty() => !whole,
            Some(new) if h.verified => new.random == h.random,
            Some(new) => !whole && new.random == h.random && new.number <= h.number,
        };
        let pending = self.handshakes.get(&from);
        let goes_on = pending.is_some_and(goes_on);
        // The pieces of an earlier attempt, or of a false sender, must not block this device.
        let ends = !whole && pending.is_some_and(|h| !h.verified);
        let going = if goes_on || ends {
            self.handshakes.remove(&from).filter(|_| goes_on)
        } else {
            None
        };
        let period = self.clock.now / COOKIE_PERIOD;
        // A false cookie must not cost more work than none: only a correct one is a reason to read
        // the hellos before it. A device with an old cookie gets a new one.
        let first = going.as_ref().is_none_or(|h| h.random.is_empty());
        let wrong = |h: &&Hello| first && !h.cookie.is_empty() && !self.is_cookie(&from, h);
        if let Some(hello) = hello.as_ref().filter(wrong) {
            let question = self.cookie(&from, period, hello);
            let question = question.map(|cookie| hello.question(&cookie));
            self.datagrams.extend(question.map(|q| (from, q)));
            return;
        }
        let mut h = going.unwrap_or_else(|| self.begin(&from, period, at));
        if let Some(hello) = hello.as_ref().filter(|_| h.random.is_empty()) {
            recall(&mut h, hello, at);
            if !h.verified && !hello.cookie.is_empty() {
                // Perhaps the cookie is from the period before.
                let mut old = self.begin(&from, period.saturating_sub(1), at);
                recall(&mut old, hello, at);
                if old.verified {
                    h = old;
                }
            }
        }
        h.credit += 3 * datagram.len();
        let (out, failed) = self.advance(&mut h, datagram, at);
        // A false sender address must not end the handshake of a device that returned its cookie.
        let pending = self.handshakes.get(&from).is_some_and(|h| h.verified);
        let other = pending && !h.verified;
        // The question for a cookie needs nothing in memory. If the hello came in pieces, DTLS 1.3
        // still keeps it for a while: then any piece is enough to get a lost question again.
        let asked = out.datagrams.first().and_then(|d| question(d));
        let stays = asked == Some(13) && !whole;
        if stays {
            h.number = 1;
        }
        // A hello that got no answer, and not the first piece of one that can become good.
        let bad =
            hello.is_some_and(|h| h.whole || !h.cookie.is_empty()) && out.datagrams.is_empty();
        let asked = !h.verified && (asked.is_some() && !stays || bad);
        if failed && other {
            return;
        }
        let ends = failed || out.connected || other || asked;
        if !ends && !goes_on {
            self.handshakes.remove(&from);
            if !self.has_place(&from) {
                // The device repeats its message.
                return;
            }
        }
        for d in out.datagrams {
            if h.verified || d.len() <= h.credit {
                h.credit = h.credit.saturating_sub(d.len());
                self.datagrams.push_back((from.clone(), d));
            }
        }
        if !ends {
            self.handshakes.insert(from, h);
            return;
        }
        if failed || !out.connected {
            return;
        }
        let identity = match h.identity {
            Some(identity) => identity,
            // Nobody asked the device for a certificate.
            None if self.own.is_some() && self.checker.is_none() => Vec::new(),
            None => return,
        };
        if let Some(old) = self.by_address.get(&from).copied() {
            // A device with a Connection ID can have a new address now, that we do not know yet.
            let same = |s: &Session<P>| s.identity == identity || s.connection_id.is_none();
            if self.sessions.get(&old).is_some_and(same) {
                self.remove(old);
            }
        }
        self.make_room();
        let id = SessionId(self.next_id);
        self.next_id += 1;
        self.by_address.insert(from.clone(), id);
        self.events
            .push_back(ServerEvent::Connected(id, identity.clone()));
        let own = h.link.dtls.own_connection_id();
        let connection_id = own.and_then(|id| id.first_chunk().copied());
        if let Some(own) = connection_id {
            self.by_connection_id.insert(own, id);
        }
        let session = Session {
            link: h.link,
            random: h.random,
            address: from.clone(),
            proven: from,
            connection_id,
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
            if let Some(own) = s.connection_id {
                self.by_connection_id.remove(&own);
            }
            self.events.push_back(ServerEvent::Closed(id));
        }
    }

    /// `from` is the sender of a datagram with the Connection ID of this session.
    fn step(
        &mut self,
        id: SessionId,
        from: Option<P>,
        now: u64,
        action: impl FnOnce(&mut Dtls) -> Result<(), dimpl::Error>,
    ) -> bool {
        let at = self.clock.set(now);
        let Some(s) = self.sessions.get_mut(&id) else {
            return false;
        };
        let newest = s.link.dtls.newest_record();
        let (out, result) = s.link.step(at, action);
        // Only a new record that passed the integrity check can change the address (RFC 9146
        // section 6). The new address is not in `by_address`: a different device can be there.
        let is_newer = s.link.dtls.newest_record() > newest;
        if let Some(from) = from.filter(|from| is_newer && *from != s.address) {
            if self.by_address.get(&s.address) == Some(&id) {
                self.by_address.remove(&s.address);
            }
            s.address = from;
            self.events.push_back(ServerEvent::Moved(id));
        }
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
        self.step(id, None, now, |d| {
            d.send_application_data(message).map(|_| ())
        })
    }

    /// Ends a session and tells the device.
    pub fn close(&mut self, id: SessionId) {
        let now = self.clock.now;
        self.step(id, None, now, Dtls::close);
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
                self.step(id, None, now, |_| Ok(()));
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
        let handshakes = self.handshakes.values().map(|h| {
            let end = h.started.saturating_add(HANDSHAKE_TIME);
            let timer = self.clock.timer(&h.link).filter(|_| h.verified);
            timer.map_or(end, |at| at.min(end))
        });
        let sessions = self.sessions.values().map(|s| {
            let end = s.last_used.saturating_add(self.limits.idle);
            self.clock.timer(&s.link).map_or(end, |at| at.min(end))
        });
        handshakes.chain(sessions).min()
    }
}

/// A handshake that takes longer than this ends, in milliseconds.
const HANDSHAKE_TIME: u64 = 40_000;
/// Without a free place, a handshake of this age ends for a new one.
const HANDSHAKE_IS_SLOW: u64 = 5000;
/// A cookie is good for the rest of its period and the next one.
const COOKIE_PERIOD: u64 = 60_000;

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

    /// Otherwise the lists grow with each device that comes and goes.
    #[test]
    fn a_closed_session_leaves_nothing_behind() {
        let key = |_: &[u8]| Some(alloc::vec![7; MIN_KEY]);
        let mut server = DtlsServer::new(Limits::default(), key, 0).unwrap();
        for port in 0..3 {
            let mut client = DtlsClient::new(b"lamp", &[7; MIN_KEY], 0).unwrap();
            for _ in 0..10 {
                client.poll(0);
                while let Some(d) = client.transmit() {
                    server.receive(port, &d, 0);
                }
                while let Some((_, d)) = server.transmit() {
                    client.receive(&d, 0);
                }
            }
            assert_eq!((server.len(), server.by_connection_id.len()), (1, 1));
            let id = *server.sessions.keys().next().unwrap();
            server.close(id);
            assert!(server.is_empty() && server.handshakes.is_empty());
            assert!(server.by_address.is_empty() && server.by_connection_id.is_empty());
        }
    }

    /// Devices log in, move, restart, share addresses and go away. The four tables always agree.
    #[test]
    fn the_tables_agree_after_each_step() {
        let mut moves = 0;
        for seed in 1..=20_u64 {
            let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut below = |n: u64| {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                (random >> 11) % n
            };
            let limits = Limits {
                sessions: 4,
                handshakes: 2,
                ..Limits::default()
            };
            let key = |_: &[u8]| Some(alloc::vec![7; MIN_KEY]);
            let mut server = DtlsServer::new(limits, key, 0).unwrap();
            let mut now = 0;
            // The address of each device now. Two devices can have the same one.
            let mut devices: Vec<(u64, DtlsClient)> = Vec::new();
            for _ in 0..300 {
                let which = below(devices.len().max(1) as u64) as usize;
                match below(12) {
                    0..=2 if devices.len() < 8 => {
                        let name = [b'a' + below(4) as u8];
                        let client = DtlsClient::new(&name, &[7; MIN_KEY], now).unwrap();
                        devices.push((below(5), client));
                    }
                    3 if !devices.is_empty() => drop(devices.swap_remove(which)),
                    4 | 5 if !devices.is_empty() => devices[which].0 = below(5),
                    6 => now += below(40) * 1000,
                    7 if below(4) == 0 => server.revoke(&[b'a' + below(4) as u8]),
                    8 if below(4) == 0 => {
                        if let Some(id) = server.sessions.keys().next().copied() {
                            server.close(id);
                        }
                    }
                    _ if !devices.is_empty() => {
                        devices[which].1.send(b"x", now);
                    }
                    _ => {}
                }
                server.poll(now);
                for (port, client) in &mut devices {
                    client.poll(now);
                    while let Some(d) = client.transmit() {
                        server.receive(*port, &d, now);
                    }
                }
                while let Some((to, d)) = server.transmit() {
                    for (_, client) in devices.iter_mut().filter(|(port, _)| *port == to) {
                        client.receive(&d, now);
                    }
                }
                while let Some(event) = server.event() {
                    moves += u32::from(matches!(event, ServerEvent::Moved(_)));
                }
                for (address, id) in &server.by_address {
                    assert_eq!(server.sessions[id].address, *address);
                }
                for (own, id) in &server.by_connection_id {
                    assert_eq!(server.sessions[id].connection_id, Some(*own));
                }
                let with_id = server
                    .sessions
                    .values()
                    .filter(|s| s.connection_id.is_some());
                assert_eq!(server.by_connection_id.len(), with_id.count());
                assert!(server.sessions.len() <= 4 && server.handshakes.len() <= 2);
            }
            server.poll(now + 100 * Limits::default().idle);
            assert!(server.is_empty() && server.handshakes.is_empty());
            assert!(server.by_address.is_empty() && server.by_connection_id.is_empty());
        }
        assert!(moves > 50, "{moves}: the test is too easy");
    }
}
