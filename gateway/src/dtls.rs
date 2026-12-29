//! DTLS 1.2 server for many peers. OpenSSL does the protocol on byte buffers in memory, so
//! this module has no socket: datagrams go in, datagrams and decrypted messages come out.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use coap_verified::hello::Hello;
use coap_verified::uri::network;
use openssl::error::ErrorStack;
use openssl::ex_data::Index;
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::nid::Nid;
use openssl::pkey::{PKey, PKeyRef, Private};
use openssl::rand::rand_bytes;
use openssl::sign::Signer;
use openssl::ssl::{
    ErrorCode, ExtensionContext, Ssl, SslAlert, SslContext, SslFiletype, SslMethod, SslMode,
    SslOptions, SslSessionCacheMode, SslStream, SslVerifyMode, SslVersion,
};

use crate::cid::{self, Cid, Link};
use crate::config::{is_identity, Certificates, Devices};
use crate::handover::{Moving, Records, ALERT, DATA};
use crate::net::Route;

/// Safe for IPv6 paths, which have at least 1280 bytes.
const MTU: u32 = 1200;
const MAX_HANDSHAKES: usize = 1000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Without a free place, a handshake of this age ends for a new one.
const HANDSHAKE_IS_SLOW: Duration = Duration::from_secs(5);
/// In an update, one gateway gets the sessions of all others. Without OpenSSL a session needs 4 KB
/// and not 95, so for each place this many of them are permitted.
const MOVED: usize = 10;

/// The mandatory suites of RFC 7252 section 9 are the two CCM_8 suites. OpenSSL permits their
/// short tag only at security level 0, so weak keys are refused in `parse_devices` instead.
const CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-AES128-CCM:ECDHE-ECDSA-AES128-CCM8:\
    PSK-AES128-GCM-SHA256:PSK-AES128-CCM:PSK-AES128-CCM8:@SECLEVEL=0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId {
    number: u64,
    /// The same for all sessions of one device. A hash of its name with a secret of this process.
    device: u64,
}

impl SessionId {
    /// The same value for all sessions of one device.
    pub fn owner(self) -> Self {
        Self { number: 0, ..self }
    }
}

/// Who pays for a datagram in the rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Payer {
    /// It looks like a record of this device. Its key decides later, but a stranger must guess the address
    /// and the port, or a connection ID.
    Device(SessionId),
    /// A device that returned its cookie.
    Handshake,
    /// The connection ID is of a different gateway, which checks the record. With the address of the
    /// device, if that gateway answered it.
    Elsewhere(Option<SocketAddr>),
    /// The sender address can be false, and an answer costs work.
    Stranger,
    /// The answer is small and leaves nothing in memory, or there is none.
    Nobody,
}

/// The memory "socket" of one peer.
#[derive(Default)]
struct Pipe {
    input: VecDeque<Vec<u8>>,
    output: Vec<Vec<u8>>,
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let datagram = self.input.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        let len = datagram.len().min(buf.len());
        buf[..len].copy_from_slice(&datagram[..len]);
        Ok(len)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.push(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Proves that the peer receives at its address. Without it, a false sender address could make this
/// server send large handshakes to a victim. The number of the minute is in it, so a recorded one
/// soon has no use (RFC 6347 section 4.2.1).
fn cookie(secret: &PKeyRef<Private>, peer: Route, minutes_ago: u64) -> Result<Vec<u8>, ErrorStack> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    let minute = since.map_or(0, |t| t.as_secs() / 60);
    let mut signer = Signer::new(MessageDigest::sha256(), secret)?;
    signer.update(&minute.saturating_sub(minutes_ago).to_be_bytes())?;
    signer.update(peer.peer.to_string().as_bytes())?;
    signer.sign_to_vec()
}

fn is_cookie(secret: &PKeyRef<Private>, peer: Route, given: &[u8]) -> bool {
    [0, 1].into_iter().any(|ago| {
        cookie(secret, peer, ago).is_ok_and(|v| v.len() == given.len() && memcmp::eq(&v, given))
    })
}

/// The size of each handshake message of a device, by its number. OpenSSL reserves the memory when
/// the first piece arrives, for 10 messages of 100 KB each, and needs no key for that.
#[derive(Default)]
struct Announced(HashMap<u16, usize>);

impl Announced {
    /// All messages of a device together, with its certificates.
    const MAX: usize = 32 * 1024;

    fn permits(&mut self, record: &[u8]) -> bool {
        if record.first() != Some(&22) || record.get(3..5) != Some(&[0, 0]) {
            return true;
        }
        let number = |b: &[u8]| b.iter().fold(0, |n, b| n << 8 | usize::from(*b));
        let mut rest = record.get(13..).unwrap_or_default();
        while let Some((head, body)) = rest.split_at_checked(12) {
            // An empty message needs memory too.
            let size = 100 + number(&head[1..4]);
            let id = u16::from_be_bytes([head[4], head[5]]);
            let others = self.0.iter().filter(|(i, _)| **i != id);
            if others.map(|(_, size)| size).sum::<usize>() + size > Self::MAX {
                return false;
            }
            let known = self.0.entry(id).or_default();
            *known = size.max(*known);
            rest = body.get(number(&head[9..12])..).unwrap_or_default();
        }
        true
    }
}

/// Of a device that returned its cookie.
struct Handshake {
    /// From the hello. A device that restarts has a new one.
    random: Vec<u8>,
    tls: SslStream<Pipe>,
    written: Option<(u64, u64)>,
    started: Instant,
    announced: Announced,
}

impl Handshake {
    /// The device and this server agreed on connection IDs.
    fn has_cid(&self, info: Index<Ssl, PeerInfo>) -> bool {
        let info = self.tls.ssl().ex_data(info);
        info.is_some_and(|i| i.client_cid.is_some())
    }

    fn link(&self, info: Index<Ssl, PeerInfo>) -> Option<Link> {
        let ssl = self.tls.ssl();
        let i = ssl.ex_data(info)?;
        Link::new(ssl, i.server_cid, i.client_cid.as_ref()?)
    }

    fn output(&mut self, info: Index<Ssl, PeerInfo>) -> Vec<Vec<u8>> {
        let datagrams = std::mem::take(&mut self.tls.get_mut().output);
        if datagrams.is_empty() {
            return datagrams;
        }
        self.written = cid::last_written(&datagrams).or(self.written);
        let link = self.link(info);
        change(link.as_ref(), datagrams)
    }
}

fn change(link: Option<&Link>, datagrams: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    match link {
        Some(l) => datagrams.into_iter().map(|d| l.outgoing(d)).collect(),
        None => datagrams,
    }
}

enum Layer {
    OpenSsl(SslStream<Pipe>),
    /// The session came from a different gateway, see `handover.rs`.
    Moved(Records),
}

struct Session {
    layer: Layer,
    /// From the hello. Empty if the session came from a different gateway.
    random: Vec<u8>,
    /// Number and nonce of the last record from OpenSSL.
    written: Option<(u64, u64)>,
    /// The highest number of a correct record, also if it had no message.
    seen: u64,
    address: Route,
    /// The device has received something at `address`.
    proven: bool,
    /// With connection IDs only.
    link: Option<(Cid, Link)>,
    /// Number of the newest record.
    newest: u64,
    identity: String,
    /// The key at the time of the handshake. `None` for a certificate.
    key: Option<Vec<u8>>,
    last_used: Instant,
}

impl Session {
    fn output(&mut self) -> Vec<Vec<u8>> {
        let Layer::OpenSsl(tls) = &mut self.layer else {
            return Vec::new();
        };
        let datagrams = std::mem::take(&mut tls.get_mut().output);
        self.written = cid::last_written(&datagrams).or(self.written);
        change(self.link.as_ref().map(|l| &l.1), datagrams)
    }

    /// `None`: the session ended.
    fn write(&mut self, message: &[u8]) -> Option<Vec<Vec<u8>>> {
        match (&mut self.layer, &self.link) {
            (Layer::OpenSsl(tls), _) => {
                tls.ssl_write(message).ok()?;
                Some(self.output())
            }
            (Layer::Moved(r), Some((_, link))) => Some(vec![r.write(link, DATA, message)?]),
            (Layer::Moved(_), None) => None,
        }
    }

    /// Tells the device that the session ends.
    fn shutdown(&mut self) -> Vec<Vec<u8>> {
        match (&mut self.layer, &self.link) {
            (Layer::OpenSsl(tls), _) => {
                let _ = tls.shutdown();
                self.output()
            }
            (Layer::Moved(r), Some((_, link))) => {
                r.write(link, ALERT, &[1, 0]).into_iter().collect()
            }
            (Layer::Moved(_), None) => Vec::new(),
        }
    }

    /// Everything that a different gateway needs. This session must not write after this.
    fn into_moving(self) -> Option<Moving> {
        // Before the first message, the device can still ask for the end of the handshake.
        if self.newest == 0 {
            return None;
        }
        let (next, seen) = match &self.layer {
            Layer::OpenSsl(_) => {
                let (number, nonce) = self.written?;
                ((number + 1, nonce.wrapping_add(1)), self.seen)
            }
            Layer::Moved(r) => r.counters(),
        };
        let (cid, link) = self.link?;
        Some(Moving {
            cid,
            link,
            next,
            seen,
            address: self.address,
            proven: self.proven,
            identity: self.identity,
            key: self.key.map(|k| openssl::sha::sha256(&k)),
        })
    }
}

/// Data that the OpenSSL callbacks need for one connection.
struct PeerInfo {
    address: Route,
    psk: Option<(String, Vec<u8>)>,
    server_cid: Cid,
    /// `Some` if the device sent the extension.
    client_cid: Option<Vec<u8>>,
}

/// What one datagram caused.
#[derive(Default)]
pub struct Output {
    /// Send these to the peer.
    pub datagrams: Vec<Vec<u8>>,
    /// Decrypted CoAP messages.
    pub messages: Vec<(SessionId, Vec<u8>)>,
    pub handshake_failed: bool,
    /// This session has a new address, which can be false. Do not send large answers there
    /// before the device proves the address: then call [`Dtls::prove`].
    pub moved: Option<SessionId>,
}

pub struct Dtls {
    context: SslContext,
    info: Index<Ssl, PeerInfo>,
    devices: Arc<RwLock<Devices>>,
    cookie_key: PKey<Private>,
    handshakes: HashMap<Route, Handshake>,
    sessions: HashMap<SessionId, Session>,
    by_address: HashMap<Route, SessionId>,
    by_cid: BTreeMap<Cid, SessionId>,
    /// The first bytes of each connection ID: the gateway that has the session.
    cid_prefix: Vec<u8>,
    revoked: HashSet<String>,
    max_sessions: usize,
    idle_timeout: Duration,
    next_id: u64,
    names: RandomState,
}

impl Dtls {
    pub fn new(
        devices: Devices,
        certificates: Option<&Certificates>,
        max_sessions: usize,
        idle_timeout: Duration,
    ) -> Result<Self, ErrorStack> {
        let info: Index<Ssl, PeerInfo> = Ssl::new_ex_index()?;
        let mut b = SslContext::builder(SslMethod::dtls_server())?;
        // RFC 7252 uses DTLS 1.2. New OpenSSL versions also have 1.3, which would ignore the
        // cipher list below.
        b.set_min_proto_version(Some(SslVersion::DTLS1_2))?;
        b.set_max_proto_version(Some(SslVersion::DTLS1_2))?;
        b.set_cipher_list(CIPHERS)?;
        // Security level 0 also permits old signatures and small curves, so name the good ones.
        b.set_sigalgs_list(
            "ECDSA+SHA256:ECDSA+SHA384:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA+SHA256:RSA+SHA384",
        )?;
        b.set_groups_list("X25519:P-256:P-384")?;
        b.set_options(
            SslOptions::COOKIE_EXCHANGE
                | SslOptions::NO_QUERY_MTU
                | SslOptions::NO_TICKET
                | SslOptions::NO_RENEGOTIATION
                | SslOptions::CIPHER_SERVER_PREFERENCE,
        );
        b.set_mode(SslMode::RELEASE_BUFFERS);
        b.set_session_cache_mode(SslSessionCacheMode::OFF);

        let mut secret = [0; 32];
        rand_bytes(&mut secret)?;
        let cookie_key = PKey::hmac(&secret)?;
        let key = cookie_key.clone();
        b.set_cookie_generate_cb(move |ssl, buf| {
            let peer = ssl.ex_data(info).ok_or_else(ErrorStack::get)?;
            let value = cookie(&key, peer.address, 0)?;
            buf[..value.len()].copy_from_slice(&value);
            Ok(value.len())
        });
        let key = cookie_key.clone();
        b.set_cookie_verify_cb(move |ssl, given| {
            let peer = ssl.ex_data(info);
            peer.is_some_and(|peer| is_cookie(&key, peer.address, given))
        });

        // Only devices that ask for it get a connection ID.
        b.add_custom_ext(
            cid::EXTENSION,
            ExtensionContext::DTLS_ONLY
                | ExtensionContext::CLIENT_HELLO
                | ExtensionContext::TLS1_2_SERVER_HELLO,
            move |ssl, _, _| -> Result<Option<Vec<u8>>, SslAlert> {
                let info = ssl.ex_data(info).filter(|i| i.client_cid.is_some());
                Ok(info.map(|i| [&[cid::LEN as u8][..], &i.server_cid].concat()))
            },
            move |ssl, _, data, _| {
                let (len, value) = data.split_first().ok_or(SslAlert::DECODE_ERROR)?;
                if usize::from(*len) != value.len() {
                    return Err(SslAlert::DECODE_ERROR);
                }
                if let Some(info) = ssl.ex_data_mut(info) {
                    info.client_cid = Some(value.to_vec());
                }
                Ok(())
            },
        )?;

        let devices = Arc::new(RwLock::new(devices));
        let keys = devices.clone();
        b.set_psk_server_callback(move |ssl, identity, out| {
            let name = identity.and_then(|i| std::str::from_utf8(i).ok());
            let found = name.and_then(|n| {
                let key = keys.read().ok()?.get(n)?.clone();
                Some((n.to_string(), key))
            });
            // Zero means "unknown identity": OpenSSL stops the handshake.
            let Some((name, key)) = found.filter(|(_, k)| k.len() <= out.len()) else {
                return Ok(0);
            };
            out[..key.len()].copy_from_slice(&key);
            let len = key.len();
            if let Some(info) = ssl.ex_data_mut(info) {
                info.psk = Some((name, key));
            }
            Ok(len)
        });

        if let Some(c) = certificates {
            b.set_certificate_chain_file(&c.cert)?;
            b.set_private_key_file(&c.key, SslFiletype::PEM)?;
            b.check_private_key()?;
            b.set_ca_file(&c.client_ca)?;
            b.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
        Ok(Self {
            context: b.build(),
            info,
            devices,
            cookie_key,
            handshakes: HashMap::new(),
            sessions: HashMap::new(),
            by_address: HashMap::new(),
            by_cid: BTreeMap::new(),
            cid_prefix: Vec::new(),
            revoked: HashSet::new(),
            max_sessions,
            idle_timeout,
            next_id: 0,
            names: RandomState::new(),
        })
    }

    /// For a cluster. Call this before the first datagram.
    pub fn set_cid_prefix(&mut self, prefix: [u8; 3]) {
        self.cid_prefix = prefix.to_vec();
    }

    /// Names that cannot connect, also with a valid certificate. Their sessions end now.
    pub fn set_revoked(&mut self, names: HashSet<String>) {
        self.remove_if(|s| names.contains(&s.identity));
        self.revoked = names;
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// The device name of an open session.
    pub fn identity(&self, id: SessionId) -> Option<&str> {
        Some(&self.sessions.get(&id)?.identity)
    }

    /// The device has received something at its address.
    pub fn is_proven(&self, id: SessionId) -> bool {
        self.sessions.get(&id).is_some_and(|s| s.proven)
    }

    pub fn prove(&mut self, id: SessionId) {
        if let Some(s) = self.sessions.get_mut(&id) {
            s.proven = true;
        }
    }

    fn remove(&mut self, id: SessionId) {
        if let Some(s) = self.sessions.remove(&id) {
            if self.by_address.get(&s.address) == Some(&id) {
                self.by_address.remove(&s.address);
            }
            if let Some((cid, _)) = s.link {
                self.by_cid.remove(&cid);
            }
        }
    }

    fn remove_if(&mut self, ends: impl Fn(&Session) -> bool) {
        let ended = self.sessions.iter().filter(|(_, s)| ends(s));
        for id in ended.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.remove(id);
        }
    }

    /// Replaces the device list. Sessions of removed devices and of changed keys end.
    pub fn set_devices(&mut self, devices: Devices) {
        self.remove_if(|s| match &s.key {
            Some(key) => devices.get(&s.identity) != Some(key),
            None => false,
        });
        if let Ok(mut current) = self.devices.write() {
            *current = devices;
        }
    }

    fn new_id(&mut self, name: &str) -> SessionId {
        self.next_id += 1;
        SessionId {
            number: self.next_id,
            device: self.names.hash_one(name),
        }
    }

    /// A session that this datagram can belong to. A device with a connection ID must use it (RFC 9146
    /// section 3).
    fn session_of(&self, peer: &Route, datagram: &[u8]) -> Option<SessionId> {
        // A device that did not get our last message of the handshake sends its own again. There, the
        // records without an ID come first.
        let mut records = cid::records(datagram, cid::LEN).into_iter();
        let id = records.find_map(cid::of);
        if id.is_some() || datagram.first() == Some(&cid::TLS12_CID) {
            return id.and_then(|c| self.by_cid.get(&c).copied());
        }
        let id = self.by_address.get(peer).copied();
        id.filter(|id| self.sessions.get(id).is_some_and(|s| s.link.is_none()))
    }

    pub fn payer(&self, peer: &Route, datagram: &[u8]) -> Payer {
        if let Some(h) = Hello::parse(datagram) {
            return if is_cookie(&self.cookie_key, *peer, h.cookie) {
                Payer::Handshake
            } else {
                Payer::Nobody
            };
        }
        if let Some(id) = self.session_of(peer, datagram) {
            return Payer::Device(id.owner());
        }
        if self.handshakes.contains_key(peer) {
            Payer::Handshake
        } else {
            Payer::Nobody
        }
    }

    pub fn receive(&mut self, peer: Route, datagram: &[u8], now: Instant) -> Output {
        // Record header: type, version (2), epoch (2), sequence (6), length (2).
        let (Some(&kind), Some(epoch)) = (datagram.first(), datagram.get(3..5)) else {
            return Output::default();
        };
        let handshake_part = matches!(kind, 20 | 22);
        let hello = kind == 22 && epoch == [0, 0] && datagram.get(13) == Some(&1);
        // A device that restarts can use its old port. Its new handshake must not end the
        // old session before it is complete (RFC 6347 section 4.2.8), because a false
        // sender address could otherwise close the sessions of others.
        let pending = self.handshakes.contains_key(&peer);
        if kind == cid::TLS12_CID {
            // The ID shows the session, and the address does not matter.
            return match self.session_of(&peer, datagram) {
                Some(id) => self.read(id, peer, datagram, now),
                None if pending => self.handshake(peer, datagram, now),
                None => Output::default(),
            };
        }
        let established = self.session_of(&peer, datagram);
        if hello || pending && (handshake_part || established.is_none()) {
            self.handshake(peer, datagram, now)
        } else if let Some(id) = established {
            self.read(id, peer, datagram, now)
        } else {
            Output::default()
        }
    }

    /// Makes place for one more handshake. A young one stays: when a whole plant connects at the same
    /// moment, else none of them would ever finish. A device without a place repeats its hello.
    /// The network with the most handshakes gives a place to one with fewer.
    fn has_place(&mut self, peer: Route, now: Instant) -> bool {
        if self.handshakes.len() < MAX_HANDSHAKES {
            return true;
        }
        let oldest = self.handshakes.iter().min_by_key(|(_, h)| h.started);
        let mut used = HashMap::new();
        for r in self.handshakes.keys() {
            *used.entry(network(r.peer.ip())).or_insert(0) += 1;
        }
        let own = used.get(&network(peer.peer.ip())).copied().unwrap_or(0);
        let most = used.iter().max_by_key(|(_, count)| **count);
        let most = most.filter(|(_, count)| **count > own + 1);
        let of_most = most.and_then(|(owner, _)| {
            let all = self.handshakes.iter();
            let its = all.filter(|(r, _)| network(r.peer.ip()) == *owner);
            its.min_by_key(|(_, h)| h.started)
        });
        let slow = oldest.filter(|(_, h)| now.duration_since(h.started) >= HANDSHAKE_IS_SLOW);
        let ends = of_most.or(slow).map(|(a, _)| *a);
        ends.is_some_and(|a| self.handshakes.remove(&a).is_some())
    }

    fn handshake(&mut self, peer: Route, datagram: &[u8], now: Instant) -> Output {
        let mut out = Output::default();
        let info = self.info;
        if let Some(h) = Hello::parse(datagram) {
            if !is_cookie(&self.cookie_key, peer, h.cookie) {
                let question = cookie(&self.cookie_key, peer, 0).map(|c| h.question(&c));
                out.datagrams.extend(question);
                return out;
            }
            // A late copy of the hello of this session must not start a new handshake. It would take
            // the last messages of the old one, if the device must repeat them. Some devices restart
            // with the same random numbers, so this is only for the first seconds.
            let open = self.by_address.get(&peer);
            let open = open.and_then(|id| self.sessions.get(id));
            let is_new = |s: &Session| now.duration_since(s.last_used) < HANDSHAKE_IS_SLOW;
            if open.is_some_and(|s| is_new(s) && s.random == h.random) {
                return out;
            }
            let pending = self.handshakes.get(&peer);
            if pending.is_none_or(|p| p.random != h.random) {
                self.handshakes.remove(&peer);
                if !self.has_place(peer, now) {
                    return out;
                }
                let Ok(mut tls) = self.connection(peer) else {
                    out.handshake_failed = true;
                    return out;
                };
                // OpenSSL must see the messages before this one, because it counts them.
                for earlier in h.before() {
                    tls.get_mut().input.push_back(earlier);
                    let _ = tls.accept();
                }
                tls.get_mut().output.clear();
                self.handshakes.insert(
                    peer,
                    Handshake {
                        random: h.random.to_vec(),
                        tls,
                        written: None,
                        started: now,
                        announced: Announced::default(),
                    },
                );
            }
        }
        // shortcut: pieces of a hello that arrive before the one with the cookie get lost, and the
        // device repeats them. Remember them if networks often change the order of packets.
        let Some(h) = self.handshakes.get_mut(&peer) else {
            return out;
        };
        // The keys for a record with an ID come from the records before it.
        let mut result = Ok(());
        for record in cid::records(datagram, cid::LEN) {
            if !h.announced.permits(record) {
                continue;
            }
            let record = match (record[0] == cid::TLS12_CID, h.has_cid(info)) {
                (true, _) => h.link(info).and_then(|l| l.incoming(record)),
                (false, true) if record[3..5] != [0, 0] => None,
                _ => Some(record.to_vec()),
            };
            h.tls.get_mut().input.extend(record);
            result = h.tls.accept();
            if !matches!(&result, Err(e) if e.code() == ErrorCode::WANT_READ) {
                break;
            }
        }
        out.datagrams = h.output(info);
        match result {
            Ok(()) if h.tls.ssl().is_init_finished() => {}
            Ok(()) => return out,
            Err(e) if e.code() == ErrorCode::WANT_READ => return out,
            Err(_) => {
                self.handshakes.remove(&peer);
                out.handshake_failed = true;
                return out;
            }
        }
        let Some(h) = self.handshakes.remove(&peer) else {
            return out;
        };
        let Some((identity, key)) = who(h.tls.ssl(), self.info) else {
            out.handshake_failed = true;
            return out;
        };
        // The operator can have removed the device after its key was read.
        let current = |key: &Vec<u8>| {
            let devices = self.devices.read();
            devices.is_ok_and(|d| d.get(&identity) == Some(key))
        };
        if !key.as_ref().is_none_or(current) || self.revoked.contains(&identity) {
            out.handshake_failed = true;
            return out;
        }
        // A session with an ID stays, if its device has only lost this address to another one.
        let before = self.by_address.get(&peer).copied();
        let ends = |s: &Session| s.link.is_none() || s.identity == identity;
        if let Some(id) = before.filter(|id| self.sessions.get(id).is_some_and(ends)) {
            self.remove(id);
        }
        let all = self.sessions.iter();
        let large = all.filter(|(_, s)| matches!(s.layer, Layer::OpenSsl(_)));
        if self.sessions.len() >= self.max_sessions && large.clone().count() >= self.max_sessions {
            // The device with the most sessions loses its oldest one. So one device, or one
            // stolen key, cannot end the sessions of all others.
            let mut count: HashMap<&str, usize> = HashMap::new();
            for (_, s) in large.clone() {
                *count.entry(&s.identity).or_default() += 1;
            }
            let oldest =
                large.min_by_key(|(_, s)| (Reverse(count.get(&s.identity[..])), s.last_used));
            if let Some(id) = oldest.map(|(id, _)| *id) {
                self.remove(id);
            }
        }
        let server_cid = h.tls.ssl().ex_data(info).map(|i| i.server_cid);
        let has_cid = h.has_cid(info);
        let link = server_cid.zip(h.link(info));
        if has_cid && link.is_none() {
            out.handshake_failed = true;
            return out;
        }
        let id = self.new_id(&identity);
        if let Some((cid, _)) = &link {
            self.by_cid.insert(*cid, id);
        }
        let session = Session {
            layer: Layer::OpenSsl(h.tls),
            random: h.random,
            written: h.written,
            seen: 0,
            address: peer,
            proven: true,
            link,
            newest: 0,
            identity,
            key,
            last_used: now,
        };
        self.sessions.insert(id, session);
        self.by_address.insert(peer, id);
        // Data can arrive in the same datagram, or before the end of the handshake.
        let more = self.read(id, peer, &[], now);
        out.datagrams.extend(more.datagrams);
        out.messages = more.messages;
        out
    }

    fn connection(&self, address: Route) -> Result<SslStream<Pipe>, ErrorStack> {
        let mut ssl = Ssl::new(&self.context)?;
        ssl.set_mtu(MTU)?;
        let mut server_cid = [0; cid::LEN];
        rand_bytes(&mut server_cid)?;
        server_cid[..self.cid_prefix.len()].copy_from_slice(&self.cid_prefix);
        ssl.set_ex_data(
            self.info,
            PeerInfo {
                address,
                psk: None,
                server_cid,
                client_cid: None,
            },
        );
        SslStream::new(ssl, Pipe::default())
    }

    fn read(&mut self, id: SessionId, from: Route, datagram: &[u8], now: Instant) -> Output {
        let mut out = Output::default();
        let Some(s) = self.sessions.get_mut(&id) else {
            return out;
        };
        let mut newest = 0;
        let mut open = true;
        match (&mut s.layer, &s.link) {
            (Layer::OpenSsl(tls), link) => {
                match link {
                    Some((_, link)) => {
                        for r in cid::records(datagram, cid::LEN) {
                            if let Some(changed) = link.incoming(r) {
                                newest = newest.max(cid::number(r));
                                tls.get_mut().input.push_back(changed);
                            }
                        }
                    }
                    None if datagram.is_empty() => {}
                    None => tls.get_mut().input.push_back(datagram.to_vec()),
                }
                let mut buf = [0; 16 * 1024];
                open = loop {
                    match tls.ssl_read(&mut buf) {
                        Ok(len) => out.messages.push((id, buf[..len].to_vec())),
                        Err(e) => break e.code() == ErrorCode::WANT_READ,
                    }
                };
            }
            (Layer::Moved(records), Some((_, link))) => {
                for r in cid::records(datagram, cid::LEN) {
                    let number = cid::number(r);
                    match link.read(r) {
                        Some(_) if !records.is_new(number) => {}
                        Some((DATA, _, text)) => {
                            newest = newest.max(number);
                            out.messages.push((id, text));
                        }
                        // A warning other than "close" means nothing here.
                        Some((ALERT, _, text)) if matches!(text[..], [2, _] | [_, 0]) => {
                            open = false;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            (Layer::Moved(_), None) => {}
        }
        s.seen = s.seen.max(newest);
        if !out.messages.is_empty() {
            // Only data that passed the integrity check keeps a session alive.
            s.last_used = now;
        }
        out.datagrams = if open { s.output() } else { s.shutdown() };
        // RFC 9146 section 6: only a record that is new and correct can change the address.
        if newest > s.newest && !out.messages.is_empty() {
            s.newest = newest;
            if from.peer != s.address.peer {
                self.change_address(id, from);
                out.moved = Some(id);
            } else if from != s.address {
                // The device is in the same place, and the balancer selected a different gateway.
                let proven = s.proven;
                self.change_address(id, from);
                if proven {
                    self.prove(id);
                }
            }
        }
        if !open {
            self.remove(id);
        }
        out
    }

    fn change_address(&mut self, id: SessionId, to: Route) {
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        let old = std::mem::replace(&mut s.address, to);
        s.proven = false;
        if self.by_address.get(&old) == Some(&id) {
            self.by_address.remove(&old);
        }
        // The new address can be false. It must not hide the device that is really there.
        let used = self.by_address.get(&to).and_then(|i| self.sessions.get(i));
        if used.is_none_or(|s| s.link.is_some()) {
            self.by_address.insert(to, id);
        }
    }

    /// Encrypts a message for the newest address of the device. Returns nothing if the session
    /// has ended.
    pub fn send(&mut self, id: SessionId, message: &[u8]) -> Vec<(Route, Vec<u8>)> {
        let Some(s) = self.sessions.get_mut(&id) else {
            return Vec::new();
        };
        let to = s.address;
        let Some(records) = s.write(message) else {
            self.remove(id);
            return Vec::new();
        };
        records.into_iter().map(|d| (to, d)).collect()
    }

    /// Ends old sessions and repeats lost handshake messages. Call it each second.
    pub fn tick(&mut self, now: Instant) -> Vec<(Route, Vec<u8>)> {
        let idle = self.idle_timeout;
        self.remove_if(|s| now.duration_since(s.last_used) >= idle);
        self.handshakes
            .retain(|_, h| now.duration_since(h.started) < HANDSHAKE_TIMEOUT);
        let mut out = Vec::new();
        for (peer, h) in &mut self.handshakes {
            // With no input, OpenSSL only looks at its retransmission timer.
            let _ = h.tls.accept();
            out.extend(h.output(self.info).into_iter().map(|d| (*peer, d)));
        }
        out
    }

    pub fn all_movable(&self) -> bool {
        let mut all = self.sessions.values();
        all.all(|s| s.link.is_some() && s.newest > 0)
    }

    /// Removes all sessions that can move to a different gateway. This server cannot use them again.
    pub fn take_movable(&mut self) -> Vec<(SessionId, Moving)> {
        let movable = self
            .sessions
            .iter()
            .filter(|(_, s)| s.link.is_some() && s.newest > 0);
        let ids: Vec<_> = movable.map(|(id, _)| *id).collect();
        let mut out = Vec::new();
        for id in ids {
            let Some(s) = self.sessions.remove(&id) else {
                continue;
            };
            if self.by_address.get(&s.address) == Some(&id) {
                self.by_address.remove(&s.address);
            }
            if let Some((cid, _)) = &s.link {
                self.by_cid.remove(cid);
            }
            out.extend(s.into_moving().map(|m| (id, m)));
        }
        out
    }

    /// Continues a session of a different gateway. The caller makes sure that this happens one time
    /// for each session. `None`: the device is not permitted here, or there is no space.
    pub fn adopt(&mut self, m: Moving, now: Instant) -> Option<SessionId> {
        let full = self.sessions.len() / MOVED >= self.max_sessions;
        if full || self.by_cid.contains_key(&m.cid) || self.revoked.contains(&m.identity) {
            return None;
        }
        let key = match m.key {
            Some(hash) => {
                let devices = self.devices.read().ok()?;
                let key = devices.get(&m.identity)?;
                if !memcmp::eq(&openssl::sha::sha256(key), &hash) {
                    return None;
                }
                Some(key.clone())
            }
            None => None,
        };
        let id = self.new_id(&m.identity);
        self.by_cid.insert(m.cid, id);
        self.by_address.entry(m.address).or_insert(id);
        let session = Session {
            layer: Layer::Moved(Records::new(m.next, m.seen)),
            random: Vec::new(),
            written: None,
            seen: m.seen,
            address: m.address,
            proven: m.proven,
            link: Some((m.cid, m.link)),
            newest: m.seen,
            identity: m.identity,
            key,
            last_used: now,
        };
        self.sessions.insert(id, session);
        Some(id)
    }

    pub fn has(&self, cid: &cid::Cid) -> bool {
        self.by_cid.contains_key(cid)
    }

    /// Says if a session here has an ID that begins like this.
    pub fn has_from(&self, gateway: &[u8]) -> bool {
        let mut first = [0; cid::LEN];
        first[..gateway.len()].copy_from_slice(gateway);
        let next = self.by_cid.range(first..).next();
        next.is_some_and(|(cid, _)| cid.starts_with(gateway))
    }

    /// The first bytes of the connection IDs that came from other gateways.
    pub fn adopted(&self) -> HashSet<[u8; 3]> {
        let own = |p: &[u8; 3]| p[..] == self.cid_prefix[..];
        let all = self.by_cid.keys().map(|c| [c[0], c[1], c[2]]);
        all.filter(|p| !own(p)).collect()
    }

    /// Tells every device that the server stops.
    pub fn close(&mut self) -> Vec<(Route, Vec<u8>)> {
        let mut out = Vec::new();
        for (_, mut s) in self.sessions.drain() {
            let to = s.address;
            out.extend(s.shutdown().into_iter().map(|d| (to, d)));
        }
        self.by_address.clear();
        self.by_cid.clear();
        out
    }
}

/// The name from the pre-shared key, else the common name of the verified certificate.
fn who(
    ssl: &openssl::ssl::SslRef,
    info: Index<Ssl, PeerInfo>,
) -> Option<(String, Option<Vec<u8>>)> {
    if let Some(certificate) = ssl.peer_certificate() {
        let entry = certificate.subject_name().entries_by_nid(Nid::COMMONNAME);
        let name = entry.last()?.data().to_string().ok()?;
        return is_identity(&name).then_some((name, None));
    }
    let (name, key) = ssl.ex_data(info)?.psk.clone()?;
    Some((name, Some(key)))
}

#[cfg(test)]
mod tests {
    use coap_verified::dtls::{ClientEvent, DtlsClient};

    use super::*;

    // C code could take a zero for the end of the key.
    const KEY: [u8; 16] = *b"\0device key one\0";

    fn addr(port: u16) -> Route {
        SocketAddr::from(([192, 0, 2, 1], port)).into()
    }

    fn server(max: usize) -> Dtls {
        let devices = Devices::from([("a".into(), KEY.to_vec()), ("b".into(), vec![9; 16])]);
        Dtls::new(devices, None, max, Duration::from_secs(100)).unwrap()
    }

    fn client(name: &'static str, key: &'static [u8], cipher: &str) -> SslStream<Pipe> {
        client_with(name, key, cipher, Some(SslVersion::DTLS1_2))
    }

    fn client_with(
        name: &'static str,
        key: &'static [u8],
        cipher: &str,
        max: Option<SslVersion>,
    ) -> SslStream<Pipe> {
        let mut b = SslContext::builder(SslMethod::dtls_client()).unwrap();
        b.set_max_proto_version(max).unwrap();
        b.set_cipher_list(&format!("{cipher}:@SECLEVEL=0")).unwrap();
        b.set_options(SslOptions::NO_QUERY_MTU);
        b.set_psk_client_callback(move |_, _, id, out| {
            id[..name.len()].copy_from_slice(name.as_bytes());
            id[name.len()] = 0;
            out[..key.len()].copy_from_slice(key);
            Ok(key.len())
        });
        let mut ssl = Ssl::new(&b.build()).unwrap();
        ssl.set_mtu(MTU).unwrap();
        SslStream::new(ssl, Pipe::default()).unwrap()
    }

    /// Exchanges datagrams until the handshake ends. Returns false if it failed.
    fn connect(s: &mut Dtls, c: &mut SslStream<Pipe>, from: Route, now: Instant) -> bool {
        for _ in 0..10 {
            let done = c.connect().is_ok();
            for d in std::mem::take(&mut c.get_mut().output) {
                let out = s.receive(from, &d, now);
                if out.handshake_failed {
                    return false;
                }
                c.get_mut().input.extend(out.datagrams);
            }
            if done {
                return true;
            }
        }
        false
    }

    fn encrypt(c: &mut SslStream<Pipe>, text: &[u8]) -> Vec<u8> {
        c.ssl_write(text).unwrap();
        c.get_mut().output.pop().unwrap()
    }

    fn open(s: &mut Dtls, port: u16, now: Instant) -> (SslStream<Pipe>, SessionId) {
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        assert!(connect(s, &mut c, addr(port), now));
        let d = encrypt(&mut c, b"hi");
        let out = s.receive(addr(port), &d, now);
        assert_eq!(out.messages.len(), 1);
        assert_eq!(out.messages[0].1, b"hi");
        (c, out.messages[0].0)
    }

    #[test]
    fn data_goes_both_ways_with_every_psk_suite() {
        for cipher in ["PSK-AES128-CCM8", "PSK-AES128-CCM", "PSK-AES128-GCM-SHA256"] {
            let (mut s, now) = (server(10), Instant::now());
            let mut c = client("a", &KEY, cipher);
            assert!(connect(&mut s, &mut c, addr(1), now), "{cipher}");
            let d = encrypt(&mut c, b"ping");
            let (id, text) = s.receive(addr(1), &d, now).messages.remove(0);
            assert_eq!((s.identity(id), &text[..]), (Some("a"), &b"ping"[..]));
            let reply = s.send(id, b"pong");
            assert!(!reply[0].1.windows(4).any(|w| w == b"pong"), "encrypted");
            c.get_mut().input.extend(reply.into_iter().map(|r| r.1));
            let mut buf = [0; 100];
            assert_eq!(c.ssl_read(&mut buf).unwrap(), 4);
        }
    }

    #[test]
    fn a_client_with_newer_versions_gets_dtls_1_2() {
        let (mut s, now) = (server(10), Instant::now());
        let mut c = client_with("a", &KEY, "PSK-AES128-CCM8", None);
        assert!(connect(&mut s, &mut c, addr(1), now));
        assert_eq!(c.ssl().version_str(), "DTLSv1.2");
    }

    #[test]
    fn wrong_keys_and_names_are_refused() {
        for (name, key) in [("a", &[8; 16][..]), ("c", &KEY), ("", &KEY), ("b", &KEY)] {
            let (mut s, now) = (server(10), Instant::now());
            let mut c = client(name, key, "PSK-AES128-CCM8");
            let ok = connect(&mut s, &mut c, addr(1), now);
            assert!(!ok || s.len() == 0, "{name}");
            assert_eq!(s.len(), 0);
        }
        // A suite without a key exchange that we permit.
        let (mut s, now) = (server(10), Instant::now());
        let mut c = client("a", &KEY, "PSK-AES128-CBC-SHA");
        assert!(!connect(&mut s, &mut c, addr(1), now));
    }

    #[test]
    fn a_false_sender_address_gets_a_small_answer_only() {
        let (mut s, now) = (server(10), Instant::now());
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        let _ = c.connect();
        let hello = c.get_mut().output.pop().unwrap();
        let out = s.receive(addr(1), &hello, now);
        let size: usize = out.datagrams.iter().map(Vec::len).sum();
        assert!(size > 0 && size <= hello.len(), "{size} > {}", hello.len());
        // A cookie for one address is not valid for another.
        c.get_mut().input.extend(out.datagrams);
        let _ = c.connect();
        let with_cookie = c.get_mut().output.pop().unwrap();
        let _ = s.receive(addr(2), &hello, now);
        let out = s.receive(addr(2), &with_cookie, now);
        let size: usize = out.datagrams.iter().map(Vec::len).sum();
        assert!(size <= hello.len(), "{size}");
    }

    #[test]
    fn floods_do_not_remove_verified_handshakes_or_sessions() {
        let (mut s, now) = (server(10), Instant::now());
        let (mut good, _) = open(&mut s, 1, now);
        let mut slow = client("b", &[9; 16], "PSK-AES128-CCM8");
        for _ in 0..2 {
            let _ = slow.connect();
            for d in std::mem::take(&mut slow.get_mut().output) {
                let out = s.receive(addr(2), &d, now);
                slow.get_mut().input.extend(out.datagrams);
            }
        }
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        let _ = c.connect();
        let hello = c.get_mut().output.pop().unwrap();
        for port in 1000..4000 {
            s.receive(addr(port), &hello, now + Duration::from_millis(1));
        }
        assert!(s.handshakes.len() <= MAX_HANDSHAKES);
        assert!(connect(&mut s, &mut slow, addr(2), now), "verified peer");
        let d = encrypt(&mut good, b"x");
        assert_eq!(s.receive(addr(1), &d, now).messages.len(), 1);
    }

    /// A device on a slow network: many others say hello before it can answer with its cookie.
    #[test]
    fn a_flood_of_first_hellos_does_not_stop_a_new_device() {
        let (mut s, now) = (server(10), Instant::now());
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        let strange = first_hello();
        for step in 0..4 {
            let done = c.connect().is_ok();
            let sent = std::mem::take(&mut c.get_mut().output);
            for port in 1000..4000 {
                s.receive(addr(port), &strange, now);
            }
            for d in sent {
                let out = s.receive(addr(1), &d, now);
                c.get_mut().input.extend(out.datagrams);
            }
            assert!(step < 3 || done);
        }
        assert_eq!(s.len(), 1);
    }

    fn first_hello() -> Vec<u8> {
        let mut c = client("b", &[9; 16], "PSK-AES128-CCM8");
        let _ = c.connect();
        c.get_mut().output.pop().unwrap()
    }

    /// The power comes back, and all devices of a plant say hello at the same moment.
    #[test]
    fn more_devices_than_places_all_connect() {
        const ALL: u16 = 2500;
        let (mut s, start) = (server(10_000), Instant::now());
        let mut waiting: Vec<_> = (0..ALL)
            .map(|i| {
                (
                    addr(i + 1),
                    client("a", &KEY, "PSK-AES128-CCM8"),
                    Vec::new(),
                )
            })
            .collect();
        for second in 0..60 {
            let now = start + Duration::from_secs(second);
            // Without a new answer, each device repeats its last datagrams.
            for _ in 0..4 {
                waiting.retain_mut(|(_, c, last)| {
                    let done = c.connect().is_ok();
                    let new = std::mem::take(&mut c.get_mut().output);
                    if !new.is_empty() {
                        *last = new;
                    }
                    !done
                });
                let mut answers = Vec::new();
                for (from, _, last) in &waiting {
                    let out = last.iter().map(|d| s.receive(*from, d, now).datagrams);
                    answers.push(out.flatten().collect::<Vec<_>>());
                }
                for ((_, c, _), d) in waiting.iter_mut().zip(answers) {
                    c.get_mut().input.extend(d);
                }
            }
            s.tick(now);
        }
        assert_eq!((waiting.len(), s.len()), (0, usize::from(ALL)));
    }

    /// The payer of each kind of datagram. All but the last one can have a false sender address.
    #[test]
    fn strangers_cannot_use_the_rate_of_a_device() {
        let (mut s, now) = (server(10), Instant::now());
        let (mut a, id) = open(&mut s, 1, now);
        let (mut b, other) = open(&mut s, 2, now);
        assert!(
            id != other && id.owner() == other.owner(),
            "the same device"
        );
        for (port, c) in [(1, &mut a), (2, &mut b)] {
            let d = encrypt(c, b"x");
            assert_eq!(s.payer(&addr(port), &d), Payer::Device(id.owner()));
            assert_eq!(s.payer(&addr(3), &d), Payer::Nobody);
        }
        let mut new = client("b", &[9; 16], "PSK-AES128-CCM8");
        let mut payers = Vec::new();
        for _ in 0..3 {
            let _ = new.connect();
            for d in std::mem::take(&mut new.get_mut().output) {
                payers.push(s.payer(&addr(3), &d));
                let out = s.receive(addr(3), &d, now);
                new.get_mut().input.extend(out.datagrams);
            }
        }
        assert_eq!(payers[..2], [Payer::Nobody, Payer::Handshake]);
        assert!(payers[2..].iter().all(|p| *p == Payer::Handshake) && payers.len() > 2);
    }

    /// A hello in two pieces, as a device sends it on a network with small packets.
    fn pieces(d: &[u8]) -> [Vec<u8>; 2] {
        let half = (d.len() - 25) / 2 + 20;
        [(0, half), (half, d.len() - 25)].map(|(from, to)| {
            let mut piece = d[..25].to_vec();
            // The client uses the next numbers itself.
            piece[10] = 40 + u8::from(from > 0);
            piece[12] = (12 + to - from) as u8;
            piece[21] = from as u8;
            piece[24] = (to - from) as u8;
            piece.extend(&d[25 + from..25 + to]);
            piece
        })
    }

    #[test]
    fn hellos_in_pieces_connect_and_use_memory_only_after_the_cookie() {
        let (mut s, now) = (server(10), Instant::now());
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        for step in 0..6 {
            let _ = c.connect();
            for d in std::mem::take(&mut c.get_mut().output) {
                let hello = d[13] == 1;
                let parts = if hello { pieces(&d).to_vec() } else { vec![d] };
                // Each piece can also arrive too early.
                for d in parts.iter().rev().chain(&parts) {
                    let payer = s.payer(&addr(1), d);
                    let out = s.receive(addr(1), d, now);
                    let answers = out.datagrams.len();
                    c.get_mut().input.extend(out.datagrams);
                    if step == 0 {
                        assert_eq!((payer, s.handshakes.len()), (Payer::Nobody, 0));
                        assert_eq!(answers, usize::from(d[21] == 0));
                    }
                }
            }
        }
        assert_eq!(s.len(), 1);
    }

    /// Pieces of large messages that never become complete.
    #[test]
    fn a_handshake_cannot_reserve_much_memory() {
        let piece = |id: u8, size: u32| {
            let size = size.to_be_bytes();
            let head = [22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, id, 0, 13];
            let message = [11, size[1], size[2], size[3], 0, id, 0, 0, 0, 0, 0, 1, 7];
            [&head[..], &message].concat()
        };
        let mut a = Announced::default();
        assert!(!a.permits(&piece(2, 100_000)));
        // A chain of certificates, in pieces and repeated, and the messages after it.
        for (id, size) in [(2, 20_000), (2, 20_000), (3, 300), (4, 600), (2, 20_000)] {
            assert!(a.permits(&piece(id, size)));
        }
        assert!(!a.permits(&piece(5, 20_000)));
        let two = [&piece(5, 1)[..], &piece(6, 20_000)[13..]].concat();
        assert!(!a.permits(&two));
        assert!((7..=255).filter(|id| a.permits(&piece(*id, 0))).count() < 120);
        for len in 0..two.len() {
            a.permits(&two[..len]);
        }
    }

    /// One computer returns the cookie from many ports, and never ends a handshake.
    #[test]
    fn one_address_cannot_take_all_places_for_handshakes() {
        let (mut s, start) = (server(10), Instant::now());
        let from = |port| Route::from(SocketAddr::from(([198, 51, 100, 1], port)));
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        let (strange, mut port) = (first_hello(), 0);
        for step in 0..6 {
            let now = start + Duration::from_millis(450 * step);
            let done = c.connect().is_ok();
            for _ in 0..1200 {
                port += 1;
                // With the cookie for this port, at the place after the empty session ID.
                let cookie = cookie(&s.cookie_key, from(port), 0).unwrap();
                let mut d = strange.clone();
                d[60] = cookie.len() as u8;
                d.splice(61..61, cookie);
                for at in [12, 16, 24] {
                    d[at] += 32;
                }
                s.receive(from(port), &d, now);
            }
            assert!(s.handshakes.len() >= MAX_HANDSHAKES - 1);
            for d in std::mem::take(&mut c.get_mut().output) {
                let out = s.receive(addr(1), &d, now);
                c.get_mut().input.extend(out.datagrams);
            }
            assert!(step < 3 || done);
        }
        assert_eq!(s.len(), 1);
        assert!(s.handshakes.len() <= MAX_HANDSHAKES);
    }

    /// Our own client: it uses a connection ID, and OpenSSL cannot.
    #[test]
    fn a_device_that_did_not_get_our_last_message_gets_it_again() {
        let (mut s, now) = (server(10), Instant::now());
        let mut c = DtlsClient::new(b"a", &KEY, 0).unwrap();
        let mut answers = 0;
        let mut hellos = Vec::new();
        for _ in 0..3 {
            while let Some(d) = c.transmit() {
                hellos.extend((d[13] == 1).then(|| d.clone()));
                for answer in s.receive(addr(1), &d, now).datagrams {
                    answers += 1;
                    // Question for the cookie, hello of the server, end of the handshake.
                    if answers != 3 {
                        c.receive(&answer, 0);
                    }
                }
            }
        }
        assert_eq!((answers, s.len(), c.event()), (3, 1, None));
        // A late copy of its hello must not start a new handshake, which would take the next message.
        s.receive(addr(1), &hellos[1], now);
        assert!(s.handshakes.is_empty());
        let later = c.next_deadline().unwrap();
        c.poll(later);
        let again = c.transmit().unwrap();
        assert!(matches!(s.payer(&addr(1), &again), Payer::Device(_)));
        for answer in s.receive(addr(1), &again, now).datagrams {
            c.receive(&answer, later);
        }
        assert_eq!(c.event(), Some(ClientEvent::Connected));
        assert!(c.send(b"hi", later));
        let out = s.receive(addr(1), &c.transmit().unwrap(), now);
        assert_eq!(out.messages[0].1, b"hi");
        // Later, it is a device that restarted with the same random numbers.
        s.receive(addr(1), &hellos[1], now + HANDSHAKE_IS_SLOW);
        assert_eq!(s.handshakes.len(), 1);
    }

    #[test]
    fn a_device_that_restarts_in_its_handshake_starts_again() {
        let (mut s, now) = (server(10), Instant::now());
        let mut lost = client("a", &KEY, "PSK-AES128-CCM8");
        for _ in 0..2 {
            let _ = lost.connect();
            for d in std::mem::take(&mut lost.get_mut().output) {
                lost.get_mut()
                    .input
                    .extend(s.receive(addr(1), &d, now).datagrams);
            }
        }
        assert_eq!(s.handshakes.len(), 1);
        open(&mut s, 1, now);
    }

    /// Else somebody could record cookies of many addresses and use all of them later.
    #[test]
    fn a_recorded_cookie_soon_has_no_use() {
        let key = PKey::hmac(&[1; 32]).unwrap();
        let of = |port, ago| cookie(&key, addr(port), ago).unwrap();
        assert!(is_cookie(&key, addr(1), &of(1, 0)));
        assert!(!is_cookie(&key, addr(1), &of(1, 3)));
        assert!(!is_cookie(&key, addr(1), &of(2, 0)));
        assert!(!is_cookie(&key, addr(1), b""));
    }

    /// Another gateway, or this one before a restart, made the cookie.
    #[test]
    fn a_device_with_an_old_cookie_gets_a_new_one() {
        let (mut old, mut s, now) = (server(10), server(10), Instant::now());
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        let _ = c.connect();
        for d in std::mem::take(&mut c.get_mut().output) {
            let out = old.receive(addr(1), &d, now);
            c.get_mut().input.extend(out.datagrams);
        }
        assert!(connect(&mut s, &mut c, addr(1), now));
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn replayed_damaged_and_random_records_are_dropped() {
        let (mut s, now) = (server(10), Instant::now());
        let (mut c, _) = open(&mut s, 1, now);
        let d = encrypt(&mut c, b"once");
        let mut bad = d.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(s.receive(addr(1), &bad, now).messages.is_empty());
        assert_eq!(s.receive(addr(1), &d, now).messages.len(), 1);
        assert!(s.receive(addr(1), &d, now).messages.is_empty(), "replay");
        assert!(
            s.receive(addr(2), &d, now).messages.is_empty(),
            "no session"
        );
        for len in 0..200u8 {
            for kind in [0, 20, 21, 22, 23, 24, 255] {
                let mut junk = vec![len.wrapping_mul(31); usize::from(len)];
                if let Some(first) = junk.first_mut() {
                    *first = kind;
                }
                assert!(s.receive(addr(1), &junk, now).messages.is_empty());
                assert!(s.receive(addr(3), &junk, now).messages.is_empty());
            }
        }
        let d = encrypt(&mut c, b"still open");
        assert_eq!(s.receive(addr(1), &d, now).messages.len(), 1);
    }

    #[test]
    fn a_new_handshake_replaces_the_session_only_when_complete() {
        let (mut s, now) = (server(10), Instant::now());
        let (mut old, first) = open(&mut s, 1, now);
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        let _ = c.connect();
        let hello = c.get_mut().output.pop().unwrap();
        s.receive(addr(1), &hello, now);
        let d = encrypt(&mut old, b"old");
        assert_eq!(s.receive(addr(1), &d, now).messages.len(), 1);
        let (_, second) = open(&mut s, 1, now);
        assert_ne!(first, second);
        assert_eq!(s.len(), 1);
        assert!(s.send(first, b"for the old session").is_empty());
        assert_eq!(s.identity(first), None);
    }

    #[test]
    fn sessions_end() {
        let (mut s, now) = (server(2), Instant::now());
        let (_c, id) = open(&mut s, 1, now);
        s.set_devices(Devices::from([("a".into(), KEY.to_vec())]));
        assert_eq!(s.len(), 1, "the same key keeps the session");
        s.set_devices(Devices::from([("a".into(), vec![1; 16])]));
        assert_eq!(s.len(), 0, "a new key ends it");
        assert!(s.send(id, b"x").is_empty());
        s.set_devices(Devices::from([("a".into(), KEY.to_vec())]));

        for (i, port) in [1, 2, 3].into_iter().enumerate() {
            open(&mut s, port, now + Duration::from_secs(i as u64));
        }
        assert_eq!(s.len(), 2, "limit");
        assert!(!s.by_address.contains_key(&addr(1)), "the oldest went");
        s.tick(now + Duration::from_secs(101));
        assert_eq!(s.len(), 1);
        assert_eq!(s.close().len(), 1, "close_notify");
        assert_eq!(s.len(), 0);

        let (mut c, _) = open(&mut s, 9, now);
        let _ = c.shutdown();
        let bye = c.get_mut().output.pop().unwrap();
        s.receive(addr(9), &bye, now);
        assert_eq!(s.len(), 0, "the device closed it");
    }

    /// A device with a connection ID uses the address of another device as its sender address.
    #[test]
    fn a_device_cannot_take_the_address_of_another_device() {
        let (mut s, now) = (server(10), Instant::now());
        let (mut victim, _) = open(&mut s, 1, now);
        let (_c, bad) = open(&mut s, 2, now);
        // Like a correct record with an ID from the address of the victim.
        s.change_address(bad, addr(1));
        let d = encrypt(&mut victim, b"alarm");
        assert_eq!(s.receive(addr(1), &d, now).messages.len(), 1);
    }

    /// The operator removes a device while its handshake is not complete.
    #[test]
    fn a_removed_device_cannot_finish_its_handshake() {
        let (mut s, now) = (server(10), Instant::now());
        let mut c = client("a", &KEY, "PSK-AES128-CCM8");
        for step in 0..10 {
            let done = c.connect().is_ok();
            let out = std::mem::take(&mut c.get_mut().output);
            let records: Vec<Vec<u8>> = out
                .iter()
                .flat_map(|d| cid::records(d, cid::LEN).into_iter().map(<[u8]>::to_vec))
                .collect();
            for (i, d) in records.into_iter().enumerate() {
                // The server has read the key. The last records are still on their way.
                if step == 2 && i == 1 {
                    s.set_devices(Devices::from([("b".into(), vec![9; 16])]));
                }
                let out = s.receive(addr(1), &d, now);
                c.get_mut().input.extend(out.datagrams);
            }
            if done {
                break;
            }
        }
        assert_eq!(s.len(), 0, "a session of a removed device");
    }

    /// One device with a correct key opens sessions until the table is full.
    #[test]
    fn one_device_cannot_end_the_sessions_of_others() {
        let (mut s, now) = (server(5), Instant::now());
        let mut quiet = client("b", &[9; 16], "PSK-AES128-CCM8");
        assert!(connect(&mut s, &mut quiet, addr(1), now));
        for port in 100..120 {
            open(&mut s, port, now + Duration::from_secs(u64::from(port)));
        }
        let d = encrypt(&mut quiet, b"alarm");
        assert_eq!(s.receive(addr(1), &d, now).messages.len(), 1);
    }

    /// In an update, one new gateway gets the sessions of all others.
    #[test]
    fn sessions_from_full_gateways_all_have_a_place() {
        let (mut new, now) = (server(2), Instant::now());
        let mut devices = Vec::new();
        for gateway in 0..4 {
            let mut old = server(2);
            old.set_cid_prefix([gateway; 3]);
            for port in [1, 2].map(|p| 10 * u16::from(gateway) + p) {
                let mut c = DtlsClient::new(b"a", &KEY, 0).unwrap();
                while let Some(d) = c.transmit() {
                    for answer in old.receive(addr(port), &d, now).datagrams {
                        c.receive(&answer, 0);
                    }
                }
                assert!(c.send(b"first", 0));
                old.receive(addr(port), &c.transmit().unwrap(), now);
                devices.push((port, c));
            }
            for (_, session) in old.take_movable() {
                assert!(new.adopt(session, now).is_some(), "gateway {gateway}");
            }
        }
        // Handshakes still have two places, and only their sessions can lose one.
        for port in 100..110 {
            open(&mut new, port, now);
        }
        assert_eq!(new.len(), 8 + 2);
        for (port, mut c) in devices {
            assert!(c.send(b"hi", 0));
            let out = new.receive(addr(port), &c.transmit().unwrap(), now);
            assert_eq!(out.messages[0].1, b"hi");
        }
    }
}
