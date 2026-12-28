//! Receives CoAP over UDP, with or without DTLS, and sends each complete request to an HTTPS
//! function.
//!
//! Serverless platforms do not accept UDP. This process does the parts that need UDP and
//! memory: encryption, deduplication, acknowledgements, retransmission and block-wise
//! transfer. The function gets one CoAP message in an HTTP POST body and returns one.
#![forbid(unsafe_code)]
// A message from the network must never stop the program.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::allow_attributes
    )
)]

mod cid;
mod cluster;
mod config;
mod dtls;
mod handover;
mod metrics;
mod net;
mod target;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::server::{Policy, Response};
use coap_verified::uri::network;
use coap_verified::OptionNumber;
use tokio::sync::mpsc;

use cluster::{Addresses, Cluster, Frame};
use config::{fail, parse_devices, parse_revoked, DeviceSource, Devices, Settings};
use dtls::{Dtls, Payer, SessionId};
use handover::Moving;
use metrics::Metrics;
use net::{Route, UdpSocket};
use target::{Answer, Asker, Targets};

/// A DTLS device is its session, not its address. So one device never sees the state of another
/// device that had the same address before, and a repeated request does not run again after the
/// address of the device changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Peer {
    Plain(Route),
    Secure(SessionId),
}

/// All sessions of a device, or all addresses of a [`network`], are one client. They share its part
/// of the memory.
fn owner(peer: &Peer) -> Peer {
    match peer {
        Peer::Plain(from) => Peer::Plain(SocketAddr::new(network(from.peer.ip()), 0).into()),
        Peer::Secure(id) => Peer::Secure(id.owner()),
    }
}

/// A device without a name is an address and a port, and shares the limits of its [`network`].
fn asker(peer: &Peer, identity: Option<&str>) -> Asker {
    let client = match (peer, identity) {
        (_, Some(name)) => format!("device {name}"),
        (Peer::Plain(from), None) => from.peer.to_string(),
        (Peer::Secure(session), None) => format!("{session:?}"),
    };
    let source = match peer {
        Peer::Plain(from) => network(from.peer.ip()).to_string(),
        Peer::Secure(_) => client.clone(),
    };
    Asker { source, client }
}

/// Limits datagrams for each payer in each [`network`]: one second of burst, then `rate` each second.
/// A device pays for itself, so false datagrams with the address of a plant cannot stop its sensors.
struct RateLimit {
    rate: u32,
    seen: HashMap<(Option<IpAddr>, Payer), (Instant, u32)>,
}

impl RateLimit {
    const MAX_ADDRESSES: usize = 100_000;

    fn allow(&mut self, address: IpAddr, payer: Payer, now: Instant) -> bool {
        if self.rate == 0 || payer == Payer::Nobody {
            return true;
        }
        let device = matches!(payer, Payer::Device(_) | Payer::Elsewhere(Some(_)));
        let address = ((!device).then(|| network(address)), payer);
        if self.seen.len() >= Self::MAX_ADDRESSES && !self.seen.contains_key(&address) {
            // Many false addresses. To forget all counts is better than to refuse new clients.
            self.seen.clear();
        }
        let (since, count) = self.seen.entry(address).or_insert((now, 0));
        if now.duration_since(*since) >= Duration::from_secs(1) {
            (*since, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= self.rate
    }
}

/// Remembered requests. A device can repeat a command for 4 minutes (RFC 7252 section 4.8.2).
/// shortcut: 400 commands each second. With more, the oldest ones are forgotten earlier, so add gateways.
const MAX_EXCHANGES: usize = 100_000;

/// Time to repeat the last response one time if it was lost (RFC 7252 ACK_TIMEOUT * 1.5).
const LINGER: Duration = Duration::from_secs(3);

/// How long a gateway that stops sends the datagrams of its devices to the next one, after the last
/// session arrived there.
const HAND_OVER: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 3 });

/// The other gateways behind the same load balancer.
struct Neighbours {
    socket: UdpSocket,
    cluster: Cluster,
    addresses: Arc<Mutex<Addresses>>,
}

impl Neighbours {
    /// While this gateway stops, it only needs to know that a frame is real.
    fn accept<'a>(&self, from: SocketAddr, bytes: &'a [u8]) -> Option<Frame<'a>> {
        let list = self.addresses.lock().ok()?;
        let known = list.contains(from.ip());
        known.then(|| self.cluster.unpack(from, bytes)).flatten()
    }

    async fn send(&self, frame: &Frame<'_>, to: SocketAddr) {
        match self.cluster.pack(frame) {
            Ok(bytes) => transmit(Some(&self.socket), &bytes, to.into()).await,
            Err(e) => eprintln!("error: cluster frame: {e}"),
        }
    }

    /// Sends the sessions to one gateway, and until a short time after the last one also the
    /// datagrams of their devices. Returns how many sessions did not arrive.
    async fn give(
        &self,
        mut sessions: Vec<(cid::Cid, Vec<u8>)>,
        (to, address): (cluster::NodeId, SocketAddr),
        secure: Option<&UdpSocket>,
    ) -> usize {
        const WAIT: Duration = Duration::from_millis(200);
        // Without an answer. Not all at once, because the other side has a small buffer.
        let (mut sent, mut most) = (HashMap::new(), 100);
        let (mut last, mut wait) = (tokio::time::Instant::now(), WAIT);
        let mut again = last + wait;
        let (mut a, mut b) = (vec![0; 65536], vec![0; 65536]);
        loop {
            while sent.len() < most {
                let Some((cid, sealed)) = sessions.pop() else {
                    break;
                };
                self.send(&Frame::Session(to, &sealed), address).await;
                sent.insert(cid, sealed);
            }
            tokio::select! {
                () = tokio::time::sleep_until(last + HAND_OVER) => return sessions.len() + sent.len(),
                () = tokio::time::sleep_until(again) => {
                    // Lost, or the device is not permitted there. First, all others must arrive.
                    most += 100;
                    if sessions.is_empty() {
                        for sealed in sent.values() {
                            self.send(&Frame::Session(to, sealed), address).await;
                        }
                    }
                    wait *= 2;
                    again += wait;
                }
                r = receive(secure, &mut a) => if let Ok((len, size, from)) = r {
                    for datagram in a[..len].chunks(size).filter(|d| cid::of(d).is_some()) {
                        self.send(&Frame::ToOwner(from, datagram), address).await;
                    }
                },
                r = self.socket.receive(&mut b) => if let Ok((len, size, from)) = r {
                    for bytes in b[..len].chunks(size) {
                        match self.accept(from.peer, bytes) {
                            Some(Frame::Taken(cid)) if sent.remove(&cid).is_some() => {
                                (last, wait) = (tokio::time::Instant::now(), WAIT);
                                again = last + wait;
                            }
                            Some(Frame::ToDevice(route, datagram)) => {
                                transmit(secure, datagram, route).await;
                            }
                            Some(Frame::ToOwner(route, datagram)) => {
                                self.send(&Frame::ToOwner(route, datagram), address).await;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

/// Finds the gateways again and again, because an autoscaler adds and removes them.
async fn resolve(names: Vec<String>, addresses: Arc<Mutex<Addresses>>) {
    loop {
        for (i, name) in names.iter().enumerate() {
            let answer = tokio::net::lookup_host(name).await;
            if let Err(e) = &answer {
                eprintln!("error: cluster peer {name}: {e}");
            }
            if let Ok(mut a) = addresses.lock() {
                a.update(i, answer.ok().map(Iterator::collect), Instant::now());
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Counts the requests that wait for an answer. One source can have a quarter of the places, so a
/// device with slow requests cannot stop the others. A source is a device name, or a [`network`].
struct InFlight {
    max: u64,
    all: u64,
    sources: HashMap<String, u64>,
}

impl InFlight {
    fn new(max: u64) -> Self {
        Self {
            max,
            all: 0,
            sources: HashMap::new(),
        }
    }

    fn start(&mut self, source: &str) -> bool {
        let own = self.sources.get(source).copied().unwrap_or(0);
        if self.all >= self.max || own >= (self.max / 4).max(1) {
            return false;
        }
        self.all += 1;
        self.sources.insert(source.into(), own + 1);
        true
    }

    fn end(&mut self, source: &str) {
        self.all -= 1;
        if let Some(own) = self.sources.get_mut(source) {
            *own -= 1;
            if *own == 0 {
                self.sources.remove(source);
            }
        }
    }
}

struct Gateway {
    plain: Option<UdpSocket>,
    secure: Option<UdpSocket>,
    dtls: Option<Dtls>,
    neighbours: Option<Neighbours>,
    endpoint: Endpoint<Peer>,
    limit: RateLimit,
    targets: Arc<Targets>,
    metrics: Arc<Metrics>,
    done: mpsc::UnboundedSender<(ExchangeId, Arc<Answer>, Duration, String)>,
    in_flight: InFlight,
    draining: bool,
}

/// Waits for a datagram, or for ever if there is no socket.
async fn receive(socket: Option<&UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, usize, Route)> {
    match socket {
        Some(s) => s.receive(buf).await,
        None => std::future::pending().await,
    }
}

async fn transmit(socket: Option<&UdpSocket>, bytes: &[u8], to: Route) {
    if let Some(s) = socket {
        // The protocol repeats lost messages, so an error is not fatal.
        if let Err(e) = s.send(bytes, to.peer, to.local).await {
            eprintln!("error: send failed: {}", e.kind());
        }
    }
}

impl Gateway {
    async fn send(&mut self, peer: Peer, bytes: &[u8]) {
        match peer {
            Peer::Plain(to) => transmit(self.plain.as_ref(), bytes, to).await,
            Peer::Secure(id) => {
                let records = match &mut self.dtls {
                    Some(d) => d.send(id, bytes),
                    None => return,
                };
                for (to, record) in records {
                    self.send_record(to, &record).await;
                }
            }
        }
    }

    async fn send_record(&self, to: Route, record: &[u8]) {
        match (to.via, &self.neighbours) {
            (Some(gateway), Some(n)) => n.send(&Frame::ToDevice(to, record), gateway).await,
            _ => transmit(self.secure.as_ref(), record, to).await,
        }
    }

    /// The other gateway that has the session of this datagram. A session that moved here still has
    /// the name of its first gateway in its ID, and nobody knows for 5 seconds that this one is gone.
    fn owner(&self, datagram: &[u8]) -> Option<(&Neighbours, SocketAddr)> {
        let here = |cid| self.dtls.as_ref().is_some_and(|d| d.has(&cid));
        let n = self.neighbours.as_ref()?;
        let owner = n.cluster.owner(datagram)?;
        (!cid::of(datagram).is_some_and(here)).then_some((n, owner))
    }

    fn payer(&self, from: Route, datagram: &[u8]) -> Payer {
        if let Some((n, _)) = self.owner(datagram) {
            return Payer::Elsewhere(n.cluster.is_real(from.peer).then_some(from.peer));
        }
        let dtls = self.dtls.as_ref();
        dtls.map_or(Payer::Nobody, |d| d.payer(&from, datagram))
    }

    /// A datagram from the internet.
    async fn secure_datagram(&mut self, from: Route, bytes: &[u8]) {
        if let Some((n, owner)) = self.owner(bytes) {
            self.metrics.forwarded.fetch_add(1, Relaxed);
            n.send(&Frame::ToOwner(from, bytes), owner).await;
            return;
        }
        self.records(from, bytes).await;
    }

    /// A datagram from a different gateway. This never sends it to a third one.
    async fn cluster_datagram(&mut self, from: SocketAddr, bytes: &[u8]) {
        let Some(n) = &mut self.neighbours else {
            return;
        };
        let frame = match n.addresses.lock() {
            Ok(list) => n.cluster.receive(from, bytes, &list, Instant::now()),
            Err(_) => return,
        };
        match frame {
            Some(Frame::ToOwner(route, datagram)) => {
                // One device cannot get more with many addresses at the other gateways.
                let payer = self.payer(route, datagram);
                if self.allow(route, payer) {
                    self.records(route, datagram).await;
                }
            }
            Some(Frame::ToDevice(route, datagram)) => {
                transmit(self.secure.as_ref(), datagram, route).await;
            }
            Some(Frame::Session(to, sealed)) => self.adopt(from, to, sealed).await,
            Some(Frame::Hello(_) | Frame::Taken(_) | Frame::Adopted(..)) | None => {}
        }
    }

    /// A session of a gateway that stops.
    async fn adopt(&mut self, from: SocketAddr, to: cluster::NodeId, sealed: &[u8]) {
        let (Some(n), Some(dtls)) = (&mut self.neighbours, &mut self.dtls) else {
            return;
        };
        let session = n.cluster.open(to, sealed);
        let Some((moving, answers)) = session.and_then(|s| Moving::decode(&s)) else {
            return;
        };
        let cid = moving.cid;
        // This gateway stops too: the other one gets no reply and ends the session.
        if self.draining {
            return;
        }
        let now = Instant::now();
        let first = !dtls.has_from(&cid[..cluster::ID_LEN]);
        if n.cluster.take(cid, now) {
            if let Some(id) = dtls.adopt(moving, now) {
                self.metrics.adopted.fetch_add(1, Relaxed);
                let now = self.metrics.now();
                self.endpoint.restore(&Peer::Secure(id), answers, now);
            }
            // At once, so that the others do not wait for the next second.
            if first {
                self.announce().await;
            }
        }
        // The other gateway counts a session without this answer as lost.
        let here = self.dtls.as_ref().is_some_and(|d| d.has(&cid));
        if let Some(n) = self.neighbours.as_ref().filter(|_| here) {
            n.send(&Frame::Taken(cid), from).await;
        }
    }

    async fn announce(&self) {
        let (Some(n), Some(dtls)) = (&self.neighbours, &self.dtls) else {
            return;
        };
        let ids: Vec<_> = dtls.adopted().into_iter().collect();
        if ids.is_empty() {
            return;
        }
        let addresses = n.addresses.lock().map(|a| a.all()).unwrap_or_default();
        for to in addresses {
            n.send(&Frame::Adopted(n.cluster.id(), ids.clone()), to)
                .await;
        }
    }

    /// Everything can move to a different gateway, also the answers. So there is no reason to wait.
    fn can_hand_over(&self) -> bool {
        let successor = self.neighbours.as_ref().and_then(|n| n.cluster.successor());
        let movable = self.dtls.as_ref().is_some_and(Dtls::all_movable);
        self.plain.is_none() && successor.is_some() && movable
    }

    /// Gives all sessions with a connection ID to a different gateway. For a short time after that,
    /// this one sends the datagrams of the devices there.
    async fn hand_over(&mut self) {
        let (Some(n), Some(dtls)) = (&self.neighbours, &mut self.dtls) else {
            return;
        };
        let Some(next) = n.cluster.successor() else {
            return;
        };
        let now = self.metrics.now();
        let mut sessions = Vec::new();
        for (id, m) in dtls.take_movable() {
            let answers = self.endpoint.answered(&Peer::Secure(id), now);
            let sealed = m.encode(&answers).map(|s| n.cluster.seal(next.0, &s));
            if let Some(Ok(sealed)) = sealed {
                sessions.push((m.cid, sealed));
            }
        }
        let all = sessions.len();
        if all == 0 {
            return;
        }
        let lost = n.give(sessions, next, self.secure.as_ref()).await;
        println!(
            "sessions moved to a different gateway: {}, lost: {lost}",
            all - lost
        );
    }

    fn allow(&mut self, from: Route, payer: Payer) -> bool {
        let ok = self.limit.allow(from.peer.ip(), payer, Instant::now());
        if !ok {
            self.metrics.rate_limited.fetch_add(1, Relaxed);
        }
        ok
    }

    async fn records(&mut self, from: Route, bytes: &[u8]) {
        let Some(dtls) = &mut self.dtls else { return };
        let out = dtls.receive(from, bytes, Instant::now());
        if out.handshake_failed {
            self.metrics.handshake_failures.fetch_add(1, Relaxed);
        }
        for datagram in out.datagrams {
            self.send_record(from, &datagram).await;
        }
        if let Some(id) = out.moved {
            // Somebody on the path can change the address of a record. So large answers wait
            // until the device returns an Echo value.
            self.metrics.moved.fetch_add(1, Relaxed);
            self.endpoint.distrust(&Peer::Secure(id));
        }
        for (id, message) in out.messages {
            self.message(Peer::Secure(id), &message).await;
        }
    }

    async fn message(&mut self, peer: Peer, bytes: &[u8]) {
        let now = self.metrics.now();
        if let (Peer::Secure(id), Some(d)) = (peer, &self.dtls) {
            if d.is_proven(id) {
                // The DTLS handshake proved the address.
                self.endpoint.trust(peer, now);
            }
        }
        let event = self.endpoint.receive(peer, bytes, now);
        if let (Peer::Secure(id), Some(d)) = (peer, &mut self.dtls) {
            if !d.is_proven(id) && self.endpoint.is_trusted(&peer, now) {
                d.prove(id);
            }
        }
        match event {
            Event::None => {}
            Event::Send(reply) => self.send(peer, &reply).await,
            Event::Request(id, request) => {
                let identity = match (peer, &self.dtls) {
                    (Peer::Secure(session), Some(d)) => d.identity(session).map(String::from),
                    _ => None,
                };
                let asker = asker(&peer, identity.as_deref());
                if let Some(answer) = self.targets.next_block(&request, &asker) {
                    self.complete(id, &answer.response).await;
                    return;
                }
                if self.draining || !self.in_flight.start(&asker.source) {
                    self.metrics.overloaded.fetch_add(1, Relaxed);
                    self.complete(id, &target::busy()).await;
                    return;
                }
                let (targets, done) = (self.targets.clone(), self.done.clone());
                tokio::spawn(async move {
                    let start = Instant::now();
                    let answer = targets.call(&request, identity.as_deref(), &asker).await;
                    let _ = done.send((id, answer, start.elapsed(), asker.source));
                });
            }
        }
    }

    async fn complete(&mut self, id: ExchangeId, response: &Response) {
        let sent = self.endpoint.complete(id, response, self.metrics.now());
        if let Some((peer, bytes)) = sent {
            self.send(peer, &bytes).await;
        }
    }

    async fn timers(&mut self) {
        for (peer, bytes) in self.endpoint.poll(self.metrics.now()) {
            self.send(peer, &bytes).await;
        }
    }

    async fn tick(&mut self) {
        let now = Instant::now();
        if let Some(n) = &mut self.neighbours {
            n.cluster.tick(now);
            let addresses = n.addresses.lock().map(|a| a.all()).unwrap_or_default();
            for to in addresses {
                n.send(&Frame::Hello(n.cluster.id()), to).await;
            }
        }
        self.announce().await;
        self.targets.tick(now);
        let Some(dtls) = &mut self.dtls else { return };
        for (to, bytes) in dtls.tick(now) {
            self.send_record(to, &bytes).await;
        }
    }

    fn publish(&self) {
        let m = &self.metrics;
        m.beat();
        m.in_flight.store(self.in_flight.all, Relaxed);
        m.exchanges.store(self.endpoint.len() as u64, Relaxed);
        let sessions = self.dtls.as_ref().map_or(0, Dtls::len);
        m.sessions.store(sessions as u64, Relaxed);
        let peers = self.neighbours.as_ref().map_or(0, |n| n.cluster.len());
        m.cluster_peers.store(peers as u64, Relaxed);
    }
}

fn read<T>(path: &Path, parse: fn(&str) -> Result<T, String>) -> Result<T, String> {
    let json = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&json)
}

async fn stop_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = terminate.recv() => Ok(()),
            r = tokio::signal::ctrl_c() => r,
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version") => {
            println!("coap-gateway {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some(_) => {
            println!("{}", config::USAGE);
            return Ok(());
        }
    }
    let settings = Settings::from_env();
    let metrics = Arc::new(Metrics::new());
    let targets = Targets::new(settings.routes, settings.timeout, settings.max_body)?;

    let (devices, devices_file) = match settings.devices {
        Some(DeviceSource::Fixed(d)) => (d, None),
        Some(DeviceSource::File(path)) => (
            read(&path, parse_devices).unwrap_or_else(|e| fail(&e)),
            Some(path),
        ),
        None => (Devices::new(), None),
    };
    let mut known = devices.clone();
    // Without the list, a refused device could connect. So this must work at the start.
    let mut revoked: HashSet<String> = settings.revoked.as_ref().map_or_else(HashSet::new, |p| {
        read(p, parse_revoked).unwrap_or_else(|e| fail(&e))
    });
    let (mut plain, mut secure, mut dtls, mut neighbours) = (None, None, None, None);
    if let Some(address) = settings.plain {
        let socket = UdpSocket::bind(address).await?;
        println!("listening for coap on {}", socket.local_addr()?);
        plain = Some(socket);
    }
    if let Some(address) = settings.secure {
        let mut d = Dtls::new(
            devices,
            settings.certificates.as_ref(),
            settings.max_sessions,
            settings.idle_timeout,
        )?;
        d.set_revoked(revoked.clone());
        if let Some(c) = settings.cluster {
            let cluster = Cluster::new(&c.key)?;
            d.set_cid_prefix(cluster.id());
            let socket = UdpSocket::bind(c.listen).await?;
            println!("listening for other gateways on {}", socket.local_addr()?);
            let addresses = Arc::new(Mutex::new(Addresses::default()));
            tokio::spawn(resolve(c.peers, addresses.clone()));
            neighbours = Some(Neighbours {
                socket,
                cluster,
                addresses,
            });
        }
        dtls = Some(d);
        let socket = UdpSocket::bind(address).await?;
        println!("listening for coaps on {}", socket.local_addr()?);
        secure = Some(socket);
    }
    metrics.beat();
    metrics::serve(settings.admin, metrics.clone()).await?;

    let endpoint_config = Config {
        // The function decrypts it, see `SecureApp` in the TypeScript package. An app without OSCORE
        // refuses the option.
        policy: Policy {
            recognize: vec![OptionNumber::OSCORE],
            ..Policy::default()
        },
        max_body: settings.max_body,
        verify_addresses: settings.verify_addresses,
        max_exchanges: MAX_EXCHANGES,
        max_exchange_bytes: 32 * 1024 * 1024,
        ..Config::default()
    };
    let mut secret = [0; 16];
    openssl::rand::rand_bytes(&mut secret)?;
    let (done, mut results) = mpsc::unbounded_channel();
    let mut endpoint = Endpoint::new(endpoint_config, u128::from_be_bytes(secret));
    endpoint.set_owner(owner);
    let mut gateway = Gateway {
        plain,
        secure,
        dtls,
        neighbours,
        endpoint,
        limit: RateLimit {
            rate: settings.rate,
            seen: HashMap::new(),
        },
        targets: Arc::new(targets),
        metrics: metrics.clone(),
        done,
        in_flight: InFlight::new(settings.max_in_flight as u64),
        draining: false,
    };
    metrics.ready.store(true, Relaxed);

    let mut stop = std::pin::pin!(stop_signal());
    let mut stop_at: Option<Instant> = None;
    let mut last_busy = Instant::now();
    let mut second = tokio::time::interval(Duration::from_secs(1));
    let mut seconds = 0u64;
    let (mut plain_buf, mut secure_buf, mut cluster_buf) =
        (vec![0; 65536], vec![0; 65536], vec![0; 65536]);
    loop {
        let wait = gateway
            .endpoint
            .next_deadline()
            .map_or(1000, |at| at.saturating_sub(metrics.now()).clamp(1, 1000));
        tokio::select! {
            // Some systems report an ICMP error of an earlier send as a receive error.
            r = receive(gateway.plain.as_ref(), &mut plain_buf) => if let Ok((len, size, from)) = r {
                for datagram in plain_buf[..len].chunks(size) {
                    metrics.datagrams.fetch_add(1, Relaxed);
                    if gateway.allow(from, Payer::Stranger) {
                        gateway.message(Peer::Plain(from), datagram).await;
                    }
                }
            },
            r = receive(gateway.secure.as_ref(), &mut secure_buf) => if let Ok((len, size, from)) = r {
                for datagram in secure_buf[..len].chunks(size) {
                    metrics.datagrams.fetch_add(1, Relaxed);
                    let payer = gateway.payer(from, datagram);
                    if gateway.allow(from, payer) {
                        gateway.secure_datagram(from, datagram).await;
                    }
                }
            },
            r = receive(gateway.neighbours.as_ref().map(|n| &n.socket), &mut cluster_buf) => {
                if let Ok((len, size, from)) = r {
                    for frame in cluster_buf[..len].chunks(size) {
                        gateway.cluster_datagram(from.peer, frame).await;
                    }
                }
            }
            Some((id, answer, latency, source)) = results.recv() => {
                gateway.in_flight.end(&source);
                metrics.response(answer.response.code.class, latency);
                gateway.complete(id, &answer.response).await;
            }
            () = tokio::time::sleep(Duration::from_millis(wait)) => {}
            _ = second.tick() => {
                gateway.tick().await;
                seconds += 1;
                let is_time = seconds.is_multiple_of(2);
                if let (Some(path), true) = (&settings.revoked, is_time) {
                    match read(path, parse_revoked) {
                        Ok(new) if new != revoked => {
                            println!("revoked names changed: {}", new.len());
                            revoked.clone_from(&new);
                            if let Some(d) = &mut gateway.dtls {
                                d.set_revoked(new);
                            }
                        }
                        Ok(_) => {}
                        Err(e) => eprintln!("error: revoked names not changed: {e}"),
                    }
                }
                if let (Some(path), true) = (&devices_file, is_time) {
                    match read(path, parse_devices) {
                        Ok(new) if new != known => {
                            println!("device list changed: {} devices", new.len());
                            known.clone_from(&new);
                            if let Some(d) = &mut gateway.dtls {
                                d.set_devices(new);
                            }
                        }
                        Ok(_) => {}
                        // Keep the last good list.
                        Err(e) => eprintln!("error: device list not changed: {e}"),
                    }
                }
            }
            r = &mut stop, if stop_at.is_none() => {
                r?;
                println!("stopping: {} requests in progress", gateway.in_flight.all);
                metrics.ready.store(false, Relaxed);
                gateway.draining = true;
                stop_at = Some(Instant::now() + settings.drain);
            }
        }
        gateway.timers().await;
        gateway.publish();
        if gateway.in_flight.all > 0 {
            last_busy = Instant::now();
        }
        let linger = |g: &Gateway| {
            if g.can_hand_over() {
                Duration::ZERO
            } else {
                LINGER
            }
        };
        let idle = gateway.in_flight.all == 0;
        if stop_at.is_some_and(|at| {
            idle && last_busy.elapsed() >= linger(&gateway) || Instant::now() >= at
        }) {
            break;
        }
    }
    gateway.hand_over().await;
    let last = gateway.dtls.as_mut().map(Dtls::close).unwrap_or_default();
    for (to, bytes) in last {
        gateway.send_record(to, &bytes).await;
    }
    println!("stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_devices_behind_one_address_are_two_clients_of_one_source() {
        let plain = |a: &str| {
            let from: SocketAddr = a.parse().unwrap();
            asker(&Peer::Plain(from.into()), None)
        };
        for (a, b) in [
            ("192.0.2.1:5000", "192.0.2.1:5001"),
            ("[2001:db8::1]:5000", "[2001:db8::2]:5000"),
        ] {
            let (a, b) = (plain(a), plain(b));
            assert!(a.source == b.source && a.client != b.client, "{a:?} {b:?}");
        }
        let (a, b) = (plain("192.0.2.1:5000"), plain("192.0.2.2:5000"));
        assert!(a.source != b.source && a.client != b.client);
    }

    #[test]
    fn one_source_cannot_take_all_places() {
        let mut f = InFlight::new(8);
        assert_eq!((0..5).filter(|_| f.start("a")).count(), 2);
        assert!(f.start("b"), "others go on");
        f.end("a");
        assert!(f.start("a") && !f.start("a"));
        for source in ["b", "c", "c", "d", "d"] {
            assert!(f.start(source));
        }
        assert!(!f.start("e"), "8 in all");
        for source in ["a", "a", "b", "b", "c", "c", "d", "d"] {
            f.end(source);
        }
        assert!(f.all == 0 && f.sources.is_empty());
    }

    #[test]
    fn rate_limit() {
        const S: Payer = Payer::Stranger;
        let mut l = RateLimit {
            rate: 3,
            seen: HashMap::new(),
        };
        let (a, b) = (IpAddr::from([1, 1, 1, 1]), IpAddr::from([2, 2, 2, 2]));
        let t = Instant::now();
        let burst: Vec<bool> = (0..5).map(|_| l.allow(a, S, t)).collect();
        assert_eq!(burst, [true, true, true, false, false]);
        assert!(l.allow(b, S, t), "clients do not share a limit");
        assert!(
            l.allow(a, Payer::Handshake, t),
            "false datagrams do not count here"
        );
        assert!(l.allow(a, S, t + Duration::from_secs(1)));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // One IPv6 client with a new address for each datagram.
        let burst = (0..5).filter(|i| l.allow(ip(&format!("2001:db8::{i}")), S, t));
        assert_eq!(burst.count(), 3);
        assert!(l.allow(ip("2001:db8:0:1::1"), S, t), "a different network");
        // The devices of a plant behind one address, when their packets arrive at a different gateway.
        for port in 1..100 {
            let known = Payer::Elsewhere(Some(SocketAddr::new(a, port)));
            assert_eq!((0..5).filter(|_| l.allow(a, known, t)).count(), 3);
        }
        assert_eq!(
            (0..5)
                .filter(|_| l.allow(a, Payer::Elsewhere(None), t))
                .count(),
            3
        );
        // A socket for both shows IPv4 clients in this form. They are not one network.
        assert_eq!(network(ip("::ffff:1.1.1.1")), a);
        for i in 0..200_000u32 {
            l.allow(IpAddr::from(i.to_be_bytes()), S, t);
        }
        assert!(l.seen.len() <= RateLimit::MAX_ADDRESSES);
    }

    /// The next gateway needs more than `HAND_OVER` for all sessions, and refuses each fourth one,
    /// because its list does not have that device.
    #[tokio::test]
    async fn a_slow_gateway_gets_all_sessions() {
        const ALL: u64 = 1200;
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut two = Vec::new();
        for _ in 0..2 {
            let mut addresses = Addresses::default();
            addresses.update(0, Some(vec![any]), Instant::now());
            two.push(Neighbours {
                socket: UdpSocket::bind(any).await.unwrap(),
                cluster: Cluster::new(&[1; 32]).unwrap(),
                addresses: Arc::new(Mutex::new(addresses)),
            });
        }
        let (old, new) = (&two[0], &two[1]);
        let to = new.cluster.id();
        let session = |i: u64| {
            let cid = i.to_be_bytes();
            (cid, old.cluster.seal(to, &cid).unwrap())
        };
        let mut arrived = HashSet::new();
        let slow = async {
            let mut buf = [0; 2000];
            loop {
                let (len, _, from) = new.socket.receive(&mut buf).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
                let Some(Frame::Session(to, sealed)) = new.accept(from.peer, &buf[..len]) else {
                    continue;
                };
                let cid = new.cluster.open(to, sealed).unwrap().try_into().unwrap();
                if u64::from_be_bytes(cid) % 4 > 0 {
                    arrived.insert(cid);
                    new.send(&Frame::Taken(cid), from.peer).await;
                }
            }
        };
        let next = (to, new.socket.local_addr().unwrap());
        let lost = tokio::select! {
            lost = old.give((0..ALL).map(session).collect(), next, None) => lost,
            () = slow => 0,
        };
        assert_eq!((arrived.len(), lost), (900, 300));
    }
}
