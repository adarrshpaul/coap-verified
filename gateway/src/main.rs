//! Receives CoAP over UDP, with or without DTLS, and sends each complete request to an HTTPS
//! function.
//!
//! Serverless platforms do not accept UDP. This process does the parts that need UDP and
//! memory: encryption, deduplication, acknowledgements, retransmission and block-wise
//! transfer. The function gets one CoAP message in an HTTP POST body and returns one.

mod cid;
mod config;
mod dtls;
mod metrics;
mod target;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::server::Response;
use coap_verified::Code;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use config::{fail, parse_devices, DeviceSource, Devices, Settings};
use dtls::{Dtls, SessionId};
use metrics::Metrics;
use target::Targets;

/// A DTLS device is its session, not its address. So one device never sees the state of another
/// device that had the same address before, and a repeated request does not run again after the
/// address of the device changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Peer {
    Plain(SocketAddr),
    Secure(SessionId),
}

/// Limits datagrams for each IP address: one second of burst, then `rate` each second.
struct RateLimit {
    rate: u32,
    seen: HashMap<IpAddr, (Instant, u32)>,
}

impl RateLimit {
    const MAX_ADDRESSES: usize = 100_000;

    fn allow(&mut self, address: IpAddr, now: Instant) -> bool {
        if self.rate == 0 {
            return true;
        }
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

/// Time to repeat the last response one time if it was lost (RFC 7252 ACK_TIMEOUT * 1.5).
const LINGER: Duration = Duration::from_secs(3);

struct Gateway {
    plain: Option<UdpSocket>,
    secure: Option<UdpSocket>,
    dtls: Option<Dtls>,
    endpoint: Endpoint<Peer>,
    limit: RateLimit,
    targets: Arc<Targets>,
    metrics: Arc<Metrics>,
    done: mpsc::UnboundedSender<(ExchangeId, Response, Duration)>,
    max_in_flight: u64,
    in_flight: u64,
    draining: bool,
}

/// Waits for a datagram, or for ever if there is no socket.
async fn receive(socket: Option<&UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn transmit(socket: Option<&UdpSocket>, bytes: &[u8], to: SocketAddr) {
    if let Some(s) = socket {
        // The protocol repeats lost messages, so an error is not fatal.
        if let Err(e) = s.send_to(bytes, to).await {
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
                    transmit(self.secure.as_ref(), &record, to).await;
                }
            }
        }
    }

    fn allow(&mut self, from: SocketAddr) -> bool {
        self.metrics.datagrams.fetch_add(1, Relaxed);
        let ok = self.limit.allow(from.ip(), Instant::now());
        if !ok {
            self.metrics.rate_limited.fetch_add(1, Relaxed);
        }
        ok
    }

    async fn secure_datagram(&mut self, from: SocketAddr, bytes: &[u8]) {
        let Some(dtls) = &mut self.dtls else { return };
        let out = dtls.receive(from, bytes, Instant::now());
        if out.handshake_failed {
            self.metrics.handshake_failures.fetch_add(1, Relaxed);
        }
        for datagram in out.datagrams {
            transmit(self.secure.as_ref(), &datagram, from).await;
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
            Event::Request(id, _) if self.draining || self.in_flight >= self.max_in_flight => {
                self.metrics.overloaded.fetch_add(1, Relaxed);
                self.complete(id, &Response::new(Code::SERVICE_UNAVAILABLE))
                    .await;
            }
            Event::Request(id, request) => {
                self.in_flight += 1;
                let identity = match (peer, &self.dtls) {
                    (Peer::Secure(session), Some(d)) => d.identity(session).map(String::from),
                    _ => None,
                };
                let (targets, done) = (self.targets.clone(), self.done.clone());
                tokio::spawn(async move {
                    let start = Instant::now();
                    let response = targets.call(&request, identity.as_deref()).await;
                    let _ = done.send((id, response, start.elapsed()));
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
        let Some(dtls) = &mut self.dtls else { return };
        for (to, bytes) in dtls.tick(Instant::now()) {
            transmit(self.secure.as_ref(), &bytes, to).await;
        }
    }

    fn publish(&self) {
        let m = &self.metrics;
        m.beat();
        m.in_flight.store(self.in_flight, Relaxed);
        m.exchanges.store(self.endpoint.len() as u64, Relaxed);
        let sessions = self.dtls.as_ref().map_or(0, Dtls::len);
        m.sessions.store(sessions as u64, Relaxed);
    }
}

fn read_devices(path: &PathBuf) -> Result<Devices, String> {
    let json = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_devices(&json)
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
        Some(DeviceSource::File(path)) => {
            (read_devices(&path).unwrap_or_else(|e| fail(&e)), Some(path))
        }
        None => (Devices::new(), None),
    };
    let mut known = devices.clone();
    let (mut plain, mut secure, mut dtls) = (None, None, None);
    if let Some(address) = settings.plain {
        let socket = UdpSocket::bind(address).await?;
        println!("listening for coap on {}", socket.local_addr()?);
        plain = Some(socket);
    }
    if let Some(address) = settings.secure {
        dtls = Some(Dtls::new(
            devices,
            settings.certificates.as_ref(),
            settings.max_sessions,
            settings.idle_timeout,
        )?);
        let socket = UdpSocket::bind(address).await?;
        println!("listening for coaps on {}", socket.local_addr()?);
        secure = Some(socket);
    }
    metrics.beat();
    metrics::serve(settings.admin, metrics.clone()).await?;

    let endpoint_config = Config {
        max_body: settings.max_body,
        verify_addresses: settings.verify_addresses,
        ..Config::default()
    };
    let mut secret = [0; 16];
    openssl::rand::rand_bytes(&mut secret)?;
    let (done, mut results) = mpsc::unbounded_channel();
    let mut gateway = Gateway {
        plain,
        secure,
        dtls,
        endpoint: Endpoint::new(endpoint_config, u128::from_be_bytes(secret)),
        limit: RateLimit {
            rate: settings.rate,
            seen: HashMap::new(),
        },
        targets: Arc::new(targets),
        metrics: metrics.clone(),
        done,
        max_in_flight: settings.max_in_flight as u64,
        in_flight: 0,
        draining: false,
    };
    metrics.ready.store(true, Relaxed);

    let mut stop = std::pin::pin!(stop_signal());
    let mut stop_at: Option<Instant> = None;
    let mut last_busy = Instant::now();
    let mut second = tokio::time::interval(Duration::from_secs(1));
    let mut seconds = 0u64;
    let (mut plain_buf, mut secure_buf) = (vec![0; 65536], vec![0; 65536]);
    loop {
        let wait = gateway
            .endpoint
            .next_deadline()
            .map_or(1000, |at| at.saturating_sub(metrics.now()).clamp(1, 1000));
        tokio::select! {
            // Some systems report an ICMP error of an earlier send as a receive error.
            r = receive(gateway.plain.as_ref(), &mut plain_buf) => if let Ok((len, from)) = r {
                if gateway.allow(from) {
                    gateway.message(Peer::Plain(from), &plain_buf[..len]).await;
                }
            },
            r = receive(gateway.secure.as_ref(), &mut secure_buf) => if let Ok((len, from)) = r {
                if gateway.allow(from) {
                    gateway.secure_datagram(from, &secure_buf[..len]).await;
                }
            },
            Some((id, response, latency)) = results.recv() => {
                gateway.in_flight -= 1;
                metrics.response(response.code.class, latency);
                gateway.complete(id, &response).await;
            }
            () = tokio::time::sleep(Duration::from_millis(wait)) => {}
            _ = second.tick() => {
                gateway.tick().await;
                seconds += 1;
                if let (Some(path), true) = (&devices_file, seconds.is_multiple_of(10)) {
                    match read_devices(path) {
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
                println!("stopping: {} requests in progress", gateway.in_flight);
                metrics.ready.store(false, Relaxed);
                gateway.draining = true;
                stop_at = Some(Instant::now() + settings.drain);
            }
        }
        gateway.timers().await;
        gateway.publish();
        if gateway.in_flight > 0 {
            last_busy = Instant::now();
        }
        if stop_at.is_some_and(|at| last_busy.elapsed() >= LINGER || Instant::now() >= at) {
            break;
        }
    }
    if let Some(d) = &mut gateway.dtls {
        for (to, bytes) in d.close() {
            transmit(gateway.secure.as_ref(), &bytes, to).await;
        }
    }
    println!("stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit() {
        let mut l = RateLimit {
            rate: 3,
            seen: HashMap::new(),
        };
        let (a, b) = (IpAddr::from([1, 1, 1, 1]), IpAddr::from([2, 2, 2, 2]));
        let t = Instant::now();
        let burst: Vec<bool> = (0..5).map(|_| l.allow(a, t)).collect();
        assert_eq!(burst, [true, true, true, false, false]);
        assert!(l.allow(b, t), "clients do not share a limit");
        assert!(l.allow(a, t + Duration::from_secs(1)));
        for i in 0..200_000u32 {
            l.allow(IpAddr::from(i.to_be_bytes()), t);
        }
        assert!(l.seen.len() <= RateLimit::MAX_ADDRESSES);
    }
}
