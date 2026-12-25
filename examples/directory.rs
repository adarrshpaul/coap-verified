//! A resource directory (RFC 9176), and a device that registers in one.
//!
//! `cargo run --example directory -- 127.0.0.1:5683`
//! `cargo run --example directory -- register 127.0.0.1:5683 lamp "</light>;rt=light"`
//!
//! There is no encryption here, so each program on the network can register any name that is free.
//! In a product, use DTLS or OSCORE, take the owner from its keys, and keep `fresh: true`.

use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::rd::{Answer, Directory, Registrant, Sender, Settings, Simple};
use coap_verified::server::{Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

fn receive(socket: &UdpSocket, wait: u64) -> Option<(SocketAddr, Vec<u8>)> {
    let mut buf = [0; 2048];
    let wait = Duration::from_millis(wait.max(1));
    socket.set_read_timeout(Some(wait)).ok()?;
    let (len, peer) = socket.recv_from(&mut buf).ok()?;
    Some((peer, buf[..len].to_vec()))
}

struct Server {
    directory: Directory,
    endpoint: Endpoint<SocketAddr>,
    socket: UdpSocket,
    /// Devices that use the simple registration, and their open requests.
    simple: BTreeMap<SocketAddr, (Client, Simple, ExchangeId)>,
    asking: UdpSocket,
}

impl Server {
    fn send(&self, message: Option<(SocketAddr, Vec<u8>)>) {
        if let Some((peer, bytes)) = message {
            let _ = self.socket.send_to(&bytes, peer);
        }
    }

    fn with_sender<T>(
        &mut self,
        peer: SocketAddr,
        f: impl FnOnce(&mut Directory, &Sender) -> T,
    ) -> T {
        let base = match peer.port() {
            5683 if peer.is_ipv4() => format!("coap://{}", peer.ip()),
            5683 => format!("coap://[{}]", peer.ip()),
            _ => format!("coap://{peer}"),
        };
        let owner = peer.ip().to_string();
        let link = match peer {
            SocketAddr::V6(peer) => Some(peer.scope_id()).filter(|id| *id != 0),
            SocketAddr::V4(_) => None,
        };
        let sender = Sender {
            owner: owner.as_bytes(),
            base: &base,
            link,
        };
        f(&mut self.directory, &sender)
    }

    fn handle(&mut self, id: ExchangeId, peer: SocketAddr, request: &Request, now: u64) {
        let answer = self.with_sender(peer, |d, sender| d.handle(request, sender, now));
        let response = match answer {
            Answer::Response(response) => response,
            Answer::Fetch(simple) => {
                let get = Message::new(Type::Confirmable, Code::GET, 0)
                    .option(N::URI_PATH, b".well-known")
                    .option(N::URI_PATH, b"core")
                    .option_uint(N::ACCEPT, 40);
                let mut client = Client::new(random(), 64 * 1024);
                client.send(get, now);
                self.simple.insert(peer, (client, simple, id));
                return;
            }
            Answer::NotHere if request.path() == [".well-known", "core"] => {
                Response::content(40, Directory::LINKS.as_bytes())
            }
            Answer::NotHere => Response::error(Code::NOT_FOUND, "this is a directory"),
        };
        // A lookup can be observed.
        let lookup = request.path().first().is_some_and(|p| p == "rd-lookup");
        let response = match lookup && response.code.class == 2 {
            true => response.option(N::OBSERVE, &[]),
            false => response,
        };
        let message = self.endpoint.complete(id, &response, now);
        self.send(message);
    }

    fn ask_devices(&mut self, now: u64) {
        let mut ended = Vec::new();
        for (peer, (client, _, _)) in &mut self.simple {
            client.poll(now);
            while let Some(bytes) = client.transmit() {
                let _ = self.asking.send_to(&bytes, peer);
            }
            if let Some(event) = client.event() {
                ended.push((*peer, event));
            }
        }
        for (peer, event) in ended {
            let Some((_, simple, id)) = self.simple.remove(&peer) else {
                continue;
            };
            let response = match event {
                ClientEvent::Response(_, r) if r.code == Code::CONTENT => {
                    self.with_sender(peer, |d, sender| d.finish(simple, &r.payload, sender, now))
                }
                _ => Response::error(Code::BAD_GATEWAY, "no list of resources"),
            };
            let message = self.endpoint.complete(id, &response, now);
            self.send(message);
        }
    }

    fn tell_observers(&mut self, now: u64) {
        let all = self.endpoint.observers();
        let all: Vec<_> = all.map(|(id, peer, r)| (id, *peer, r.clone())).collect();
        for (id, peer, request) in all {
            let answer = self.with_sender(peer, |d, sender| d.handle(&request, sender, now));
            if let Answer::Response(response) = answer {
                let message = self.endpoint.notify(id, &response, now);
                self.send(message);
            }
        }
    }
}

fn serve(address: &str) -> std::io::Result<()> {
    let socket = UdpSocket::bind(address)?;
    let local = socket.local_addr()?;
    println!("listening on {local}");
    let config = Config {
        max_observers: 1_000,
        // Nobody on the network can send from a loopback address.
        verify_addresses: !local.ip().is_loopback(),
        ..Config::default()
    };
    let settings = Settings {
        // Without encryption, a proof of the order protects nothing.
        fresh: false,
        ..Settings::default()
    };
    let asking = UdpSocket::bind(SocketAddr::new(local.ip(), 0))?;
    asking.set_nonblocking(true)?;
    let secret = u128::from(random()) << 64 | u128::from(random());
    let mut server = Server {
        directory: Directory::new(settings, random()),
        endpoint: Endpoint::new(config, secret),
        socket,
        simple: BTreeMap::new(),
        asking,
    };
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let (mut last, mut version) = (0, server.directory.version());
    loop {
        // Without open requests to devices, nothing arrives at the second socket.
        let busy = if server.simple.is_empty() { 1_000 } else { 10 };
        let next = server.endpoint.next_deadline().into_iter();
        let next = next.chain(server.directory.next_deadline(now())).min();
        let wait = next.map_or(busy, |at| at.saturating_sub(now()).min(busy));
        if let Some((peer, bytes)) = receive(&server.socket, wait) {
            match server.endpoint.receive(peer, &bytes, now()) {
                Event::None => {}
                Event::Send(bytes) => server.send(Some((peer, bytes))),
                Event::Request(id, request) => server.handle(id, peer, &request, now()),
            }
        }
        let mut buf = [0; 2048];
        while let Ok((len, peer)) = server.asking.recv_from(&mut buf) {
            if let Some((client, _, _)) = server.simple.get_mut(&peer) {
                client.receive(&buf[..len], now());
            }
        }
        server.ask_devices(now());
        for message in server.endpoint.poll(now()) {
            server.send(Some(message));
        }
        let ended = server.directory.poll(last, now());
        last = now();
        if ended || server.directory.version() != version {
            version = server.directory.version();
            server.tell_observers(now());
        }
    }
}

fn register(directory: &str, name: &str, links: &str) -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(directory)?;
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut client = Client::new(random(), 64 * 1024);
    let mut device = Registrant::new(name, 60, links);
    loop {
        if let Some(request) = device.request(now()) {
            client.send(request, now());
        }
        client.poll(now());
        while let Some(bytes) = client.transmit() {
            let _ = socket.send(&bytes);
        }
        while let Some(event) = client.event() {
            match event {
                ClientEvent::Response(_, response) => {
                    device.response(&response, now());
                    println!("{} registered: {}", response.code, device.is_registered());
                }
                _ => device.failed(now()),
            }
        }
        let next = client.next_deadline().unwrap_or(u64::MAX);
        let wait = next.min(device.next_deadline()).saturating_sub(now());
        if let Some((_, bytes)) = receive(&socket, wait.min(1_000)) {
            client.receive(&bytes, now());
        }
    }
}

fn main() -> std::io::Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["register", directory, name, links] => register(directory, name, links),
        [address] => serve(address),
        _ => serve("127.0.0.1:5683"),
    }
}
