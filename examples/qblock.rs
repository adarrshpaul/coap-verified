//! Fast block-wise transfers (RFC 9177) with the standard library only.
//!
//! `cargo run --example qblock -- serve 127.0.0.1:5683`
//! `cargo run --example qblock -- get|put 127.0.0.1:5683 PATH [FILE]`
//!
//! The server trusts all addresses, so that you can try it without encryption on one computer.
//! Do not do that on a network: use [`Endpoint::trust`] after a DTLS handshake.
//!
//! [`Endpoint::trust`]: coap_verified::endpoint::Endpoint::trust

use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher};
use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Event};
use coap_verified::qblock::{QEvent, QRequest, QServer};
use coap_verified::server::Response;
use coap_verified::{Code, Message, OptionNumber as N, Type};

fn random() -> u128 {
    let half = || u128::from(RandomState::new().build_hasher().finish());
    half() << 64 | half()
}

/// Waits for one datagram, but not longer than until `deadline`.
fn wait(socket: &UdpSocket, buf: &mut [u8], now: u64, deadline: Option<u64>) -> Option<usize> {
    let wait = deadline.map_or(1000, |at| at.saturating_sub(now).max(1));
    socket
        .set_read_timeout(Some(Duration::from_millis(wait)))
        .ok()?;
    socket.recv(buf).ok()
}

fn serve(address: &str) -> std::io::Result<()> {
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let config = Config {
        verify_addresses: false,
        ..Config::default()
    };
    let mut server = QServer::new(config, random());
    let mut files: BTreeMap<Vec<String>, Vec<u8>> = BTreeMap::new();
    let mut buf = [0; 2048];
    loop {
        for (peer, bytes) in server.poll(now()) {
            socket.send_to(&bytes, peer)?;
        }
        let at = server.next_deadline();
        let wait = at.map(|at| Duration::from_millis(at.saturating_sub(now()).max(1)));
        socket.set_read_timeout(wait)?;
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e),
        };
        match server.receive(peer, &buf[..len], now()) {
            Event::None => {}
            Event::Send(bytes) => {
                socket.send_to(&bytes, peer)?;
            }
            Event::Request(id, r) => {
                // Clients ask for this resource to find out if Q-Block works.
                let core = r.path() == [".well-known", "core"];
                let response = match (r.method, files.get(&r.path())) {
                    (Code::GET, _) if core => {
                        let links = files.keys().map(|p| format!("</{}>", p.join("/")));
                        let links = ["</>".into()].into_iter().chain(links);
                        let links = links.collect::<Vec<_>>().join(",");
                        Response::content(40, links.as_bytes())
                    }
                    (Code::GET, Some(file)) => Response::content(42, file),
                    (Code::PUT, _) => {
                        files.insert(r.path(), r.payload);
                        Response::new(Code::CHANGED)
                    }
                    _ => Response::error(Code::NOT_FOUND, "no such file"),
                };
                server.complete(id, &response, now());
            }
        }
    }
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (method, address, path, body) = match args[..] {
        ["serve", address] => return serve(address),
        ["get", address, path] => (Code::GET, address, path, Vec::new()),
        ["put", address, path, file] => (Code::PUT, address, path, std::fs::read(file)?),
        _ => panic!("see the start of examples/qblock.rs"),
    };
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(address)?;
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut buf = [0; 2048];

    // Does the server know the option? Another answer than 4.02 means yes.
    let probe = Message::new(Type::Confirmable, Code::GET, random() as u16)
        .token(&random().to_be_bytes()[..8])
        .option(N::URI_PATH, b".well-known")
        .option(N::URI_PATH, b"core")
        .option(N::Q_BLOCK2, &[0x0e]);
    let bytes = probe.to_vec().expect("a valid message");
    let answer = (0..4).find_map(|_| {
        socket.send(&bytes).ok()?;
        let len = wait(&socket, &mut buf, 0, Some(2000))?;
        Message::parse(&buf[..len]).ok()
    });
    match answer.map(|m| m.code) {
        None => return Err(ErrorKind::TimedOut.into()),
        Some(Code::BAD_OPTION) => return Err(ErrorKind::Unsupported.into()),
        Some(_) => {}
    }

    let request = path
        .split('/')
        .fold(Message::new(Type::NonConfirmable, method, 0), |m, part| {
            m.option(N::URI_PATH, part.as_bytes())
        });
    let mut request = QRequest::new(request.payload(&body), random(), 16 << 20, now());
    loop {
        request.poll(now());
        while let Some(bytes) = request.transmit(now()) {
            socket.send(&bytes)?;
        }
        match request.event() {
            Some(QEvent::Response(r)) => {
                eprintln!("{} with {} bytes in {} ms", r.code, r.payload.len(), now());
                return std::io::stdout().write_all(&r.payload);
            }
            Some(other) => return Err(std::io::Error::other(format!("{other:?}"))),
            None => {}
        }
        if let Some(len) = wait(&socket, &mut buf, now(), request.next_deadline()) {
            request.receive(&buf[..len], now());
        }
    }
}
