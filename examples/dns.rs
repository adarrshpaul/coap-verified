//! DNS over CoAP (RFC 9953): takes questions from devices and asks a DNS server.
//!
//! `cargo run --example dns -- 127.0.0.1:5683 192.0.2.53:53`
//!
//! There is no encryption here. In a product, put OSCORE or DTLS around it, see `secure_server`.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use coap_verified::dns;
use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::server::Response;
use coap_verified::Code;

const TIMEOUT_MS: u64 = 5_000;
const MAX_QUESTIONS: usize = 1_000;

/// The keys of this hasher come from the operating system.
fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

fn main() -> std::io::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let (Some(address), Some(upstream)) = (arguments.next(), arguments.next()) else {
        eprintln!("usage: dns <listen address:port> <DNS server address:port>");
        std::process::exit(2);
    };
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let upstream: SocketAddr = upstream.parse().map_err(std::io::Error::other)?;
    let any = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    let config = Config {
        verify_addresses: !socket.local_addr()?.ip().is_loopback(),
        ..Config::default()
    };
    let secret = u128::from(random()) << 64 | u128::from(random());
    let mut endpoint: Endpoint<SocketAddr> = Endpoint::new(config, secret);
    // Each question has its own port and a random ID, so that an attacker must guess both.
    let mut open: HashMap<ExchangeId, (UdpSocket, Vec<u8>, [u8; 2], u64)> = HashMap::new();

    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut buf = [0; 4096];
    loop {
        let wait = if open.is_empty() { 1_000 } else { 5 };
        let next = endpoint.next_deadline().unwrap_or(u64::MAX);
        let wait = next.saturating_sub(now()).clamp(1, wait);
        socket.set_read_timeout(Some(Duration::from_millis(wait)))?;
        let mut done: Vec<(ExchangeId, Response)> = Vec::new();
        if let Ok((len, peer)) = socket.recv_from(&mut buf) {
            match endpoint.receive(peer, &buf[..len], now()) {
                Event::None => {}
                Event::Send(bytes) => {
                    socket.send_to(&bytes, peer)?;
                }
                Event::Request(id, request) => match dns::question(&request) {
                    _ if !request.path().is_empty() => {
                        done.push((id, Response::new(Code::NOT_FOUND)));
                    }
                    Err(refusal) => done.push((id, refusal)),
                    Ok(_) if open.len() >= MAX_QUESTIONS => {
                        done.push((id, Response::new(Code::SERVICE_UNAVAILABLE)));
                    }
                    Ok(query) => {
                        let number = (random() as u16).to_be_bytes();
                        let mut sent = query.to_vec();
                        sent[..2].copy_from_slice(&number);
                        let out = UdpSocket::bind(any)?;
                        out.connect(upstream)?;
                        out.set_nonblocking(true)?;
                        // If this fails, the client gets an error after the timeout.
                        let _ = out.send(&sent);
                        open.insert(id, (out, query.to_vec(), number, now() + TIMEOUT_MS));
                    }
                },
            }
        }
        for (id, (out, query, number, end)) in &open {
            while let Ok(len) = out.recv(&mut buf) {
                if buf[..len].starts_with(number) {
                    done.push((*id, dns::response(query, &buf[..len])));
                    break;
                }
            }
            if now() >= *end {
                done.push((*id, dns::response(query, &[])));
            }
        }
        for (id, response) in done {
            open.remove(&id);
            if let Some((peer, bytes)) = endpoint.complete(id, &response, now()) {
                socket.send_to(&bytes, peer)?;
            }
        }
        for (peer, bytes) in endpoint.poll(now()) {
            socket.send_to(&bytes, peer)?;
        }
    }
}
