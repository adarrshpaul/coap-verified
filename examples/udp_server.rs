//! A complete CoAP server with the standard library only.
//!
//! `cargo run --example udp_server -- 127.0.0.1:5683`

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::{Request, Response};
use coap_verified::Code;

fn handle(request: &Request) -> Response {
    let path = request.path();
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    match (request.method, path.as_slice()) {
        (Code::GET, ["temperature"]) => Response::content(0, b"22.3 C"),
        (Code::GET, ["large"]) => Response::content(42, &[0xff; 5000]),
        (Code::GET, ["slow"]) => {
            std::thread::sleep(Duration::from_millis(100));
            Response::content(0, b"done")
        }
        (Code::POST, ["echo"]) => Response::new(Code::CHANGED).payload(&request.payload),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

fn main() -> std::io::Result<()> {
    let address = std::env::args().nth(1).unwrap_or("127.0.0.1:5683".into());
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);

    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let random = || u128::from(RandomState::new().build_hasher().finish());
    let secret = random() << 64 | random();
    let mut endpoint = Endpoint::new(Config::default(), secret);
    let mut buf = [0; 2048];
    loop {
        for (peer, bytes) in endpoint.poll(now()) {
            socket.send_to(&bytes, peer)?;
        }
        let wait = endpoint
            .next_deadline()
            .map(|at| Duration::from_millis(at.saturating_sub(now()).max(1)));
        socket.set_read_timeout(wait)?;
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e),
        };
        match endpoint.receive(peer, &buf[..len], now()) {
            Event::None => {}
            Event::Send(bytes) => {
                socket.send_to(&bytes, peer)?;
            }
            Event::Request(id, request) => {
                let response = handle(&request);
                if let Some((peer, bytes)) = endpoint.complete(id, &response, now()) {
                    socket.send_to(&bytes, peer)?;
                }
            }
        }
    }
}
