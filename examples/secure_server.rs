//! A server with OSCORE encryption (RFC 8613) and Observe (RFC 7641).
//!
//! `cargo run --example secure_server --features oscore -- 127.0.0.1:5683`
//!
//! The keys below are the public test keys of RFC 8613 Appendix C. **Do not use them.** A real
//! server gives each device its own random secret, and saves `Context::state` before it sends:
//! this example keeps the counters in memory only, so it needs new keys after each restart.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Endpoint, Event, ObserverId};
use coap_verified::oscore::{Algorithm, Binding, Context};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, OptionNumber as N};

fn handle(request: &Request, seconds: u64) -> Response {
    let path = request.path();
    match (
        request.method,
        path.iter().map(String::as_str).collect::<Vec<_>>()[..].as_ref(),
    ) {
        (Code::GET, ["clock"]) => {
            // An Observe option in the response accepts the observation.
            Response::content(0, seconds.to_string().as_bytes()).option(N::OBSERVE, &[])
        }
        (Code::GET, ["large"]) => Response::content(42, &[0xff; 3000]),
        (Code::POST, ["echo"]) => Response::new(Code::CHANGED).payload(&request.payload),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address = std::env::args().nth(1).unwrap_or("127.0.0.1:5683".into());
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);

    let secret: Vec<u8> = (1..=16).collect();
    let salt = 0x9e7c_a922_2378_6340_u64.to_be_bytes();
    // Its number in the COSE registry. Other algorithms need the feature `algorithms`.
    let algorithm = std::env::var("ALGORITHM").map_or(Ok(10), |id| id.parse())?;
    let algorithm = Algorithm::from_id(algorithm).ok_or("unknown algorithm")?;
    let mut oscore = Context::with_algorithm(algorithm, &secret, &salt, &[1], &[], None)?;

    let random = || RandomState::new().build_hasher().finish();
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let config = Config {
        policy: policy.clone(),
        // aiocoap does not have the Echo option for plain messages.
        verify_addresses: std::env::var_os("NO_ADDRESS_CHECK").is_none(),
        max_observers: 100,
        ..Config::default()
    };
    let mut endpoint = Endpoint::new(config, u128::from(random()) << 64 | u128::from(random()));
    let mut bindings: HashMap<ObserverId, (Request, Binding)> = HashMap::new();

    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut tick = 0;
    let mut buf = [0; 2048];
    loop {
        for (peer, bytes) in endpoint.poll(now()) {
            socket.send_to(&bytes, peer)?;
        }
        if now() / 1000 > tick {
            tick = now() / 1000;
            let open: Vec<_> = endpoint
                .observers()
                .map(|(id, _, request)| (id, request.clone()))
                .collect();
            bindings.retain(|id, _| open.iter().any(|(o, _)| o == id));
            for (id, outer) in open {
                let response = match bindings.get_mut(&id) {
                    Some((inner, binding)) => oscore.seal(binding, &handle(inner, tick)),
                    None => handle(&outer, tick),
                };
                if let Some((peer, bytes)) = endpoint.notify(id, &response, now()) {
                    socket.send_to(&bytes, peer)?;
                }
            }
        }
        let next = endpoint
            .next_deadline()
            .map_or(1000, |at| at.saturating_sub(now()))
            .clamp(1, 1000 - now() % 1000);
        socket.set_read_timeout(Some(Duration::from_millis(next)))?;
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e.into()),
        };
        match endpoint.receive(peer, &buf[..len], now()) {
            Event::None => {}
            Event::Send(bytes) => {
                socket.send_to(&bytes, peer)?;
            }
            Event::Request(id, request) => {
                let mut opened = None;
                let response = if request.option(N::OSCORE).is_none() {
                    handle(&request, tick)
                } else {
                    match oscore.open(&request, &policy) {
                        Ok((inner, mut binding)) => {
                            let response = oscore.seal(&mut binding, &handle(&inner, tick));
                            opened = Some((inner, binding));
                            response
                        }
                        Err(response) => response,
                    }
                };
                if let Some((peer, bytes)) = endpoint.complete(id, &response, now()) {
                    socket.send_to(&bytes, peer)?;
                }
                let observer = endpoint
                    .observers()
                    .find(|(_, p, r)| **p == peer && r.context.token() == request.context.token());
                if let (Some((id, _, _)), Some(opened)) = (observer, opened) {
                    bindings.insert(id, opened);
                }
            }
        }
    }
}
