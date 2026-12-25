//! A device that knows no clients, only its authorization server (RFC 9200 and RFC 9203).
//!
//! `cargo run --example ace --features oscore -- 127.0.0.1:5683`
//!
//! It accepts tokens at `/authz-info`. **The key below is public: do not use it.** Each real device
//! has its own random key, which only the authorization server also knows.
//! `tests/interop/ace.py` is a small authorization server and a client for this example.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime};

use coap_verified::ace::{read_revoked, Access, Guard, Rights, Settings, TokenKey};
use coap_verified::endpoint::{Config, Endpoint, Event, ObserverId};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, OptionNumber as N};

const KEY: [u8; 16] = *b"public test key!";

/// The guard already checked the rights, so this has only the resources.
fn handle(request: &Request, lamp: &mut Vec<u8>) -> Response {
    let path = request.path();
    match (request.method, path.join("/").as_str()) {
        (Code::GET, "lamp") => Response::content(0, lamp).option(N::OBSERVE, &[]),
        (Code::PUT, "lamp") => {
            lamp.clone_from(&request.payload);
            Response::new(Code::CHANGED)
        }
        (Code::GET, "name") => Response::content(0, b"a lamp"),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

fn unix() -> u64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    // With a clock before 1970, no token is valid.
    since.map_or(u64::MAX, |d| d.as_secs())
}

fn main() -> std::io::Result<()> {
    let address = std::env::args().nth(1).unwrap_or("127.0.0.1:5683".into());
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let random = || RandomState::new().build_hasher().finish();

    let settings = Settings {
        audience: "lamp-7".into(),
        token_address: Some("coaps://as.example/token".into()),
        public: Rights::default().allow("/name", &[Code::GET]),
        ..Settings::default()
    };
    let mut guard = Guard::new(settings, TokenKey::new(&KEY));
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let config = Config {
        policy: policy.clone(),
        verify_addresses: !socket.local_addr()?.ip().is_loopback(),
        max_observers: 100,
        ..Config::default()
    };
    let secret = u128::from(random()) << 64 | u128::from(random());
    let mut endpoint: Endpoint<SocketAddr> = Endpoint::new(config, secret);
    let mut observers: HashMap<ObserverId, (Request, Access)> = HashMap::new();
    let mut lamp = b"off".to_vec();

    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut buf = [0; 2048];
    loop {
        for (peer, bytes) in endpoint.poll(now()) {
            socket.send_to(&bytes, peer)?;
        }
        let mut news = guard.poll(unix());
        let next = endpoint.next_deadline().unwrap_or(u64::MAX);
        let wait = next.saturating_sub(now()).clamp(1, 200);
        socket.set_read_timeout(Some(Duration::from_millis(wait)))?;
        if let Ok((len, peer)) = socket.recv_from(&mut buf) {
            match endpoint.receive(peer, &buf[..len], now()) {
                Event::None => {}
                Event::Send(bytes) => {
                    socket.send_to(&bytes, peer)?;
                }
                Event::Request(id, outer) => {
                    let mut opened = None;
                    let encrypted = outer.option(N::OSCORE).is_some();
                    let response = if !encrypted && outer.path() == ["authz-info"] {
                        guard.login(&outer, random().to_be_bytes(), unix())
                    } else if !encrypted && outer.path() == ["test-revoke"] {
                        // Only for the test. A real device observes this list at its
                        // authorization server, with encryption.
                        news = guard.revoke(&read_revoked(&outer.payload).unwrap_or_default());
                        Response::new(Code::CHANGED)
                    } else {
                        match guard.open(&outer, &policy, unix()) {
                            Ok((inner, mut access)) => {
                                let r = handle(&inner, &mut lamp);
                                news |= inner.method == Code::PUT;
                                let r = guard.seal(&mut access, &r, unix());
                                opened = Some((inner, access));
                                r
                            }
                            Err(refusal) => refusal,
                        }
                    };
                    if let Some((peer, bytes)) = endpoint.complete(id, &response, now()) {
                        socket.send_to(&bytes, peer)?;
                    }
                    let new = endpoint.observers().find(|(_, p, r)| {
                        **p == peer && r.context.token() == outer.context.token()
                    });
                    if let (Some((id, _, _)), Some(opened)) = (new, opened) {
                        observers.insert(id, opened);
                    }
                }
            }
        }
        if news {
            let open: Vec<_> = endpoint.observers().map(|(id, _, _)| id).collect();
            observers.retain(|id, _| open.contains(id));
            for (id, (request, access)) in &mut observers {
                let state = handle(request, &mut lamp);
                // After the end of the token, this is a 4.01.
                let r = guard.seal(access, &state, unix());
                if let Some((peer, bytes)) = endpoint.notify(*id, &r, now()) {
                    socket.send_to(&bytes, peer)?;
                }
            }
        }
    }
}
