//! One encrypted request to many devices (RFC 10020 and RFC 10021).
//!
//! `cargo run --example group --features group -- serve 2 0.0.0.0:5683 239.1.2.3`
//! `cargo run --example group --features group -- serve 3 0.0.0.0:5684 239.1.2.3`
//! `cargo run --example group --features group -- all 239.1.2.3:5683 on`
//! `cargo run --example group --features group -- one 2 127.0.0.1:5683 off`
//!
//! The keys below are public. **Do not use them.**

use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use coap_verified::edhoc::{Credential, Identity};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::group::{Group, Settings, To};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

type Error = Box<dyn std::error::Error>;

fn random() -> std::io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The members have the IDs 1 (the client), 2 and 3.
fn group(id: u8) -> Result<Group, Error> {
    let settings = Settings {
        id: b"group 1",
        master_secret: &[7; 16],
        master_salt: &[9; 8],
        manager: b"the group manager",
    };
    let identity = |n: u8| Identity::for_group(&[n; 32], &format!("device {n}"));
    let mut group = Group::new(&settings, &[id], identity(id)?)?;
    // These examples save nothing, so each start is a restart. The clock gives sequence
    // numbers that were not used before.
    let clock = std::time::UNIX_EPOCH.elapsed()?.as_millis() as u64;
    group.restore(clock % (1 << 40), random()?);
    group.reserve(100_000);
    for n in (1..=3).filter(|n| *n != id) {
        group.add(&[n], Credential::from_ccs(identity(n)?.credential().ccs())?)?;
    }
    Ok(group)
}

fn handle(from: &[u8], request: &Request, lamp: &mut Vec<u8>) -> Response {
    if request.path() != ["lamp"] {
        return Response::new(Code::NOT_FOUND);
    }
    match request.method {
        Code::GET => Response::content(0, lamp),
        // Only the first member can switch the lamp.
        Code::PUT if from == [1] => {
            lamp.clone_from(&request.payload);
            Response::new(Code::CHANGED)
        }
        _ => Response::new(Code::FORBIDDEN),
    }
}

fn serve(id: u8, address: &str, multicast: Option<&str>) -> Result<(), Error> {
    let direct = UdpSocket::bind(address)?;
    direct.set_nonblocking(true)?;
    println!("listening on {}", direct.local_addr()?);
    // Multicast needs its own socket: the answers must know how a request came.
    let shared = match multicast {
        Some(ip) => {
            let ip: Ipv4Addr = ip.parse()?;
            let port = std::env::var("MULTICAST_PORT").unwrap_or("5683".into());
            let socket = UdpSocket::bind((ip, port.parse()?))?;
            socket.join_multicast_v4(&ip, &Ipv4Addr::UNSPECIFIED)?;
            socket.set_nonblocking(true)?;
            Some(socket)
        }
        None => None,
    };
    let mut group = group(id)?;
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let leisure = std::env::var("LEISURE_MS")
        .ok()
        .and_then(|v| v.parse().ok());
    let config = Config {
        policy: policy.clone(),
        leisure_ms: leisure.unwrap_or(10_000),
        ..Config::default()
    };
    let mut endpoint = Endpoint::new(config, u128::from_be_bytes(random()?));
    let mut lamp = b"off".to_vec();
    let start = Instant::now();
    let mut buf = [0; 2048];
    loop {
        let now = start.elapsed().as_millis() as u64;
        for (peer, bytes) in endpoint.poll(now) {
            direct.send_to(&bytes, peer)?;
        }
        let mut received = false;
        for (socket, all) in [(Some(&direct), false), (shared.as_ref(), true)] {
            let Some(Ok((len, peer))) = socket.map(|s| s.recv_from(&mut buf)) else {
                continue;
            };
            received = true;
            let event = if all {
                endpoint.receive_multicast(peer, &buf[..len], now)
            } else {
                endpoint.receive(peer, &buf[..len], now)
            };
            let bytes = match event {
                Event::None => None,
                Event::Send(bytes) => Some((peer, bytes)),
                Event::Request(exchange, request) => {
                    let response = match group.open(&request, &policy) {
                        Ok((from, inner, mut binding)) => {
                            let response = handle(&from, &inner, &mut lamp);
                            group.seal(&mut binding, &response)
                        }
                        Err(response) => response,
                    };
                    endpoint.complete(exchange, &response, now)
                }
            };
            if let Some((peer, bytes)) = bytes {
                direct.send_to(&bytes, peer)?;
            }
        }
        if !received {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn send(to: Option<u8>, address: &str, value: &str) -> Result<(), Error> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut group = group(1)?;
    let to_id = to.map(|n| [n]);
    let to = to_id.as_ref().map_or(To::Everyone, |id| To::One(id));
    let mut mid = 0;
    let mut request = |echo: Option<&[u8]>| {
        mid += 1;
        let m = Message::new(Type::NonConfirmable, Code::PUT, mid).token(&[mid as u8]);
        let m = m.option(N::URI_PATH, b"lamp").payload(value.as_bytes());
        echo.map_or(m.clone(), |e| m.option(N::ECHO, e))
    };
    let (message, binding) = group.protect_request(&request(None), to)?;
    socket.send_to(&message.to_vec()?, address)?;
    // One request to all, and one more to each member that asks for a proof.
    let mut open = vec![(message.token, binding)];
    let wait = std::env::var("WAIT_MS").ok().and_then(|v| v.parse().ok());
    let wait = Duration::from_millis(wait.unwrap_or(12_000));
    let start = Instant::now();
    let mut buf = [0; 2048];
    while start.elapsed() < wait {
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e.into()),
        };
        let Ok(response) = Message::parse(&buf[..len]) else {
            continue;
        };
        let Some((_, binding)) = open.iter_mut().find(|(t, _)| *t == response.token) else {
            continue;
        };
        let (from, answer) = match group.unprotect_response(binding, &response) {
            Ok(answer) => answer,
            Err(e) => {
                println!("refused: {e}");
                continue;
            }
        };
        let echo = answer.options.iter().find(|(n, _)| *n == N::ECHO);
        if let (Code::UNAUTHORIZED, Some((_, echo))) = (answer.code, echo) {
            // The device started again, and wants to know that this is not an old request.
            let (message, binding) = group.protect_request(&request(Some(echo)), To::One(&from))?;
            socket.send_to(&message.to_vec()?, peer)?;
            open.push((message.token, binding));
            continue;
        }
        println!(
            "{}: {}.{:02}",
            from[0], answer.code.class, answer.code.detail
        );
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["serve", id, address] => serve(id.parse()?, address, None),
        ["serve", id, address, ip] => serve(id.parse()?, address, Some(ip)),
        ["all", address, value] => send(None, address, value),
        ["one", id, address, value] => send(Some(id.parse()?), address, value),
        _ => Err(
            "use: group serve ID ADDRESS [IP] | all ADDRESS VALUE | one ID ADDRESS VALUE".into(),
        ),
    }
}
