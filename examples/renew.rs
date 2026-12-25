//! OSCORE without permanent memory (RFC 8613 Appendix B.2): both sides can restart at any time.
//!
//! `cargo run --example renew --features oscore -- serve 127.0.0.1:5683`
//! `cargo run --example renew --features oscore -- get 127.0.0.1:5683 time 3`
//!
//! The last number says how many requests to send, one each second. The secret is the public test
//! key of RFC 8613 Appendix C. Do not use it for real devices.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use coap_verified::client::{Client as Transport, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::renew::{Answer, Client, Keys, Server};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The keys of this hasher come from the operating system.
fn random() -> [u8; 8] {
    RandomState::new().build_hasher().finish().to_be_bytes()
}

fn keys(sender: &[u8], recipient: &[u8]) -> Keys {
    let secret: Vec<u8> = (1..=16).collect();
    let salt = 0x9e7c_a922_2378_6340_u64.to_be_bytes();
    Keys::new(&secret, &salt, sender, recipient)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["serve", address] => serve(address),
        ["get", address, path] => get(address, path, 1),
        ["get", address, path, count] => get(address, path, count.parse()?),
        _ => Err("use: renew serve ADDRESS | renew get ADDRESS PATH [COUNT]".into()),
    }
}

fn handle(request: &Request, count: u32) -> Response {
    match (request.method, &request.path()[..]) {
        (Code::GET, [name]) if name == "time" => {
            Response::content(0, format!("request {count}").as_bytes())
        }
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

fn serve(address: &str) -> Result<()> {
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let secret = [random(), random(), random(), random()].concat();
    let mut device = Server::new(keys(&[1], &[]), secret.try_into().unwrap_or_default())?;

    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let config = Config {
        policy: policy.clone(),
        ..Config::default()
    };
    let secret = u128::from_be_bytes([random(), random()].concat().try_into().unwrap_or_default());
    let mut endpoint = Endpoint::new(config, secret);
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut count = 0;
    let mut buf = [0; 2048];
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    loop {
        for (peer, bytes) in endpoint.poll(now()) {
            socket.send_to(&bytes, peer)?;
        }
        let Ok((len, peer)) = socket.recv_from(&mut buf) else {
            continue;
        };
        match endpoint.receive(peer, &buf[..len], now()) {
            Event::None => {}
            Event::Send(bytes) => {
                socket.send_to(&bytes, peer)?;
            }
            Event::Request(id, request) => {
                let response = match device.open(&request, &policy, random()) {
                    Ok((inner, mut binding)) => {
                        count += 1;
                        device.seal(&mut binding, &handle(&inner, count))
                    }
                    Err(response) => Some(response),
                };
                let out = response.and_then(|r| endpoint.complete(id, &r, now()));
                if let Some((peer, bytes)) = out {
                    socket.send_to(&bytes, peer)?;
                }
            }
        }
    }
}

fn get(address: &str, path: &str, count: u32) -> Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(address)?;
    let mut keys = Client::new(keys(&[], &[1]), random())?;
    let mut transport = Transport::new(u64::from_be_bytes(random()), 1 << 16);
    let mut request = Message::new(Type::Confirmable, Code::GET, 0);
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        request = request.option(N::URI_PATH, segment.as_bytes());
    }
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut buf = [0; 2048];
    for i in 0..count {
        if i > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        let mut tries = 0;
        let mut request = request.clone();
        let answer = loop {
            tries += 1;
            if tries > 4 {
                return Err("the server always asks again".into());
            }
            let (message, mut binding) = keys.protect_request(&request)?;
            transport.send(message, now());
            let response = loop {
                while let Some(bytes) = transport.transmit() {
                    socket.send(&bytes)?;
                }
                match transport.event() {
                    Some(ClientEvent::Response(_, response)) => break response,
                    Some(other) => return Err(format!("{other:?}").into()),
                    None => {}
                }
                socket.set_read_timeout(Some(Duration::from_millis(50)))?;
                if let Ok(len) = socket.recv(&mut buf) {
                    transport.receive(&buf[..len], now());
                }
                transport.poll(now());
            };
            match keys.unprotect_response(&mut binding, &response.into(), random())? {
                Answer::Response(response) => {
                    // Some servers also want to see that the request is new (Appendix B.1.2).
                    let echo = response.options.iter().find(|(n, _)| *n == N::ECHO);
                    match echo {
                        Some((_, value)) if response.code == Code::UNAUTHORIZED => {
                            request = request.option(N::ECHO, value);
                        }
                        _ => break response,
                    }
                }
                Answer::SendAgain => {}
            }
        };
        let text = String::from_utf8_lossy(&answer.payload);
        println!("{} after {tries} messages: {text}", answer.code);
    }
    Ok(())
}
