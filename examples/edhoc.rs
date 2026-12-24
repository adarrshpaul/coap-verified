//! Key exchange (RFC 9528), and then encrypted requests with the new keys.
//!
//! `cargo run --example edhoc --features edhoc -- serve 127.0.0.1:5683`
//! `cargo run --example edhoc --features edhoc -- combined 127.0.0.1:5683` (RFC 9668)
//! `cargo run --example edhoc --features edhoc -- sequential 127.0.0.1:5683`
//!
//! The private keys below are public. **Do not use them.**

use std::fs::File;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{ErrorKind, Read};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use coap_verified::client::{Client, ClientEvent};
use coap_verified::edhoc::{Identity, Initiator, Responder, CID_EDHOC_FORMAT};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::oscore::Context;
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

type Error = Box<dyn std::error::Error>;

fn random() -> std::io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn handle(request: &Request) -> Response {
    match (request.method, &request.path()[..]) {
        (Code::GET, [p]) if p == "temperature" => Response::content(0, b"22.3 C"),
        (Code::POST, [p]) if p == "echo" => Response::new(Code::CHANGED).payload(&request.payload),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

/// All clients with an exchange. A real server has a limit and removes old ones.
struct Server {
    responder: Responder,
    contexts: Vec<Context>,
    policy: Policy,
}

impl Server {
    fn answer(&mut self, mut r: Request, proven: bool, now: u64) -> std::io::Result<Response> {
        if r.path() == [".well-known", "edhoc"] && r.method == Code::POST {
            let (response, new) = self.responder.receive(&r.payload, proven, random()?, now);
            self.contexts.extend(new.map(|e| e.context));
            return Ok(response);
        }
        if r.option(N::EDHOC).is_some() {
            match self.responder.separate(&mut r, now) {
                Ok(new) => self.contexts.push(new.context),
                Err(response) => return Ok(response),
            }
        }
        let Some(option) = r.option(N::OSCORE) else {
            return Ok(Response::error(Code::UNAUTHORIZED, "encryption needed"));
        };
        let Some(context) = self.contexts.iter_mut().find(|c| c.matches(option)) else {
            return Ok(Response::error(Code::UNAUTHORIZED, "unknown context"));
        };
        Ok(match context.open(&r, &self.policy) {
            Ok((inner, mut binding)) => context.seal(&mut binding, &handle(&inner)),
            Err(response) => response,
        })
    }
}

fn serve(address: &str, lock: Identity, phone: Identity) -> Result<(), Error> {
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let policy = Policy {
        recognize: vec![N::OSCORE, N::EDHOC],
        ..Policy::default()
    };
    let config = Config {
        policy: policy.clone(),
        ..Config::default()
    };
    let secret = random()?.first_chunk().map(|b| u128::from_be_bytes(*b));
    let mut endpoint = Endpoint::new(config, secret.unwrap_or_default());
    let mut server = Server {
        responder: Responder::new(lock, vec![phone.credential().clone()], 32),
        contexts: Vec::new(),
        policy,
    };
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut buf = [0; 2048];
    loop {
        for (peer, bytes) in endpoint.poll(now()) {
            socket.send_to(&bytes, peer)?;
        }
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e.into()),
        };
        let bytes = match endpoint.receive(peer, &buf[..len], now()) {
            Event::None => None,
            Event::Send(bytes) => Some((peer, bytes)),
            Event::Request(id, request) => {
                let proven = endpoint.is_trusted(&peer, now());
                let response = server.answer(request, proven, now())?;
                endpoint.complete(id, &response, now())
            }
        };
        if let Some((peer, bytes)) = bytes {
            socket.send_to(&bytes, peer)?;
        }
    }
}

/// Sends one request and waits for its response.
fn ask(socket: &UdpSocket, client: &mut Client, m: Message) -> Result<Message, Error> {
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    client.send(m, now());
    let mut buf = [0; 2048];
    loop {
        while let Some(bytes) = client.transmit() {
            socket.send(&bytes)?;
        }
        match client.event() {
            Some(ClientEvent::Response(_, response)) => {
                let mut m = Message::new(Type::Confirmable, response.code, 0);
                m.options = response.options;
                m.payload = response.payload;
                return Ok(m);
            }
            Some(e) => return Err(format!("{e:?}").into()),
            None => {}
        }
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        match socket.recv(&mut buf) {
            Ok(len) => client.receive(&buf[..len], now()),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
        client.poll(now());
    }
}

fn request(code: Code, path: &[&str]) -> Message {
    let m = Message::new(Type::Confirmable, code, 0);
    path.iter()
        .fold(m, |m, s| m.option(N::URI_PATH, s.as_bytes()))
}

fn connect(address: &str, combined: bool, lock: Identity, phone: Identity) -> Result<(), Error> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(address)?;
    let mut client = Client::new(RandomState::new().build_hasher().finish(), 1 << 16);
    let post = |payload: &[u8]| {
        request(Code::POST, &[".well-known", "edhoc"])
            .option_uint(N::CONTENT_FORMAT, CID_EDHOC_FORMAT.into())
            .payload(payload)
    };
    let (initiator, message_1) = Initiator::new(phone, &[7], random()?)?;
    let answer = ask(&socket, &mut client, post(&message_1))?;
    let mut session = initiator.receive(&[lock.credential().clone()], &answer.payload)?;
    if !combined {
        let answer = ask(&socket, &mut client, post(&session.message_3()))?;
        session.check_message_4(&answer.payload)?;
    }
    for (n, m) in [
        request(Code::GET, &["temperature"]),
        request(Code::POST, &["echo"]).payload(b"hello"),
    ]
    .iter()
    .enumerate()
    {
        let (mut protected, mut binding) = session.context.protect_request(m)?;
        if combined && n == 0 {
            protected = session.combine(&protected).ok_or("request too large")?;
        }
        let answer = ask(&socket, &mut client, protected)?;
        let answer = session.context.unprotect_response(&mut binding, &answer)?;
        let text = String::from_utf8_lossy(&answer.payload);
        println!("{}.{:02} {text}", answer.code.class, answer.code.detail);
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let lock = Identity::new(&[5; 32], b"lock", "door 1")?;
    let phone = Identity::new(&[6; 32], b"phone", "Anna")?;
    match &args[..] {
        [m, address] if m == "serve" => serve(address, lock, phone),
        [m, address] if m == "combined" => connect(address, true, lock, phone),
        [m, address] if m == "sequential" => connect(address, false, lock, phone),
        _ => Err("use: edhoc serve|combined|sequential ADDRESS".into()),
    }
}
