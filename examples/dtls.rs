//! CoAP over DTLS 1.2 with a shared key (`coaps`).
//!
//! `cargo run --example dtls --features dtls -- serve 127.0.0.1:5684`
//! `cargo run --example dtls --features dtls -- get 127.0.0.1:5684 clock`
//!
//! The key below is public. **Do not use it.** Give each device its own random key.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use coap_verified::client::{Client, ClientEvent};
use coap_verified::dtls::{ClientEvent as Secure, DtlsClient, DtlsServer, Limits, ServerEvent};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::{Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

const KEY: &[u8] = b"public test key!";

type Failure = Box<dyn std::error::Error>;

fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

fn handle(request: &Request, seconds: u64) -> Response {
    let path = request.path();
    let path: Vec<_> = path.iter().map(String::as_str).collect();
    match (request.method, &path[..]) {
        (Code::GET, ["clock"]) => {
            Response::content(0, seconds.to_string().as_bytes()).option(N::OBSERVE, &[])
        }
        (Code::GET, ["large"]) => Response::content(42, &[0xff; 3000]),
        (Code::POST, ["echo"]) => Response::new(Code::CHANGED).payload(&request.payload),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

/// Waits for a datagram, but not longer than `until`.
fn wait(
    socket: &UdpSocket,
    buf: &mut [u8],
    now: u64,
    until: Option<u64>,
) -> Result<Option<(usize, std::net::SocketAddr)>, Failure> {
    let time = until
        .map_or(1000, |at| at.saturating_sub(now))
        .clamp(1, 1000);
    socket.set_read_timeout(Some(Duration::from_millis(time)))?;
    match socket.recv_from(buf) {
        Ok(received) => Ok(Some(received)),
        // The other side closed its port.
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Ok(None),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn serve(address: &str) -> Result<(), Failure> {
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let key = |identity: &[u8]| (identity == b"lamp-7").then(|| KEY.to_vec());
    let mut dtls = DtlsServer::new(Limits::default(), key, now())?;
    let config = Config {
        max_observers: 100,
        ..Config::default()
    };
    let mut endpoint = Endpoint::new(config, u128::from(random()) << 64 | u128::from(random()));
    let mut second = 0;
    let mut buf = [0; 2048];
    loop {
        if now() / 1000 > second {
            second = now() / 1000;
            let open: Vec<_> = endpoint
                .observers()
                .map(|(id, _, r)| (id, r.clone()))
                .collect();
            for (id, request) in open {
                if let Some((session, bytes)) =
                    endpoint.notify(id, &handle(&request, second), now())
                {
                    dtls.send(session, &bytes, now());
                }
            }
        }
        dtls.poll(now());
        for (session, bytes) in endpoint.poll(now()) {
            dtls.send(session, &bytes, now());
        }
        while let Some(event) = dtls.event() {
            match event {
                ServerEvent::Connected(session, identity) => {
                    println!("connected: {}", String::from_utf8_lossy(&identity));
                    endpoint.trust(session, now());
                }
                ServerEvent::Closed(session) => endpoint.distrust(&session),
                ServerEvent::Message(session, bytes) => {
                    endpoint.trust(session, now());
                    match endpoint.receive(session, &bytes, now()) {
                        Event::None => {}
                        Event::Send(bytes) => {
                            dtls.send(session, &bytes, now());
                        }
                        Event::Request(id, request) => {
                            let response = handle(&request, second);
                            if let Some((session, bytes)) = endpoint.complete(id, &response, now())
                            {
                                dtls.send(session, &bytes, now());
                            }
                        }
                    }
                }
            }
        }
        while let Some((peer, bytes)) = dtls.transmit() {
            // An error here concerns one device. The protocol repeats lost messages.
            let _ = socket.send_to(&bytes, peer);
        }
        let next = [
            dtls.next_deadline(),
            endpoint.next_deadline(),
            Some((second + 1) * 1000),
        ];
        if let Some((len, peer)) = wait(&socket, &mut buf, now(), next.into_iter().flatten().min())?
        {
            dtls.receive(peer, &buf[..len], now());
        }
    }
}

fn request(method: &str, address: &str, path: &str) -> Result<(), Failure> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(address)?;
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut dtls = DtlsClient::new(b"lamp-7", KEY, now())?;
    let mut client = Client::new(random(), 1 << 20);
    let mut message = Message::new(Type::Confirmable, Code::GET, 0);
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        message = message.option(N::URI_PATH, segment.as_bytes());
    }
    if method == "observe" {
        message = message.option(N::OBSERVE, &[]);
    }
    let mut message = Some(message);
    let mut buf = [0; 2048];
    loop {
        client.poll(now());
        dtls.poll(now());
        while let Some(event) = dtls.event() {
            match event {
                // The request starts now, so its timeout does not include the handshake.
                Secure::Connected => {
                    if let Some(message) = message.take() {
                        client.send(message, now());
                    }
                }
                Secure::Message(bytes) => client.receive(&bytes, now()),
                Secure::Closed => return Err("the secure session failed".into()),
            }
        }
        while let Some(event) = client.event() {
            let ClientEvent::Response(_, response) = event else {
                return Err(format!("{event:?}").into());
            };
            println!(
                "{} {}",
                response.code,
                String::from_utf8_lossy(&response.payload)
            );
            if method != "observe" {
                dtls.close(now());
                while let Some(bytes) = dtls.transmit() {
                    socket.send(&bytes)?;
                }
                return Ok(());
            }
        }
        while let Some(bytes) = client.transmit() {
            dtls.send(&bytes, now());
        }
        while let Some(bytes) = dtls.transmit() {
            let _ = socket.send(&bytes);
        }
        let next = [dtls.next_deadline(), client.next_deadline()];
        if let Some((len, _)) = wait(&socket, &mut buf, now(), next.into_iter().flatten().min())? {
            dtls.receive(&buf[..len], now());
        }
    }
}

fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", address] => serve(address),
        [method @ ("get" | "observe"), address, path] => request(method, address, path),
        _ => Err("use: dtls serve ADDRESS, or dtls get|observe ADDRESS PATH".into()),
    }
}
