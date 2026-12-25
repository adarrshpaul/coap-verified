//! A small command-line client.
//!
//! `cargo run --example client -- 127.0.0.1:5683 get temperature`
//! `cargo run --example client -- 127.0.0.1:5683 observe clock`
//! `cargo run --example client -- 127.0.0.1:5683 post echo < file`
//!
//! With `--features oscore` and the variable `OSCORE=1`, it encrypts with the public test
//! keys of RFC 8613 Appendix C. Do not use those keys for real devices.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{ErrorKind, Read, Write};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use coap_verified::client::{Client, ClientEvent};
use coap_verified::{Code, Message, OptionNumber as N, Type};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [address, method, path] = &args[..] else {
        return Err("use: client ADDRESS get|observe|post|put|delete PATH".into());
    };
    let code = match method.as_str() {
        "get" | "observe" => Code::GET,
        "post" => Code::POST,
        "put" => Code::PUT,
        "delete" => Code::DELETE,
        other => return Err(format!("unknown method {other}").into()),
    };
    let mut request = Message::new(Type::Confirmable, code, 0);
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        request = request.option(N::URI_PATH, segment.as_bytes());
    }
    if method == "observe" {
        request = request.option(N::OBSERVE, &[]);
    }
    if matches!(code, Code::POST | Code::PUT) {
        std::io::stdin().read_to_end(&mut request.payload)?;
    }
    #[cfg(feature = "oscore")]
    let plain = request.clone();
    #[cfg(feature = "oscore")]
    use coap_verified::oscore::{Algorithm, Context};
    #[cfg(feature = "oscore")]
    let mut secure = if std::env::var_os("OSCORE").is_some() {
        let secret: Vec<u8> = (1..=16).collect();
        let salt = 0x9e7c_a922_2378_6340_u64.to_be_bytes();
        let algorithm = std::env::var("ALGORITHM").map_or(Ok(10), |id| id.parse())?;
        let algorithm = Algorithm::from_id(algorithm).ok_or("unknown algorithm")?;
        let mut context = Context::with_algorithm(algorithm, &secret, &salt, &[], &[1], None)?;
        // This example saves no counter. The clock gives a number that was not used before.
        let state = coap_verified::oscore::State {
            sender_sequence: std::time::UNIX_EPOCH.elapsed()?.as_millis() as u64 % (1 << 40),
            ..Default::default()
        };
        context.restore(state, [0; 8]);
        context.reserve(16);
        let (protected, binding) = context.protect_request(&request)?;
        request = protected;
        Some((context, binding))
    } else {
        None
    };

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    // `connect` makes the system drop datagrams from other addresses.
    socket.connect(address)?;
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut client = Client::new(RandomState::new().build_hasher().finish(), 1 << 20);
    client.send(request, now());
    let mut buf = [0; 2048];
    #[cfg(feature = "oscore")]
    let mut echoed = false;
    loop {
        while let Some(bytes) = client.transmit() {
            socket.send(&bytes)?;
        }
        while let Some(event) = client.event() {
            let response = match event {
                ClientEvent::Response(_, response) => response,
                ClientEvent::Stale(_) => {
                    eprintln!("no news in time: the last value can be wrong");
                    continue;
                }
                _ => return Err(format!("{event:?}").into()),
            };
            #[cfg(feature = "oscore")]
            let response = match &mut secure {
                Some((context, binding)) => {
                    let mut m = Message::new(Type::Confirmable, response.code, 0);
                    m.options = response.options;
                    m.payload = response.payload;
                    context.unprotect_response(binding, &m)?.into()
                }
                None => response,
            };
            // A server that lost its replay window asks for a fresh request (Appendix B.1.2).
            #[cfg(feature = "oscore")]
            if let (Some((context, binding)), Some((_, echo)), Code::UNAUTHORIZED, false) = (
                &mut secure,
                response.options.iter().find(|(n, _)| *n == N::ECHO),
                response.code,
                echoed,
            ) {
                echoed = true;
                let again = plain.clone().option(N::ECHO, echo);
                let (protected, new_binding) = context.protect_request(&again)?;
                *binding = new_binding;
                client.send(protected, now());
                continue;
            }
            eprintln!("{} {}", response.code, response.code.name().unwrap_or(""));
            let mut out = std::io::stdout().lock();
            out.write_all(&response.payload)?;
            if method != "observe" {
                return Ok(());
            }
            out.write_all(b"\n")?;
            out.flush()?;
        }
        let wait = client
            .next_deadline()
            .map_or(1000, |at| at.saturating_sub(now()));
        socket.set_read_timeout(Some(Duration::from_millis(wait.max(1))))?;
        match socket.recv(&mut buf) {
            Ok(len) => client.receive(&buf[..len], now()),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
        client.poll(now());
    }
}
