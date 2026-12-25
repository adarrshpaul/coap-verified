//! A CoAP proxy with a cache, with the standard library only.
//!
//! `cargo run --example proxy -- 127.0.0.1:5683`
//!
//! It refuses servers on this computer and on local networks, because a stranger could use the
//! proxy to reach them. For tests on one computer, add `--allow-internal`.
//!
//! The name lookup stops the program for its duration. A program with many clients does it in a
//! different thread.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use coap_verified::proxy::{Action, Proxy, Settings};
use coap_verified::server::Response;
use coap_verified::uri::{is_internal, Uri};
use coap_verified::Code;

/// `true` for a datagram from a server.
type Received = (bool, SocketAddr, Vec<u8>);

fn read(socket: &UdpSocket, server: bool, to: Sender<Received>) -> std::io::Result<()> {
    let socket = socket.try_clone()?;
    std::thread::spawn(move || {
        let mut buf = [0; 2048];
        loop {
            // An error here is about an earlier datagram, for example a closed port.
            if let Ok((len, peer)) = socket.recv_from(&mut buf) {
                if to.send((server, peer, buf[..len].to_vec())).is_err() {
                    return;
                }
            }
        }
    });
    Ok(())
}

/// The check is on the address that the proxy then uses, so a second name lookup cannot change it.
fn find(uri: &Uri, internal: bool) -> Result<SocketAddr, Response> {
    let port = uri.port_or_default().unwrap_or(5683);
    let found = (uri.host.as_str(), port).to_socket_addrs();
    let mut found = found.into_iter().flatten().peekable();
    if found.peek().is_none() {
        return Err(Response::error(Code::BAD_GATEWAY, "unknown host"));
    }
    found
        .find(|a| internal || !is_internal(a.ip()))
        .ok_or_else(|| Response::error(Code::FORBIDDEN, "not a public address"))
}

fn main() -> std::io::Result<()> {
    let (flags, addresses): (Vec<_>, Vec<_>) =
        std::env::args().skip(1).partition(|a| a.starts_with("--"));
    let internal = flags.iter().any(|f| f == "--allow-internal");
    let address = addresses.first().map_or("127.0.0.1:5683", String::as_str);
    let clients = UdpSocket::bind(address)?;
    let servers4 = UdpSocket::bind("0.0.0.0:0")?;
    let servers6 = UdpSocket::bind("[::]:0").ok();
    println!("listening on {}", clients.local_addr()?);

    let (to, received) = channel();
    read(&clients, false, to.clone())?;
    read(&servers4, true, to.clone())?;
    if let Some(socket) = &servers6 {
        read(socket, true, to)?;
    }

    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let random = || u128::from(RandomState::new().build_hasher().finish());
    let secret = random() << 64 | random();
    let mut settings = Settings::default();
    // Nobody on the network can send from a loopback address, so no proof is necessary there.
    settings.endpoint.verify_addresses = !clients.local_addr()?.ip().is_loopback();
    let mut proxy = Proxy::<SocketAddr, SocketAddr>::new(settings, secret);
    loop {
        while let Some(action) = proxy.action() {
            // UDP can lose a datagram at each place, so a failure to send is not special.
            match action {
                Action::ToClient(peer, bytes) => {
                    let _ = clients.send_to(&bytes, peer);
                }
                Action::ToServer(server, bytes) => {
                    let socket = servers6.as_ref().filter(|_| server.is_ipv6());
                    let _ = socket.unwrap_or(&servers4).send_to(&bytes, server);
                }
                Action::Request(id, request, Some(uri)) => match find(&uri, internal) {
                    Ok(server) => proxy.forward(id, &request, server, now()),
                    Err(refusal) => proxy.complete(id, &refusal, now()),
                },
                Action::Request(id, _, None) => {
                    let text = "this is a proxy";
                    proxy.complete(id, &Response::error(Code::NOT_FOUND, text), now());
                }
            }
        }
        let wait = proxy
            .next_deadline()
            .map_or(60_000, |at| at.saturating_sub(now()));
        match received.recv_timeout(Duration::from_millis(wait)) {
            Ok((true, peer, bytes)) => proxy.receive_server(peer, &bytes, now()),
            Ok((false, peer, bytes)) => proxy.receive_client(peer, &bytes, now()),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
        proxy.poll(now());
    }
}
