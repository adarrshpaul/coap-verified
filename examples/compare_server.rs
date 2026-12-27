//! Our server for `tests/servers/run.py`: `compare_server PORT [REMEMBERED_REQUESTS]`

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::Response;
use coap_verified::Code;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let port = args.next().unwrap_or_default();
    let mut config = Config::default();
    if let Some(n) = args.next().and_then(|n| n.parse().ok()) {
        config.max_exchanges = n;
        config.max_exchange_bytes = usize::MAX;
    }
    let socket = UdpSocket::bind(format!("127.0.0.1:{port}"))?;
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    // A fixed secret is for measurements only.
    let mut endpoint = Endpoint::new(config, 7);
    let mut buf = [0; 2048];
    let mut count = 0;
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
                let response = match (request.method, request.path().join("/").as_str()) {
                    (Code::GET, "temperature") => Response::content(0, b"22.3 C"),
                    (Code::POST, "count") => {
                        count += 1;
                        Response::content(0, count.to_string().as_bytes())
                    }
                    _ => Response::error(Code::NOT_FOUND, ""),
                };
                if let Some((peer, bytes)) = endpoint.complete(id, &response, now()) {
                    socket.send_to(&bytes, peer)?;
                }
            }
        }
    }
}
