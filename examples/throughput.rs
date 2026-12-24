//! Measures the endpoint without sockets: `cargo run --release --example throughput`
//!
//! The result is CPU cost only. A real server is slower because of system calls.

use std::time::Instant;

use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::Response;
use coap_verified::{CoapPacket, Code, Message, OptionNumber, Type};

fn main() {
    const N: u32 = 2_000_000;
    let request = Message::new(Type::Confirmable, Code::GET, 0)
        .token(&[1, 2, 3, 4])
        .option(OptionNumber::URI_PATH, b"sensors")
        .option(OptionNumber::URI_PATH, b"42")
        .option_uint(OptionNumber::ACCEPT, 50);
    let mut bytes = request.to_vec().unwrap();

    let start = Instant::now();
    for _ in 0..N {
        std::hint::black_box(CoapPacket::parse(std::hint::black_box(&bytes)).unwrap());
    }
    report("parse", N, start);

    // 100 000 peers with full deduplication state. Time moves 1 ms for each 100 requests.
    let config = Config {
        max_exchanges: 1_000_000,
        ..Config::default()
    };
    let mut endpoint: Endpoint<u32> = Endpoint::new(config, 7);
    let response = Response::content(50, b"{\"celsius\":22.3}");
    let start = Instant::now();
    for i in 0..N {
        let (peer, mid, now) = (i % 100_000, (i / 100_000) as u16, u64::from(i / 100));
        bytes[2..4].copy_from_slice(&mid.to_be_bytes());
        let Event::Request(id, _) = endpoint.receive(peer, &bytes, now) else {
            panic!("expected a request");
        };
        std::hint::black_box(endpoint.complete(id, &response, now));
        endpoint.poll(now);
    }
    report("receive + complete", N, start);
    println!("remembered exchanges: {}", endpoint.len());
}

fn report(name: &str, n: u32, start: Instant) {
    let seconds = start.elapsed().as_secs_f64();
    println!(
        "{name}: {:.0} ns each, {:.2} million per second on one core",
        seconds * 1e9 / f64::from(n),
        f64::from(n) / seconds / 1e6
    );
}
