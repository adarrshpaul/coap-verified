//! Measures the heap while an attacker fills each table. The documentation promises a limit.
//! One test function: the counter belongs to the whole process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::Response;
use coap_verified::{Code, Message, OptionNumber as N, Type};

struct Counter;
static USED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        USED.fetch_add(l.size(), Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        USED.fetch_sub(l.size(), Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static HEAP: Counter = Counter;

const MIB: f64 = 1024.0 * 1024.0;

/// Sends `count` requests, each from a new peer. Prints and returns the heap in MiB after
/// half of them, after all of them, and after everything has expired.
///
/// The worst of two modes: with no address check, and with peers that all proved their address.
fn flood(name: &str, count: u32, finish: bool, request: impl Fn(u32) -> Message) -> [f64; 3] {
    let a = flood_mode(name, count, finish, false, &request);
    let b = flood_mode(name, count, finish, true, &request);
    if a[1] > b[1] {
        a
    } else {
        b
    }
}

fn flood_mode(
    name: &str,
    count: u32,
    finish: bool,
    verify_addresses: bool,
    request: &impl Fn(u32) -> Message,
) -> [f64; 3] {
    let config = Config {
        max_observers: 1000,
        verify_addresses,
        ..Config::default()
    };
    let before = USED.load(Relaxed);
    let used = || (USED.load(Relaxed) - before) as f64 / MIB;
    let mut server = Endpoint::<u32>::new(config, 1);
    let mut half = 0.0;
    for i in 0..count {
        let bytes = request(i).to_vec().unwrap();
        if verify_addresses {
            server.trust(i, 0);
        }
        if let Event::Request(id, _) = server.receive(i, &bytes, 0) {
            if finish {
                let r = Response::content(0, b"ok").option(N::OBSERVE, b"");
                server.complete(id, &r, 0);
            }
        }
        if i == count / 2 {
            half = used();
        }
    }
    let full = used();
    while let Some(at) = server.next_deadline() {
        server.poll(at);
    }
    let after = used();
    println!("{name:<44} {half:8.1} {full:8.1} {after:8.1} MiB");
    [half, full, after]
}

fn get(i: u32) -> Message {
    Message::new(Type::Confirmable, Code::GET, i as u16).option(N::URI_PATH, b"x")
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "slow in a debug build: use cargo test --release"
)]
fn attackers_cannot_grow_the_memory() {
    println!(
        "{:<44} {:>8} {:>8} {:>8}",
        "attack", "half", "all", "expired"
    );
    let results = [
        flood("40,000 small requests", 40_000, true, get),
        flood("40,000 requests that never finish", 40_000, false, get),
        flood("40,000 tokens of 8 bytes", 40_000, true, |i| {
            get(i).token(&[1; 8])
        }),
        flood("20,000 tokens of 60,000 bytes", 20_000, true, |i| {
            get(i).token(&[1; 60_000])
        }),
        flood(
            "20,000 unfinished, 60,000 bytes of options",
            20_000,
            false,
            |i| (0..230).fold(get(i), |m, _| m.option(N::URI_QUERY, &[1; 255])),
        ),
        flood("40,000 uploads without an end", 40_000, true, |i| {
            Message::new(Type::Confirmable, Code::PUT, i as u16)
                .option(N::URI_PATH, b"x")
                .option(N::BLOCK1, &[0x0e])
                .payload(&[1; 1024])
        }),
        flood(
            "25,000 uploads, 60,000 bytes of options",
            25_000,
            true,
            |i| {
                (0..230)
                    .fold(
                        Message::new(Type::Confirmable, Code::PUT, i as u16),
                        |m, _| m.option(N::URI_QUERY, &[1; 255]),
                    )
                    .option(N::BLOCK1, &[0x0e])
                    .payload(&[1; 1024])
            },
        ),
        flood(
            "25,000 observers with a body of 60,000 bytes",
            25_000,
            true,
            |i| {
                Message::new(Type::Confirmable, Code::FETCH, i as u16)
                    .option(N::OBSERVE, b"")
                    .payload(&[1; 60_000])
            },
        ),
    ];
    for [half, full, _] in results {
        assert!(full < 100.0, "more than 100 MiB: {full:.0}");
        assert!(
            full <= half * 1.1 + 1.0,
            "still grows: {half:.1} then {full:.1}"
        );
    }
}
