//! Q-Block (RFC 9177), both sides, with any order of packets, losses and time steps.
#![no_main]
use coap_verified::endpoint::{Config, Event};
use coap_verified::qblock::{QRequest, QServer};
use coap_verified::server::Response;
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut it = data.iter().copied();
    let mut byte = || it.next();
    let config = Config {
        max_body: 40_000,
        max_transfer_bytes: 80_000,
        ..Config::default()
    };
    let mut server = QServer::<u8>::new(config, 1);
    server.endpoint().trust(1, 0);
    let size = usize::from(byte().unwrap_or(0)) * 100;
    let body: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let m = Message::new(Type::NonConfirmable, Code::PUT, 0)
        .option(N::URI_PATH, b"a")
        .payload(&body);
    let mut client = QRequest::new(m, 7, 40_000, 0);
    // A cut packet can be a different, valid request. Then only panics count.
    let mut damaged = false;
    let (mut now, mut up, mut down) = (0u64, Vec::new(), Vec::new());
    while let Some(op) = byte() {
        while let Some(b) = client.transmit(now) {
            up.push(b);
        }
        down.extend(server.poll(now).into_iter().map(|(_, b)| b));
        let index = usize::from(op >> 3);
        match op % 8 {
            0..=2 if !up.is_empty() => {
                let b = up.remove(index % up.len());
                match server.receive(1, &b, now) {
                    Event::Send(b) => down.push(b),
                    Event::Request(id, r) => {
                        assert!(damaged || r.payload == body, "a damaged body");
                        server.complete(id, &Response::content(42, &r.payload), now);
                    }
                    Event::None => {}
                }
            }
            3..=5 if !down.is_empty() => {
                let b = down.remove(index % down.len());
                client.receive(&b, now);
            }
            6 => {
                // One field of a packet changes.
                if let Some(b) = up.last_mut().filter(|b| b.len() > 4) {
                    let n = 4 + index % (b.len() - 4).min(24);
                    b.truncate(n.max(4));
                    damaged = true;
                }
            }
            _ => now += u64::from(op) * 40,
        }
        client.poll(now);
        client.event();
        up.truncate(500);
        down.truncate(500);
    }
});
