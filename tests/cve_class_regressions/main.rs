//! Packets that belong to published faults of CoAP software, one file each.
//!
//! `packets.csv` says for each file: does it parse, what does the server answer, and which report
//! it belongs to. The packets are ours: they have the shape that a report describes, and are not
//! copies of an exploit. `cargo test --release --test cve_class_regressions` runs them.

#[path = "../common/mod.rs"]
mod common;
use common::*;

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Event};
use coap_verified::fixed::{FixedServer, Reply, Request};
use coap_verified::server::{Policy, Response};
use coap_verified::{CoapPacket, Code, Message, OptionNumber as N};

struct Case {
    name: String,
    parses: bool,
    endpoint: String,
    fixed: String,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/cve_class_regressions");
    let list = std::fs::read_to_string(format!("{root}/packets.csv")).unwrap();
    let cases: Vec<Case> = list
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.splitn(5, ',').collect();
            Case {
                name: f[0].into(),
                parses: f[1] == "ok",
                endpoint: f[2].into(),
                fixed: f[3].into(),
                bytes: std::fs::read(format!("{root}/packets/{}.bin", f[0])).unwrap(),
            }
        })
        .collect();
    let files = std::fs::read_dir(format!("{root}/packets"))
        .unwrap()
        .count();
    assert_eq!(
        files,
        cases.len(),
        "each packet needs a line, and each line a packet"
    );
    cases
}

/// The packet, each shorter version of it, and each version with one changed bit.
fn versions(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    let cut = (0..=bytes.len()).map(|n| bytes[..n].to_vec());
    let flipped = (0..bytes.len() * 8).map(|bit| {
        let mut b = bytes.to_vec();
        b[bit / 8] ^= 1 << (bit % 8);
        b
    });
    cut.chain(flipped)
}

fn name(answer: Option<&[u8]>) -> String {
    match answer.map(|b| Message::parse(b).expect("our own answer must parse")) {
        None => "silence".into(),
        Some(m) if m.code == Code::EMPTY => format!("{:?}", m.msg_type),
        Some(m) => format!("{}.{:02}", m.code.class, m.code.detail),
    }
}

/// A server that knows the OSCORE option, so that a damaged one reaches the code behind it.
fn server() -> Server {
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    Server::new(Config {
        policy,
        verify_addresses: false,
        ..Config::default()
    })
}

fn small(request: &Request, reply: &mut Reply) {
    if request.path_is(&["test"]) {
        reply.content(0, b"test body");
    } else if request.method() == Code::PUT {
        reply.code = Code::CHANGED;
    } else {
        reply.code = Code::NOT_FOUND;
    }
}

type Fixed = FixedServer<u16, 8, 1152, 2, 2048, 2>;

#[test]
fn each_packet_gets_the_expected_answer() {
    let mut wrong = Vec::new();
    for c in cases() {
        assert_eq!(CoapPacket::parse(&c.bytes).is_ok(), c.parses, "{}", c.name);
        let mut s = server();
        let answer = s.send(&c.bytes, 0).map(|m| m.to_vec().unwrap());
        let endpoint = name(answer.as_deref());
        let mut out = [0; 1152];
        let len = Fixed::new(9).receive(1, &c.bytes, 0, small, &mut out);
        let fixed = name((len > 0).then_some(&out[..len]));
        if (&endpoint, &fixed) != (&c.endpoint, &c.fixed) {
            wrong.push(format!("{}: {endpoint},{fixed}", c.name));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Zephyr's client lost all requests to one bad datagram. Ours, both servers, and each version of
/// each packet: an open request of a different peer must still get its answer.
#[test]
fn a_healthy_request_survives_each_packet() {
    let mut count = 0;
    for c in cases() {
        let mut client = Client::new(1, 1 << 20);
        client.send(con(Code::GET, 0, "test"), 0);
        let request = client.transmit().unwrap();
        let mut s = server();
        let Event::Request(id, _) = s.endpoint.receive(7, &request, 0) else {
            panic!("the healthy request must start");
        };
        let mut fixed = Fixed::new(9);
        let mut later = 0;
        let mut out = [0; 1152];
        // All versions have the same message ID. From one sender, the servers would take them for
        // repetitions. So each has a new sender, or for the small server, a much later time.
        for (i, bad) in versions(&c.bytes).enumerate() {
            if let Event::Request(id, r) = s.endpoint.receive(100 + i as Peer, &bad, 0) {
                s.endpoint.complete(id, &handle(&r), 0);
            }
            later += 300_000;
            fixed.receive(1, &bad, later, small, &mut out);
            client.receive(&bad, 0);
            count += 1;
        }
        assert_eq!(
            client.event(),
            None,
            "{}: the client lost its request",
            c.name
        );
        let len = fixed.receive(7, &request, later + 300_000, small, &mut out);
        assert!(
            out[..len].ends_with(b"test body"),
            "{}: fixed server",
            c.name
        );
        let (_, answer) = s
            .endpoint
            .complete(id, &Response::content(0, b"test body"), 0)
            .unwrap_or_else(|| panic!("{}: the server lost the request", c.name));
        client.receive(&answer, 0);
        let Some(ClientEvent::Response(_, r)) = client.event() else {
            panic!("{}: no answer", c.name);
        };
        assert_eq!(r.payload, b"test body");
        // Nothing stays behind when the time of all exchanges is over.
        for now in [300_000, 600_000, 900_000] {
            s.endpoint.poll(now);
        }
        assert!(
            s.endpoint.is_empty(),
            "{}: something stays in memory",
            c.name
        );
    }
    println!("{count} packets");
}

/// Two uploads at the same time. Each body must be whole, or must not arrive.
#[test]
fn uploads_that_are_mixed_on_the_way_stay_apart() {
    let mut s = server();
    let mut bodies = Vec::new();
    for c in cases()
        .iter()
        .filter(|c| c.name.starts_with("mixed-uploads"))
    {
        if let Event::Request(_, r) = s.endpoint.receive(1, &c.bytes, 0) {
            bodies.push(r.payload);
        }
    }
    assert_eq!(bodies, [vec![b'A'; 1500], vec![b'B'; 1500]]);
}

/// The damaged OSCORE packets go to the code that decrypts. All are refused, and afterwards the
/// same keys still open a correct request: the packets did not move the replay window.
#[cfg(feature = "oscore")]
#[test]
fn damaged_oscore_packets_do_not_harm_the_session() {
    use coap_verified::oscore::Context;

    let keys = |me: &[u8], other: &[u8]| Context::new(&[7; 16], b"", me, other, None).unwrap();
    let mut device = keys(b"\x01", b"\x02");
    let plain = con(Code::GET, 1, "test");
    let (good, _) = device.protect_request(&plain).unwrap();
    let good = good.to_vec().unwrap();

    let mut seen = 0;
    for c in cases().iter().filter(|c| c.name.starts_with("oscore-")) {
        // The server knows the key ID of the packet, so the encrypted part is really checked.
        let mut keys = keys(b"\x02", b"\x01");
        let mut s = server();
        let policy = Policy::default();
        // Changed versions of a correct packet reach further than the damaged ones.
        for (i, bad) in versions(&c.bytes).chain(versions(&good)).enumerate() {
            if bad == good {
                continue;
            }
            if let Event::Request(id, r) = s.endpoint.receive(100 + i as Peer, &bad, 0) {
                let same_encryption =
                    r.option(N::OSCORE) == part(&good).0.as_deref() && r.payload == part(&good).1;
                if !same_encryption {
                    assert!(keys.open(&r, &policy).is_err(), "{}: {bad:x?}", c.name);
                    seen += 1;
                }
                s.endpoint
                    .complete(id, &Response::new(Code::BAD_REQUEST), 0);
            }
        }
        let mut s = server();
        let Event::Request(_, r) = s.endpoint.receive(1, &good, 0) else {
            panic!("the correct request must arrive");
        };
        let (inner, _) = keys.open(&r, &policy).expect("the session must still work");
        assert_eq!(inner.path(), ["test"]);
    }
    assert!(seen > 500, "only {seen} packets reached the decryption");
}

/// The OSCORE option and the encrypted part of a packet.
#[cfg(feature = "oscore")]
fn part(bytes: &[u8]) -> (Option<Vec<u8>>, Vec<u8>) {
    let m = Message::parse(bytes).unwrap();
    let option = m.options.iter().find(|(n, _)| *n == N::OSCORE);
    (option.map(|(_, v)| v.clone()), m.payload)
}
