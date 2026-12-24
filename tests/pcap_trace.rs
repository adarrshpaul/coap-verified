//! Writes `target/coap-verified.pcap`. CI opens it with `tshark` (scripts/check_tshark.sh),
//! so a different CoAP implementation checks the bytes.

mod common;
use coap_verified::client::Client;
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::Response;
use coap_verified::*;
use common::*;
use OptionNumber as N;

fn checksum(header: &[u8]) -> [u8; 2] {
    let mut sum: u32 = header
        .chunks(2)
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

fn record(pcap: &mut Vec<u8>, from: u16, to: u16, coap: &[u8]) {
    let udp_len = 8 + coap.len() as u16;
    let mut ip = vec![0x45, 0];
    ip.extend((20 + udp_len).to_be_bytes());
    ip.extend([0, 1, 0, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1]);
    let sum = checksum(&ip);
    ip[10..12].copy_from_slice(&sum);
    let mut frame = vec![0; 12];
    frame.extend([8, 0]);
    frame.extend(ip);
    for field in [from, to, udp_len, 0] {
        frame.extend(field.to_be_bytes());
    }
    frame.extend(coap);
    for field in [1_600_000_000, 0, frame.len() as u32, frame.len() as u32] {
        pcap.extend(u32::to_le_bytes(field));
    }
    pcap.extend(frame);
}

#[test]
fn write_trace() {
    let mut pcap = Vec::new();
    pcap.extend(0xa1b2_c3d4u32.to_le_bytes());
    pcap.extend(2u16.to_le_bytes());
    pcap.extend(4u16.to_le_bytes());
    for field in [0u32, 0, 65535, 1] {
        pcap.extend(field.to_le_bytes());
    }
    let mut server = Server::new(trusted());
    let requests = [
        con(Code::GET, 1, "test"),
        con(Code::GET, 2, "large"),
        con(Code::POST, 3, "test").payload(b"body"),
        con(Code::GET, 4, "test").option(N::ETAG, &[0xff, 0x00, 0xff]),
        con(Code::GET, 5, "missing"),
    ];
    for m in requests {
        record(&mut pcap, 40000, 5683, &m.to_vec().unwrap());
        let r = server.ask(m);
        record(&mut pcap, 5683, 40000, &r.to_vec().unwrap());
    }
    // Full sessions between our client and our server: large bodies both ways, an observation
    // with notifications, a slow request with a separate response, and an address check.
    let mut sent = 10;
    for (number, echo) in [(0, false), (1, true)] {
        let config = Config {
            max_observers: 1,
            verify_addresses: echo,
            ..Config::default()
        };
        sent += session(&mut pcap, 40001 + number, config);
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("coap-verified.pcap"), &pcap).unwrap();
    // The number that an independent dissector must find.
    std::fs::write(dir.join("coap-verified.pcap.count"), sent.to_string()).unwrap();
}

/// Records each datagram and returns their number.
fn session(pcap: &mut Vec<u8>, port: u16, config: Config) -> usize {
    let mut client = Client::new(u64::from(port) << 20, 1 << 20);
    let mut server = Endpoint::<u16>::new(config, 5);
    let mut sent = 0;
    let get = |path: &str| {
        Message::new(Type::Confirmable, Code::GET, 0).option(N::URI_PATH, path.as_bytes())
    };
    let requests = [
        get("large"),
        Message::new(Type::Confirmable, Code::POST, 0)
            .option(N::URI_PATH, b"large-post")
            .payload(&[0xff; 3000]),
        get("slow"),
        get("test").option(N::OBSERVE, b""),
    ];
    for (now, request) in (0u64..).step_by(10_000).zip(requests) {
        let slow = request.options[0].1 == b"slow";
        let observe = request.options.len() == 2;
        client.send(request, now);
        let mut answers = 0;
        let mut to_client: Vec<Vec<u8>> = Vec::new();
        loop {
            while let Some(bytes) = client.transmit() {
                record(pcap, port, 5683, &bytes);
                sent += 1;
                match server.receive(port, &bytes, now) {
                    Event::None => {}
                    Event::Send(b) => to_client.push(b),
                    Event::Request(id, r) => {
                        if slow {
                            // The acknowledgement goes first, then the response.
                            to_client.extend(server.poll(now + 1500).into_iter().map(|(_, b)| b));
                        }
                        let response = handle(&r).option(N::OBSERVE, b"");
                        to_client.extend(server.complete(id, &response, now).map(|(_, b)| b));
                    }
                }
            }
            while client.event().is_some() {
                answers += 1;
                let ids: Vec<_> = server.observers().map(|(id, _, _)| id).collect();
                for id in ids.into_iter().filter(|_| answers < 4) {
                    let state = Response::content(0, answers.to_string().as_bytes());
                    to_client.extend(server.notify(id, &state, now).map(|(_, b)| b));
                }
            }
            if to_client.is_empty() {
                break;
            }
            for bytes in to_client.drain(..) {
                record(pcap, 5683, port, &bytes);
                sent += 1;
                client.receive(&bytes, now);
            }
        }
        assert_eq!(answers, if observe { 4 } else { 1 });
    }
    sent
}
