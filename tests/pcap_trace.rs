//! Writes `target/coap-verified.pcap`. CI opens it with `tshark` (scripts/check_tshark.sh),
//! so a different CoAP implementation checks the bytes.

mod common;
use coap_verified::endpoint::Config;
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
    let mut server = Server::new(Config::default());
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
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("coap-verified.pcap"), &pcap).unwrap();
}
