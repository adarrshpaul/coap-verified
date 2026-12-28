//! A change of coap-verified: handshakes over many bad networks. For five seconds, the network
//! loses, doubles and reorders datagrams. In half of the runs, it also does what other libraries
//! do: it cuts the messages of the handshake in different pieces, and puts them in other datagrams,
//! each time they are sent. After that, the network is good. Then each handshake must end, and all
//! messages must arrive. All the time, somebody sends false records to the sides that are connected.
//!
//! `SEEDS=100000 cargo test --release -p coap-verified-dtls --features rcgen --test network`
#![cfg(feature = "rcgen")]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls, Output, PskResolver};

/// xorshift, so that a failure repeats.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

struct Key;

impl PskResolver for Key {
    fn resolve(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(b"0123456789abcdef".to_vec())
    }
}

struct Side {
    dtls: Dtls,
    deadline: Option<Instant>,
    connected: bool,
    messages: HashSet<u8>,
}

impl Side {
    /// Datagrams to the other side.
    fn poll(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            match self.dtls.poll_output(&mut buffer) {
                Output::Packet(p) => out.push(p.to_vec()),
                Output::ApplicationData(d) if d[0] < 255 => {
                    self.messages.insert(d[0]);
                }
                Output::Connected => self.connected = true,
                Output::Timeout(at) => {
                    self.deadline = Some(at);
                    return out;
                }
                _ => {}
            }
        }
    }
}

fn number(d: &[u8]) -> usize {
    d.iter().fold(0, |n, b| n << 8 | usize::from(*b))
}

/// Cuts the plaintext handshake messages in new pieces, in new records and new datagrams.
/// `next` is the number of the next plaintext record in this direction.
fn repack(datagrams: Vec<Vec<u8>>, r: &mut Random, next: &mut u64) -> Vec<Vec<u8>> {
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut plain = |kind: u8, body: &[u8]| {
        let mut record = vec![kind, 0xfe, 0xfd, 0, 0];
        record.extend(&next.to_be_bytes()[2..]);
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        *next += 1;
        record
    };
    for datagram in datagrams {
        let mut d = &datagram[..];
        while d.len() >= 13 && d[0] & 0xe0 == 0 && d[3..5] == [0, 0] {
            let (record, rest) = d.split_at(13 + number(&d[11..13]));
            d = rest;
            if record[0] != 22 {
                records.push(plain(record[0], &record[13..]));
                continue;
            }
            let mut messages = &record[13..];
            while messages.len() >= 12 {
                let (at, len) = (number(&messages[6..9]), number(&messages[9..12]));
                let (message, others) = messages.split_at(12 + len);
                messages = others;
                let mut done = 0;
                loop {
                    let size = (100 + r.below(500)).min(len - done);
                    let mut piece = message[..6].to_vec();
                    piece.extend(&((at + done) as u32).to_be_bytes()[1..]);
                    piece.extend(&(size as u32).to_be_bytes()[1..]);
                    piece.extend(&message[12 + done..12 + done + size]);
                    records.push(plain(22, &piece));
                    done += size;
                    if done == len {
                        break;
                    }
                }
            }
        }
        if !d.is_empty() {
            records.push(d.to_vec());
        }
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    let full = 200 + r.below(1000);
    for record in records {
        match out.last_mut() {
            Some(last) if last.len() + record.len() <= full => last.extend(record),
            _ => out.push(record),
        }
    }
    out
}

/// A record of somebody who does not know the keys.
fn false_record(r: &mut Random) -> Vec<u8> {
    let kind = [20, 21, 22, 22, 22, 23, 25, 26, 0x2c, 0x2e, 0x3f][r.below(11)];
    let len = [2, 13, 40][r.below(3)];
    let mut body: Vec<u8> = (0..len).map(|_| r.below(256) as u8).collect();
    if kind == 22 && len > 12 {
        // A whole message: kind, length, number, offset, length of this piece.
        let of_a_handshake = [0, 1, 2, 4, 5, 9, 10, 11, 14, 16, 20, 24][r.below(12)];
        let size = len as u8 - 12;
        let head = [of_a_handshake, 0, 0, size, 0, r.below(12) as u8];
        body[..6].copy_from_slice(&head);
        body[6..12].copy_from_slice(&[0, 0, 0, 0, 0, size]);
    }
    let mut record = vec![kind, 0xfe, 0xfd, 0, [0, 0, 1, 2, 3][r.below(5)]];
    record.extend([0, 0, 0, 0, r.below(256) as u8, r.below(256) as u8]);
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    record
}

struct Network {
    r: Random,
    repacks: bool,
    /// From here on, the network is good.
    calm: Instant,
    /// When it arrives, to whom, and what.
    datagrams: Vec<(Instant, usize, Vec<u8>)>,
    /// The number of the next plaintext record to each side.
    next: [u64; 2],
}

impl Network {
    fn send(&mut self, to: usize, datagrams: Vec<Vec<u8>>, now: Instant) {
        let datagrams = if self.repacks {
            repack(datagrams, &mut self.r, &mut self.next[to])
        } else {
            datagrams
        };
        for d in datagrams {
            if now >= self.calm {
                self.datagrams
                    .push((now + Duration::from_millis(10), to, d));
                continue;
            }
            for _ in 0..[0, 0, 1, 1, 1, 1, 1, 1, 1, 2][self.r.below(10)] {
                let delay = Duration::from_millis(self.r.below(200) as u64);
                self.datagrams.push((now + delay, to, d.clone()));
            }
        }
    }
}

fn run(kind: &str, seed: u64) -> Result<(), String> {
    let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let start = Instant::now();
    let mut side = |active: bool| {
        let config = Config::builder()
            .mtu(230 + r.below(970))
            .dangerously_set_rng_seed(seed * 2 + u64::from(active));
        let id = [None, Some(&[][..]), Some(&[7; 4])][r.below(3)];
        let config = config.connection_id(id);
        let config = match (kind, active) {
            ("shared key", true) => config.with_psk_client(b"lamp".to_vec(), Arc::new(Key)),
            ("shared key", false) => config.with_psk_server(None, Arc::new(Key)),
            _ => config.require_client_certificate(r.below(4) > 0),
        };
        let config = Arc::new(config.build().unwrap());
        let own = || generate_self_signed_certificate().unwrap();
        let mut dtls = match kind {
            "shared key" => Dtls::new_12_psk(config, start),
            "1.2" => Dtls::new_12(config, own(), start),
            _ => Dtls::new_13(config, own(), start),
        };
        dtls.set_active(active);
        Side {
            dtls,
            deadline: Some(start),
            connected: false,
            messages: HashSet::new(),
        }
    };
    let mut sides = [side(false), side(true)];
    let calm = start + Duration::from_secs(5);
    let mut network = Network {
        repacks: r.below(2) == 0,
        r,
        calm,
        datagrams: Vec::new(),
        next: [0, 0],
    };
    let mut now = start;
    let end = start + Duration::from_secs(60);
    let mut sent = 0;
    while sides.iter().any(|s| s.messages.len() < 60) {
        let arrivals = network.datagrams.iter().map(|(at, ..)| *at);
        let timers = sides.iter().filter_map(|s| s.deadline);
        let pause = now + Duration::from_millis(10);
        now = arrivals.chain(timers).fold(pause, Instant::min).max(now);
        if now >= end {
            let state = |s: &Side| (s.connected, s.messages.len());
            return Err(format!("{:?}", [state(&sides[0]), state(&sides[1])]));
        }
        // Early messages can get lost, but they must not stop the ones after them.
        let both = sides.iter().all(|s| s.connected);
        let numbered = now >= calm && sent < 60 && both;
        for (i, s) in sides.iter_mut().enumerate() {
            let e = |e| format!("side {i}: {e}");
            if numbered || (now < calm && s.connected && network.r.below(4) == 0) {
                let message = [if numbered { sent } else { 255 }; 40];
                s.dtls.send_application_data(&message).map_err(e)?;
            }
            s.dtls.handle_timeout(now).map_err(e)?;
            if s.connected && network.r.below(8) == 0 {
                let record = false_record(&mut network.r);
                s.dtls
                    .handle_packet(&record)
                    .map_err(|e| format!("side {i}: {e} after the false record {record:02x?}"))?;
            }
        }
        sent += u8::from(numbered);
        while let Some(i) = network.datagrams.iter().position(|(at, ..)| *at <= now) {
            let (_, to, datagram) = network.datagrams.remove(i);
            let taken = sides[to].dtls.handle_packet(&datagram);
            taken.map_err(|e| format!("side {to} refuses a datagram: {e}"))?;
            network.send(1 - to, sides[to].poll(), now);
        }
        for (from, side) in sides.iter_mut().enumerate() {
            network.send(1 - from, side.poll(), now);
        }
        now += Duration::from_millis(1);
    }
    Ok(())
}

fn all(kind: &str) {
    let seeds = std::env::var("SEEDS").map_or(300, |s| s.parse().unwrap());
    let first = std::env::var("SEED").map_or(1, |s| s.parse().unwrap());
    let mut failed = Vec::new();
    for seed in first..first + seeds {
        if let Err(e) = run(kind, seed) {
            failed.push(format!("seed {seed}: {e}"));
        }
    }
    println!("{} of {seeds} failed", failed.len());
    assert!(failed.is_empty(), "{:#?}", &failed[..failed.len().min(12)]);
}

#[test]
fn shared_key() {
    all("shared key");
}

#[test]
fn certificates_with_dtls_1_2() {
    all("1.2");
}

#[test]
fn certificates_with_dtls_1_3() {
    all("1.3");
}
