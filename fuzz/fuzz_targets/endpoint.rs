//! Drives the server with a sequence of datagrams, handler results and time steps.
#![no_main]
use std::collections::HashMap;

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId, UNVERIFIED_LIMIT};
use coap_verified::server::Response;
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

const MAX: usize = 1000;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((b, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *b
    }

    fn datagram(&mut self) -> Vec<u8> {
        let shape = self.byte();
        if shape > 240 {
            let n = usize::from(self.byte()).min(self.0.len());
            let (raw, rest) = self.0.split_at(n);
            self.0 = rest;
            return raw.to_vec();
        }
        let t = [
            Type::Confirmable,
            Type::NonConfirmable,
            Type::Acknowledgement,
            Type::Reset,
        ][usize::from(shape & 3)];
        let code = if t == Type::Reset { 0 } else { shape >> 2 & 7 };
        // Few message IDs, so that different requests often have the same one.
        let mid = u16::from(self.byte() % 16);
        let mut m = Message::new(t, Code::from_u8(code), mid);
        if code == 0 {
            return m.to_vec().unwrap();
        }
        m = m.token(&[self.byte() % 4]);
        for _ in 0..self.byte() % 5 {
            let number = [
                N::URI_PATH,
                N::OBSERVE,
                N::BLOCK1,
                N::BLOCK2,
                N::ACCEPT,
                N::NO_RESPONSE,
                N::REQUEST_TAG,
                2049,
            ][usize::from(self.byte() % 8)];
            let value = [self.byte()];
            m = m.option(number, &value[..usize::from(self.byte() % 2)]);
        }
        let size = [0, 1, 16, 64][usize::from(self.byte() % 4)];
        m.payload(&vec![7; size]).to_vec().unwrap()
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let verify_addresses = input.byte() % 2 == 0;
    let config = Config {
        max_exchanges: MAX,
        max_observers: 4,
        max_transfers: 4,
        max_transfer_bytes: 4096,
        max_body: 1024,
        verify_addresses,
        max_per_peer: 2,
        ..Config::default()
    };
    let mut server = Endpoint::<u8>::new(config, 1);
    let mut now = 0;
    // A quiet peer has one request in progress. Nothing that others send can end it.
    let quiet = Message::new(Type::Confirmable, Code::GET, 7)
        .to_vec()
        .unwrap();
    let Event::Request(quiet, _) = server.receive(9, &quiet, now) else {
        panic!("the first request was refused");
    };
    // A victim of a false address gets no large message. An answer repeats the token.
    let mut longest_token = 0;
    let small = |bytes: &[u8], token: usize| {
        let ok = !verify_addresses || bytes.len() <= UNVERIFIED_LIMIT + token;
        assert!(ok, "{} bytes to an address without proof", bytes.len());
    };
    let mut open: Vec<ExchangeId> = vec![];
    // When each request ran, to prove that a duplicate never runs again.
    let mut ran: HashMap<(u8, Vec<u8>), u64> = HashMap::new();
    let mut sent: Vec<(u8, Vec<u8>)> = vec![];
    let mut requests = 0;

    while !input.0.is_empty() {
        match input.byte() % 8 {
            step @ 0..=3 => {
                let (peer, bytes) = if step == 3 && !sent.is_empty() {
                    sent[usize::from(input.byte()) % sent.len()].clone()
                } else {
                    (input.byte() % 3, input.datagram())
                };
                sent.push((peer, bytes.clone()));
                if let Ok(m) = Message::parse(&bytes) {
                    longest_token = longest_token.max(m.token.len());
                }
                match server.receive(peer, &bytes, now) {
                    Event::Request(id, _) => {
                        requests += 1;
                        let m = Message::parse(&bytes).unwrap();
                        let life = if m.msg_type == Type::Confirmable {
                            247_000
                        } else {
                            145_000
                        };
                        let before = ran.insert((peer, bytes), now + life);
                        assert!(
                            requests >= MAX || before.is_none_or(|until| until <= now),
                            "a duplicate ran again"
                        );
                        open.push(id);
                    }
                    Event::Send(bytes) => {
                        small(&bytes, longest_token);
                        Message::parse(&bytes).expect("we sent a bad message");
                    }
                    Event::None => {}
                }
            }
            4 if !open.is_empty() => {
                let id = open.swap_remove(usize::from(input.byte()) % open.len());
                let size = usize::from(input.byte()) * 16;
                let mut r = Response::content(0, &vec![1; size]);
                if input.byte() % 2 == 0 {
                    r = r.option(N::OBSERVE, b"");
                }
                if let Some((_, bytes)) = server.complete(id, &r, now) {
                    small(&bytes, longest_token);
                    Message::parse(&bytes).expect("we sent a bad message");
                }
                assert!(server.complete(id, &r, now).is_none(), "finished two times");
            }
            5 => {
                let ids: Vec<_> = server.observers().map(|(id, _, _)| id).collect();
                assert!(ids.len() <= if verify_addresses { 0 } else { 4 });
                for id in ids {
                    if let Some((_, bytes)) = server.notify(id, &Response::content(0, b"x"), now) {
                        Message::parse(&bytes).expect("we sent a bad message");
                    }
                }
            }
            _ => {
                now += u64::from(input.byte()) * 200;
                for (_, bytes) in server.poll(now) {
                    small(&bytes, longest_token);
                    Message::parse(&bytes).expect("we sent a bad message");
                }
                assert!(server.next_deadline().is_none_or(|at| at > now));
            }
        }
        assert!(server.len() <= MAX);
    }
    if now < 247_000 {
        let r = Response::content(0, b"x");
        assert!(
            server.complete(quiet, &r, now).is_some(),
            "others ended a request"
        );
    }
    // Everything ends: no timer and no request stays for ever.
    for _ in 0..100_000 {
        let Some(at) = server.next_deadline() else {
            break;
        };
        server.poll(at);
    }
    assert!(
        server.next_deadline().is_none() && server.is_empty(),
        "leak"
    );
});
