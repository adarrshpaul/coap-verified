//! What is behind the encryption: options inside, the replay window, and restarts.
//!
//! With real AES, random bytes never pass the tag, so a fuzzer does not get past it. Here the cipher does nothing,
//! and writes down each nonce. The attacker is thus stronger than a real one: it can write valid messages.
//!
//! One thing stays true of a real client: its numbers only go up. So when the server accepts a number that the
//! fuzzer wrote (even if the inner options later fail and return a sealed 4.xx response), the client continues above
//! it. Without this, a server cannot keep "one request runs one time" after it loses its replay window: RFC 8613
//! B.1.2 lets the next request of the client set the lower limit.
#![no_main]
use std::cell::RefCell;
use std::collections::BTreeSet;

use coap_verified::oscore::{Algorithm, Cipher, Context, State};
use coap_verified::server::{accept, Incoming, Policy, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

thread_local! {
    static NONCES: RefCell<BTreeSet<(Vec<u8>, Vec<u8>)>> = const { RefCell::new(BTreeSet::new()) };
}

struct Open(Vec<u8>);

impl Cipher for Open {
    fn new(_: Algorithm, key: &[u8]) -> Option<Self> {
        Some(Self(key.to_vec()))
    }

    fn encrypt(&self, nonce: &[u8], _: &[u8], text: &[u8]) -> Option<Vec<u8>> {
        let new = NONCES.with(|n| n.borrow_mut().insert((self.0.clone(), nonce.to_vec())));
        assert!(new, "a nonce was used two times");
        Some([text, &[0; 8]].concat())
    }

    fn decrypt(&self, _: &[u8], _: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        Some(data[..data.len().checked_sub(8)?].to_vec())
    }
}

fn keys(own: &[u8], peer: &[u8]) -> Context<Open> {
    Context::with_cipher(Algorithm::default(), b"secret", b"salt", own, peer, None).unwrap()
}

fuzz_target!(|data: &[u8]| {
    NONCES.with(|n| n.borrow_mut().clear());
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let (mut client, mut server) = (keys(b"c", b"s"), keys(b"s", b"c"));
    let mut saved: State = server.reserve(4);
    let (mut echo, mut crashes) = ([0xe5; 8], 0u8);
    let (mut sent, mut accepted) = (Vec::<Message>::new(), BTreeSet::new());
    let mut rest = data;
    while let [kind, size, tail @ ..] = rest {
        let (part, tail) = tail.split_at(tail.len().min(usize::from(*size % 64)));
        rest = tail;
        let m = match kind % 8 {
            // The power fails. The server continues with what it saved.
            0 if crashes < 200 => {
                crashes += 1;
                echo[7] = crashes;
                server = keys(b"s", b"c");
                server.restore(saved, echo);
                saved = server.reserve(4);
                continue;
            }
            // A recorded message again.
            1 | 2 if !sent.is_empty() => sent[usize::from(*size) % sent.len()].clone(),
            // The real client, with or without the proof that it is there now.
            3 | 4 => {
                let mut m = Message::new(Type::Confirmable, Code::POST, 1).payload(part);
                if kind % 8 == 4 {
                    m = m.option(N::ECHO, &echo);
                }
                // A large number from the fuzzer can use up all numbers of the client.
                let Ok((sealed, _)) = client.protect_request(&m) else {
                    continue;
                };
                sealed
            }
            // The fuzzer writes the option, the inner text and an outer path.
            _ => {
                if part.windows(8).any(|w| *w == echo) {
                    continue; // Nobody can guess the proof.
                }
                let (option, text) = part.split_at(part.len().min(usize::from(kind >> 4)));
                let mut m = Message::new(Type::Confirmable, Code::POST, 1)
                    .option(N::OSCORE, option)
                    .payload(&[text, &[0; 8]].concat());
                if kind & 8 != 0 {
                    m = m.option(N::URI_PATH, b"outside");
                }
                m
            }
        };
        sent.push(m.clone());
        let Incoming::Request(outer) = accept(&m.to_vec().unwrap(), &policy) else {
            continue;
        };
        if server.state().sender_sequence + 2 > saved.sender_sequence {
            saved = server.reserve(4);
        }
        let before_received = server.state().received;
        let opened = server.open(&outer, &policy);
        // The client wrote this message, as far as the server knows: `open` already recorded its number
        // before any inner error produced a sealed response with the request nonce.
        if server.state().received > before_received
            && server.state().received > client.state().sender_sequence
        {
            let used = State {
                sender_sequence: server.state().received,
                ..client.state()
            };
            client = keys(b"c", b"s");
            client.restore(used, [0; 8]);
            client.reserve(u32::MAX);
        }
        let Ok((inner, mut binding)) = opened else {
            continue;
        };
        let sequence = server.state();
        let option = outer.option(N::OSCORE).unwrap().to_vec();
        let number = option[1..1 + usize::from(option[0] & 7)]
            .iter()
            .fold(0u64, |n, b| n << 8 | u64::from(*b));
        assert!(number < sequence.received);
        assert!(accepted.insert(number), "a message ran two times");
        assert!(
            inner.path().iter().all(|p| p != "outside")
                || m.payload.windows(7).any(|w| w == b"outside"),
            "an option from outside got in"
        );
        // Two answers, for example a response and a notification.
        for _ in 0..2 {
            server.seal(&mut binding, &Response::content(0, part));
        }
    }
});
