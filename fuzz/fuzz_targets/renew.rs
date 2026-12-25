//! Two sides that restart, lose and repeat messages in any order. The fuzzer writes the history
//! and also changes bytes on the way. Each request runs one time at most.
#![no_main]
use std::collections::BTreeSet;

use coap_verified::renew::{Answer, Client, Keys, Server};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::stateless::Tokens;
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

fn received(m: &Message) -> Option<Request> {
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    match accept(&m.to_vec().ok()?, &policy) {
        Incoming::Request(r) => Some(r),
        _ => None,
    }
}

fn damage(options: &mut [(u16, Vec<u8>)], payload: &mut [u8], at: u8, with: u8) {
    let option = options.iter_mut().find(|(n, _)| *n == N::OSCORE);
    let all = option
        .into_iter()
        .flat_map(|(_, v)| v.iter_mut())
        .chain(payload);
    if let Some(byte) = all.skip(at.into()).next() {
        *byte ^= with;
    }
}

fuzz_target!(|data: &[u8]| {
    let mut counter = 0_u64;
    let mut random = || {
        counter += 1;
        counter.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes()
    };
    let secret = [7; 16];
    let policy = Policy::default();
    let mut client = Client::new(Keys::new(&secret, b"", b"c", b"s"), random()).unwrap();
    let mut server = Server::new(Keys::new(&secret, b"", b"s", b"c"), [1; 32]).unwrap();
    let mut requests = Vec::new();
    let mut answers: Vec<(usize, Response)> = Vec::new();
    let mut ran = BTreeSet::new();
    let mut tokens = Tokens::new(&secret, 1_000);
    let mut sent = Vec::new();

    for step in data.chunks_exact(4) {
        let [what, pick, at, with] = [step[0], step[1], step[2], step[3]];
        match what % 8 {
            0 => client = Client::new(Keys::new(&secret, b"", b"c", b"s"), random()).unwrap(),
            1 => {
                let new = [random(), random(), random(), random()].concat();
                let keys = Keys::new(&secret, b"", b"s", b"c");
                server = Server::new(keys, new.try_into().unwrap()).unwrap();
            }
            2 | 3 => {
                let number = requests.len().to_be_bytes();
                let m = Message::new(Type::Confirmable, Code::POST, 1).payload(&number);
                let (m, binding) = client.protect_request(&m).unwrap();
                requests.push((m, binding));
            }
            4 | 5 if !requests.is_empty() => {
                let i = usize::from(pick) % requests.len();
                let mut m = requests[i].0.clone();
                damage(&mut m.options, &mut m.payload, at, with);
                let Some(r) = received(&m) else { continue };
                match server.open(&r, &policy, random()) {
                    Ok((inner, mut bound)) => {
                        assert_eq!(inner.payload, i.to_be_bytes());
                        assert!(ran.insert(i), "ran two times");
                        let done = Response::new(Code::CHANGED).payload(&inner.payload);
                        answers.push((i, server.seal(&mut bound, &done).unwrap()));
                    }
                    Err(refusal) => answers.push((i, refusal)),
                }
            }
            6 if !answers.is_empty() => {
                let (i, mut answer) = answers[usize::from(pick) % answers.len()].clone();
                damage(&mut answer.options, &mut answer.payload, at, with);
                let binding = &mut requests[i].1;
                let result = client.unprotect_response(binding, &answer.into(), random());
                if let Ok(Answer::Response(m)) = result {
                    assert_eq!(m.payload, i.to_be_bytes());
                }
            }
            7 if pick & 1 == 0 || sent.is_empty() => {
                let state = [at, with];
                sent.push((tokens.seal(&[at], &state, 0).unwrap(), state, false));
            }
            7 => {
                let i = usize::from(pick) % sent.len();
                let (token, state, done) = &mut sent[i];
                let mut changed = token.clone();
                let byte = usize::from(at) % changed.len();
                changed[byte] ^= with;
                let expected = (with == 0 && !*done).then(|| state.to_vec());
                assert_eq!(tokens.open(&[state[0]], &changed, 0), expected);
                *done |= with == 0;
            }
            _ => {}
        }
    }
    // Without loss, they find each other in at most two steps.
    for step in 0.. {
        assert!(step < 3);
        let m = Message::new(Type::Confirmable, Code::GET, 1);
        let (m, mut binding) = client.protect_request(&m).unwrap();
        let answer = match server.open(&received(&m).unwrap(), &policy, random()) {
            Ok((_, mut bound)) => server.seal(&mut bound, &Response::content(0, b"")).unwrap(),
            Err(refusal) => refusal,
        };
        let result = client.unprotect_response(&mut binding, &answer.into(), random());
        if matches!(result.unwrap(), Answer::Response(m) if m.code == Code::CONTENT) {
            break;
        }
    }
});
