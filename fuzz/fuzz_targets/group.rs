//! Group OSCORE: no input may panic, and nothing except the message of a member is accepted.
#![no_main]
use std::sync::{LazyLock, Mutex};

use coap_verified::edhoc::Identity;
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::group::{Group, GroupBinding, Settings, To};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

struct Setup {
    client: Group,
    server: Group,
    /// To all, and to one member.
    requests: [Message; 2],
    /// The binding for each request, and the response.
    answers: [(GroupBinding, Message); 2],
}

fn group(id: u8, other: u8) -> Group {
    let identity = |n: u8| Identity::for_group(&[n; 32], "d").unwrap();
    let settings = Settings {
        id: b"g",
        master_secret: &[7; 16],
        master_salt: &[],
        manager: b"m",
    };
    let mut g = Group::new(&settings, &[id], identity(id)).unwrap();
    g.add(&[other], identity(other).credential().clone())
        .unwrap();
    g
}

fn policy() -> Policy {
    Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    }
}

fn arrive(bytes: &[u8]) -> Option<Request> {
    let config = Config {
        policy: policy(),
        ..Config::default()
    };
    match Endpoint::new(config, 5).receive_multicast(1u8, bytes, 0) {
        Event::Request(_, r) => Some(r),
        _ => None,
    }
}

static SETUP: LazyLock<Mutex<Setup>> = LazyLock::new(|| {
    let (mut client, mut server) = (group(1, 2), group(2, 1));
    let plain = Message::new(Type::NonConfirmable, Code::PUT, 9)
        .option(N::URI_PATH, b"lamp")
        .payload(b"on");
    let mut pair = |to: To| {
        let (seen, binding) = client.protect_request(&plain, to).unwrap();
        let request = arrive(&seen.to_vec().unwrap()).unwrap();
        let (_, _, mut reply) = server.open(&request, &policy()).unwrap();
        let r = server.seal(&mut reply, &Response::new(Code::CHANGED));
        let mut answer = Message::new(Type::NonConfirmable, r.code, 1);
        (answer.options, answer.payload) = (r.options, r.payload);
        // The server has seen `seen`. This one is new.
        let (fresh, _) = client.protect_request(&plain, to).unwrap();
        (fresh, (binding, answer))
    };
    let (all, all_answer) = pair(To::Everyone);
    let (one, one_answer) = pair(To::One(&[2]));
    Mutex::new(Setup {
        client,
        server,
        requests: [all, one],
        answers: [all_answer, one_answer],
    })
});

/// Changes the OSCORE option and the encrypted part. Returns false if they stay the same.
fn change(m: &mut Message, data: &[u8]) -> bool {
    let before = m.clone();
    let split = data.first().map_or(0, |n| usize::from(n % 12));
    let (option, payload) = data
        .get(1..)
        .unwrap_or(&[])
        .split_at_checked(split)
        .unwrap_or_default();
    for (n, v) in &mut m.options {
        if *n == N::OSCORE {
            v.iter_mut().zip(option).for_each(|(a, b)| *a ^= b);
            v.extend(option.iter().skip(8));
        }
    }
    let keep = data.last().map_or(0, |n| usize::from(n % 16));
    m.payload.iter_mut().zip(payload).for_each(|(a, b)| *a ^= b);
    m.payload.truncate(m.payload.len().saturating_sub(keep));
    *m != before
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let mut guard = SETUP.lock().unwrap_or_else(|e| e.into_inner());
    let s = &mut *guard;
    let which = usize::from(kind >> 7);
    match kind % 3 {
        0 => {
            if let Some(r) = arrive(data) {
                assert!(s.server.open(&r, &policy()).is_err(), "a stranger got in");
            }
        }
        1 => {
            let mut m = s.requests[which].clone();
            if change(&mut m, data) {
                if let Some(r) = m.to_vec().ok().and_then(|b| arrive(&b)) {
                    assert!(s.server.open(&r, &policy()).is_err(), "a change got in");
                }
            }
        }
        _ => {
            let (binding, answer) = &mut s.answers[which];
            let mut m = answer.clone();
            if change(&mut m, data) {
                let r = s.client.unprotect_response(binding, &m);
                assert!(r.is_err(), "a changed response");
            }
        }
    }
});
