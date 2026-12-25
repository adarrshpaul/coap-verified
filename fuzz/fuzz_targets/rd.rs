//! Several hostile devices use one directory. The fuzzer writes the queries and the links.
#![no_main]
use coap_verified::link::links;
use coap_verified::rd::{Answer, Directory, Sender, Settings};
use coap_verified::server::{accept, Incoming, Policy, Response};
use coap_verified::uri::Uri;
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

fn request(code: Code, path: &[&[u8]], query: &[&[u8]], payload: &[u8]) -> Message {
    let mut m = Message::new(Type::Confirmable, code, 1).payload(payload);
    for part in path {
        m = m.option(N::URI_PATH, part);
    }
    for part in query {
        m = m.option(N::URI_QUERY, part);
    }
    m
}

fn ask(d: &mut Directory, m: &Message, sender: &Sender, now: u64) -> Option<Answer> {
    let Incoming::Request(r) = accept(&m.to_vec().ok()?, &Policy::default()) else {
        return None;
    };
    Some(d.handle(&r, sender, now))
}

fn lookup(d: &mut Directory, kind: &[u8], sender: &Sender, now: u64) -> usize {
    let m = request(Code::GET, &[b"rd-lookup", kind], &[], b"");
    let Some(Answer::Response(r)) = ask(d, &m, sender, now) else {
        panic!("a lookup without a filter always works");
    };
    let text = String::from_utf8(r.payload).expect("text");
    let all: Vec<_> = links(&text).collect();
    for link in &all {
        let link = link.expect("the directory writes only correct links");
        // The target of a resource is complete.
        assert!(kind == b"ep" || link.target.contains(':'));
    }
    all.len()
}

fuzz_target!(|data: &[u8]| {
    if let Ok(uri) = core::str::from_utf8(data).map(Uri::parse) {
        if let Ok(uri) = uri {
            assert_eq!(Uri::parse(&uri.to_string()), Ok(uri));
        }
    }
    let settings = Settings {
        max_registrations: 4,
        max_per_owner: 3,
        max_bytes: 8_000,
        keep_ms: 20_000,
        fresh: data.first().is_some_and(|b| b & 1 == 1),
    };
    let mut d = Directory::new(settings, 0);
    let (mut now, mut last) = (0, 0);
    let mut echo: Option<Vec<u8>> = None;
    for step in data.split(|b| *b == b'\n') {
        let Some((op, rest)) = step.split_first() else {
            continue;
        };
        let owner = [op >> 6 & 1];
        let sender = Sender {
            owner: &owner,
            base: ["coap://192.0.2.1", "coap://[fe80::1]"][usize::from(op >> 5 & 1)],
            link: (op >> 4 & 1 == 1).then_some(1),
        };
        let mut parts = rest.split(|b| *b == b'\t');
        let payload = parts.next().unwrap_or_default();
        let query: Vec<&[u8]> = parts.collect();
        let id = [b'0' + (op >> 3 & 1)];
        let mut m = match op & 7 {
            0 | 1 => request(Code::POST, &[b"rd"], &query, payload),
            2 => request(Code::POST, &[b"rd", &id], &query, payload),
            3 => request(Code::DELETE, &[b"rd", &id], &query, payload),
            4 => request(Code::GET, &[b"rd-lookup", b"res"], &query, payload),
            5 => request(Code::GET, &[b"rd-lookup", b"ep"], &query, payload),
            6 => request(Code::POST, &[b".well-known", b"rd"], &query, b""),
            _ => {
                now += payload.len() as u64 * 3_000;
                d.poll(last, now);
                last = now;
                continue;
            }
        };
        if let Some(echo) = &echo {
            m = m.option(N::ECHO, echo);
        }
        let r: Response = match ask(&mut d, &m, &sender, now) {
            Some(Answer::Response(r)) => r,
            Some(Answer::Fetch(simple)) => d.finish(simple, payload, &sender, now),
            _ => continue,
        };
        let new = r.options.iter().find(|(n, _)| *n == N::ECHO);
        echo = new.map(|(_, v)| v.clone()).or(echo);
        assert!(d.len() <= 4);
        assert!(lookup(&mut d, b"ep", &sender, now) <= d.len());
        lookup(&mut d, b"res", &sender, now);
    }
});
