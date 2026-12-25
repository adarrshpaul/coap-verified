//! Hostile clients and hostile servers on both sides of the proxy. The fuzzer chooses each field.
#![no_main]
use std::collections::BTreeMap;

use coap_verified::proxy::{Action, Proxy, Settings};
use coap_verified::uri::Uri;
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

const TYPES: [Type; 4] = [
    Type::Confirmable,
    Type::NonConfirmable,
    Type::Acknowledgement,
    Type::Reset,
];

fuzz_target!(|data: &[u8]| {
    let mut data = data.iter().copied();
    let mut byte = || data.next();
    let mut settings = Settings {
        max_cache_entries: 3,
        max_cache_bytes: 2000,
        max_servers: 2,
        ..Settings::default()
    };
    settings.endpoint.max_body = 4096;
    settings.endpoint.max_observers = 3;
    settings.endpoint.verify_addresses = byte().unwrap_or(0) & 1 == 1;
    let mut proxy = Proxy::<u8, u8>::new(settings, 1);
    let mut now = 0;
    // The last requests to each server, and the last message ID to each client.
    let mut asked: BTreeMap<u8, Message> = BTreeMap::new();
    let mut told: BTreeMap<u8, u16> = BTreeMap::new();

    while let Some(op) = byte() {
        let who = op >> 3 & 3;
        match op & 7 {
            0 => {
                now += u64::from(byte().unwrap_or(0)) * 500;
                proxy.poll(now);
                assert!(proxy.next_deadline().is_none_or(|at| at > now));
            }
            1 => {
                let raw: Vec<u8> = (0..byte().unwrap_or(0)).map_while(|_| byte()).collect();
                if op >> 7 == 1 {
                    proxy.receive_client(who, &raw, now);
                } else {
                    proxy.receive_server(who, &raw, now);
                }
            }
            2..=4 => {
                let kind = byte().unwrap_or(0);
                let codes = [Code::GET, Code::FETCH, Code::PUT, Code::POST];
                let mut m = Message::new(
                    TYPES[usize::from(kind & 1)],
                    codes[usize::from(kind >> 1 & 3)],
                    byte().unwrap_or(0).into(),
                );
                m.token = vec![kind >> 3 & 1];
                let host = [b'a' + (kind >> 4 & 3)];
                let path = [b'x' + (kind >> 6 & 1)];
                m = m
                    .option(N::PROXY_SCHEME, b"coap")
                    .option(N::URI_HOST, &host)
                    .option(N::URI_PATH, &path);
                let some = [
                    N::OBSERVE,
                    N::ETAG,
                    N::BLOCK1,
                    N::BLOCK2,
                    N::HOP_LIMIT,
                    N::OSCORE,
                ];
                for number in some {
                    let choice = byte().unwrap_or(0);
                    if choice & 3 == 1 {
                        m = m.option(number, &[choice >> 2]);
                    }
                }
                m.payload = vec![1; usize::from(byte().unwrap_or(0))];
                if let Ok(bytes) = m.to_vec() {
                    proxy.receive_client(who, &bytes, now);
                }
            }
            5 => {
                let id = told.get(&who).copied().unwrap_or(0);
                let m = Message::new(TYPES[2 + usize::from(op >> 7)], Code::EMPTY, id);
                proxy.receive_client(who, &m.to_vec().unwrap(), now);
            }
            _ => {
                let Some(last) = asked.get(&who) else {
                    continue;
                };
                let codes = [
                    Code::CONTENT,
                    Code::VALID,
                    Code::CHANGED,
                    Code::CONTINUE,
                    Code::UNAUTHORIZED,
                    Code::NOT_FOUND,
                    Code::HOP_LIMIT_REACHED,
                    Code::TOO_MANY_REQUESTS,
                ];
                let t = TYPES[usize::from(op >> 5 & 3)];
                let id = if matches!(t, Type::Acknowledgement | Type::Reset) {
                    last.message_id.0
                } else {
                    byte().unwrap_or(0).into()
                };
                let mut m = Message::new(t, codes[usize::from(byte().unwrap_or(0) & 7)], id);
                if t == Type::Reset {
                    m.code = Code::EMPTY;
                } else {
                    m = m.token(&last.token);
                    let some = [
                        N::ETAG,
                        N::OBSERVE,
                        N::MAX_AGE,
                        N::BLOCK2,
                        N::BLOCK1,
                        N::ECHO,
                    ];
                    for number in some {
                        let choice = byte().unwrap_or(0);
                        if choice & 1 == 1 {
                            m = m.option(number, &[choice >> 1]);
                        }
                    }
                    m.payload = vec![b'a'; usize::from(byte().unwrap_or(0))];
                }
                if let Ok(bytes) = m.to_vec() {
                    proxy.receive_server(who, &bytes, now);
                }
            }
        }
        while let Some(action) = proxy.action() {
            match action {
                Action::ToClient(who, bytes) => {
                    let m = Message::parse(&bytes).expect("a correct message for the client");
                    assert!(!m.code.is_request());
                    told.insert(who, m.message_id.0);
                }
                Action::ToServer(who, bytes) => {
                    let m = Message::parse(&bytes).expect("a correct message for the server");
                    let has = |n: u16| m.options.iter().any(|(number, _)| *number == n);
                    assert!(!has(N::PROXY_SCHEME) && !has(N::PROXY_URI));
                    if m.code.is_request() {
                        let end = N::HOP_LIMIT;
                        assert!(m.options.iter().any(|(n, v)| *n == end && v[..] != [0]));
                        asked.insert(who, m);
                    }
                }
                Action::Request(id, request, Some(Uri { host, .. })) => {
                    let server = host.as_bytes()[0] & 3;
                    proxy.forward(id, &request, server, now);
                }
                Action::Request(id, _, None) => {
                    let r = coap_verified::server::Response::new(Code::NOT_FOUND);
                    proxy.complete(id, &r, now);
                }
            }
        }
    }
    // Without more datagrams, all work ends: nothing repeats for ever.
    for _ in 0..10_000 {
        let Some(at) = proxy.next_deadline() else {
            return;
        };
        now = now.max(at);
        proxy.poll(now);
        while proxy.action().is_some() {}
    }
    panic!("the proxy does not come to rest");
});
