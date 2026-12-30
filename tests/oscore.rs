//! RFC 8613 Appendix C test vectors, and attacks on the server side.
#![cfg(feature = "oscore")]

use coap_verified::oscore::{Algorithm, Binding, Context, Material, OscoreError, State};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use hex_literal::hex;

const SECRET: [u8; 16] = hex!("0102030405060708090a0b0c0d0e0f10");
const SALT: [u8; 8] = hex!("9e7ca92223786340");

fn context(salt: &[u8], sender: &[u8], recipient: &[u8], id: Option<&[u8]>, seq: u64) -> Context {
    let mut c = Context::new(&SECRET, salt, sender, recipient, id).unwrap();
    if seq > 0 {
        let state = State {
            sender_sequence: seq,
            ..State::default()
        };
        c.restore(state, [0; 8]);
        c.reserve(1 << 20);
    }
    c
}

fn client() -> Context {
    context(&SALT, &[], &[1], None, 20)
}

fn server() -> Context {
    context(&SALT, &[1], &[], None, 0)
}

fn policy() -> Policy {
    Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    }
}

fn outer(bytes: &[u8]) -> Request {
    match accept(bytes, &policy()) {
        Incoming::Request(r) => r,
        other => panic!("{other:?}"),
    }
}

/// Encrypts with our client. The result must be the exact bytes in the RFC.
#[test]
fn request_vectors_c4_c5_c6() {
    let cases: [(Context, Context, &[u8], &[u8]); 3] = [
        (
            client(),
            server(),
            &hex!("44015d1f00003974396c6f63616c686f737483747631"),
            &hex!("44025d1f00003974396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e"),
        ),
        (
            context(&[], &[0], &[1], None, 20),
            context(&[], &[1], &[0], None, 0),
            &hex!("440171c30000b932396c6f63616c686f737483747631"),
            &hex!("440271c30000b932396c6f63616c686f737463091400ff4ed339a5a379b0b8bc731fffb0"),
        ),
        (
            context(&SALT, &[], &[1], Some(&hex!("37cbf3210017a2d3")), 20),
            context(&SALT, &[1], &[], Some(&hex!("37cbf3210017a2d3")), 0),
            &hex!("44012f8eef9bbf7a396c6f63616c686f737483747631"),
            &hex!("44022f8eef9bbf7a396c6f63616c686f73746b19140837cbf3210017a2d3ff72cd7273fd331ac45cffbe55c3"),
        ),
    ];
    for (mut client, mut server, plain, protected) in cases {
        let (m, _) = client
            .protect_request(&Message::parse(plain).unwrap())
            .unwrap();
        assert_eq!(m.to_vec().unwrap(), protected);
        assert_eq!(client.state().sender_sequence, 21);
        let (inner, _) = server.open(&outer(protected), &policy()).unwrap();
        assert_eq!(
            (inner.method, inner.path()),
            (Code::GET, vec!["tv1".to_string()])
        );
    }
}

fn opened(server: &mut Context) -> (Request, Request, Binding) {
    let bytes = hex!("44025d1f00003974396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e");
    let request = outer(&bytes);
    let (inner, binding) = server.open(&request, &policy()).unwrap();
    (request, inner, binding)
}

#[test]
fn response_vectors_c7_c8() {
    let hello = Response::new(Code::CONTENT).payload(b"Hello World!");
    let mut server = server();
    let (request, _, mut binding) = opened(&mut server);
    let c7 = hex!("64445d1f0000397490ffdbaad1e9a7e7b2a813d3c31524378303cdafae119106");
    let c8 = hex!("64445d1f00003974920100ff4d4c13669384b67354b2b6175ff4b8658c666a6cf88e");
    let mut client = client();
    let plain = hex!("44015d1f00003974396c6f63616c686f737483747631");
    let (_, mut sent) = client
        .protect_request(&Message::parse(&plain).unwrap())
        .unwrap();
    // The second response to one request must use its own nonce. That is vector 8.
    for expected in [&c7[..], &c8[..]] {
        let sealed = server.seal(&mut binding, &hello);
        assert_eq!(request.context.reply(&sealed, &policy(), 0), expected);
        let got = client
            .unprotect_response(&mut sent, &Message::parse(expected).unwrap())
            .unwrap();
        assert_eq!(
            (got.code, &got.payload[..]),
            (Code::CONTENT, &b"Hello World!"[..])
        );
    }
    assert_eq!(server.state().sender_sequence, 1);
}

#[test]
fn replayed_and_changed_messages_are_refused() {
    let mut server = server();
    let (request, _, _) = opened(&mut server);
    let r = server.open(&request, &policy()).unwrap_err();
    assert_eq!(
        (r.code, &r.payload[..]),
        (Code::UNAUTHORIZED, &b"replay detected"[..])
    );

    // Every single-bit change after the token must fail, and must not move the window.
    let plain = Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"tv1");
    let (m, _) = client().protect_request(&plain).unwrap();
    let bytes = m.to_vec().unwrap();
    let mut fresh = self::server();
    for bit in 32..bytes.len() * 8 {
        let mut bad = bytes.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        if let Incoming::Request(r) = accept(&bad, &policy()) {
            if r.option(N::OSCORE).is_some() {
                assert!(fresh.open(&r, &policy()).is_err(), "bit {bit}");
            }
        }
    }
    assert_eq!(fresh.state(), State::default());
    assert!(fresh.open(&outer(&bytes), &policy()).is_ok());
}

#[test]
fn replay_window_accepts_reordering_one_time() {
    let mut client = context(&SALT, &[], &[1], None, 0);
    let mut server = server();
    let plain = Message::new(Type::Confirmable, Code::GET, 1);
    let all: Vec<_> = (0..80)
        .map(|_| outer(&client.protect_request(&plain).unwrap().0.to_vec().unwrap()))
        .collect();
    let mut ok = |i: usize| server.open(&all[i], &policy()).is_ok();
    assert!(ok(40) && ok(9) && ok(39) && ok(10));
    assert!(!ok(40) && !ok(9) && !ok(8) && !ok(39));
    assert!(ok(79) && !ok(40) && !ok(47) && ok(48) && ok(78) && !ok(78));
}

#[test]
fn a_proxy_cannot_change_the_request() {
    let plain = Message::new(Type::Confirmable, Code::PUT, 1)
        .option(N::URI_PATH, b"lock")
        .payload(b"closed");
    let (m, _) = client().protect_request(&plain).unwrap();
    assert_eq!(m.code, Code::POST);
    assert!(!m.payload.windows(6).any(|w| w == b"closed"));
    // The proxy adds a path, a query and an observation outside. All must be ignored.
    let m = m
        .option(N::URI_PATH, b"door")
        .option(N::URI_QUERY, b"x=1")
        .option(N::OBSERVE, &[]);
    let (inner, _) = server()
        .open(&outer(&m.to_vec().unwrap()), &policy())
        .unwrap();
    assert_eq!(
        (inner.method, inner.path()),
        (Code::PUT, vec!["lock".to_string()])
    );
    assert!(inner.query().is_empty() && inner.option(N::OBSERVE).is_none());
}

#[test]
fn errors_inside_are_encrypted_and_errors_outside_are_not() {
    let unknown = Message::new(Type::Confirmable, Code::GET, 1).option(9999, b"");
    let mut c = client();
    let (m, mut binding) = c.protect_request(&unknown).unwrap();
    let r = server()
        .open(&outer(&m.to_vec().unwrap()), &policy())
        .unwrap_err();
    assert_eq!(r.code, Code::CHANGED);
    let mut reply = Message::new(Type::Acknowledgement, r.code, 1).payload(&r.payload);
    reply.options = r.options;
    let inner = c.unprotect_response(&mut binding, &reply).unwrap();
    assert_eq!(inner.code, Code::BAD_OPTION);

    let cases: [(&[u8], Code); 6] = [
        (&[], Code::BAD_OPTION),
        (&[0], Code::BAD_OPTION),
        (&[0x29, 1], Code::BAD_OPTION),
        (&[0x0e, 1, 2, 3, 4, 5, 6], Code::BAD_OPTION),
        (&[0x0a, 0, 1], Code::BAD_OPTION),
        (&[0x09, 1, 7], Code::UNAUTHORIZED),
    ];
    for (option, code) in cases {
        let m = Message::new(Type::Confirmable, Code::POST, 1)
            .option(N::OSCORE, option)
            .payload(&[0; 20]);
        let r = server()
            .open(&outer(&m.to_vec().unwrap()), &policy())
            .unwrap_err();
        assert_eq!(r.code, code, "{option:?}");
    }
}

#[test]
fn limits() {
    let new = |a: &[u8], b: &[u8]| Context::new(&SECRET, &[], a, b, None).err();
    assert_eq!(new(&[1], &[1]), Some(OscoreError::InvalidId));
    assert_eq!(new(&[1; 8], &[1]), Some(OscoreError::InvalidId));
    let plain = Message::new(Type::Confirmable, Code::GET, 1);
    let mut last = context(&SALT, &[], &[1], None, (1 << 40) - 1);
    let (m, _) = last.protect_request(&plain).unwrap();
    assert!(server()
        .open(&outer(&m.to_vec().unwrap()), &policy())
        .is_ok());
    assert_eq!(
        last.protect_request(&plain).unwrap_err(),
        OscoreError::SequenceExhausted
    );
    let proxy = plain.option(N::PROXY_URI, b"coap://a/../%2e%2e/b#c");
    assert_eq!(
        client().protect_request(&proxy).unwrap_err(),
        OscoreError::ProxyUri
    );
    let large = Message::new(Type::Confirmable, Code::PUT, 1).payload(&[0; 1 << 16]);
    assert_eq!(
        client().protect_request(&large).unwrap_err(),
        OscoreError::EncryptionFailed
    );
    assert!(!format!("{:?}", client()).contains("key"));
}

fn values(options: &[(u16, Vec<u8>)], number: u16) -> Vec<&[u8]> {
    let found = options.iter().filter(|(n, _)| *n == number);
    found.map(|(_, v)| &v[..]).collect()
}

/// The example of section 4.1.3.3, and options that have less priority than Proxy-Uri.
#[test]
fn a_proxy_sees_the_server_but_not_the_path() {
    let request = Message::new(Type::Confirmable, Code::GET, 1)
        .option(N::URI_HOST, b"other")
        .option(N::URI_PORT, &[1])
        .option(N::URI_PATH, b"other")
        .option(N::URI_QUERY, b"other")
        .option(N::PROXY_URI, b"coap://example.com/resource?q=1")
        .option(N::ACCEPT, b"");
    let (sent, _) = client().protect_request(&request).unwrap();
    assert_eq!(values(&sent.options, N::PROXY_URI), [b"coap://example.com"]);
    for hidden in [
        N::URI_HOST,
        N::URI_PORT,
        N::URI_PATH,
        N::URI_QUERY,
        N::ACCEPT,
    ] {
        assert!(values(&sent.options, hidden).is_empty(), "{hidden}");
    }
    let on_the_way = sent.to_vec().unwrap();
    assert!(!on_the_way.windows(8).any(|w| w == b"resource"));

    // The proxy removes Proxy-Uri.
    let mut arrived = sent;
    arrived.options.retain(|(n, _)| *n != N::PROXY_URI);
    let arrived = outer(&arrived.to_vec().unwrap());
    let (inner, _) = server().open(&arrived, &policy()).unwrap();
    assert_eq!(
        (inner.path(), inner.query()),
        (vec!["resource".into()], vec!["q=1".into()])
    );
    assert!(inner.option(N::ACCEPT).is_some());

    let uri = b"coap://[2001:db8::1]:61616/a?b";
    let request = Message::new(Type::Confirmable, Code::GET, 1).option(N::PROXY_URI, uri);
    let (sent, _) = client().protect_request(&request).unwrap();
    let address = values(&sent.options, N::PROXY_URI);
    assert_eq!(address, [b"coap://[2001:db8::1]:61616"]);
}

/// A server that is not a proxy refuses the option, also if it is only outside.
#[test]
fn a_server_refuses_proxy_uri_with_oscore() {
    let request = Message::new(Type::Confirmable, Code::GET, 1).option(N::PROXY_URI, b"coap://a/b");
    let (sent, _) = client().protect_request(&request).unwrap();
    assert!(!matches!(
        accept(&sent.to_vec().unwrap(), &policy()),
        Incoming::Request(_)
    ));
}

#[cfg(feature = "algorithms")]
#[test]
fn each_algorithm_protects_both_directions() {
    let request = Message::new(Type::Confirmable, Code::POST, 1)
        .option(N::URI_PATH, b"door")
        .payload(b"open");
    let mut seen = std::collections::BTreeSet::new();
    for algorithm in Algorithm::ALL {
        let make = |a, own: &[u8], other: &[u8]| {
            Context::with_algorithm(a, &SECRET, &SALT, own, other, None).unwrap()
        };
        let (mut client, mut server) = (make(algorithm, &[], &[1]), make(algorithm, &[1], &[]));
        let (sent, mut binding) = client.protect_request(&request).unwrap();
        // Tag: 8 or 16 bytes. Code, option, marker and payload: 11 bytes.
        let long = algorithm.nonce_len() == 12 || matches!(algorithm.id(), 30 | 31);
        assert_eq!(
            sent.payload.len(),
            if long { 27 } else { 19 },
            "{algorithm:?}"
        );
        assert!(seen.insert(sent.payload.clone()));

        for i in 0..sent.payload.len() {
            let mut changed = sent.clone();
            changed.payload[i] ^= 1;
            let changed = outer(&changed.to_vec().unwrap());
            assert!(
                server.open(&changed, &policy()).is_err(),
                "{algorithm:?} {i}"
            );
        }
        let arrived = outer(&sent.to_vec().unwrap());
        for other in Algorithm::ALL.into_iter().filter(|a| *a != algorithm) {
            assert!(make(other, &[1], &[]).open(&arrived, &policy()).is_err());
        }
        let (inner, mut bound) = server.open(&arrived, &policy()).unwrap();
        assert_eq!(
            (inner.path(), &inner.payload[..]),
            (vec!["door".into()], &b"open"[..])
        );

        // The first response has the nonce of the request, and the second has its own.
        for text in [b"one", b"two"] {
            let sealed = server.seal(&mut bound, &Response::content(0, text));
            let answer = Message {
                code: sealed.code,
                options: sealed.options,
                payload: sealed.payload,
                ..request.clone()
            };
            let opened = client.unprotect_response(&mut binding, &answer).unwrap();
            assert_eq!(opened.payload, text);
        }
    }
}

#[test]
fn an_algorithm_sets_the_length_of_the_ids() {
    for algorithm in Algorithm::ALL {
        assert_eq!(Algorithm::from_id(algorithm.id().into()), Some(algorithm));
        let make = |id: &[u8]| {
            Context::with_algorithm(algorithm, &SECRET, &SALT, id, &[1], None).map(|_| ())
        };
        let longest = algorithm.nonce_len() - 6;
        let available = cfg!(feature = "algorithms") || algorithm == Algorithm::default();
        let expected = if available {
            Ok(())
        } else {
            Err(OscoreError::UnknownAlgorithm)
        };
        assert_eq!(make(&vec![7; longest]), expected);
        assert_eq!(make(&vec![7; longest + 1]), Err(OscoreError::InvalidId));
    }
    assert_eq!(Algorithm::from_id(2), None);
}

#[test]
fn the_material_of_a_token_names_its_algorithm() {
    let mut material = Material::new(b"1", &SECRET);
    for algorithm in Algorithm::ALL {
        material.algorithm = algorithm;
        assert_eq!(
            Material::from_value(&material.to_value()),
            Some(material.clone())
        );
    }
}

/// A program can use the AES hardware of its chip.
#[test]
fn the_cipher_can_be_replaced() {
    use coap_verified::oscore::{Cipher, SoftwareAes};
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

    static CALLS: AtomicU32 = AtomicU32::new(0);
    struct Chip(SoftwareAes);
    impl Cipher for Chip {
        fn new(algorithm: Algorithm, key: &[u8]) -> Option<Self> {
            SoftwareAes::new(algorithm, key).map(Self)
        }
        fn encrypt(&self, nonce: &[u8], aad: &[u8], text: &[u8]) -> Option<Vec<u8>> {
            CALLS.fetch_add(1, Relaxed);
            self.0.encrypt(nonce, aad, text)
        }
        fn decrypt(&self, _: &[u8], _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }
    let request = Message::new(Type::Confirmable, Code::GET, 1).option(11, b"a");
    let mut chip =
        Context::<Chip>::with_cipher(Algorithm::default(), &SECRET, &[], &[1], &[2], None).unwrap();
    let mut software = Context::new(&SECRET, &[], &[1], &[2], None).unwrap();
    let (a, mut binding) = chip.protect_request(&request).unwrap();
    assert_eq!(a, software.protect_request(&request).unwrap().0);
    assert_eq!(CALLS.load(Relaxed), 1);
    // A cipher that refuses must stop the message.
    let answer = Message::new(Type::Acknowledgement, Code::CHANGED, 1)
        .option(9, b"")
        .payload(&[0; 20]);
    let e = chip.unprotect_response(&mut binding, &answer).unwrap_err();
    assert_eq!(e, OscoreError::DecryptionFailed);
}

/// RFC 8613 section 8.4: inner options follow the rules of CoAP too.
#[test]
fn an_unknown_critical_option_inside_a_response_is_refused() {
    let request = Message::new(Type::Confirmable, Code::GET, 1);
    for (option, accepted) in [(65001, false), (65000, true)] {
        let mut client = Context::new(&SECRET, &[], &[1], &[2], None).unwrap();
        let mut server = Context::new(&SECRET, &[], &[2], &[1], None).unwrap();
        let (sent, mut binding) = client.protect_request(&request).unwrap();
        let policy = Policy {
            recognize: vec![N::OSCORE],
            ..Policy::default()
        };
        let Incoming::Request(outer) = accept(&sent.to_vec().unwrap(), &policy) else {
            panic!()
        };
        let (_, mut binding2) = server.open(&outer, &policy).unwrap();
        let answer = Response::new(Code::CONTENT).option(option, b"x");
        let sealed = server.seal(&mut binding2, &answer);
        let bytes = outer.context.reply(&sealed, &policy, 1);
        let message = Message::parse(&bytes).unwrap();
        assert_eq!(
            client.unprotect_response(&mut binding, &message).is_ok(),
            accepted
        );
    }
}

/// A proxy can add or remove the outer Observe option. An observation needs both.
#[test]
fn an_observation_needs_the_option_inside_and_outside() {
    let plain = Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"t");
    for (inside, outside) in [(true, true), (true, false), (false, true), (false, false)] {
        let (mut client, mut server) = (client(), server());
        let mut m = plain.clone();
        if inside {
            m = m.option(N::OBSERVE, b"");
        }
        let (mut m, _) = client.protect_request(&m).unwrap();
        m.options.retain(|(n, _)| *n != N::OBSERVE);
        if outside {
            m = m.option(N::OBSERVE, b"");
        }
        let (r, _) = server
            .open(&outer(&m.to_vec().unwrap()), &policy())
            .unwrap();
        let found = r.option(N::OBSERVE).is_some();
        assert_eq!(found, inside && outside, "{inside} {outside}");
    }
}

/// The IDs in the option of a message: missing, wrong, and at the limit of 7 bytes.
#[test]
fn ids_in_messages_are_checked() {
    let get = Message::new(Type::Confirmable, Code::GET, 1);
    let edit = |m: &Message, f: &dyn Fn(&mut Vec<u8>)| {
        let mut m = m.clone();
        let option = m.options.iter_mut().find(|(n, _)| *n == N::OSCORE);
        f(&mut option.unwrap().1);
        m
    };
    let (mut c, mut s) = (client(), server());
    let (m, mut binding) = c.protect_request(&get).unwrap();
    let text = |r: Response| String::from_utf8(r.payload).unwrap();
    // Without an ID (flag 8), and without a sequence number.
    for bad in [
        edit(&m, &|o| o[0] &= !8),
        edit(&m, &|o| {
            let len = 1 + usize::from(o[0] & 7);
            o[0] &= !7;
            o.drain(1..len);
        }),
    ] {
        let r = s.open(&outer(&bad.to_vec().unwrap()), &policy());
        assert_eq!(text(r.unwrap_err()), OscoreError::InvalidOption.to_string());
    }
    let (_, mut b) = s.open(&outer(&m.to_vec().unwrap()), &policy()).unwrap();
    let r = s.seal(&mut b, &Response::content(0, b"ok"));
    let mut answer = Message::new(Type::Acknowledgement, r.code, 1).payload(&r.payload);
    answer.options = r.options;
    // A response can name its sender. It must be the right one.
    let wrong = edit(&answer, &|o| *o = vec![8, 9]);
    assert_eq!(
        c.unprotect_response(&mut binding, &wrong),
        Err(OscoreError::UnknownContext)
    );
    let right = edit(&answer, &|o| *o = vec![8, 1]);
    let opened = c.unprotect_response(&mut binding, &right).unwrap();
    assert_eq!(opened.payload, b"ok");

    let new =
        |id: &[u8], context: &[u8]| Context::new(b"key", b"", id, b"x", Some(context)).is_ok();
    assert!(new(&[1; 7], &[1; 200]));
    assert!(!new(&[1; 8], &[1; 200]));
    assert!(!new(&[1; 7], &[1; 201]));
}

/// A damaged number near the end must stop the sender. It must not become a small number that was used before.
#[test]
fn a_reservation_never_goes_back() {
    for start in [0, (1 << 40) - 2, 1 << 40, u64::MAX - 5, u64::MAX] {
        let mut c = client();
        let damaged = State {
            sender_sequence: start,
            ..State::default()
        };
        c.restore(damaged, [1; 8]);
        let saved = c.reserve(100);
        assert!(saved.sender_sequence >= start, "{start}: {saved:?}");
        let sent = (0..5)
            .filter(|_| {
                let m = Message::new(Type::Confirmable, Code::GET, 1);
                c.protect_request(&m).is_ok()
            })
            .count();
        let expected = match start {
            0 => 5,
            // RFC 8613 section 7.2.1: 2^40 - 1 is the last number.
            n if n < 1 << 40 => 2,
            _ => 0,
        };
        assert_eq!(sent, expected, "{start}");
    }
}

fn sent(m: &Message) -> Request {
    outer(&m.to_vec().unwrap())
}

fn received(r: &Response) -> Message {
    let mut m = Message::new(Type::Acknowledgement, r.code, 1);
    m.options.clone_from(&r.options);
    m.payload.clone_from(&r.payload);
    m
}

/// Each block of an upload can arrive at a different server.
#[test]
fn servers_share_the_blocks_of_an_upload() {
    let mut device = client();
    let block = |num: u8, more: u8| {
        Message::new(Type::Confirmable, Code::PUT, num.into())
            .option(N::URI_PATH, b"firmware")
            .option(N::BLOCK1, &[num << 4 | more << 3])
            .payload(&[num; 16])
    };
    // Without `accept_blocks`, a block never reaches the handler as if it were the full body.
    let (m, _) = device.protect_request(&block(0, 1)).unwrap();
    let claim = server().open_shared(State::default(), &sent(&m), &Policy::default(), 1);
    assert!(claim.result.is_err());

    let mut stored = claim.save.unwrap();
    for (num, more) in [(0, 1), (1, 1), (2, 0)] {
        let mut any = server();
        any.accept_blocks();
        let (m, mut mine) = device.protect_request(&block(num, more)).unwrap();
        let claim = any.open_shared(stored, &sent(&m), &Policy::default(), 1);
        stored = claim.save.unwrap();
        let (r, mut binding) = claim.result.unwrap();
        let b = r.block1().unwrap();
        assert_eq!((b.num(), b.more()), (num.into(), more == 1));
        assert_eq!(r.payload, [num; 16]);
        let code = if more == 1 {
            Code::CONTINUE
        } else {
            Code::CHANGED
        };
        let reply = any.seal(&mut binding, &Response::new(code));
        let m = device
            .unprotect_response(&mut mine, &received(&reply))
            .unwrap();
        assert_eq!(m.code, code);
        let echoed = m.options.iter().find(|(n, _)| *n == N::BLOCK1).unwrap();
        assert_eq!(echoed.1, [num << 4 | more << 3]);
    }
}

/// An attacker holds back datagrams to join the start of one upload and the end of another (IETF draft,
/// section 2.5). The server must use `upload_key` and the offset, as `accept_blocks` says.
#[test]
fn blocks_of_two_uploads_do_not_mix_between_servers() {
    let mut device = client();
    let block = |mid: u16, num: u8, more: u8, tag: u8| {
        Message::new(Type::Confirmable, Code::PUT, mid)
            .option(N::URI_PATH, b"valve")
            .option(N::BLOCK1, &[num << 4 | more << 3])
            .option(N::REQUEST_TAG, &[tag])
            .payload(&[tag; 16])
    };
    let mut seal = |m: Message| device.protect_request(&m).unwrap().0;
    let open_first = seal(block(1, 0, 1, b'a'));
    let _close_first_held = seal(block(2, 0, 1, b'b'));
    let close_last = seal(block(3, 1, 0, b'b'));

    let mut stored = State::default();
    let mut upload = None;
    let mut accepted = Vec::new();
    for m in [open_first, close_last] {
        let mut any = server();
        any.accept_blocks();
        let claim = any.open_shared(stored, &sent(&m), &Policy::default(), 1);
        stored = claim.save.unwrap();
        let (r, _) = claim.result.unwrap();
        let b = r.block1().unwrap();
        let joins = match &mut upload {
            _ if b.num() == 0 => {
                upload = Some((r.upload_key(), r.payload.clone()));
                true
            }
            Some((key, body)) if *key == r.upload_key() && b.num() as usize * 16 == body.len() => {
                body.extend_from_slice(&r.payload);
                true
            }
            _ => false,
        };
        accepted.push(joins);
    }
    assert_eq!(accepted, [true, false]);
}

/// Any server can send the next notification, and no number is used two times.
#[test]
fn servers_share_an_observation() {
    let mut device = client();
    let get = Message::new(Type::Confirmable, Code::GET, 1)
        .option(N::OBSERVE, &[])
        .option(N::URI_PATH, b"door");
    let (m, mut mine) = device.protect_request(&get).unwrap();
    let mut first = server();
    let claim = first.open_shared(State::default(), &sent(&m), &Policy::default(), 1);
    let mut stored = claim.save.unwrap();
    let (inner, mut binding) = claim.result.unwrap();
    let piv = binding.piv().to_vec();
    let state = |text: &[u8]| {
        Response::new(Code::CONTENT)
            .option(N::OBSERVE, &[])
            .payload(text)
    };
    let mut replies = vec![first.seal(&mut binding, &state(b"0"))];
    for text in [b"1", b"2", b"3"] {
        let mut any = server();
        let (next, mut binding) = any.claim_notification(stored, &piv, &inner).unwrap();
        assert_ne!(next, stored);
        stored = next;
        replies.push(any.seal(&mut binding, &state(text)));
        // One claim is one number.
        let extra = any.seal(&mut binding, &state(b"x"));
        assert_eq!(extra.code, Code::INTERNAL_SERVER_ERROR);
    }
    let numbers: std::collections::BTreeSet<_> = replies
        .iter()
        .map(|r| {
            r.options
                .iter()
                .find(|(n, _)| *n == N::OSCORE)
                .unwrap()
                .1
                .clone()
        })
        .collect();
    assert_eq!(numbers.len(), 4);
    for (n, r) in replies.iter().enumerate() {
        let m = device.unprotect_response(&mut mine, &received(r)).unwrap();
        assert_eq!(m.payload, n.to_string().as_bytes());
    }
    // An old notification does not count again.
    let old = device.unprotect_response(&mut mine, &received(&replies[1]));
    assert_eq!(old, Err(OscoreError::Replay));
    // The numbers end, they never start again.
    let used_up = State {
        sender_sequence: 1 << 40,
        ..stored
    };
    assert!(server().claim_notification(used_up, &piv, &inner).is_none());
    assert!(server().claim_notification(stored, &[], &inner).is_none());
}

/// An inner option error seals a 4.00 response with the request nonce, so the replay window must
/// reject that request both before and after crash recovery with a real client.
#[test]
fn a_refused_inner_request_never_repeats_its_nonce() {
    let (mut device, mut srv) = (client(), server());
    let saved = srv.reserve(4);
    let bad = Message::new(Type::Confirmable, Code::POST, 1).option(N::URI_PATH, &[0xff]);
    let (m, mut mine) = device.protect_request(&bad).unwrap();
    let sealed_err = srv.open(&sent(&m), &policy()).unwrap_err();
    let reply = device
        .unprotect_response(&mut mine, &received(&sealed_err))
        .unwrap();
    assert_eq!(reply.code, Code::BAD_REQUEST);

    // Immediate replay is rejected unencrypted without reusing the request nonce.
    let replay = srv.open(&sent(&m), &policy()).unwrap_err();
    assert_eq!(replay.code, Code::UNAUTHORIZED);
    assert!(replay.options.iter().all(|(n, _)| *n != N::OSCORE));

    // After power loss without saved `received`, Echo recovery advances the window past `m`.
    let echo = [0x42; 8];
    srv = server();
    srv.restore(saved, echo);
    srv.reserve(4);
    let next = Message::new(Type::Confirmable, Code::GET, 2)
        .option(N::URI_PATH, b"ok")
        .option(N::ECHO, &echo);
    let (next_m, _) = device.protect_request(&next).unwrap();
    assert!(srv.open(&sent(&next_m), &policy()).is_ok());

    let post_recovery_replay = srv.open(&sent(&m), &policy()).unwrap_err();
    assert_eq!(post_recovery_replay.code, Code::UNAUTHORIZED);
    assert!(post_recovery_replay
        .options
        .iter()
        .all(|(n, _)| *n != N::OSCORE));
}

/// What waits in the store of a cloud is not readable there, and does not move.
#[test]
fn stored_data_is_encrypted_and_bound_to_its_place() {
    use coap_verified::oscore::StoreCipher;
    let c = StoreCipher::new(&SECRET, &SALT, b"door");
    let sealed = c.seal(&[9; 13], b"slot 1", b"firmware").unwrap();
    assert!(!sealed.windows(8).any(|w| w == b"firmware"));
    assert_eq!(c.open(b"slot 1", &sealed).unwrap(), b"firmware");
    assert_eq!(c.open(b"slot 2", &sealed), None);
    let other = StoreCipher::new(&SECRET, &SALT, b"gate");
    assert_eq!(other.open(b"slot 1", &sealed), None);
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert_eq!(c.open(b"slot 1", &bad), None);
        assert_eq!(c.open(b"slot 1", &sealed[..i]), None);
    }
}

/// The outer message always has a payload. The rule is for the code inside.
#[test]
fn a_payload_without_a_meaning_is_ignored_inside_oscore() {
    for (method, code, none) in [
        (Code::GET, Code::VALID, true),
        (Code::DELETE, Code::VALID, true),
        (Code::POST, Code::CONTENT, false),
    ] {
        let (mut client, mut server) = (client(), server());
        let m = Message::new(Type::Confirmable, method, 1).payload(b"x");
        let (sent, mut binding) = client.protect_request(&m).unwrap();
        let outer = outer(&sent.to_vec().unwrap());
        let (inner, mut binding2) = server.open(&outer, &policy()).unwrap();
        assert_eq!(inner.payload.is_empty(), none, "{method}");
        let sealed = server.seal(&mut binding2, &Response::new(code).payload(b"x"));
        let answer = Message::parse(&outer.context.reply(&sealed, &policy(), 1)).unwrap();
        let answer = client.unprotect_response(&mut binding, &answer).unwrap();
        assert_eq!(answer.payload.is_empty(), none, "{code}");
    }
}

/// A client that asks for the next block of an answer must not start the command again.
/// Asks for the first block, and then for each next one. Returns the body and how often it ran.
fn all_blocks(method: Code, device: &mut Context, server: &mut Context) -> (Vec<u8>, usize) {
    let (mut body, mut runs) = (Vec::new(), 0);
    for num in 0u8..6 {
        let mut ask = Message::new(Type::Confirmable, method, num.into()).option(N::URI_PATH, b"a");
        if num > 0 {
            ask = ask.option(N::BLOCK2, &[num << 4 | 5]);
        }
        let (m, mut mine) = device.protect_request(&ask).unwrap();
        let reply = match server.open(&sent(&m), &Policy::default()) {
            Ok((_, mut binding)) => {
                runs += 1;
                server.seal(&mut binding, &Response::content(0, &[7; 3000]))
            }
            Err(reply) => reply,
        };
        let m = device
            .unprotect_response(&mut mine, &received(&reply))
            .unwrap();
        assert_eq!(m.code, Code::CONTENT);
        body.extend(m.payload);
    }
    (body, runs)
}

#[test]
fn a_command_with_a_large_answer_runs_one_time() {
    for (method, times) in [(Code::GET, 6), (Code::POST, 1), (Code::DELETE, 1)] {
        let (mut device, mut server) = (client(), server());
        let (body, runs) = all_blocks(method, &mut device, &mut server);
        assert_eq!((body, runs), (vec![7; 3000], times), "{method:?}");
    }
}

#[test]
fn a_later_block_of_a_command_never_runs_it() {
    let (mut device, mut server) = (client(), server());
    let mut ask = |path: &[u8], block: &[u8], tag: Option<&[u8]>| {
        let mut m = Message::new(Type::Confirmable, Code::POST, 1)
            .option(N::URI_PATH, path)
            .option(N::BLOCK2, block);
        if let Some(tag) = tag {
            m = m.option(N::ETAG, tag);
        }
        let (m, mut mine) = device.protect_request(&m).unwrap();
        let reply = match server.open(&sent(&m), &Policy::default()) {
            Ok((_, mut b)) => server.seal(
                &mut b,
                &Response::content(0, &[path[0]; 1000]).option(N::ETAG, path),
            ),
            Err(reply) => reply,
        };
        device
            .unprotect_response(&mut mine, &received(&reply))
            .unwrap()
    };
    let second = [1 << 4 | 5];
    assert_eq!(
        ask(b"x", &second, None).code,
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    assert_eq!(ask(b"x", &[5], None).payload, [b'x'; 512]);
    assert_eq!(ask(b"y", &[5], None).payload, [b'y'; 512]);
    // Two answers wait at the same time.
    assert_eq!(ask(b"x", &second, Some(b"x")).payload, [b'x'; 488]);
    assert_eq!(ask(b"y", &second, None).payload, [b'y'; 488]);
    assert_eq!(
        ask(b"x", &second, Some(b"z")).code,
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    // Only the last 8 stay.
    for _ in 0..8 {
        ask(b"z", &[5], None);
    }
    assert_eq!(
        ask(b"x", &second, None).code,
        Code::REQUEST_ENTITY_INCOMPLETE
    );
}
