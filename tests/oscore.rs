//! RFC 8613 Appendix C test vectors, and attacks on the server side.
#![cfg(feature = "oscore")]

use coap_verified::oscore::{Binding, Context, OscoreError, State};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use hex_literal::hex;

const SECRET: [u8; 16] = hex!("0102030405060708090a0b0c0d0e0f10");
const SALT: [u8; 8] = hex!("9e7ca92223786340");

fn context(salt: &[u8], sender: &[u8], recipient: &[u8], id: Option<&[u8]>, seq: u64) -> Context {
    let mut c = Context::new(&SECRET, salt, sender, recipient, id).unwrap();
    c.restore(State {
        sender_sequence: seq,
        ..State::default()
    });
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
    let proxy = plain.option(N::PROXY_URI, b"coap://a/b");
    assert_eq!(
        client().protect_request(&proxy).unwrap_err(),
        OscoreError::ProxyUri
    );
    assert!(!format!("{:?}", client()).contains("key"));
}
