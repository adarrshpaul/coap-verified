//! Stateless rules for datagrams and WebSockets.

mod common;
use coap_verified::server::*;
use coap_verified::stream::StreamPacket;
use coap_verified::*;
use common::*;
use OptionNumber as N;

fn run(bytes: &[u8]) -> Incoming {
    accept(bytes, &Policy::default())
}

fn reply(m: Message) -> Message {
    match run(&m.to_vec().unwrap()) {
        Incoming::Request(r) => {
            let b = r.context.reply(&handle(&r), &Policy::default(), 500);
            Message::parse(&b).unwrap()
        }
        Incoming::Reply(b) => Message::parse(&b).unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn malformed_con_gets_reset_and_malformed_non_gets_nothing() {
    assert_eq!(
        run(&[0x40, 1, 0xab, 0xcd, 0xff]),
        Incoming::Reply(vec![0x70, 0, 0xab, 0xcd])
    );
    assert_eq!(run(&[0x50, 1, 0xab, 0xcd, 0xff]), Incoming::Ignore);
    // Another version, and input that is too short to have a message ID.
    assert_eq!(run(&[0x80, 1, 0, 1]), Incoming::Ignore);
    assert_eq!(run(&[0x40, 1, 0]), Incoming::Ignore);
    assert_eq!(run(&[]), Incoming::Ignore);
}

#[test]
fn a_reset_or_ack_never_causes_an_answer() {
    // Two servers must not send messages to each other without end.
    for first in [0x60u8, 0x70] {
        for code in 0..=255 {
            assert_eq!(run(&[first, code, 0, 1]), Incoming::Ignore);
        }
    }
}

#[test]
fn unexpected_responses_and_reserved_codes_get_reset() {
    for code in [0x45, 0x20, 0xc0, 0xe1] {
        assert_eq!(
            run(&[0x40, code, 0, 1]),
            Incoming::Reply(vec![0x70, 0, 0, 1])
        );
        assert_eq!(run(&[0x50, code, 0, 1]), Incoming::Ignore);
    }
}

#[test]
fn option_rules() {
    let get = || con(Code::GET, 1, "test");
    // Unknown critical, unknown elective.
    assert_eq!(reply(get().option(99, b"x")).code, Code::BAD_OPTION);
    assert_eq!(reply(get().option(98, b"x")).code, Code::CONTENT);
    // Repeated critical, bad critical length.
    let twice = get().option_uint(N::ACCEPT, 0).option_uint(N::ACCEPT, 0);
    assert_eq!(reply(twice).code, Code::BAD_OPTION);
    assert_eq!(
        reply(get().option(N::URI_PORT, &[1, 2, 3])).code,
        Code::BAD_OPTION
    );
    // A bad elective option disappears.
    let m = get().option(N::CONTENT_FORMAT, &[1, 2, 3]);
    let Incoming::Request(r) = run(&m.to_vec().unwrap()) else {
        panic!()
    };
    assert_eq!(r.option(N::CONTENT_FORMAT), None);
    // Conditions that the handler does not know about are refused, not lost.
    assert_eq!(
        reply(get().option(N::IF_MATCH, b"1")).code,
        Code::BAD_OPTION
    );
    assert_eq!(reply(get().option(N::OSCORE, b"")).code, Code::BAD_OPTION);
    assert_eq!(
        reply(get().option(N::PROXY_URI, b"coap://x")).code,
        Code::PROXYING_NOT_SUPPORTED
    );
    assert_eq!(
        reply(get().option(N::URI_PATH, &[0xc3, 0x28])).code,
        Code::BAD_REQUEST
    );
    assert_eq!(reply(get().option(N::BLOCK2, &[7])).code, Code::BAD_REQUEST);
}

#[test]
fn a_bad_non_request_is_dropped() {
    let m = request(Type::NonConfirmable, Code::GET, 1, "test").option(99, b"x");
    assert_eq!(run(&m.to_vec().unwrap()), Incoming::Ignore);
}

#[test]
fn methods() {
    for detail in 1..=7 {
        let m = Message::new(Type::Confirmable, Code { class: 0, detail }, 1);
        assert!(matches!(run(&m.to_vec().unwrap()), Incoming::Request(_)));
    }
    let m = Message::new(
        Type::Confirmable,
        Code {
            class: 0,
            detail: 8,
        },
        1,
    );
    assert_eq!(reply(m).code, Code::METHOD_NOT_ALLOWED);
}

#[test]
fn stateless_mode_refuses_what_needs_memory() {
    let block = |num, more| {
        let b = BlockValue::new(num, more, 6).unwrap();
        b.encode(&mut [0; 4]).to_vec()
    };
    let put = |b: &[u8]| reply(con(Code::PUT, 1, "test").option(N::BLOCK1, b));
    assert_eq!(put(&block(0, true)).code, Code::BAD_OPTION);
    assert_eq!(put(&block(3, false)).code, Code::BAD_OPTION);
    assert_eq!(put(&block(0, false)).code, Code::CHANGED);
    let post = con(Code::POST, 1, "large-post").option(N::BLOCK2, &block(1, false));
    assert_eq!(reply(post).code, Code::BAD_OPTION);
    // GET is safe to repeat.
    let get = con(Code::GET, 1, "large").option(N::BLOCK2, &block(1, false));
    assert_eq!(reply(get).payload, &large()[1024..2048]);
    let get = con(Code::GET, 1, "large").option(N::BLOCK2, &block(99, false));
    assert_eq!(reply(get).code, Code::BAD_REQUEST);
}

#[test]
fn a_handler_cannot_make_an_invalid_message() {
    let m = con(Code::GET, 1, "test").to_vec().unwrap();
    let Incoming::Request(r) = run(&m) else {
        panic!()
    };
    let code = |response: Response| {
        let b = r.context.reply(&response, &Policy::default(), 0);
        Message::parse(&b).unwrap().code
    };
    assert_eq!(code(Response::new(Code::GET)), Code::INTERNAL_SERVER_ERROR);
    assert_eq!(
        code(Response::new(Code::EMPTY)),
        Code::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        code(Response::new(Code {
            class: 9,
            detail: 99
        })),
        Code::INTERNAL_SERVER_ERROR
    );
    let long = vec![0; 70_000];
    assert_eq!(
        code(Response::new(Code::CONTENT).option(2048, &long)),
        Code::INTERNAL_SERVER_ERROR
    );
}

#[test]
fn http_bodies_are_not_cut_unless_the_client_asks() {
    let policy = Policy {
        block_szx: None,
        ..Policy::default()
    };
    let m = con(Code::GET, 1, "large").to_vec().unwrap();
    let Incoming::Request(r) = accept(&m, &policy) else {
        panic!()
    };
    let b = r.context.reply(&handle(&r), &policy, 0);
    let m = Message::parse(&b).unwrap();
    assert_eq!(m.payload, large());
    assert!(find(&m, N::BLOCK2).is_empty());
}

#[test]
fn websocket_session() {
    let policy = Policy::default();
    assert_eq!(ws_hello(), [0x00, 0xe1]);
    assert_eq!(accept_ws(&[0x00, 0xe1], &policy), Incoming::Ignore);
    assert_eq!(
        accept_ws(&[0x01, 0xe2, 0x42], &policy),
        Incoming::Reply(vec![0x01, 0xe3, 0x42])
    );
    assert_eq!(accept_ws(&[0x00, 0xe4], &policy), Incoming::Close);
    // A critical CSM option that is not known, and a frame with a length field.
    for bad in [&[0x00, 0xe1, 0x10][..], &[0x10, 0x01, 0x10]] {
        let Incoming::Reply(b) = accept_ws(bad, &policy) else {
            panic!()
        };
        assert_eq!(StreamPacket::parse_ws(&b).unwrap().code, Code::ABORT);
    }
    // GET /test with token 42.
    let Incoming::Request(r) = accept_ws(b"\x01\x01\x42\xb4test", &policy) else {
        panic!()
    };
    let b = r.context.reply(&handle(&r), &policy, 0);
    let p = StreamPacket::parse_ws(&b).unwrap();
    assert_eq!(
        (p.code, p.token, p.payload),
        (Code::CONTENT, &[0x42][..], &b"test body"[..])
    );
}

/// RFC 7252 section 5.5: a payload is ignored if the method does not define one.
#[test]
fn a_payload_without_a_meaning_is_ignored() {
    for detail in 1..=7 {
        let code = Code { class: 0, detail };
        let m = Message::new(Type::Confirmable, code, 1).payload(b"x");
        let Incoming::Request(r) = run(&m.to_vec().unwrap()) else {
            panic!()
        };
        let none = matches!(code, Code::GET | Code::DELETE);
        assert_eq!(r.payload.is_empty(), none, "{code}");
    }
}
