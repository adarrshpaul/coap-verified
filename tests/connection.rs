//! CoAP over TCP (RFC 8323): both sides of a connection, in memory.

use coap_verified::connection::{Connection, ConnectionEvent as E, Limits, RequestId, Ticket};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::stream::{encode_tcp, StreamPacket};
use coap_verified::{BlockValue, CoapOption, Code, Message, OptionNumber as N, Type};
use proptest::prelude::*;

fn new(limits: Limits) -> Connection {
    Connection::new(Policy::default(), limits)
}

fn message(code: Code, path: &str) -> Message {
    Message::new(Type::Confirmable, code, 0).option(N::URI_PATH, path.as_bytes())
}

fn raw(code: Code, token: &[u8], options: &[(u16, &[u8])], payload: &[u8]) -> Vec<u8> {
    let options: Vec<_> = options
        .iter()
        .map(|&(number, value)| CoapOption { number, value })
        .collect();
    let mut out = vec![0; payload.len() + 4096];
    let n = encode_tcp(code, token, &options, payload, &mut out).unwrap();
    out.truncate(n);
    out
}

type Read = (Code, Vec<u8>, Vec<(u16, Vec<u8>)>, Vec<u8>);

/// Everything that a connection wrote.
fn read(c: &mut Connection) -> Vec<Read> {
    let bytes = c.take_output();
    let (mut at, mut all) = (0, Vec::new());
    while let Some((p, used)) = StreamPacket::parse_tcp(&bytes[at..], usize::MAX).unwrap() {
        let options = p
            .options()
            .map(|o| o.unwrap())
            .map(|o| (o.number, o.value.to_vec()))
            .collect();
        all.push((p.code, p.token.to_vec(), options, p.payload.to_vec()));
        at += used;
    }
    assert_eq!(at, bytes.len());
    all
}

/// A server whose peer already sent its settings.
fn greeted(limits: Limits, settings: &[(u16, &[u8])]) -> Connection {
    let mut c = new(limits);
    c.receive(&raw(Code::CSM, b"", settings, b""));
    assert_eq!(c.event(), None);
    assert_eq!(read(&mut c)[0].0, Code::CSM);
    c
}

fn body(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i / 256 * 7 + i) as u8).collect()
}

/// `/body` gives and takes the state, `/both` returns its payload.
fn serve(state: &mut Vec<u8>, r: &Request) -> Response {
    match (r.method, r.path().join("/").as_str()) {
        (Code::GET, "body") => Response::content(42, state).option(N::OBSERVE, b""),
        (Code::PUT, "body") => {
            state.clone_from(&r.payload);
            Response::new(Code::CHANGED)
        }
        (Code::POST, "both") => Response::new(Code::CHANGED).payload(&r.payload),
        _ => Response::error(Code::NOT_FOUND, "no"),
    }
}

/// Moves bytes in pieces until nothing changes.
fn run(
    client: &mut Connection,
    server: &mut Connection,
    state: &mut Vec<u8>,
    piece: usize,
) -> Vec<E> {
    let mut events = Vec::new();
    loop {
        let mut quiet = true;
        for to_server in [true, false] {
            let (from, to) = if to_server {
                (&mut *client, &mut *server)
            } else {
                (&mut *server, &mut *client)
            };
            if !from.output().is_empty() && to.wants_read() {
                let n = from.output().len().min(piece);
                to.receive(&from.output()[..n]);
                from.written(n);
                quiet = false;
            }
            while let Some(e) = to.event() {
                quiet = false;
                match e {
                    E::Request(t, r) => assert!(to.respond(t, &serve(state, &r))),
                    e => events.push(e),
                }
            }
        }
        if quiet {
            return events;
        }
    }
}

fn answer(events: Vec<E>, id: RequestId) -> Response {
    match &events[..] {
        [E::Response(i, r)] if *i == id => r.clone(),
        other => panic!("{other:?}"),
    }
}

/// RFC 8323 figures 5, 11 and 12, and section 5.3.
#[test]
fn signaling() {
    let mut c = new(Limits::default());
    // Max-Message-Size 8448 (0x2100) and Block-Wise-Transfer.
    assert_eq!(c.take_output(), [0x40, 0xe1, 0x22, 0x21, 0x00, 0x20]);
    c.receive(&[0x00, 0xe1, 0x01, 0xe2, 0x42, 0x00, 0x00]);
    assert_eq!(c.event(), None);
    assert_eq!(c.take_output(), [0x01, 0xe3, 0x42]);
    c.ping(b"x");
    assert_eq!(c.take_output(), [0x01, 0xe2, b'x']);
    c.receive(&[0x01, 0xe3, b'x']);
    assert_eq!(c.event(), Some(E::Pong(b"x".to_vec())));
    assert!(!c.is_finished());
}

#[test]
fn the_first_message_must_be_the_settings() {
    for first in [
        raw(Code::GET, b"", &[], b""),
        raw(Code::PING, b"", &[], b""),
        raw(Code::CONTENT, b"", &[], b""),
    ] {
        let mut c = new(Limits::default());
        c.receive(&first);
        assert!(matches!(c.event(), Some(E::Closed(_))));
        assert_eq!(read(&mut c)[1].0, Code::ABORT);
        assert!(c.is_finished() && !c.wants_read());
        c.receive(&raw(Code::CSM, b"", &[], b""));
        assert_eq!(c.event(), None);
        assert!(c.request(message(Code::GET, "x")).is_err());
    }
}

#[test]
fn damaged_messages_end_the_connection() {
    let huge = [0xf0, 0xff, 0xff, 0xff, 0xff, 0x01];
    for bad in [
        &[0x09u8, 0x01][..],
        &[0x0f, 0x01],
        &[0x10, 0x01, 0xff],
        &[0x10, 0x01, 0xf0],
        &huge,
        &[0x00, 0x20],
        &[0x00, 0xc0],
    ] {
        let mut c = greeted(Limits::default(), &[]);
        c.receive(bad);
        // 9 is an 8-bit length of a long token, so the message can still arrive.
        if bad[0] == 0x09 {
            assert_eq!(c.event(), None);
            continue;
        }
        assert!(matches!(c.event(), Some(E::Closed(_))), "{bad:x?}");
        assert_eq!(read(&mut c)[0].0, Code::ABORT);
    }
}

#[test]
fn an_unknown_critical_signaling_option_ends_the_connection() {
    let mut c = new(Limits::default());
    c.receive(&raw(Code::CSM, b"", &[(9, b"")], b""));
    assert!(matches!(c.event(), Some(E::Closed(_))));
    // Bad-CSM-Option with the number.
    assert_eq!(read(&mut c)[1].2, [(2, vec![9])]);
    for code in [Code::PING, Code::PONG, Code::RELEASE] {
        let mut c = greeted(Limits::default(), &[]);
        c.receive(&raw(code, b"", &[(9, b"")], b""));
        assert!(matches!(c.event(), Some(E::Closed(_))));
    }
    // Elective ones and unknown codes of the class make no difference.
    let mut c = greeted(Limits::default(), &[(8, b"x")]);
    c.receive(&raw(
        Code {
            class: 7,
            detail: 9,
        },
        b"",
        &[(8, b"")],
        b"",
    ));
    assert_eq!(c.event(), None);
    assert!(c.output().is_empty());
}

#[test]
fn release_waits_for_open_requests() {
    let mut c = greeted(Limits::default(), &[]);
    c.receive(&raw(Code::GET, b"a", &[(N::URI_PATH, b"body")], b""));
    c.receive(&raw(Code::RELEASE, b"", &[(4, &[30])], b""));
    let Some(E::Request(t, _)) = c.event() else {
        panic!()
    };
    assert_eq!(c.event(), Some(E::Released { hold_off: Some(30) }));
    assert!(!c.is_finished());
    assert!(c.request(message(Code::GET, "x")).is_err());
    assert!(c.respond(t, &Response::content(0, b"x")));
    assert!(!c.respond(t, &Response::content(0, b"x")));
    assert!(!c.is_finished());
    assert_eq!(read(&mut c)[0].0, Code::CONTENT);
    assert!(c.is_finished());
}

/// RFC 8323 figures 13 and 14: several blocks of 1024 bytes in one message.
#[test]
fn large_bodies_use_several_blocks_in_one_message() {
    let state = body(12_903);
    let mut c = greeted(Limits::default(), &[(2, &6000u16.to_be_bytes()), (4, b"")]);
    let (mut got, mut num) = (Vec::new(), 0u32);
    loop {
        let value = num << 4 | 7;
        let bytes = value.to_be_bytes();
        let options: &[(u16, &[u8])] = &[(N::URI_PATH, b"body"), (N::BLOCK2, &bytes[2..])];
        c.receive(&raw(
            Code::GET,
            b"t",
            if num == 0 { &options[..1] } else { options },
            b"",
        ));
        match c.event() {
            Some(E::Request(t, _)) if num == 0 => {
                assert!(c.respond(t, &Response::content(42, &state)))
            }
            None => {}
            other => panic!("{other:?}"),
        }
        assert!(c.output().len() <= 6000);
        let (code, _, options, payload) = read(&mut c).remove(0);
        assert_eq!(code, Code::CONTENT);
        let block = &options.iter().find(|(n, _)| *n == N::BLOCK2).unwrap().1;
        let block = block.iter().fold(0, |n, b| n << 8 | u32::from(*b));
        assert_eq!(block >> 4, num);
        got.extend_from_slice(&payload);
        if block & 8 == 0 {
            break;
        }
        assert_eq!((block & 7, payload.len()), (7, 5 * 1024));
        num += 5;
    }
    assert_eq!(got, state);

    // Upload: 8192, 16384 and 5683 bytes.
    let upload = body(8192 + 16384 + 5683);
    let mut c = greeted(
        Limits {
            max_message: 20_000,
            ..Limits::default()
        },
        &[],
    );
    for (start, len, more) in [(0, 8192, 1u32), (8192, 16384, 1), (24576, 5683, 0)] {
        let value = ((start as u32 / 1024) << 4 | more << 3 | 7).to_be_bytes();
        let options: &[(u16, &[u8])] = &[(N::URI_PATH, b"body"), (N::BLOCK1, &value[2..])];
        c.receive(&raw(Code::PUT, b"t", options, &upload[start..start + len]));
        let event = c.event();
        if more == 1 {
            assert_eq!(event, None);
            let (code, _, options, _) = read(&mut c).remove(0);
            assert_eq!(code, Code::CONTINUE);
            let echoed = BlockValue::decode(&options[0].1);
            assert!(echoed.is_err() && options[0].1.last().unwrap() & 7 == 7);
        } else {
            let Some(E::Request(_, r)) = event else {
                panic!()
            };
            assert_eq!(r.payload, upload);
        }
    }
}

#[test]
fn bad_uploads() {
    let put = |c: &mut Connection, block: u32, extra: &[(u16, &[u8])], payload: &[u8]| {
        let value = block.to_be_bytes();
        let mut options: Vec<(u16, &[u8])> = vec![(N::URI_PATH, b"body"), (N::BLOCK1, &value[2..])];
        options.extend(extra);
        c.receive(&raw(Code::PUT, b"t", &options, payload));
        assert_eq!(c.event(), None);
        read(c).remove(0).0
    };
    let limits = Limits {
        max_body: 3000,
        ..Limits::default()
    };
    let mut c = greeted(limits, &[]);
    let kb = [1; 1024];
    // The first block is missing, a block is too short, and seven with half a block.
    assert_eq!(
        put(&mut c, 1 << 4 | 6, &[], &kb),
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    assert_eq!(put(&mut c, 8 | 6, &[], &kb[1..]), Code::BAD_REQUEST);
    assert_eq!(put(&mut c, 8 | 7, &[], &[1; 1500]), Code::BAD_REQUEST);
    assert_eq!(put(&mut c, 8 | 7, &[], b""), Code::BAD_REQUEST);
    // Too large, announced or not.
    assert_eq!(
        put(&mut c, 8 | 6, &[(N::SIZE1, &3001u16.to_be_bytes())], &kb),
        Code::REQUEST_ENTITY_TOO_LARGE
    );
    assert_eq!(put(&mut c, 8 | 6, &[], &kb), Code::CONTINUE);
    assert_eq!(put(&mut c, 1 << 4 | 8 | 6, &[], &kb), Code::CONTINUE);
    assert_eq!(
        put(&mut c, 2 << 4 | 6, &[], &kb),
        Code::REQUEST_ENTITY_TOO_LARGE
    );
    // The upload is gone after that.
    assert_eq!(
        put(&mut c, 2 << 4 | 6, &[], &kb[..10]),
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    // Uploads with different Request-Tags share the space.
    assert_eq!(
        put(&mut c, 8 | 7, &[(N::REQUEST_TAG, b"a")], &[1; 2048]),
        Code::CONTINUE
    );
    assert_eq!(
        put(&mut c, 8 | 6, &[(N::REQUEST_TAG, b"b")], &kb),
        Code::REQUEST_ENTITY_TOO_LARGE
    );
}

#[test]
fn a_changed_body_is_not_joined() {
    let mut c = greeted(Limits::default(), &[]);
    let id = c.request(message(Code::GET, "x")).unwrap();
    let token = read(&mut c).remove(0).1;
    let block = |n: u32, etag: &'static [u8]| -> [(u16, Vec<u8>); 2] {
        [
            (N::ETAG, etag.to_vec()),
            (N::BLOCK2, vec![(n << 4 | 8 | 6) as u8]),
        ]
    };
    let send = |c: &mut Connection, token: &[u8], options: [(u16, Vec<u8>); 2]| {
        let options: Vec<_> = options.iter().map(|(n, v)| (*n, &v[..])).collect();
        c.receive(&raw(Code::CONTENT, token, &options, &[1; 1024]));
        c.event()
    };
    assert_eq!(send(&mut c, &token, block(0, b"1")), None);
    let (_, next, options, _) = read(&mut c).remove(0);
    assert_ne!(next, token);
    assert!(options.contains(&(N::BLOCK2, vec![1 << 4 | 6])));
    // The old token is over.
    assert_eq!(send(&mut c, &token, block(1, b"1")), None);
    assert!(c.output().is_empty());
    assert_eq!(send(&mut c, &next, block(1, b"2")), Some(E::Failed(id)));
}

#[test]
fn a_response_with_an_unknown_critical_option_fails() {
    let mut c = greeted(Limits::default(), &[]);
    let id = c.request(message(Code::GET, "x")).unwrap();
    let token = read(&mut c).remove(0).1;
    c.receive(&raw(Code::CONTENT, &token, &[(65001, b"")], b""));
    assert_eq!(c.event(), Some(E::Failed(id)));
    // Nobody waits for these.
    c.receive(&raw(Code::CONTENT, &token, &[], b""));
    c.receive(&raw(Code::CONTENT, b"abc", &[], b""));
    assert_eq!(c.event(), None);
}

#[test]
fn observe() {
    let limits = Limits {
        max_observers: 1,
        ..Limits::default()
    };
    let (mut client, mut server) = (new(Limits::default()), new(limits));
    let mut state = body(20_000);
    let get = || message(Code::GET, "body").option(N::OBSERVE, b"");
    let id = client.request(get()).unwrap();
    let r = answer(run(&mut client, &mut server, &mut state, 1000), id);
    assert!(r.payload == state && r.options.contains(&(N::OBSERVE, vec![])));
    // No space for a second one: a normal response.
    let second = client.request(get()).unwrap();
    let r = answer(run(&mut client, &mut server, &mut state, 1000), second);
    assert!(r.options.iter().all(|(n, _)| *n != N::OBSERVE));

    let observer: Vec<Ticket> = server.observers().map(|(t, _)| t).collect();
    let [observer] = observer[..] else { panic!() };
    for len in [10, 30_000, 0] {
        state = body(len);
        assert!(server.notify(observer, &Response::content(42, &state)));
        let r = answer(run(&mut client, &mut server, &mut state, 1000), id);
        assert_eq!(r.payload, state);
    }
    client.cancel(id);
    run(&mut client, &mut server, &mut state, 1000);
    assert_eq!(server.observers().count(), 0);
    assert!(!server.notify(observer, &Response::content(42, b"")));

    // An error ends the observation on both sides.
    let id = client.request(get()).unwrap();
    answer(run(&mut client, &mut server, &mut state, 1000), id);
    let (observer, _) = server.observers().next().unwrap();
    assert!(server.notify(observer, &Response::error(Code::NOT_FOUND, "gone")));
    let r = answer(run(&mut client, &mut server, &mut state, 1000), id);
    assert_eq!((r.code, server.observers().count()), (Code::NOT_FOUND, 0));
}

/// Found by the fuzz target `connection`: the message that ends an observation had the full
/// payload of the request, also if this payload went in blocks.
#[test]
fn a_cancelled_upload_obeys_the_limit_of_the_peer() {
    let mut c = greeted(Limits::default(), &[]);
    let fetch = message(Code::FETCH, "body").option(N::OBSERVE, b"");
    let id = c.request(fetch.payload(&body(5000))).unwrap();
    let token = read(&mut c).remove(0).1;
    c.cancel(id);
    assert!(c.output().len() <= 1152, "{}", c.output().len());
    let (code, cancelled, options, _) = read(&mut c).remove(0);
    assert_eq!((code, cancelled), (Code::FETCH, token));
    assert_eq!(value(&options, N::OBSERVE), Some(1));
}

fn value(options: &[(u16, Vec<u8>)], number: u16) -> Option<u32> {
    let mut all = options.iter().filter(|(n, _)| *n == number);
    let found = all.next()?;
    assert!(all.next().is_none(), "option {number} two times");
    Some(found.1.iter().fold(0, |n, b| n << 8 | u32::from(*b)))
}

/// A server with one open request, one observer, one upload and one large response.
#[test]
fn nothing_stays_after_the_end() {
    let limits = Limits {
        max_observers: 2,
        ..Limits::default()
    };
    let mut c = greeted(limits, &[]);
    let path: (u16, &[u8]) = (N::URI_PATH, b"body");
    c.receive(&raw(Code::GET, b"o", &[(N::OBSERVE, b""), path], b""));
    let Some(E::Request(observer, _)) = c.event() else {
        panic!()
    };
    assert!(c.respond(
        observer,
        &Response::content(42, &body(5000)).option(N::OBSERVE, b"")
    ));
    c.receive(&raw(Code::GET, b"w", &[path], b""));
    let Some(E::Request(waiting, _)) = c.event() else {
        panic!()
    };
    let id = c.request(message(Code::GET, "x")).unwrap();
    assert_eq!(c.observers().count(), 1);
    assert!(matches!(c.abort("enough"), E::Closed(reason) if reason == "enough"));
    assert_eq!(c.observers().count(), 0);
    assert!(!c.respond(waiting, &Response::content(0, b"")));
    assert!(!c.notify(observer, &Response::content(0, b"")));
    let written = c.output().len();
    c.cancel(id);
    c.ping(b"");
    c.release();
    assert_eq!(c.output().len(), written);
    assert!(!c.is_finished());
    c.take_output();
    assert!(c.is_finished());
}

#[test]
fn several_blocks_only_if_the_peer_can() {
    // The size alone, the option alone, both, and both with space for one block only.
    let cases = [
        (8000u16, false, 6),
        (1152, true, 6),
        (8000, true, 7),
        (1500, true, 7),
    ];
    for (size, blocks, szx) in cases {
        let size = size.to_be_bytes();
        let settings: &[(u16, &[u8])] = &[(2, &size), (4, b"")];
        let settings = &settings[..1 + usize::from(blocks)];
        let mut c = greeted(Limits::default(), settings);
        c.receive(&raw(Code::GET, b"t", &[(N::URI_PATH, b"body")], b""));
        let Some(E::Request(t, _)) = c.event() else {
            panic!()
        };
        c.respond(t, &Response::content(42, &body(20_000)));
        let (_, _, options, payload) = read(&mut c).remove(0);
        let several = if size == 8000u16.to_be_bytes() && blocks {
            7
        } else {
            1
        };
        assert_eq!(value(&options, N::BLOCK2), Some(8 | szx));
        assert_eq!(payload.len(), several * 1024);

        c.request(message(Code::PUT, "body").payload(&body(20_000)))
            .unwrap();
        let (_, _, options, payload) = read(&mut c).remove(0);
        assert_eq!(payload.len(), several * 1024);
        assert_eq!(
            value(&options, N::BLOCK1),
            Some(8 | if several > 1 { 7 } else { 6 })
        );
        assert_eq!(value(&options, N::SIZE1), Some(20_000));
    }
    // Without a question for several blocks, one block for each request.
    let mut c = greeted(Limits::default(), &[(2, &8000u16.to_be_bytes()), (4, b"")]);
    c.receive(&raw(
        Code::GET,
        b"t",
        &[(N::URI_PATH, b"body"), (N::BLOCK2, &[6])],
        b"",
    ));
    let Some(E::Request(t, _)) = c.event() else {
        panic!()
    };
    c.respond(t, &Response::content(42, &body(20_000)));
    let (_, _, options, payload) = read(&mut c).remove(0);
    assert_eq!(
        (value(&options, N::BLOCK2), payload.len()),
        (Some(8 | 6), 1024)
    );
}

/// The server asks for smaller blocks during an upload (RFC 7959 section 2.5).
#[test]
fn an_upload_with_smaller_blocks() {
    let all = body(3000);
    let mut c = greeted(Limits::default(), &[]);
    let id = c.request(message(Code::PUT, "body").payload(&all)).unwrap();
    let (mut got, mut first) = (Vec::new(), true);
    loop {
        let (_, token, options, payload) = read(&mut c).remove(0);
        let block = value(&options, N::BLOCK1).unwrap();
        assert_eq!(value(&options, N::SIZE1).is_some(), first);
        assert_eq!((block >> 4 << (4 + (block & 7))) as usize, got.len());
        assert_eq!(block & 7, if first { 6 } else { 4 });
        got.extend(payload);
        first = false;
        if block & 8 == 0 {
            c.receive(&raw(
                Code::CHANGED,
                &token,
                &[(N::BLOCK1, &(block as u16).to_be_bytes())],
                b"",
            ));
            break;
        }
        // Size exponent 4, and later a larger one that the client must not take.
        let szx = if got.len() == 1024 { 4 } else { 6 };
        let answer = (block & !7 | szx) as u16;
        c.receive(&raw(
            Code::CONTINUE,
            &token,
            &[(N::BLOCK1, &answer.to_be_bytes())],
            b"",
        ));
        assert_eq!(c.event(), None);
    }
    assert_eq!(got, all);
    assert!(matches!(c.event(), Some(E::Response(i, r)) if i == id && r.code == Code::CHANGED));
}

#[test]
fn later_blocks_without_the_first_response() {
    let mut c = greeted(Limits::default(), &[]);
    let options: &[(u16, &[u8])] = &[(N::URI_PATH, b"body"), (N::BLOCK2, &[1 << 4 | 6])];
    // POST must not run again. GET can.
    c.receive(&raw(Code::POST, b"t", options, b""));
    assert_eq!(c.event(), None);
    assert_eq!(read(&mut c)[0].0, Code::REQUEST_ENTITY_INCOMPLETE);
    c.receive(&raw(Code::GET, b"t", options, b""));
    let Some(E::Request(t, _)) = c.event() else {
        panic!()
    };
    c.respond(t, &Response::content(42, &body(3000)));
    assert_eq!(read(&mut c)[0].3, body(3000)[1024..2048]);
}

#[test]
fn small_rules() {
    let limits = Limits {
        max_body: 3000,
        max_observers: 2,
        max_output: 500,
        ..Limits::default()
    };
    let mut c = greeted(limits, &[]);
    let path: (u16, &[u8]) = (N::URI_PATH, b"body");
    // No-Response for class 2 (RFC 7967): only errors go back.
    for (response, answers) in [
        (Response::content(0, b"x"), 0),
        (Response::error(Code::NOT_FOUND, ""), 1),
    ] {
        c.receive(&raw(Code::GET, b"t", &[path, (N::NO_RESPONSE, &[2])], b""));
        let Some(E::Request(t, _)) = c.event() else {
            panic!()
        };
        assert!(c.respond(t, &response));
        assert_eq!(read(&mut c).len(), answers);
    }
    // The refusal of a large upload has the limit.
    c.receive(&raw(
        Code::PUT,
        b"t",
        &[path, (N::BLOCK1, &[8 | 6]), (N::SIZE1, &[0xff, 0xff])],
        &[1; 1024],
    ));
    assert_eq!(c.event(), None);
    assert_eq!(value(&read(&mut c)[0].2, N::SIZE1), Some(3000));
    // The server decides if a request to observe becomes an observation.
    c.receive(&raw(Code::GET, b"t", &[(N::OBSERVE, b""), path], b""));
    let Some(E::Request(t, _)) = c.event() else {
        panic!()
    };
    c.respond(t, &Response::content(0, b"x"));
    assert_eq!(
        (value(&read(&mut c)[0].2, N::OBSERVE), c.observers().count()),
        (None, 0)
    );
    c.receive(&raw(Code::GET, b"t", &[(N::OBSERVE, b""), path], b""));
    let Some(E::Request(t, _)) = c.event() else {
        panic!()
    };
    let state = Response::content(0, &[1; 600]).option(N::OBSERVE, b"");
    c.respond(t, &state);
    // The output is full: the state is not sent, and the observation stays.
    assert!(!c.notify(t, &state));
    let first = value(&read(&mut c)[0].2, N::OBSERVE).unwrap();
    assert!(c.notify(t, &state));
    assert!(value(&read(&mut c)[0].2, N::OBSERVE).unwrap() > first);
    // An empty part that says there is more, in both directions.
    let id = c.request(message(Code::GET, "x")).unwrap();
    let token = read(&mut c).remove(0).1;
    c.receive(&raw(Code::CONTENT, &token, &[(N::BLOCK2, &[8 | 7])], b""));
    assert_eq!(c.event(), Some(E::Failed(id)));
    // Observe in the answer to a normal request has no meaning.
    let id = c.request(message(Code::GET, "x")).unwrap();
    let token = read(&mut c).remove(0).1;
    c.receive(&raw(Code::CONTENT, &token, &[(N::OBSERVE, &[1])], b""));
    assert_eq!(
        c.event(),
        Some(E::Response(id, Response::new(Code::CONTENT)))
    );
    // A request that ends an observation is not one that starts it.
    let id = c
        .request(message(Code::GET, "x").option(N::OBSERVE, &[1]))
        .unwrap();
    c.take_output();
    c.cancel(id);
    assert!(c.output().is_empty());
}

#[test]
fn two_large_responses_at_the_same_time() {
    let mut c = greeted(Limits::default(), &[]);
    let bodies = [body(3000), body(4000)];
    for (path, body) in [b"a", b"b"].into_iter().zip(&bodies) {
        c.receive(&raw(Code::GET, path, &[(N::URI_PATH, path)], b""));
        let Some(E::Request(t, _)) = c.event() else {
            panic!()
        };
        c.respond(t, &Response::content(42, body));
        assert_eq!(read(&mut c)[0].3, body[..1024]);
    }
    for num in 1..3u8 {
        for (path, body) in [b"a", b"b"].into_iter().zip(&bodies) {
            let block = [num << 4 | 6];
            c.receive(&raw(
                Code::GET,
                b"t",
                &[(N::URI_PATH, path), (N::BLOCK2, &block)],
                b"",
            ));
            // From the saved response, not from the application.
            assert_eq!(c.event(), None);
            let start = usize::from(num) * 1024;
            assert_eq!(read(&mut c)[0].3, body[start..body.len().min(start + 1024)]);
        }
    }
}

/// The state changes while the client reads the blocks of the old state.
#[test]
fn a_new_notification_replaces_a_part_of_the_old_one() {
    let mut c = greeted(Limits::default(), &[]);
    let id = c
        .request(message(Code::GET, "body").option(N::OBSERVE, b""))
        .unwrap();
    let registration = read(&mut c).remove(0).1;
    let mut part = |token: &[u8], num: u8, more: u8, fill: u8, len: usize| {
        let block = [num << 4 | more | 6];
        let options: &[(u16, &[u8])] = &[
            (N::ETAG, &[fill]),
            (N::OBSERVE, &[fill]),
            (N::BLOCK2, &block),
        ];
        // Only the first block has the number.
        let first = [options[0], options[1], options[2]];
        let later = [options[0], options[2]];
        let options = if num == 0 { &first[..] } else { &later[..] };
        c.receive(&raw(Code::CONTENT, token, options, &vec![fill; len]));
        let event = c.event();
        (event, read(&mut c).pop().map(|m| m.1))
    };
    let (event, old) = part(&registration, 0, 8, 1, 1024);
    assert_eq!(event, None);
    let (event, new) = part(&registration, 0, 8, 2, 1024);
    assert_eq!(event, None);
    // The rest of the old state comes too late.
    assert_eq!(part(&old.unwrap(), 1, 0, 1, 10), (None, None));
    let (event, _) = part(&new.unwrap(), 1, 0, 2, 10);
    let Some(E::Response(i, r)) = event else {
        panic!("{event:?}")
    };
    assert!(i == id && r.payload == [2; 1034]);
    assert!(r.options.iter().any(|(n, _)| *n == N::OBSERVE));
    // The observation continues.
    let (event, _) = part(&registration, 0, 0, 3, 5);
    assert!(matches!(event, Some(E::Response(i, r)) if i == id && r.payload == [3; 5]));
}

/// A peer that sends requests and never reads.
#[test]
fn a_peer_that_does_not_read_gets_no_memory() {
    let limits = Limits {
        max_output: 10_000,
        max_requests: 3,
        ..Limits::default()
    };
    let mut c = greeted(limits.clone(), &[(2, &[0xff, 0xff])]);
    let get = raw(Code::GET, b"12345678", &[(N::URI_PATH, b"body")], b"").repeat(100);
    let mut refused = 0;
    for _ in 0..1000 {
        if c.wants_read() {
            c.receive(&get);
        }
        while let Some(e) = c.event() {
            let E::Request(t, _) = e else { panic!() };
            assert!(c.respond(t, &Response::content(42, &[0; 5000])));
        }
        refused += usize::from(!c.wants_read());
        assert!(c.output().len() < limits.max_output + 5100);
    }
    assert!(refused > 900);
    // It continues when the peer reads again.
    c.take_output();
    assert!(matches!(c.event(), Some(E::Request(..))));

    // Requests without an answer.
    let mut c = greeted(limits, &[]);
    c.receive(&get);
    let mut open = 0;
    while c.event().is_some() {
        open += 1;
    }
    assert_eq!(open, 3);
    let answers = read(&mut c);
    assert!(answers.len() == 97 && answers.iter().all(|a| a.0 == Code::SERVICE_UNAVAILABLE));
}

/// A small limit of the peer applies to each message, also to errors.
#[test]
fn the_limit_of_the_peer() {
    for size in [0u32, 5, 20, 40, 60, 100, 500, 1100, 1200, 3000, 70_000] {
        let value = size.to_be_bytes();
        for blocks in [false, true] {
            let settings: &[(u16, &[u8])] = &[(2, &value), (4, b"")];
            let mut c = greeted(Limits::default(), &settings[..1 + usize::from(blocks)]);
            c.receive(&raw(Code::GET, b"t", &[(N::URI_PATH, b"body")], b""));
            let Some(E::Request(t, _)) = c.event() else {
                panic!()
            };
            c.respond(t, &Response::content(42, &body(10_000)));
            if c.is_finished() || read_code(c.output()) == Code::ABORT {
                assert!(size < 40, "{size}");
                continue;
            }
            assert!(
                c.output().len() <= size as usize,
                "{size} {}",
                c.output().len()
            );
            // Requests also obey it.
            c.take_output();
            if c.request(message(Code::PUT, "body").payload(&body(9000)))
                .is_ok()
            {
                assert!(c.output().len() <= size as usize, "{size}");
            } else {
                assert!(size < 60 && c.output().is_empty(), "{size}");
            }
        }
    }
}

fn read_code(bytes: &[u8]) -> Code {
    StreamPacket::parse_tcp(bytes, usize::MAX)
        .unwrap()
        .unwrap()
        .0
        .code
}

proptest! {
    /// Any cut of the stream, any body, any limits.
    #[test]
    fn bodies_arrive_complete(
        up in 0usize..40_000, down in 0usize..40_000, piece in 1usize..5000,
        client_max in 1152usize..12_000, server_max in 1152usize..12_000,
    ) {
        let limits = |max_message| Limits { max_message, ..Limits::default() };
        let (mut client, mut server) = (new(limits(client_max)), new(limits(server_max)));
        let mut state = body(down);
        let id = client.request(message(Code::GET, "body")).unwrap();
        prop_assert_eq!(answer(run(&mut client, &mut server, &mut state, piece), id).payload, body(down));
        let id = client.request(message(Code::PUT, "body").payload(&body(up))).unwrap();
        prop_assert_eq!(answer(run(&mut client, &mut server, &mut state, piece), id).code, Code::CHANGED);
        prop_assert_eq!(&state, &body(up));
        let id = client.request(message(Code::POST, "both").payload(&body(up))).unwrap();
        prop_assert_eq!(answer(run(&mut client, &mut server, &mut state, piece), id).payload, body(up));
        // Both sides can ask.
        let id = server.request(message(Code::GET, "body")).unwrap();
        prop_assert_eq!(answer(run(&mut client, &mut server, &mut state, piece), id).payload, body(up));
    }
}

#[test]
fn a_payload_without_a_meaning_is_ignored() {
    for (code, payload) in [(Code::VALID, &b""[..]), (Code::CONTENT, b"x")] {
        let mut c = greeted(Limits::default(), &[]);
        let id = c.request(message(Code::GET, "x")).unwrap();
        let token = read(&mut c).remove(0).1;
        c.receive(&raw(code, &token, &[], b"x"));
        let expected = Response::new(code).payload(payload);
        assert_eq!(c.event(), Some(E::Response(id, expected)), "{code}");
    }
}
