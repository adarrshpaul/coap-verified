//! Exact limits and rare paths. Mutation testing showed that no other test noticed a change here.
#![cfg(feature = "oscore")]

mod common;
use common::*;

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::oscore::{Binding, Context, OscoreError};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::stream::StreamPacket;
use coap_verified::*;
use OptionNumber as N;

#[test]
fn option_lengths_are_those_of_the_rfcs() {
    // Number, shortest, longest. From the tables in RFC 7252, 7641, 7959, 7967, 8613, 8768,
    // 9175, 9177 and 9668.
    let table = [
        (1, 0, 8),
        (3, 1, 255),
        (4, 1, 8),
        (5, 0, 0),
        (6, 0, 3),
        (7, 0, 2),
        (8, 0, 255),
        (9, 0, 255),
        (11, 0, 255),
        (12, 0, 2),
        (14, 0, 4),
        (15, 0, 255),
        (16, 1, 1),
        (17, 0, 2),
        (19, 0, 3),
        (20, 0, 255),
        (21, 0, 0),
        (23, 0, 3),
        (27, 0, 3),
        (28, 0, 4),
        (31, 0, 3),
        (35, 1, 1034),
        (39, 1, 255),
        (60, 0, 4),
        (252, 1, 40),
        (258, 0, 1),
        (292, 0, 8),
    ];
    for number in 0..=u16::MAX {
        let expected = table.iter().find(|t| t.0 == number).map(|t| (t.1, t.2));
        assert_eq!(N::length_range(number), expected, "{number}");
        assert_eq!(N::is_unsafe(number), number / 2 % 2 == 1, "{number}");
    }
}

#[test]
fn names_for_people() {
    assert_eq!(Code::NOT_FOUND.to_string(), "4.04");
    for byte in 0..=255 {
        assert_eq!(Code::from_u8(byte).is_signaling(), byte >> 5 == 7);
    }
    let error = Message::parse(&[0x80, 1, 0, 1]).unwrap_err();
    assert!(error.to_string().contains("version 2"), "{error}");
}

#[test]
fn stream_limits_are_exact() {
    // Length 3, no token, GET, one option of 2 bytes: 5 bytes in total.
    let frame = [0x30, 1, 0xb2, b'a', b'b'];
    assert_eq!(StreamPacket::parse_tcp(&frame, 5).unwrap().unwrap().1, 5);
    assert_eq!(
        StreamPacket::parse_tcp(&frame, 4),
        Err(CoapError::TooLong(5))
    );
    assert_eq!(StreamPacket::parse_tcp(&frame[..4], 5), Ok(None));
    // The length of the token is extended, and it did not arrive yet.
    assert_eq!(StreamPacket::parse_tcp(&[0x0d, 1], 100), Ok(None));
    assert_eq!(StreamPacket::parse_tcp(&[0x0d, 1, 0], 100), Ok(None));
    let whole = [&[0x0d, 1, 0][..], &[7; 13]].concat();
    let (p, len) = StreamPacket::parse_tcp(&whole, 100).unwrap().unwrap();
    assert_eq!((p.token, len), (&[7; 13][..], 16));
    for length in 1..16 {
        let frame = [length << 4, 1];
        let e = StreamPacket::parse_ws(&frame);
        assert_eq!(e, Err(CoapError::TooLong(length.into())));
    }
}

// Client

fn new_client() -> Client {
    Client::new(77, 1000)
}

fn sent(c: &mut Client) -> Vec<Message> {
    let all = std::iter::from_fn(|| c.transmit());
    all.map(|b| Message::parse(&b).unwrap()).collect()
}

fn one(c: &mut Client) -> Message {
    let mut all = sent(c);
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

/// A piggybacked response to `m`.
fn to(m: &Message, code: Code) -> Message {
    let mut r = Message::new(Type::Acknowledgement, code, m.message_id.0);
    r.token.clone_from(&m.token);
    r
}

fn give(c: &mut Client, m: Message, now: u64) {
    c.receive(&m.to_vec().unwrap(), now);
}

#[test]
fn uploads_start_above_1024_bytes_and_have_a_tag() {
    for (size, blocks) in [(1024, false), (1025, true)] {
        let mut c = new_client();
        c.send(con(Code::PUT, 0, "x").payload(&vec![1; size]), 0);
        let m = one(&mut c);
        assert_eq!(!find(&m, N::BLOCK1).is_empty(), blocks);
        assert_eq!(!find(&m, N::REQUEST_TAG).is_empty(), blocks);
        assert_eq!(find(&m, N::SIZE1).len(), usize::from(blocks));
        assert_eq!(m.payload.len(), 1024);
    }
    let mut c = new_client();
    let own = con(Code::PUT, 0, "x").option(N::REQUEST_TAG, b"mine");
    c.send(own.payload(&[1; 2000]), 0);
    let m = one(&mut c);
    assert_eq!(find(&m, N::REQUEST_TAG), [b"mine"]);
}

#[test]
fn the_server_can_ask_for_smaller_blocks() {
    let mut c = new_client();
    let body: Vec<u8> = (0..1400u32).map(|i| (i % 251) as u8).collect();
    c.send(con(Code::PUT, 0, "x").payload(&body), 0);
    let m = one(&mut c);
    // 2.31 with size 2^(4+4) = 256. The next block starts at 1024 = 4 * 256.
    give(&mut c, to(&m, Code::CONTINUE).option(N::BLOCK1, &[0x0c]), 0);
    let mut start = 1024;
    while start < body.len() {
        let m = one(&mut c);
        let block = BlockValue::decode(find(&m, N::BLOCK1)[0]).unwrap();
        let end = body.len().min(start + 256);
        assert_eq!((block.offset(), block.szx()), (start, 4));
        assert_eq!(
            (block.more(), &m.payload[..]),
            (end < body.len(), &body[start..end])
        );
        assert!(find(&m, N::SIZE1).is_empty());
        let code = if block.more() {
            Code::CONTINUE
        } else {
            Code::CHANGED
        };
        // A server cannot ask for larger blocks later.
        let answer = [(block.num() as u8 * 16) | (u8::from(block.more()) << 3) | 6];
        give(&mut c, to(&m, code).option(N::BLOCK1, &answer), 0);
        start = end;
    }
    assert!(matches!(c.event(), Some(ClientEvent::Response(..))));
    // A 2.31 after the last block is an error of the server. Do not send more.
    let mut c = new_client();
    c.send(con(Code::PUT, 0, "x").payload(&[1; 1025]), 0);
    for _ in 0..2 {
        let m = one(&mut c);
        give(&mut c, to(&m, Code::CONTINUE), 0);
    }
    assert!(sent(&mut c).is_empty() && c.event().is_none());
}

/// RFC 7252 section 4.8, as the client sees it.
#[test]
fn client_retransmission_times() {
    let mut first = std::collections::BTreeSet::new();
    for seed in 0..300u64 {
        let mut c = Client::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15), 1000);
        let id = c.send(con(Code::GET, 0, "x"), 0);
        let m = one(&mut c);
        let start = c.next_deadline().unwrap();
        assert!((2000..=3000).contains(&start), "{start}");
        first.insert(start);
        let mut at = start;
        c.poll(at - 1);
        assert!(sent(&mut c).is_empty());
        for i in 1..=4 {
            c.poll(at);
            assert_eq!(one(&mut c), m, "the same message again");
            assert_eq!(c.next_deadline().unwrap() - at, start << i);
            at = c.next_deadline().unwrap();
        }
        c.poll(at);
        assert_eq!(c.event(), Some(ClientEvent::TimedOut(id)));
        assert!(sent(&mut c).is_empty() && c.next_deadline().is_none());
    }
    assert!(
        first.len() > 100,
        "the times must be random: {}",
        first.len()
    );
    assert!(*first.first().unwrap() < 2100 && *first.last().unwrap() > 2900);
}

#[test]
fn an_acknowledged_request_waits_one_time_for_its_response() {
    let mut c = new_client();
    let id = c.send(con(Code::GET, 0, "x"), 0);
    let m = one(&mut c);
    let ack = Message::new(Type::Acknowledgement, Code::EMPTY, m.message_id.0);
    give(&mut c, ack.clone(), 1000);
    // A repeated acknowledgement does not give the server more time.
    give(&mut c, ack, 50_000);
    assert_eq!(c.next_deadline(), Some(61_000));
    c.poll(60_999);
    assert!(c.event().is_none());
    c.poll(61_000);
    assert_eq!(c.event(), Some(ClientEvent::TimedOut(id)));
}

/// A server that sends many messages can use an ID again too early.
#[test]
fn a_new_response_with_a_used_message_id_is_not_lost() {
    let mut c = new_client();
    for value in ["1", "2"] {
        c.send(con(Code::GET, 0, "x"), 0);
        let mut r = Message::new(Type::Confirmable, Code::CONTENT, 500).payload(value.as_bytes());
        r.token = one(&mut c).token;
        for _ in 0..2 {
            give(&mut c, r.clone(), 0);
            assert_eq!(one(&mut c).msg_type, Type::Acknowledgement);
        }
        let Some(ClientEvent::Response(_, r)) = c.event() else {
            panic!("no answer {value}")
        };
        assert_eq!((r.payload, c.event()), (value.into(), None));
    }
}

#[test]
fn separate_responses_are_acknowledged_each_time_and_given_one_time() {
    let mut c = new_client();
    c.send(con(Code::GET, 0, "x"), 0);
    let m = one(&mut c);
    let mut r = Message::new(Type::Confirmable, Code::CONTENT, 500);
    r.token = m.token;
    for _ in 0..3 {
        give(&mut c, r.clone(), 0);
        let a = one(&mut c);
        assert_eq!((a.msg_type, a.message_id.0), (Type::Acknowledgement, 500));
    }
    assert!(matches!(c.event(), Some(ClientEvent::Response(..))) && c.event().is_none());
    // Nobody asked for these, so they take no place and change nothing for a real response.
    for mid in 600..700 {
        let stray = Message::new(Type::Confirmable, Code::CONTENT, mid).token(&[9; 8]);
        give(&mut c, stray, 0);
        assert_eq!(one(&mut c).msg_type, Type::Reset);
    }
    give(&mut c, r.clone(), 0);
    assert_eq!(one(&mut c).msg_type, Type::Acknowledgement);
    // The client remembers 64 message IDs.
    for mid in 600..664 {
        c.send(con(Code::GET, 0, "x"), 0);
        let mut real = Message::new(Type::Confirmable, Code::CONTENT, mid);
        real.token = one(&mut c).token;
        give(&mut c, real, 0);
        assert_eq!(one(&mut c).msg_type, Type::Acknowledgement);
        assert!(matches!(c.event(), Some(ClientEvent::Response(..))));
    }
    give(&mut c, r, 0);
    assert_eq!(one(&mut c).msg_type, Type::Reset, "500 is forgotten");
    let stray = Message::new(Type::Confirmable, Code::CONTENT, 999);
    give(&mut c, stray, 0);
    assert_eq!(one(&mut c).msg_type, Type::Reset);
    // An empty Confirmable message is a ping.
    give(&mut c, Message::new(Type::Confirmable, Code::EMPTY, 9), 0);
    assert_eq!(one(&mut c).msg_type, Type::Reset);
}

#[test]
fn the_largest_body_is_exact() {
    for (size, ok) in [(1000, true), (1001, false)] {
        let mut c = new_client();
        c.send(con(Code::GET, 0, "x"), 0);
        for (num, len) in [(0u8, 512), (1, size - 512)] {
            let m = one(&mut c);
            let block = (num << 4) | (u8::from(num == 0) << 3) | 5;
            let r = to(&m, Code::CONTENT).option(N::BLOCK2, &[block]);
            give(&mut c, r.payload(&vec![1; len]), 0);
        }
        let event = c.event().unwrap();
        assert_eq!(matches!(event, ClientEvent::Response(..)), ok, "{size}");
        assert_eq!(matches!(event, ClientEvent::Failed(..)), !ok, "{size}");
    }
}

/// Registers an observation with the given sequence number at time 0.
fn observing(sequence: u32) -> (Client, Message) {
    let mut c = new_client();
    c.send(con(Code::GET, 0, "x").option(N::OBSERVE, &[]), 0);
    let m = one(&mut c);
    let mut buf = [0; 4];
    let value = encode_uint(sequence, &mut buf);
    give(&mut c, to(&m, Code::CONTENT).option(N::OBSERVE, value), 0);
    assert!(c.event().is_some());
    (c, m)
}

/// The rule of RFC 7641 section 3.4, with its limits and the end of the 24-bit range.
#[test]
fn order_of_notifications() {
    const HALF: u32 = 1 << 23;
    let cases = [
        (10, 11, 1, true),
        (10, 10, 1, false),
        (10, 9, 1, false),
        (0xff_ffff, 0, 1, true),
        (0xff_ffff, 1, 1, true),
        (1, 0xff_ffff, 1, false),
        (5, 5 + HALF - 1, 1, true),
        (5, 5 + HALF, 1, false),
        (5, 5 + HALF + 1, 1, false),
        (5 + HALF, 5, 1, false),
        (6 + HALF, 5, 1, true),
        // After 128 seconds each number is new.
        (10, 9, 128_000, false),
        (10, 9, 128_001, true),
    ];
    for (first, second, now, newer) in cases {
        let (mut c, m) = observing(first);
        let mut n = Message::new(Type::NonConfirmable, Code::CONTENT, 900);
        n.token = m.token;
        let mut buf = [0; 4];
        give(
            &mut c,
            n.option(N::OBSERVE, encode_uint(second, &mut buf)),
            now,
        );
        assert_eq!(c.event().is_some(), newer, "{first} then {second} at {now}");
    }
}

#[test]
fn to_cancel_an_observation_tells_the_server() {
    let (mut c, m) = observing(1);
    let id = c.send(con(Code::GET, 0, "other"), 0);
    one(&mut c);
    c.cancel(id, 0);
    assert!(sent(&mut c).is_empty(), "a normal request ends silently");
    let first = coap_verified::client::RequestId(id.0 - 3);
    let observation = (0..10).map(|i| coap_verified::client::RequestId(first.0 + i));
    observation.for_each(|id| c.cancel(id, 0));
    let bye = one(&mut c);
    assert_eq!((bye.msg_type, &bye.token), (Type::NonConfirmable, &m.token));
    assert_eq!(find(&bye, N::OBSERVE), [&[1][..]]);
    assert_eq!(find(&bye, N::URI_PATH), [b"x"]);
}

#[test]
fn the_client_repeats_only_when_that_helps_and_is_safe() {
    let echo = |m: &Message, code| to(m, code).option(N::ECHO, b"proof");
    // Method, options of the response, observe, sent again.
    let more = [0x08u8];
    let last = [0x00u8];
    let second = [0x18u8];
    for (method, block, observe, again) in [
        (Code::GET, Some(&more), false, true),
        (Code::GET, Some(&last), false, false),
        (Code::GET, Some(&second), false, false),
        (Code::GET, None, false, false),
        (Code::GET, None, true, true),
        (Code::POST, Some(&last), false, false),
        (Code::POST, None, false, false),
    ] {
        let mut c = new_client();
        let mut m = con(method, 0, "x");
        if observe {
            m = m.option(N::OBSERVE, &[]);
        }
        c.send(m, 0);
        let m = one(&mut c);
        let mut r = echo(&m, Code::CONTENT);
        if let Some(b) = block {
            r = r.option(N::BLOCK2, b).payload(&[1; 16]);
        }
        give(&mut c, r, 0);
        let out = sent(&mut c);
        assert_eq!(
            out.len(),
            usize::from(again),
            "{method} {block:?} {observe}"
        );
        if again {
            assert_eq!(find(&out[0], N::ECHO), [b"proof"]);
            assert_eq!(find(&out[0], N::OBSERVE).len(), usize::from(observe));
        }
    }
    // An encrypted request that is sent again is a replay.
    let mut c = new_client();
    let secret = con(Code::FETCH, 0, "x").option(N::OBSERVE, &[]);
    c.send(secret.option(N::OSCORE, &[1, 5]), 0);
    let m = one(&mut c);
    give(&mut c, echo(&m, Code::CONTENT), 0);
    assert!(sent(&mut c).is_empty() && c.event().is_some());
    // An error with Echo that is not 4.01 is a result.
    let mut c = new_client();
    c.send(con(Code::GET, 0, "x"), 0);
    let m = one(&mut c);
    give(&mut c, echo(&m, Code::NOT_FOUND), 0);
    assert!(sent(&mut c).is_empty() && c.event().is_some());
}

// OSCORE

fn outer(m: &Message) -> Request {
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let config = Config {
        policy,
        ..Config::default()
    };
    match Endpoint::<u8>::new(config, 1).receive(1, &m.to_vec().unwrap(), 0) {
        Event::Request(_, r) => r,
        e => panic!("{e:?}"),
    }
}

fn pair(id_context: Option<&[u8]>) -> (Context, Context) {
    let new = |a, b| Context::new(&[7; 16], b"salt", a, b, id_context).unwrap();
    (new(b"c", b"s"), new(b"s", b"c"))
}

/// The expected bytes come from Python with `cbor2` and `cryptography`, not from this library.
#[test]
fn a_long_id_context_gives_the_keys_of_the_rfc() {
    let context: Vec<u8> = (0..100).collect();
    let (mut client, _) = pair(Some(&context));
    let (m, _) = client.protect_request(&con(Code::GET, 1, "x")).unwrap();
    assert_eq!(m.payload, hex_literal::hex!("a48501ba12e6c555c5f25f"));
}

#[test]
fn the_replay_window_has_32_places() {
    let (mut client, mut server) = pair(None);
    let all: Vec<_> = (0..100)
        .map(|i| client.protect_request(&con(Code::GET, i, "x")).unwrap().0)
        .collect();
    let mut open = |i: usize| server.open(&outer(&all[i]), &Policy::default()).is_ok();
    for (number, accepted) in [
        (5, true),
        (5, false),
        (3, true),
        (3, false),
        (4, true),
        (40, true),
        (9, true),
        (8, false),
        (9, false),
        (40, false),
        (41, true),
        (40, false),
        (9, false),
        (10, true),
        (99, true),
        (68, true),
        (67, false),
        (41, false),
        (98, true),
    ] {
        assert_eq!(open(number), accepted, "{number}");
    }
}

#[test]
fn debug_output_has_no_keys() {
    let (c, _) = pair(None);
    let text = format!("{c:?}");
    assert!(text.contains("sender_id") && text.contains("sender_sequence"));
    assert!(
        !text.contains("common_iv") && !text.contains("7, 7, 7"),
        "{text}"
    );
}

fn exchange(server: &mut Context, client: &mut Context, observe: bool) -> (Binding, Binding) {
    let mut m = con(Code::GET, 1, "x");
    if observe {
        m = m.option(N::OBSERVE, &[]);
    }
    let (m, at_client) = client.protect_request(&m).unwrap();
    let (_, at_server) = server.open(&outer(&m), &Policy::default()).unwrap();
    (at_client, at_server)
}

fn message(r: Response) -> Message {
    let mut m = con(r.code, 1, "");
    m.options = r.options;
    m.payload = r.payload;
    m
}

#[test]
fn encrypted_notifications_only_go_forward() {
    let (mut client, mut server) = pair(None);
    let state = coap_verified::oscore::State {
        sender_sequence: 0x1ff_ffff,
        received: 0,
        window: 0,
    };
    let (mut at_client, mut at_server) = exchange(&mut server, &mut client, true);
    server.restore(state, [1; 8]);
    server.reserve(10);
    let mut next = |body: &[u8]| {
        let r = Response::content(0, body).option(N::OBSERVE, &[]);
        message(server.seal(&mut at_server, &r))
    };
    let (a, b, c) = (next(b"a"), next(b"b"), next(b"c"));
    let r = client.unprotect_response(&mut at_client, &a).unwrap();
    assert_eq!(find(&r, N::OBSERVE), [&[0xff, 0xff, 0xff][..]]);
    let r = client.unprotect_response(&mut at_client, &c).unwrap();
    assert_eq!(
        (&r.payload[..], find(&r, N::OBSERVE)),
        (&b"c"[..], vec![&[1][..]])
    );
    for old in [&a, &b, &c] {
        let e = client.unprotect_response(&mut at_client, old);
        assert_eq!(e, Err(OscoreError::Replay));
    }
}

#[test]
fn a_notification_needs_the_option_inside_and_outside() {
    // Response with Observe, class 2, outer option kept: is it a notification?
    for (observe, class2, keep) in [
        (true, true, true),
        (true, true, false),
        (true, false, true),
        (false, true, true),
    ] {
        let (mut client, mut server) = pair(None);
        let (mut at_client, mut at_server) = exchange(&mut server, &mut client, true);
        let code = if class2 {
            Code::CONTENT
        } else {
            Code::NOT_FOUND
        };
        let mut r = Response::new(code);
        if observe {
            r = r.option(N::OBSERVE, &[]);
        }
        let sealed = server.seal(&mut at_server, &r);
        let outside = sealed.options.iter().any(|(n, _)| *n == N::OBSERVE);
        assert_eq!(outside, observe && class2);
        let mut m = message(sealed);
        if !keep {
            m.options.retain(|(n, _)| *n != N::OBSERVE);
        } else if !outside {
            m = m.option(N::OBSERVE, &[]);
        }
        let r = client.unprotect_response(&mut at_client, &m).unwrap();
        let count = find(&r, N::OBSERVE).len();
        assert_eq!(count, usize::from(observe && class2 && keep));
    }
}

#[test]
fn an_observation_must_be_asked_for_outside_too() {
    for keep in [true, false] {
        let (mut client, mut server) = pair(None);
        let get = con(Code::GET, 1, "x").option(N::OBSERVE, &[]);
        let (mut m, _) = client.protect_request(&get).unwrap();
        if !keep {
            m.options.retain(|(n, _)| *n != N::OBSERVE);
        }
        let (inner, _) = server.open(&outer(&m), &Policy::default()).unwrap();
        assert_eq!(inner.option(N::OBSERVE).is_some(), keep);
        assert!(inner.option(N::OSCORE).is_none());
    }
}

#[test]
fn incomplete_oscore_requests_are_refused_before_decryption() {
    let (mut client, mut server) = pair(None);
    let (m, _) = client.protect_request(&con(Code::GET, 1, "x")).unwrap();
    let refused = |server: &mut Context, value: &[u8], payload: &[u8]| {
        let mut m = m.clone();
        m.options = vec![(N::OSCORE, value.to_vec())];
        m.payload = payload.to_vec();
        server
            .open(&outer(&m), &Policy::default())
            .unwrap_err()
            .code
    };
    // No kid, no sequence number, no ciphertext.
    assert_eq!(refused(&mut server, &[1, 0], &m.payload), Code::BAD_OPTION);
    assert_eq!(
        refused(&mut server, &[8, b'c'], &m.payload),
        Code::BAD_OPTION
    );
    assert_eq!(refused(&mut server, &[9, 0, b'c'], &[]), Code::BAD_OPTION);
    assert_eq!(
        refused(&mut server, &[9, 0, b'z'], &m.payload),
        Code::UNAUTHORIZED
    );
}

#[test]
fn a_response_with_a_different_sender_is_refused() {
    let (mut client, mut server) = pair(None);
    let (mut at_client, mut at_server) = exchange(&mut server, &mut client, false);
    let good = message(server.seal(&mut at_server, &Response::content(0, b"x")));
    let with = |kid: u8| {
        let mut m = good.clone();
        m.options.retain(|(n, _)| *n != N::OSCORE);
        m.option(N::OSCORE, &[8, kid])
    };
    let e = client.unprotect_response(&mut at_client, &with(b'z'));
    assert_eq!(e, Err(OscoreError::UnknownContext));
    let r = client.unprotect_response(&mut at_client, &with(b's'));
    assert_eq!(r.unwrap().payload, b"x");
}

// Found by the second mutation run

#[test]
fn a_cancelled_request_does_not_stop_the_others_in_the_queue() {
    let mut c = new_client();
    let first = c.send(con(Code::GET, 0, "a"), 0);
    let second = c.send(con(Code::GET, 0, "b"), 0);
    c.send(con(Code::GET, 0, "c"), 0);
    assert_eq!(find(&one(&mut c), N::URI_PATH), [b"a"]);
    c.cancel(second, 0);
    c.cancel(first, 0);
    c.poll(0);
    assert_eq!(find(&one(&mut c), N::URI_PATH), [b"c"]);
}

#[test]
fn an_acknowledgement_is_for_the_message_with_its_id() {
    let mut c = new_client().nstart(2);
    c.send(con(Code::GET, 0, "a"), 0);
    c.send(con(Code::GET, 0, "b"), 0);
    let all = sent(&mut c);
    let ack = Message::new(Type::Acknowledgement, Code::EMPTY, all[1].message_id.0);
    give(&mut c, ack, 0);
    c.poll(3000);
    let again = sent(&mut c);
    assert_eq!(again, [all[0].clone()], "only the first one is repeated");
}

#[test]
fn a_response_needs_a_token_that_is_in_use() {
    let mut c = new_client();
    c.send(con(Code::PUT, 0, "x").payload(&[1; 2000]), 0);
    let first = one(&mut c);
    give(&mut c, to(&first, Code::CONTINUE), 0);
    let second = one(&mut c);
    assert_ne!(first.token, second.token);
    for (mid, token) in [(500, vec![9; 8]), (501, first.token), (502, vec![])] {
        let stray = Message::new(Type::Confirmable, Code::CHANGED, mid).token(&token);
        give(&mut c, stray, 0);
        assert_eq!(one(&mut c).msg_type, Type::Reset);
        assert!(c.event().is_none());
    }
}

#[test]
fn the_client_remembers_exactly_64_message_ids() {
    let mut c = new_client();
    c.send(con(Code::GET, 0, "x"), 0);
    let m = one(&mut c);
    let mut r = Message::new(Type::Confirmable, Code::CONTENT, 500);
    r.token = m.token;
    give(&mut c, r.clone(), 0);
    for mid in 600..663 {
        give(
            &mut c,
            Message::new(Type::Confirmable, Code::CONTENT, mid),
            0,
        );
    }
    sent(&mut c);
    give(&mut c, r, 0);
    assert_eq!(one(&mut c).msg_type, Type::Acknowledgement);
}

#[test]
fn proof_of_address_keeps_the_other_options() {
    let mut c = new_client();
    c.send(con(Code::GET, 0, "x").option(N::URI_QUERY, b"q"), 0);
    let m = one(&mut c);
    give(
        &mut c,
        to(&m, Code::UNAUTHORIZED).option(N::ECHO, b"proof"),
        0,
    );
    let again = one(&mut c);
    assert_eq!(find(&again, N::URI_PATH), [b"x"]);
    assert_eq!(find(&again, N::URI_QUERY), [b"q"]);
    assert_eq!(find(&again, N::ECHO), [b"proof"]);
}

#[test]
fn an_upload_that_ends_on_a_block_border_ends() {
    let mut c = new_client();
    c.send(con(Code::PUT, 0, "x").payload(&[1; 2048]), 0);
    for num in [0u8, 1] {
        let m = one(&mut c);
        assert_eq!(find(&m, N::BLOCK1), [&[num << 4 | (1 - num) << 3 | 6][..]]);
        give(&mut c, to(&m, Code::CONTINUE), 0);
    }
    assert!(sent(&mut c).is_empty());
}

fn server(config: Config) -> Server {
    Server::new(config)
}

#[test]
fn a_repeated_request_that_still_runs() {
    let mut s = server(trusted());
    for (t, expected) in [
        (Type::Confirmable, Some(Type::Acknowledgement)),
        (Type::NonConfirmable, None),
    ] {
        let m = request(t, Code::GET, t as u16, "test");
        s.start(m.clone(), 0);
        let again = s.send(&m.to_vec().unwrap(), 1);
        assert_eq!(again.map(|m| m.msg_type), expected);
    }
}

/// Stored blocks are also limited for an address without proof.
#[test]
fn later_blocks_to_an_unproven_address_are_small() {
    let config = || Config {
        max_body: 4096,
        ..Config::default()
    };
    let ask = |mid, value: u8| con(Code::POST, mid, "large-post").option(N::BLOCK2, &[value]);
    for (verified, largest) in [(false, 136 + 8), (true, 1100)] {
        let mut s = server(config());
        if verified {
            s.endpoint.trust(1, 0);
        }
        // A body of 1000 bytes comes back in reverse.
        let first = s.ask(ask(1, 2).payload(&[7; 1000]));
        assert!(first.to_vec().unwrap().len() <= largest);
        let again = Message {
            message_id: MessageId(2),
            ..ask(1, 0x12).payload(&[7; 1000])
        };
        let next = s.ask(again).to_vec().unwrap();
        assert!(next.len() > 64 && next.len() <= largest, "{}", next.len());
        // Ask for blocks of 512 bytes from the stored response.
        let big = Message {
            message_id: MessageId(3),
            ..ask(1, 0x15).payload(&[7; 1000])
        };
        let next = s.ask(big).to_vec().unwrap();
        assert_eq!(next.len() > 400, verified, "{}", next.len());
        assert!(next.len() <= largest, "{}", next.len());
    }
}

#[test]
fn the_largest_upload_is_exact() {
    for (max_body, code) in [(100, Code::CHANGED), (99, Code::REQUEST_ENTITY_TOO_LARGE)] {
        let mut s = server(Config {
            max_body,
            ..trusted()
        });
        let part = |mid, value: u8, len| {
            con(Code::PUT, mid, "x")
                .option(N::BLOCK1, &[value])
                .payload(&vec![1; len])
        };
        assert_eq!(s.ask(part(1, 0x0a, 64)).code, Code::CONTINUE);
        let last = s.ask(part(2, 0x12, 36));
        assert_eq!(last.code, code);
    }
}

#[test]
fn observation_limits_are_exact_and_per_peer() {
    let mut s = server(Config {
        max_observers: 5,
        max_per_peer: 2,
        ..trusted()
    });
    let mut observe = |peer: u16, mid: u16| {
        let m = con(Code::GET, mid, "x").option(N::OBSERVE, &[]);
        let Event::Request(id, _) = s.endpoint.receive(peer, &m.to_vec().unwrap(), 0) else {
            panic!()
        };
        let r = Response::content(0, b"1").option(N::OBSERVE, &[]);
        let (_, b) = s.endpoint.complete(id, &r, 0).unwrap();
        !find(&Message::parse(&b).unwrap(), N::OBSERVE).is_empty()
    };
    let got = [
        (1, 1),
        (1, 2),
        (1, 3),
        (2, 1),
        (2, 2),
        (2, 3),
        (3, 1),
        (3, 2),
    ]
    .map(|(peer, mid)| observe(peer, mid));
    assert_eq!(got, [true, true, false, true, true, false, true, false]);
    // A response without the option does not start an observation.
    let mut s = server(Config {
        max_observers: 5,
        ..trusted()
    });
    let m = con(Code::GET, 9, "test").option(N::OBSERVE, &[]);
    assert!(find(&s.ask(m), N::OBSERVE).is_empty());
    assert_eq!(s.endpoint.observers().count(), 0);
}

#[test]
fn a_notification_has_one_observe_option_and_keeps_the_others() {
    let mut s = server(Config {
        max_observers: 5,
        ..trusted()
    });
    let (id, _) = s.start(con(Code::GET, 9, "x").option(N::OBSERVE, &[]), 0);
    let r = Response::content(50, b"1").option(N::OBSERVE, &[1, 2, 3]);
    s.endpoint.complete(id, &r, 0).unwrap();
    let id = s.endpoint.observers().next().unwrap().0;
    let (_, b) = s.endpoint.notify(id, &r, 0).unwrap();
    let m = Message::parse(&b).unwrap();
    assert_eq!(find(&m, N::OBSERVE), [&[2][..]]);
    assert_eq!(find(&m, N::CONTENT_FORMAT), [&[50][..]]);
}

/// A GET runs again for each block. Its large response must not use memory.
#[test]
fn only_methods_that_change_state_store_their_response() {
    let mut s = server(trusted());
    let block = |mid, value: u8| con(Code::GET, mid, "large").option(N::BLOCK2, &[value]);
    s.ask(block(1, 0x02));
    s.ask(block(2, 0x12));
    assert_eq!(s.calls, 2);
    let mut s = server(trusted());
    let post = con(Code::POST, 1, "large-post").payload(&[1; 1024]);
    s.ask(post.option(N::BLOCK2, &[0x02]));
    s.ask(con(Code::POST, 2, "large-post").option(N::BLOCK2, &[0x12]));
    assert_eq!(s.calls, 1);
}

#[test]
fn sizes_of_blocks() {
    // Body size, block sizes, first block, more.
    for (len, szx, first, more) in [
        (16, 0u8, 16, false),
        (17, 0, 16, true),
        (1024, 6, 1024, false),
        (1025, 6, 1024, true),
    ] {
        let m = con(Code::POST, 1, "large-post").payload(&vec![5; len]);
        let r = server(Config {
            max_body: 4096,
            ..trusted()
        })
        .ask(m.option(N::BLOCK2, &[szx]));
        assert_eq!(r.payload.len(), first);
        assert_eq!(find(&r, N::BLOCK2)[0].first().unwrap_or(&0) & 8 != 0, more);
        assert_eq!(find(&r, N::SIZE2).len(), usize::from(more));
        assert_eq!(find(&r, N::ETAG).len(), usize::from(more));
    }
    // The ETag depends on the body.
    let tag = |byte| {
        let m = con(Code::POST, 1, "large-post").payload(&[byte; 900]);
        find(&server(trusted()).ask(m.option(N::BLOCK2, &[2])), N::ETAG)[0].to_vec()
    };
    assert_eq!(tag(1), tag(1));
    let mut all: Vec<_> = (0..200).map(tag).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 200);
}

#[test]
fn numbers_in_options() {
    let m = con(Code::GET, 1, "x").option(N::SIZE2, &[1, 0]);
    let r = outer(&m);
    assert_eq!(r.option_uint(N::SIZE2), Some(256));
    assert_eq!(r.option_uint(N::SIZE1), None);
}

/// RFC 8768 sections 3 and 4.
#[test]
fn hop_limit() {
    use coap_verified::proxy::*;
    let run = |value: &[u8]| {
        let m = con(Code::GET, 1, "test").option(N::HOP_LIMIT, value);
        server(trusted()).ask(m).code
    };
    assert_eq!(run(&[1]), Code::CONTENT);
    assert_eq!(run(&[255]), Code::CONTENT);
    for bad in [&[][..], &[0], &[1, 0], &[0, 0, 0, 0]] {
        assert_eq!(run(bad), Code::BAD_REQUEST, "{bad:?}");
    }
    // A proxy counts down and stops at zero.
    let mut options = vec![(N::URI_PATH, b"x".to_vec())];
    for left in (1..=16).rev() {
        count_hop(&mut options, DEFAULT_HOP_LIMIT, "p1").unwrap();
        assert_eq!(options.last().unwrap(), &(N::HOP_LIMIT, vec![left]));
    }
    let r = count_hop(&mut options, DEFAULT_HOP_LIMIT, "p1").unwrap_err();
    assert_eq!(
        (r.code, &r.payload[..]),
        (Code::HOP_LIMIT_REACHED, &b"p1"[..])
    );
    assert_eq!(options[0].1, b"x");
    let mut zero = vec![(N::HOP_LIMIT, vec![0])];
    let r0 = count_hop(&mut zero, 16, "p1").unwrap_err();
    assert_eq!(r0.code, Code::BAD_REQUEST);
    // On the way back each proxy adds its name, one time.
    let r = return_hop(r, "p2", 1024).unwrap();
    assert_eq!(r.payload, b"p2 p1");
    assert_eq!(return_hop(r.clone(), "p1", 1024), None, "a loop");
    assert_eq!(return_hop(r.clone(), "p3", 7), Some(r.clone()), "no space");
    assert_eq!(return_hop(r, "p", 7).unwrap().payload, b"p p2 p1");
    let other = Response::error(Code::NOT_FOUND, "p1");
    assert_eq!(return_hop(other.clone(), "p1", 1024), Some(other));
}

/// Found by a comparison with the heap-free server: the client asked for errors only.
#[test]
fn no_response_applies_to_the_code_after_the_accept_check() {
    let mut s = Server::new(trusted());
    let m = con(Code::GET, 1, "test").option(OptionNumber::ACCEPT, &[50]);
    let r = s.ask(m.option(OptionNumber::NO_RESPONSE, &[2]));
    assert_eq!(r.code, Code::NOT_ACCEPTABLE);
}

/// RFC 7252 section 5.4.1: a response with a critical option that we do not know is refused.
#[test]
fn the_client_refuses_a_response_with_an_unknown_critical_option() {
    use coap_verified::client::{Client, ClientEvent};
    for (kind, reset) in [
        (Type::Acknowledgement, false),
        (Type::Confirmable, true),
        (Type::NonConfirmable, false),
    ] {
        // 65001 is critical, 65000 is elective.
        for (option, accepted) in [(65001, false), (65000, true)] {
            let mut c = Client::new(1, 1000);
            c.send(Message::new(Type::Confirmable, Code::GET, 0), 0);
            let sent = Message::parse(&c.transmit().unwrap()).unwrap();
            let mut answer = Message::new(kind, Code::CONTENT, sent.message_id.0)
                .token(&sent.token)
                .option(option, b"x")
                .payload(b"open");
            answer.message_id = sent.message_id;
            c.receive(&answer.to_vec().unwrap(), 1);
            let event = c.event();
            let given = matches!(event, Some(ClientEvent::Response(..)));
            assert_eq!(given, accepted, "{kind:?} {option}: {event:?}");
            if reset {
                let reply = Message::parse(&c.transmit().unwrap()).unwrap();
                let expected = if accepted {
                    Type::Acknowledgement
                } else {
                    Type::Reset
                };
                assert_eq!(reply.msg_type, expected);
            }
        }
    }
}

/// RFC 7252 sections 4.3 and 5.4.1: such a message is rejected, not answered.
#[test]
fn a_non_confirmable_request_with_an_unknown_critical_option_gets_no_answer() {
    let non = Message::new(Type::NonConfirmable, Code::GET, 5).option(99, b"x");
    let bytes = non.to_vec().unwrap();
    assert_eq!(accept(&bytes, &Policy::default()), Incoming::Ignore);
}

/// RFC 7252 section 5.10.1. A handler that maps paths to files must never see them.
#[test]
fn dot_segments_are_refused() {
    for (segment, code) in [("..", 400), (".", 400), ("...", 0), (".a", 0)] {
        let m = Message::new(Type::Confirmable, Code::GET, 5)
            .option(11, b"files")
            .option(11, segment.as_bytes());
        match accept(&m.to_vec().unwrap(), &Policy::default()) {
            Incoming::Request(_) => assert_eq!(code, 0, "{segment}"),
            Incoming::Reply(r) => {
                assert_eq!(code, 400, "{segment}");
                assert_eq!(Message::parse(&r).unwrap().code, Code::BAD_REQUEST);
            }
            other => panic!("{other:?}"),
        }
    }
}

/// RFC 7252 section 5.2.3: the type of the response does not have to match the request.
#[test]
fn the_client_accepts_each_type_of_response() {
    for request in [Type::Confirmable, Type::NonConfirmable] {
        for answer in [Type::Confirmable, Type::NonConfirmable] {
            let mut c = Client::new(1, 1000);
            c.send(Message::new(request, Code::GET, 0), 0);
            let sent = Message::parse(&c.transmit().unwrap()).unwrap();
            let m = Message::new(answer, Code::CONTENT, 77).token(&sent.token);
            c.receive(&m.to_vec().unwrap(), 1);
            assert!(matches!(c.event(), Some(ClientEvent::Response(..))));
        }
    }
}

#[test]
fn the_client_ignores_a_payload_without_a_meaning() {
    for (code, payload) in [(Code::VALID, &b""[..]), (Code::CONTENT, b"x")] {
        let mut c = Client::new(1, 1000);
        c.send(Message::new(Type::Confirmable, Code::GET, 0), 0);
        let sent = Message::parse(&c.transmit().unwrap()).unwrap();
        let m = Message::new(Type::Acknowledgement, code, sent.message_id.0).token(&sent.token);
        c.receive(&m.payload(b"x").to_vec().unwrap(), 1);
        let Some(ClientEvent::Response(_, r)) = c.event() else {
            panic!()
        };
        assert_eq!(r.payload, payload, "{code}");
    }
}

/// It has no token yet, so nothing can be its answer.
#[test]
fn nobody_can_answer_a_request_that_waits_for_its_turn() {
    let mut client = Client::new(9, 1000);
    client.send(Message::new(Type::Confirmable, Code::GET, 0), 0);
    client.send(Message::new(Type::Confirmable, Code::GET, 0), 0);
    for t in [Type::Confirmable, Type::NonConfirmable] {
        let forged = Message::new(t, Code::CONTENT, 7).token(&[0; 8]);
        client.receive(&forged.to_vec().unwrap(), 0);
    }
    assert_eq!(client.event(), None);
}

/// The client changed its mind before the first answer. Else the server keeps the observation, and
/// over TCP nothing ends it before the connection does.
#[test]
fn a_cancelled_observation_does_not_start_later() {
    let get = |observe, id| {
        Message::new(Type::Confirmable, Code::GET, id)
            .token(b"t")
            .option_uint(N::OBSERVE, observe)
    };
    let config = Config {
        max_observers: 5,
        verify_addresses: false,
        ..Config::default()
    };
    let mut e = Endpoint::<u8>::new(config, 1);
    let Event::Request(first, _) = e.receive(1, &get(0, 1).to_vec().unwrap(), 0) else {
        panic!("a request");
    };
    let Event::Request(second, _) = e.receive(1, &get(1, 2).to_vec().unwrap(), 0) else {
        panic!("a request");
    };
    let state = Response::content(0, b"x").option(N::OBSERVE, &[]);
    e.complete(first, &state, 0);
    e.complete(second, &state, 0);
    assert_eq!(e.observers().count(), 0);
    // The same for a peer that is gone.
    let Event::Request(third, _) = e.receive(1, &get(0, 3).to_vec().unwrap(), 0) else {
        panic!("a request");
    };
    e.end_peer(&1);
    e.complete(third, &state, 0);
    assert_eq!(e.observers().count(), 0);

    use coap_verified::connection::{Connection, ConnectionEvent, Limits};
    let limits = Limits {
        max_observers: 5,
        ..Limits::default()
    };
    let [mut server, mut client] =
        [(); 2].map(|()| Connection::new(Policy::default(), limits.clone()));
    client.receive(&server.take_output());
    assert_eq!(client.event(), None);
    let id = client.request(get(0, 0)).unwrap();
    client.cancel(id);
    server.receive(&client.take_output());
    while let Some(ConnectionEvent::Request(ticket, _)) = server.event() {
        // Both requests are here before the first answer.
        if let Some(ConnectionEvent::Request(other, _)) = server.event() {
            server.respond(ticket, &state);
            server.respond(other, &state);
        }
    }
    assert_eq!(server.observers().count(), 0);
}
