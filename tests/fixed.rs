//! The heap-free server.

mod common;
use common::{con, find, request};

use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::fixed::*;
use coap_verified::server::Response;
use coap_verified::*;
use proptest::prelude::*;
use OptionNumber as N;

type Small = FixedServer<u16, 8, 256, 2, 1024, 2>;

struct Node {
    server: Small,
    calls: usize,
    echo: Vec<u8>,
}

fn handle(r: &Request, reply: &mut Reply) {
    if r.path_is(&["small"]) {
        reply.content(0, b"22.3 C");
        reply.observe = Some(7);
    } else if r.path_is(&["large"]) {
        reply.content(42, &[0xff; 1000]);
    } else if r.path_is(&["too-large"]) {
        for _ in 0..5 {
            reply.write(&[1; 300]);
        }
    } else if r.path_is(&["reverse"]) {
        reply.code = Code::CHANGED;
        for b in r.payload().iter().rev() {
            reply.write(&[*b]);
        }
    } else {
        reply.code = Code::NOT_FOUND;
    }
}

impl Node {
    fn new() -> Self {
        Self {
            server: Small::new(77),
            calls: 0,
            echo: vec![],
        }
    }

    fn give(&mut self, peer: u16, m: &Message, now: u64) -> Option<Message> {
        let mut out = [0; 256];
        let calls = &mut self.calls;
        let handler = |r: &Request, reply: &mut Reply| {
            *calls += 1;
            handle(r, reply)
        };
        let len = self
            .server
            .receive(peer, &m.to_vec().unwrap(), now, handler, &mut out);
        (len > 0).then(|| Message::parse(&out[..len]).unwrap())
    }

    /// A node whose peer 1 has proved its address.
    fn verified() -> Self {
        let mut n = Self::new();
        let r = n.give(1, &con(Code::GET, 60_000, "large"), 0).unwrap();
        n.echo = find(&r, N::ECHO)[0].to_vec();
        n.calls = 0;
        n
    }

    fn ask(&mut self, m: Message, now: u64) -> Option<Message> {
        let echo = self.echo.clone();
        self.give(1, &m.option(N::ECHO, &echo), now)
    }
}

#[test]
fn a_repeated_post_runs_once_and_gets_the_same_answer() {
    let mut n = Node::new();
    let m = con(Code::POST, 1, "reverse").payload(b"abc");
    let first = n.give(1, &m, 0).unwrap();
    assert_eq!(
        (first.code, &first.payload[..]),
        (Code::CHANGED, &b"cba"[..])
    );
    assert_eq!(n.give(1, &m, 246_999), Some(first));
    assert_eq!(n.calls, 1);
    n.give(1, &m, 247_000);
    assert_eq!(n.calls, 2, "the message ID is free again");
    // Another peer with the same ID is another request.
    n.give(2, &m, 247_000);
    assert_eq!(n.calls, 3);
    // Non-confirmable: once, and no second answer.
    let m = request(Type::NonConfirmable, Code::POST, 9, "reverse").payload(b"x");
    assert!(n.give(1, &m, 0).is_some());
    assert_eq!(n.give(1, &m, 144_999), None);
    assert_eq!(n.calls, 4);
}

#[test]
fn a_client_that_starts_again_can_use_its_message_ids_again() {
    let mut n = Node::new();
    let post = |body: &[u8]| con(Code::POST, 1, "reverse").payload(body);
    for (body, answer) in [(b"on ", b" no"), (b"off", b"ffo"), (b"on ", b" no")] {
        assert_eq!(n.give(1, &post(body), 0).unwrap().payload, answer);
    }
    assert_eq!(n.calls, 2, "the last one was a copy of the first one");
}

#[test]
fn without_memory_no_change_can_run_twice() {
    let mut n = Node::verified();
    let put = |mid| con(Code::PUT, mid, "reverse");
    for mid in 0..4 {
        assert_eq!(n.ask(put(mid), 0).unwrap().code, Code::CHANGED);
    }
    // One peer has half of the places.
    let r = n.ask(put(4), 0).unwrap();
    assert_eq!((r.code, n.calls), (Code::SERVICE_UNAVAILABLE, 4));
    // Another one must prove its address, and then gets service.
    let r = n.give(2, &put(4), 0).unwrap();
    assert_eq!((r.code, n.calls), (Code::UNAUTHORIZED, 4));
    let echo = find(&r, N::ECHO)[0].to_vec();
    let r = n.give(2, &put(5).option(N::ECHO, &echo), 0).unwrap();
    assert_eq!((r.code, n.calls), (Code::CHANGED, 5));
    // Reading needs no place, so it always works.
    for mid in 100..200 {
        assert_eq!(
            n.give(3, &con(Code::GET, mid, "small"), 0).unwrap().code,
            Code::CONTENT
        );
    }
    assert_eq!(n.give(1, &put(6), 247_000).unwrap().code, Code::CHANGED);
}

#[test]
fn the_answer_to_a_post_comes_in_blocks_without_a_second_run() {
    let mut n = Node::verified();
    let m = con(Code::POST, 1, "reverse").payload(&[7; 200]);
    let block = |mid, num: u32| {
        let b = BlockValue::new(num, false, 3).unwrap();
        con(Code::POST, mid, "reverse").option(N::BLOCK2, b.encode(&mut [0; 4]))
    };
    let first = n.ask(m.clone(), 0).unwrap();
    assert_eq!(
        (first.payload.len(), find(&first, N::BLOCK2)[0]),
        (128, &[0x0b][..])
    );
    // Only the same peer and the same request get the rest.
    assert_eq!(
        n.give(2, &block(2, 1), 0).unwrap().code,
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    let other = block(3, 1).option(N::URI_QUERY, b"a");
    assert_eq!(
        n.ask(other, 0).unwrap().code,
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    let rest = n.ask(block(4, 1), 0).unwrap();
    assert_eq!(
        (rest.code, rest.payload.len(), n.calls),
        (Code::CHANGED, 72, 1)
    );
    assert_eq!(find(&rest, N::ETAG), find(&first, N::ETAG));
    // After another request the answer is gone, and nobody gets the wrong bytes.
    n.give(3, &con(Code::GET, 1, "small"), 0);
    assert_eq!(
        n.ask(block(5, 1), 0).unwrap().code,
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    assert_eq!(n.calls, 2);
}

#[test]
fn a_repeated_block_changes_nothing() {
    let mut n = Node::verified();
    n.ask(part(1, 0, true, 64), 0);
    for _ in 0..3 {
        assert_eq!(n.ask(part(2, 1, true, 64), 0).unwrap().code, Code::CONTINUE);
    }
    let mut other = part(3, 1, true, 64);
    other.payload[0] ^= 1;
    assert_eq!(
        n.ask(other, 0).unwrap().code,
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    let last = part(4, 2, false, 5);
    let r = n.ask(last.clone(), 0).unwrap();
    assert_eq!(r.payload[..6], [3, 3, 3, 3, 3, 2]);
    assert_eq!((n.ask(last, 0), n.calls), (Some(r), 1));
}

#[test]
fn a_large_body_arrives_in_blocks() {
    let mut n = Node::verified();
    let mut body = Vec::new();
    for num in 0.. {
        let block = BlockValue::new(num, false, 6).unwrap();
        let block = block.encode(&mut [0; 4]).to_vec();
        let r = n
            .ask(
                con(Code::GET, num as u16, "large").option(N::BLOCK2, &block),
                0,
            )
            .unwrap();
        // 256-byte packets hold 128-byte blocks, and the server says so.
        let b = BlockValue::decode(find(&r, N::BLOCK2)[0]).unwrap();
        assert_eq!(
            (r.code, b.szx(), b.offset()),
            (Code::CONTENT, 3, body.len())
        );
        if num == 0 {
            assert_eq!(find(&r, N::SIZE2), [&1000u16.to_be_bytes()[..]]);
        }
        body.extend(r.payload);
        if !b.more() {
            break;
        }
        // The client continues with the smaller size.
        if num == 0 {
            while body.len() < 1000 {
                let next = BlockValue::new((body.len() / 128) as u32, false, 3).unwrap();
                let next = next.encode(&mut [0; 4]).to_vec();
                let mid = 100 + body.len() as u16;
                let r = n
                    .ask(con(Code::GET, mid, "large").option(N::BLOCK2, &next), 0)
                    .unwrap();
                body.extend(r.payload);
            }
            break;
        }
    }
    assert_eq!(body, [0xff; 1000]);
    // After the end.
    let r = n
        .ask(con(Code::GET, 5000, "large").option(N::BLOCK2, &[0x83]), 0)
        .unwrap();
    assert_eq!(r.code, Code::BAD_REQUEST);
}

fn part(mid: u16, num: u32, more: bool, len: usize) -> Message {
    let block = BlockValue::new(num, more, 2).unwrap();
    let block = block.encode(&mut [0; 4]).to_vec();
    con(Code::PUT, mid, "reverse")
        .option(N::BLOCK1, &block)
        .payload(&vec![num as u8 + 1; len])
}

#[test]
fn an_upload_is_joined_and_bounded() {
    let mut n = Node::verified();
    assert_eq!(n.ask(part(1, 0, true, 64), 0).unwrap().code, Code::CONTINUE);
    let r = n.ask(part(2, 2, true, 64), 0).unwrap();
    assert_eq!(r.code, Code::REQUEST_ENTITY_INCOMPLETE, "a gap");
    assert_eq!(n.ask(part(3, 1, true, 64), 0).unwrap().code, Code::CONTINUE);
    let r = n.ask(part(4, 2, false, 5), 0).unwrap();
    assert_eq!((r.code, n.calls), (Code::CHANGED, 1));
    assert_eq!(r.payload, [&[3; 5][..], &[2; 64], &[1; 59]].concat());
    // The place is free, and the same last block does not run again under a new ID.
    let r = n.ask(part(5, 2, false, 5), 0).unwrap();
    assert_eq!((r.code, n.calls), (Code::REQUEST_ENTITY_INCOMPLETE, 1));

    // 1024 bytes fit, one more does not. Time passes so that message IDs become free.
    let (mut n, mut now) = (Node::verified(), 0);
    let (mut codes, mut last) = (Vec::new(), None);
    for num in 0..17 {
        now += 100_000 * u64::from(num % 2);
        n.echo = {
            let r = n
                .give(1, &con(Code::GET, 9000 + num as u16, "large"), now)
                .unwrap();
            find(&r, N::ECHO)[0].to_vec()
        };
        let len = if num == 16 { 1 } else { 64 };
        let r = n.ask(part(num as u16, num, num < 16, len), now).unwrap();
        codes.push(r.code);
        last = Some(r);
    }
    assert_eq!(codes[15], Code::CONTINUE);
    assert_eq!(codes[16], Code::REQUEST_ENTITY_TOO_LARGE);
    // The answer says how much fits (RFC 7252 section 5.9.2.9).
    assert_eq!(find(&last.unwrap(), N::SIZE1), [&1024u16.to_be_bytes()[..]]);
    assert_eq!(n.calls - 17, 0, "only the GET requests ran");
}

#[test]
fn uploads_with_other_options_stay_apart() {
    let mut n = Node::verified();
    let tag = |m: Message, t: u8| m.option(N::REQUEST_TAG, &[t]);
    n.ask(tag(part(1, 0, true, 64), 1), 0);
    n.ask(tag(part(2, 0, true, 64), 2), 0);
    assert_eq!(
        n.ask(part(3, 0, true, 64), 0).unwrap().code,
        Code::SERVICE_UNAVAILABLE
    );
    let r = n.ask(tag(part(4, 1, false, 1), 3), 0).unwrap();
    assert_eq!((r.code, n.calls), (Code::REQUEST_ENTITY_INCOMPLETE, 0));
}

#[test]
fn an_address_without_proof_gets_little_data_and_no_place() {
    let mut n = Node::new();
    let m = con(Code::GET, 1, "large");
    let r = n.give(1, &m, 0).unwrap();
    assert!(r.to_vec().unwrap().len() <= 136);
    assert_eq!((r.payload.len(), find(&r, N::ECHO).len()), (64, 1));
    // It can start an upload, but it does not get the last place.
    assert_eq!(
        n.give(1, &part(2, 0, true, 64), 0).unwrap().code,
        Code::CONTINUE
    );
    let r = n.give(2, &part(2, 0, true, 64), 0).unwrap();
    assert_eq!((r.code, find(&r, N::ECHO).len()), (Code::UNAUTHORIZED, 1));
    let r = n
        .give(1, &con(Code::GET, 3, "small").option(N::OBSERVE, &[]), 0)
        .unwrap();
    assert_eq!((r.code, find(&r, N::OBSERVE).len()), (Code::CONTENT, 0));
    assert_eq!(find(&r, N::ECHO).len(), 1);
    // The proof of one peer is not valid for another one, and it expires.
    let echo = Node::verified().echo;
    for (peer, now, good) in [
        (1, 0, true),
        (2, 0, false),
        (1, 65_536, true),
        (1, 131_072, false),
    ] {
        let m = part(50 + peer, 0, true, 64).option(N::ECHO, &echo);
        let mut n = Node::new();
        n.give(9, &part(1, 0, true, 64), now);
        let code = n.give(peer, &m, now).unwrap().code;
        assert_eq!(code == Code::CONTINUE, good, "{peer} {now}");
    }
}

#[test]
fn wrong_requests_get_the_right_error() {
    let c = |code| con(code, 1, "small");
    for (m, code) in [
        (c(Code::GET).option(9, b""), Some(Code::BAD_OPTION)),
        (c(Code::GET).option(65_001, b""), Some(Code::BAD_OPTION)),
        (
            c(Code::GET).option(N::ACCEPT, &[0]).option(N::ACCEPT, &[0]),
            Some(Code::BAD_OPTION),
        ),
        (c(Code::GET).option(65_000, b""), Some(Code::CONTENT)),
        (
            c(Code::GET).option(N::PROXY_URI, b"coap://x"),
            Some(Code::PROXYING_NOT_SUPPORTED),
        ),
        (
            c(Code::GET).option(N::URI_QUERY, &[0xff]),
            Some(Code::BAD_REQUEST),
        ),
        (
            c(Code::GET).option(N::BLOCK2, &[7]),
            Some(Code::BAD_REQUEST),
        ),
        (
            c(Code::GET).option(N::HOP_LIMIT, &[0]),
            Some(Code::BAD_REQUEST),
        ),
        (
            c(Code::GET).option(N::ACCEPT, &[50]),
            Some(Code::NOT_ACCEPTABLE),
        ),
        (c(Code::new(0, 8).unwrap()), Some(Code::METHOD_NOT_ALLOWED)),
        (c(Code::GET).option(11, b".."), Some(Code::BAD_REQUEST)),
        (c(Code::GET).option(11, b"."), Some(Code::BAD_REQUEST)),
        (
            con(Code::GET, 1, "too-large"),
            Some(Code::INTERNAL_SERVER_ERROR),
        ),
        (con(Code::GET, 1, "other"), Some(Code::NOT_FOUND)),
        (c(Code::GET).option(N::NO_RESPONSE, &[2]), Some(Code::EMPTY)),
        (
            request(Type::NonConfirmable, Code::GET, 1, "small").option(9, b""),
            None,
        ),
        (
            request(Type::NonConfirmable, Code::GET, 1, "small").option(N::NO_RESPONSE, &[2]),
            None,
        ),
    ] {
        let r = Node::new().give(1, &m, 0);
        assert_eq!(r.as_ref().map(|r| r.code), code, "{m:?}");
        if let Some(r) = r {
            assert_eq!((r.msg_type, r.message_id.0), (Type::Acknowledgement, 1));
        }
    }
    let r = Node::new()
        .give(1, &c(Code::GET).token(&[1; 9]), 0)
        .unwrap();
    assert_eq!((r.msg_type, r.code), (Type::Reset, Code::EMPTY));
    // A ping and a damaged Confirmable message get a Reset, a damaged NON nothing.
    let mut out = [0; 256];
    for (bytes, len) in [
        (&b"\x40\0\0\x05"[..], 4),
        (b"\x40\x01\0\x05\xff", 4),
        (b"\x50\x01\0\x05\xff", 0),
        (b"", 0),
        (b"\x80\0\0\x05", 0),
    ] {
        assert_eq!(
            Node::new().server.receive(1, bytes, 0, handle, &mut out),
            len
        );
        assert!(len == 0 || out[..4] == *b"\x70\0\0\x05");
    }
}

#[test]
fn observers_get_changes_until_they_do_not_answer() {
    let mut n = Node::verified();
    let r = n
        .ask(con(Code::GET, 1, "small").option(N::OBSERVE, &[]), 0)
        .unwrap();
    let mut last = decode_uint(find(&r, N::OBSERVE)[0]).unwrap();
    assert_eq!(n.server.next_deadline(), None);
    let state = |id: u16, reply: &mut Reply| reply.content(0, &[id as u8]);
    let mut out = [0; 256];
    n.server.changed(8);
    assert_eq!(n.server.poll(0, state, &mut out), None, "another resource");
    for round in 0..3 {
        n.server.changed(7);
        assert_eq!(n.server.next_deadline(), Some(0));
        let (peer, len) = n.server.poll(0, state, &mut out).unwrap();
        let m = Message::parse(&out[..len]).unwrap();
        assert_eq!(
            (peer, m.msg_type, &m.token, &m.payload[..]),
            (1, Type::Confirmable, &r.token, &[7][..])
        );
        let seq = decode_uint(find(&m, N::OBSERVE)[0]).unwrap();
        assert!(seq > last);
        last = seq;
        assert_eq!(n.server.poll(1999, state, &mut out), None);
        let id = m.message_id.0.to_be_bytes();
        if round < 2 {
            // An ACK from another peer does not count.
            n.server
                .receive(2, &[0x60, 0, id[0], id[1]], 0, handle, &mut out);
            assert_eq!(n.server.next_deadline(), Some(2000));
            n.server
                .receive(1, &[0x60, 0, id[0], id[1]], 0, handle, &mut out);
            assert_eq!(n.server.next_deadline(), None);
        }
    }
    // No answer: 4 more attempts, then the end.
    let mut times = Vec::new();
    while let Some(at) = n.server.next_deadline() {
        assert_eq!(n.server.poll(at - 1, state, &mut out), None);
        if n.server.poll(at, state, &mut out).is_some() {
            times.push(at);
        }
    }
    assert_eq!(times, [2_000, 6_000, 14_000, 30_000]);
    n.server.changed(7);
    assert_eq!(n.server.poll(99_999, state, &mut out), None);
}

#[test]
fn an_observation_ends_on_request() {
    let mut out = [0; 256];
    for how in ["reset", "cancel", "gone"] {
        let mut n = Node::verified();
        n.ask(con(Code::GET, 1, "small").option(N::OBSERVE, &[]), 0);
        if how == "cancel" {
            let m = con(Code::GET, 1, "small").option(N::OBSERVE, &[1]);
            n.ask(
                Message {
                    message_id: MessageId(2),
                    ..m
                },
                0,
            );
        }
        n.server.changed(7);
        let state = |_: u16, r: &mut Reply| {
            if how == "gone" {
                r.code = Code::NOT_FOUND;
            }
        };
        let sent = n.server.poll(0, state, &mut out);
        assert_eq!(sent.is_some(), how != "cancel", "{how}");
        if how == "reset" {
            let id = [out[2], out[3]];
            n.server
                .receive(1, &[0x70, 0, id[0], id[1]], 0, handle, &mut out);
        }
        n.server.changed(7);
        assert_eq!(n.server.poll(99_999, state, &mut out), None, "{how}");
    }
    // One peer gets half of the places.
    let mut n = Node::verified();
    let ask = |mid| con(Code::GET, mid, "small").option(N::OBSERVE, &[]);
    assert_eq!(find(&n.ask(ask(1), 0).unwrap(), N::OBSERVE).len(), 1);
    assert_eq!(find(&n.ask(ask(2), 0).unwrap(), N::OBSERVE).len(), 0);
}

#[test]
fn the_size_is_a_constant() {
    assert!(std::mem::size_of::<Small>() < 6_000);
    let tiny = std::mem::size_of::<FixedServer<u32, 4, 136, 0, 128, 0>>();
    assert!(tiny < 1_000, "{tiny}");
}

fn messages() -> impl Strategy<Value = Vec<u8>> {
    let number = prop::sample::select(vec![
        6u16, 9, 11, 12, 14, 17, 23, 27, 60, 252, 258, 292, 2000,
    ]);
    let value = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..5),
        Just(b"small".to_vec()),
        Just(b"large".to_vec()),
        Just(b"reverse".to_vec()),
    ];
    let options = prop::collection::vec((number, value), 0..5);
    let payload = prop::collection::vec(any::<u8>(), 0..70);
    let valid = (0..2usize, 0..9u8, 0..6u16, options, payload).prop_map(
        |(t, code, mid, options, payload)| {
            let t = [Type::Confirmable, Type::NonConfirmable][t];
            let mut m = Message::new(t, Code::new(0, code).unwrap(), mid);
            if code > 0 {
                m = options
                    .iter()
                    .fold(m.payload(&payload), |m, (n, v)| m.option(*n, v));
            }
            m.to_vec().unwrap()
        },
    );
    prop_oneof![9 => valid, 1 => prop::collection::vec(any::<u8>(), 0..40)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 20 } else { 20_000 }))]

    /// Any packets: every answer is a valid message within the limits, and it has the same
    /// code as the answer of the server with a heap.
    #[test]
    fn agrees_with_the_server_with_a_heap(packets in prop::collection::vec(messages(), 1..6)) {
        for bytes in packets {
            // The one intended difference: a longer token gets a Reset (RFC 8974).
            if CoapPacket::parse(&bytes).is_ok_and(|p| p.token.len() > 8) {
                continue;
            }
            let mut out = [0; 256];
            let len = Small::new(5).receive(1, &bytes, 0, handle, &mut out);
            let ours = (len > 0).then(|| Message::parse(&out[..len]).unwrap());
            prop_assert!(len <= 136);
            let mut large: Endpoint<u16> = Endpoint::new(Config::default(), 5);
            let theirs = match large.receive(1, &bytes, 0) {
                Event::None => None,
                Event::Send(b) => Some(b),
                Event::Request(id, r) => {
                    let path = r.path();
                    let path: Vec<_> = path.iter().map(String::as_str).collect();
                    let response = match path[..] {
                        ["small"] => Response::content(0, b"22.3 C"),
                        ["large"] => Response::content(42, &[0xff; 1000]),
                        ["reverse"] => {
                            let body: Vec<u8> = r.payload.iter().rev().copied().collect();
                            Response::new(Code::CHANGED).payload(&body)
                        }
                        _ => Response::new(Code::NOT_FOUND),
                    };
                    large.complete(id, &response, 0).map(|(_, b)| b)
                }
            };
            let theirs = theirs.map(|b| Message::parse(&b).unwrap());
            prop_assert_eq!(ours.map(|m| (m.msg_type, m.code)), theirs.map(|m| (m.msg_type, m.code)), "{:02x?}", bytes);
        }
    }
}

/// Whole conversations with clients that proved their address: transfers in both directions with
/// gaps, repetitions and wrong sizes, and observations. Each byte that a client can see is the
/// same from both servers.
#[test]
fn conversations_are_the_same_as_with_the_server_with_a_heap() {
    type Fixed = FixedServer<u8, 256, 200, 40, 150, 100>;
    const SZX: u8 = 3; // The largest block for 200 bytes.
    let size_of = |path: &str| path.parse::<usize>().unwrap();
    let mut codes = std::collections::BTreeMap::new();
    let from_env = |name, default| std::env::var(name).map_or(default, |v| v.parse().unwrap());
    let first: u64 = from_env("FIXED_SEED", 1);
    for seed in first..first + from_env("FIXED_RUNS", if cfg!(miri) { 3 } else { 6000 }) {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 11) % n
        };
        let mut fixed = Fixed::new(9);
        let policy = coap_verified::server::Policy {
            block_szx: Some(SZX),
            ..Default::default()
        };
        let mut heap = Endpoint::<u8>::new(
            Config {
                policy,
                max_body: 150,
                max_observers: 100,
                verify_addresses: false,
                ..Config::default()
            },
            9,
        );
        let mut echo = [vec![], vec![]];
        for (peer, echo) in echo.iter_mut().enumerate() {
            let hello = con(Code::GET, 65_000, "140").to_vec().unwrap();
            let mut out = [0; 200];
            let handler = |_: &Request, r: &mut Reply| r.content(0, &[1; 140]);
            let len = fixed.receive(peer as u8, &hello, 0, handler, &mut out);
            let m = Message::parse(&out[..len]).unwrap();
            *echo = find(&m, N::ECHO)[0].to_vec();
        }
        let (mut last, mut offset) = (None, 0u32);
        for mid in 0..40u16 {
            let peer = below(2) as u8;
            let code = [Code::GET, Code::PUT, Code::POST, Code::FETCH, Code::DELETE];
            let code = code[below(5) as usize];
            let path = ["0", "5", "64", "65", "128", "129", "150", "151"][below(8) as usize];
            let t = [Type::Confirmable, Type::NonConfirmable][below(2) as usize];
            let mut m = con(code, mid, if below(3) == 0 { "129" } else { path });
            m.msg_type = t;
            m.token = vec![mid as u8; below(9) as usize];
            let szx = below(5) as u8;
            let block = |num, more, szx| BlockValue::new(num, more, szx).unwrap();
            if below(4) > 0 {
                let len = [0, 1, 64, 65, 130][below(5) as usize];
                m.payload = (0..len).map(|i| (i * 7 + mid as usize) as u8).collect();
                if below(3) > 0 {
                    // Mostly the next block, sometimes a different one.
                    let num = match below(6) {
                        0 => below(4) as u32,
                        1 => 0,
                        _ => offset >> 5,
                    };
                    let more = below(3) > 0;
                    let len = if below(12) == 0 { 31 } else { 32 };
                    m.payload = vec![num as u8 + 1; if more { len } else { below(33) as usize }];
                    offset = if more { (num + 1) * 32 } else { 0 };
                    m = m.option(N::BLOCK1, block(num, more, 1).encode(&mut [0; 4]));
                }
            } else if below(3) == 0 {
                m = m.option_uint(N::OBSERVE, below(2) as u32);
            }
            if below(3) == 0 {
                // The server without a heap keeps one answer only, so no later parts of it.
                let again = code == Code::GET || code == Code::FETCH && !m.payload.is_empty();
                let num = if again { below(6) as u32 } else { 0 };
                let more = below(2) == 0;
                m = m.option(N::BLOCK2, block(num, more, szx).encode(&mut [0; 4]));
            }
            if below(6) == 0 {
                m = m.option_uint(N::ACCEPT, [0, 42][below(2) as usize]);
            }
            if below(6) == 0 {
                m = m.option_uint(N::NO_RESPONSE, [0, 2, 8, 26][below(4) as usize]);
            }
            let mut packet = (peer, m.option(N::ECHO, &echo[usize::from(peer)]));
            // The network repeats the last request. A GET can run again here.
            let repeated = below(5) == 0 && last.is_some();
            if repeated {
                packet = last.clone().unwrap_or(packet);
            }
            last = Some(packet.clone());
            let (peer, m) = packet;
            let bytes = m.to_vec().unwrap();

            let mut out = [0; 200];
            let handler = |r: &Request, reply: &mut Reply| {
                let path = r.packet().option(N::URI_PATH).unwrap();
                let wanted = size_of(std::str::from_utf8(path).unwrap());
                let body: Vec<u8> = (0..wanted)
                    .map(|i| (i * 3 + r.payload().len()) as u8)
                    .collect();
                reply.content(42, &body);
                reply.observe = Some(1);
            };
            let len = fixed.receive(peer, &bytes, 0, handler, &mut out);
            let ours = (len > 0).then(|| Message::parse(&out[..len]).unwrap());
            let theirs = match heap.receive(peer, &bytes, 0) {
                Event::None => None,
                Event::Send(b) => Some(b),
                Event::Request(id, r) => {
                    let wanted = size_of(&r.path()[0]);
                    let body: Vec<u8> = (0..wanted)
                        .map(|i| (i * 3 + r.payload.len()) as u8)
                        .collect();
                    let r = if wanted > 150 {
                        Response::new(Code::INTERNAL_SERVER_ERROR)
                    } else {
                        Response::content(42, &body).option(N::OBSERVE, b"")
                    };
                    heap.complete(id, &r, 0).map(|(_, b)| b)
                }
            };
            let theirs = theirs.map(|b| Message::parse(&b).unwrap());
            // Each server has its own message IDs, and its own way to count notifications. An
            // error text is for people: one server cuts a long text, the other one sends parts.
            let visible = |m: Option<Message>| {
                m.map(|mut m| {
                    if m.msg_type == Type::NonConfirmable {
                        m.message_id = MessageId(0);
                    }
                    if m.code == Code::BAD_REQUEST {
                        // A block with a wrong size at a wrong place has two faults.
                        m.code = Code::REQUEST_ENTITY_INCOMPLETE;
                    }
                    if m.code.class > 2 {
                        m.payload.clear();
                        let text = [N::CONTENT_FORMAT, N::BLOCK2, N::ETAG, N::SIZE2];
                        m.options.retain(|o| !text.contains(&o.0));
                    }
                    for (n, v) in &mut m.options {
                        if *n == N::OBSERVE {
                            v.clear();
                        }
                    }
                    m
                })
            };
            let (ours, theirs) = (visible(ours), visible(theirs));
            if repeated && m.msg_type == Type::NonConfirmable {
                // Both rules are permitted: no answer, or the same answer again.
                continue;
            }
            assert_eq!(ours, theirs, "seed {seed}, {m:?}");
            *codes.entry(ours.map(|m| m.code.to_u8())).or_insert(0u32) += 1;
        }
    }
    println!("{codes:?}");
}

/// A handler that says too much, or a code that is not a response, must not reach the network.
#[test]
fn the_limits_of_an_answer_are_exact() {
    let mut out = [0; 256];
    for (len, code, expected) in [
        (1024, Code::CONTENT, Code::CONTENT),
        (1025, Code::CONTENT, Code::INTERNAL_SERVER_ERROR),
        (1, Code::GET, Code::INTERNAL_SERVER_ERROR),
        (1, Code::EMPTY, Code::INTERNAL_SERVER_ERROR),
        (
            1,
            Code {
                class: 2,
                detail: 40,
            },
            Code::INTERNAL_SERVER_ERROR,
        ),
    ] {
        let answer = |reply: &mut Reply| {
            reply.write(&vec![1; len]);
            reply.code = code;
            reply.observe = Some(7);
        };
        let mut n = Node::verified();
        let m = con(Code::GET, 1, "x")
            .option(N::ECHO, &n.echo)
            .to_vec()
            .unwrap();
        let size = n
            .server
            .receive(1, &m, 0, |_, reply| answer(reply), &mut out);
        let got = Message::parse(&out[..size]).unwrap();
        assert_eq!(got.code, expected, "{len} {code:?}");
        // The same rule for a notification, which has a different path in the code.
        n.ask(con(Code::GET, 2, "small").option(N::OBSERVE, &[]), 0);
        n.server.changed(7);
        let (_, size) = n
            .server
            .poll(0, |_, reply| answer(reply), &mut out)
            .unwrap();
        let got = Message::parse(&out[..size]).unwrap();
        assert_eq!(got.code, expected, "notification {len} {code:?}");
        let ended = expected.class != 2;
        assert_eq!(find(&got, N::OBSERVE).is_empty(), ended);
    }
}

#[test]
fn a_large_notification_is_the_first_block() {
    let mut out = [0; 256];
    for (len, code, blocks, payload) in [
        (128, Code::CONTENT, 0, 128),
        (129, Code::CONTENT, 1, 128),
        (300, Code::CONTENT, 1, 128),
        (300, Code::NOT_FOUND, 0, 128),
    ] {
        let mut n = Node::verified();
        n.ask(con(Code::GET, 1, "small").option(N::OBSERVE, &[]), 0);
        n.server.changed(7);
        let state = |_: u16, reply: &mut Reply| {
            reply.write(&vec![1; len]);
            reply.code = code;
        };
        let (_, size) = n.server.poll(0, state, &mut out).unwrap();
        let m = Message::parse(&out[..size]).unwrap();
        let block = find(&m, N::BLOCK2);
        assert_eq!((block.len(), m.payload.len()), (blocks, payload), "{len}");
        assert!(
            block.iter().all(|b| b[..] == [0x0b]),
            "block 0, more, 128 bytes"
        );
    }
}

/// RFC 7959 section 2.6. A small device has no space for more.
#[test]
fn a_notification_has_the_block_size_that_the_client_wants() {
    let mut n = Node::verified();
    let m = con(Code::GET, 1, "small").option(N::OBSERVE, &[]);
    n.ask(m.option(N::BLOCK2, &[1]), 0);
    n.server.changed(7);
    let state = |_: u16, reply: &mut Reply| {
        reply.write(&[1; 100]);
    };
    let mut out = [0; 256];
    let (_, size) = n.server.poll(0, state, &mut out).unwrap();
    let m = Message::parse(&out[..size]).unwrap();
    assert_eq!((find(&m, N::BLOCK2)[0], m.payload.len()), (&[9][..], 32));
}

#[test]
fn each_own_message_has_a_new_id() {
    let mut n = Node::verified();
    let get = |mid| request(Type::NonConfirmable, Code::GET, mid, "small");
    let ids: Vec<u16> = (1..5)
        .map(|mid| n.ask(get(mid), 0).unwrap().message_id.0)
        .collect();
    assert!(
        ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1)),
        "{ids:?}"
    );
}

#[test]
fn accept_is_only_about_content() {
    let mut n = Node::verified();
    let m = |mid, path, format| con(Code::GET, mid, path).option_uint(N::ACCEPT, format);
    assert_eq!(n.ask(m(1, "large", 42), 0).unwrap().code, Code::CONTENT);
    assert_eq!(
        n.ask(m(2, "large", 0), 0).unwrap().code,
        Code::NOT_ACCEPTABLE
    );
    assert_eq!(n.ask(m(3, "none", 42), 0).unwrap().code, Code::NOT_FOUND);
}

/// An address without a proof gets 136 bytes at most, and an answer of that size in one piece.
#[test]
fn a_small_answer_needs_no_proof() {
    let mut out = [0; 256];
    for len in 60..200 {
        let mut n = Node::new();
        let m = con(Code::GET, 1, "x").to_vec().unwrap();
        let answer = |_: &Request, reply: &mut Reply| reply.content(42, &vec![1; len]);
        let size = n.server.receive(1, &m, 0, answer, &mut out);
        let m = Message::parse(&out[..size]).unwrap();
        assert!(size <= 136, "{len}: {size}");
        let expected = if len <= 96 { (len, 0) } else { (64, 1) };
        assert_eq!(
            (m.payload.len(), find(&m, N::ECHO).len()),
            expected,
            "{len}"
        );
    }
}

#[test]
fn observations_have_rising_numbers_and_only_reads_change_them() {
    let mut n = Node::verified();
    let ask = |code, mid, value: &[u8]| {
        con(code, mid, "small")
            .token(&[9])
            .option(N::OBSERVE, value)
    };
    let number = |m: &Message| find(m, N::OBSERVE).first().map(|v| decode_uint(v).unwrap());
    let mut out = [0; 256];
    let mut last = number(&n.ask(ask(Code::GET, 1, &[]), 0).unwrap()).unwrap();
    for mid in 2..5 {
        let next = number(&n.ask(ask(Code::GET, mid, &[]), 0).unwrap()).unwrap();
        assert_eq!(next, last + 1);
        n.server.changed(7);
        let state = |_: u16, reply: &mut Reply| reply.content(0, b"v");
        let (_, len) = n.server.poll(0, state, &mut out).unwrap();
        last = number(&Message::parse(&out[..len]).unwrap()).unwrap();
        assert_eq!(last, next + 1);
    }
    // A PUT with the same token does not end the observation.
    let mut n = Node::verified();
    n.ask(ask(Code::GET, 1, &[]), 0);
    n.ask(ask(Code::PUT, 2, &[1]), 0);
    n.server.changed(7);
    assert_eq!(n.server.next_deadline(), Some(0));
    n.ask(ask(Code::GET, 3, &[1]), 0);
    assert_eq!(n.server.next_deadline(), None);
}

#[test]
fn a_hop_limit_has_one_byte_that_is_not_zero() {
    for (value, code) in [
        (&[1][..], Code::CONTENT),
        (&[255], Code::CONTENT),
        (&[0], Code::BAD_REQUEST),
        (&[], Code::BAD_REQUEST),
        (&[1, 1], Code::BAD_REQUEST),
    ] {
        let m = con(Code::GET, 1, "small").option(N::HOP_LIMIT, value);
        assert_eq!(Node::verified().ask(m, 0).unwrap().code, code, "{value:?}");
    }
}

/// The time of an unfinished upload ends 247 seconds after its newest block.
#[test]
fn an_upload_ends_exactly_at_its_time() {
    const END: u64 = 247_000;
    let small = |mid, num, more| part(mid, num, more, 64);
    for (now, code) in [
        (END - 1, Code::CONTINUE),
        (END, Code::REQUEST_ENTITY_INCOMPLETE),
    ] {
        let mut n = Node::new();
        n.give(1, &small(1, 0, true), 0);
        assert_eq!(
            n.give(1, &small(2, 1, true), now).unwrap().code,
            code,
            "{now}"
        );
    }
    // One of two places is used, so a stranger does not get the other one. At the end it does.
    for (now, code) in [(END - 1, Code::UNAUTHORIZED), (END, Code::CONTINUE)] {
        let mut n = Node::new();
        n.give(1, &small(1, 0, true), 0);
        assert_eq!(
            n.give(2, &small(2, 0, true), now).unwrap().code,
            code,
            "{now}"
        );
    }
}

#[test]
fn a_payload_without_a_meaning_is_ignored() {
    for (code, answer) in [(Code::DELETE, &b""[..]), (Code::POST, b"ba")] {
        let r = Node::verified().ask(con(code, 1, "reverse").payload(b"ab"), 0);
        assert_eq!(r.unwrap().payload, answer, "{code}");
    }
    // Also not as a block of an upload.
    for code in [Code::GET, Code::DELETE] {
        let m = con(code, 1, "small").option(N::BLOCK1, &[0x0a]);
        let r = Node::verified().ask(m.payload(&[0; 64]), 0);
        assert_eq!(r.unwrap().code, Code::BAD_REQUEST, "{code}");
    }
}
