//! RFC 9177: Q-Block1 and Q-Block2.

mod common;
use common::*;

use coap_verified::endpoint::{Config, Event};
use coap_verified::qblock::*;
use coap_verified::server::{Request, Response};
use coap_verified::*;
use OptionNumber as N;

fn body(len: usize, seed: u8) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 ^ seed)
        .collect()
}

fn new_server() -> QServer<u16> {
    let mut s = QServer::new(Config::default(), 99);
    s.endpoint().trust(1, 0);
    s
}

/// Answers with the reversed body, or with 25,000 bytes.
fn answer(r: &Request) -> Response {
    let mut out = r.payload.clone();
    out.reverse();
    match r.method {
        Code::GET => Response::content(42, &body(25_000, 1)),
        Code::PUT => Response::new(Code::CHANGED),
        _ => Response::content(42, &out),
    }
}

fn give(s: &mut QServer<u16>, m: &Message, now: u64) -> (Vec<Message>, usize) {
    let mut calls = 0;
    let mut out = Vec::new();
    match s.receive(1, &m.to_vec().unwrap(), now) {
        Event::Send(b) => out.push(b),
        Event::Request(id, r) => {
            calls += 1;
            s.complete(id, &answer(&r), now);
        }
        Event::None => {}
    }
    out.extend(s.poll(now).into_iter().map(|(_, b)| b));
    let all = out.iter().map(|b| Message::parse(b).unwrap()).collect();
    (all, calls)
}

/// Block number `num` of a PUT with `len` bytes in blocks of 16 bytes.
fn put(num: u8, len: usize) -> Message {
    let data = body(len, 0);
    let start = usize::from(num) * 16;
    let end = len.min(start + 16);
    request(Type::NonConfirmable, Code::PUT, u16::from(num) + 1, "x")
        .option_uint(N::Q_BLOCK1, u32::from(num) << 4 | u32::from(end < len) << 3)
        .option_uint(N::SIZE1, len as u32)
        .option(N::REQUEST_TAG, b"tag")
        .payload(&data[start..end])
}

/// Sections 10.1.3 and 10.1.4: the server asks for what is lost.
#[test]
fn recovery_of_an_upload() {
    let mut s = new_server();
    // Blocks 1 and 9 are lost, and 10 also.
    for num in [0, 2, 3, 4, 5, 6, 7, 8] {
        assert_eq!(give(&mut s, &put(num, 13 * 16), 0), (vec![], 0));
    }
    let m = put(11, 13 * 16);
    let (out, _) = give(&mut s, &m, 2500);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].code, Code::REQUEST_ENTITY_INCOMPLETE);
    assert_eq!(out[0].msg_type, Type::NonConfirmable);
    assert_eq!(out[0].token, m.token, "the token of the newest block");
    assert_eq!(find(&out[0], N::CONTENT_FORMAT), [&[1, 16][..]]);
    assert_eq!(out[0].payload, [1, 9]);
    for num in [1, 9, 12] {
        give(&mut s, &put(num, 13 * 16), 2600);
    }
    assert_eq!(s.next_deadline(), Some(6600));
    assert!(s.poll(6599).is_empty());
    let late = s.poll(6600);
    assert_eq!(Message::parse(&late[0].1).unwrap().payload, [10]);
    let (out, calls) = give(&mut s, &put(10, 13 * 16), 7000);
    assert_eq!((out[0].code, calls), (Code::CHANGED, 1));
    // The answer was lost. A repeated block gives it again, and nothing runs.
    let (again, calls) = give(&mut s, &put(12, 13 * 16), 8000);
    assert_eq!((again, calls), (out, 0));
}

#[test]
fn the_server_stops_after_four_questions() {
    let mut s = new_server();
    give(&mut s, &put(0, 48), 0);
    give(&mut s, &put(2, 48), 0);
    let mut now = 0;
    for i in 0..4 {
        now += 4000 << i;
        assert!(s.poll(now - 1).is_empty());
        let out = s.poll(now);
        assert_eq!(Message::parse(&out[0].1).unwrap().payload, [1]);
    }
    assert!(s.poll(now + 64_000).is_empty());
    assert_eq!(s.next_deadline(), None, "nothing is left in memory");
    let (_, calls) = give(&mut s, &put(1, 48), now + 64_001);
    assert_eq!(calls, 0);
}

#[test]
fn a_full_set_is_acknowledged_one_time() {
    let mut s = new_server();
    for num in 0..11 {
        let (out, _) = give(&mut s, &put(num, 200), 0);
        let codes: Vec<_> = out.iter().map(|m| m.code).collect();
        let expected = if num == 9 {
            vec![Code::CONTINUE]
        } else {
            vec![]
        };
        assert_eq!(codes, expected, "{num}");
        if let Some(m) = out.first() {
            assert_eq!(find(m, N::Q_BLOCK1), [&[0x98][..]], "block 9, more");
        }
    }
}

#[test]
fn bad_messages_are_refused() {
    let without = |number| {
        let mut m = put(0, 200);
        m.options.retain(|(n, _)| *n != number);
        m
    };
    let q2 = |values: &[u32]| {
        let m = request(Type::NonConfirmable, Code::GET, 1, "x");
        values.iter().fold(m, |m, v| m.option_uint(N::Q_BLOCK2, *v))
    };
    for (m, code) in [
        (without(N::SIZE1), Code::BAD_REQUEST),
        (without(N::REQUEST_TAG), Code::BAD_REQUEST),
        (put(0, 200).option(N::BLOCK1, &[8]), Code::BAD_OPTION),
        (put(0, 200).option(N::BLOCK2, &[]), Code::BAD_OPTION),
        (put(0, 200).option(N::Q_BLOCK1, &[8]), Code::BAD_OPTION),
        (put(0, 200).payload(&[1; 15]), Code::BAD_REQUEST),
        (q2(&[0x20, 0x10]), Code::BAD_REQUEST),
        (q2(&[0x10, 0x10]), Code::BAD_REQUEST),
        (q2(&[7]), Code::BAD_REQUEST),
        (
            q2(&(1..12).map(|n| n << 4).collect::<Vec<_>>()),
            Code::BAD_REQUEST,
        ),
    ] {
        let mut s = new_server();
        let (out, calls) = give(&mut s, &m, 0);
        assert_eq!((out[0].code, calls), (code, 0), "{m:?}");
        assert_eq!(s.next_deadline(), None);
    }
    // More than the largest body.
    let mut big = without(N::SIZE1);
    big = big.option_uint(N::SIZE1, 1024 * 1024 + 1);
    let (out, _) = give(&mut new_server(), &big, 0);
    assert_eq!(out[0].code, Code::REQUEST_ENTITY_TOO_LARGE);
    // Size1 changes between two blocks.
    let mut s = new_server();
    give(&mut s, &put(0, 200), 0);
    let (out, _) = give(&mut s, &put(1, 216), 0);
    assert_eq!(out[0].code, Code::BAD_REQUEST);
}

/// Section 11 and RFC 9175: a false address must not start a stream of packets.
#[test]
fn a_peer_without_proof_gets_no_q_blocks() {
    let mut s = QServer::<u16>::new(Config::default(), 1);
    let ask = |t| request(t, Code::GET, 5, "x").option(N::Q_BLOCK2, &[0x0e]);
    let (out, calls) = give(&mut s, &ask(Type::Confirmable), 0);
    assert_eq!((out.len(), out[0].code, calls), (1, Code::BAD_OPTION, 0));
    let (out, calls) = give(&mut s, &ask(Type::NonConfirmable), 0);
    assert_eq!((out.len(), calls), (0, 0));
}

/// The same block two times in one request is sent one time.
#[test]
fn a_question_for_blocks_does_not_amplify() {
    let mut s = new_server();
    let get = |mid: u16| request(Type::NonConfirmable, Code::GET, mid, "x");
    let (out, _) = give(&mut s, &get(1).option(N::Q_BLOCK2, &[0x0e]), 0);
    assert_eq!(out.len(), 10);
    let nums = |out: &[Message]| -> Vec<u32> {
        let num = |m: &Message| BlockValue::decode(find(m, N::Q_BLOCK2)[0]).unwrap().num();
        out.iter().map(num).collect()
    };
    assert_eq!(nums(&out), (0..10).collect::<Vec<_>>());
    assert!(out
        .iter()
        .all(|m| find(m, N::ETAG) == find(&out[0], N::ETAG)));
    assert!(out.iter().all(|m| find(m, N::SIZE2) == [&[0x61, 0xa8][..]]));
    // Block 3 with M means 3 to 9. Block 5 is in that range.
    let m = get(2)
        .option(N::Q_BLOCK2, &[0x3e])
        .option(N::Q_BLOCK2, &[0x56]);
    let (out, calls) = give(&mut s, &m, 100);
    assert_eq!((nums(&out), calls), ((3..10).collect(), 0));
    // The next set follows after 2 to 3 seconds, or at once after a question for it.
    assert!(s.poll(1000).is_empty());
    let (out, _) = give(&mut s, &get(3).option(N::Q_BLOCK2, &[0xae]), 1000);
    assert_eq!(nums(&out), (10..20).collect::<Vec<_>>());
    let at = s.next_deadline().unwrap();
    assert!((3000..=4000).contains(&at), "{at}");
    assert_eq!(s.poll(at).len(), 5);
}

/// One client and one server on a network that loses, repeats and delays packets.
fn run(method: Code, size: usize, loss: u64, seed: u64) -> (Option<QEvent>, usize, u64) {
    let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut chance = |percent: u64| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 20) % 100 < percent
    };
    let mut server = new_server();
    let r = request(Type::NonConfirmable, method, 0, "x").payload(&body(size, 3));
    let mut client = QRequest::new(r, u128::from(seed) << 40 | 7, 1 << 20, 0);
    let (mut now, mut calls) = (0, 0);
    // Time, to the server, bytes.
    let mut wire: Vec<(u64, bool, Vec<u8>)> = Vec::new();
    for _ in 0..20_000 {
        server.endpoint().trust(1, now);
        let mut new: Vec<(bool, Vec<u8>)> = Vec::new();
        wire.sort_by_key(|w| w.0);
        while wire.first().is_some_and(|w| w.0 <= now) {
            let (_, to_server, bytes) = wire.remove(0);
            if !to_server {
                client.receive(&bytes, now);
                continue;
            }
            match server.receive(1, &bytes, now) {
                Event::Send(b) => new.push((false, b)),
                Event::Request(id, r) => {
                    calls += 1;
                    assert!(r.payload == body(size, 3), "a damaged body");
                    assert!(!r.options.iter().any(|(n, _)| *n == N::Q_BLOCK1));
                    server.complete(id, &answer(&r), now);
                }
                Event::None => {}
            }
        }
        client.poll(now);
        new.extend(std::iter::from_fn(|| client.transmit(now)).map(|b| (true, b)));
        new.extend(server.poll(now).into_iter().map(|(_, b)| (false, b)));
        for (to_server, bytes) in new {
            assert!(bytes.len() <= 1100);
            for _ in 0..1 + usize::from(chance(5)) {
                if !chance(loss) {
                    let delay = 50 + if chance(20) { 100 } else { 0 };
                    wire.push((now + delay, to_server, bytes.clone()));
                }
            }
        }
        if let Some(event) = client.event() {
            return (Some(event), calls, now);
        }
        let next = [
            client.next_deadline(),
            server.next_deadline(),
            wire.iter().map(|w| w.0).min(),
        ];
        now = next.into_iter().flatten().min().unwrap_or(now).max(now + 1);
    }
    (None, calls, now)
}

#[test]
fn large_bodies_on_a_perfect_network_are_fast() {
    for (method, size) in [(Code::GET, 0), (Code::PUT, 60_000), (Code::POST, 60_000)] {
        let (event, calls, time) = run(method, size, 0, 1);
        assert!(matches!(event, Some(QEvent::Response(_))), "{event:?}");
        assert_eq!(calls, 1);
        // 59 blocks in 6 sets. Normal block-wise needs a round trip of 100 ms for each block.
        assert!(time < 4000, "{method}: {time} ms");
    }
}

#[test]
fn bodies_are_complete_on_a_bad_network() {
    let (mut good, mut late) = (0, 0);
    for seed in 1..=300 {
        let (method, size) =
            [(Code::GET, 0), (Code::PUT, 30_000), (Code::POST, 30_000)][seed as usize % 3];
        let (event, calls, _) = run(method, size, 20, seed);
        // A GET can run again. A PUT or POST runs one time.
        assert!(calls <= 1 || method == Code::GET, "{calls}");
        match event {
            Some(QEvent::Response(r)) => {
                good += 1;
                let mut expected = body(size, 3);
                expected.reverse();
                match method {
                    Code::GET => assert!(r.payload == body(25_000, 1)),
                    Code::PUT => assert_eq!(r.code, Code::CHANGED),
                    _ => assert!(r.payload == expected),
                }
            }
            Some(QEvent::TimedOut) => late += 1,
            e => panic!("{seed}: {e:?}"),
        }
    }
    assert!(good >= 295, "{good} good, {late} too late");
}

#[test]
fn a_dead_network_ends_the_request() {
    let (event, calls, time) = run(Code::PUT, 3000, 100, 1);
    assert_eq!((event, calls), (Some(QEvent::TimedOut), 0));
    assert!((100_000..200_000).contains(&time), "{time}");
}

/// Uploads that never end take a limited number of places.
#[test]
fn half_uploads_do_not_fill_the_memory() {
    let config = Config {
        verify_addresses: false,
        max_transfer_bytes: 100_000,
        ..Config::default()
    };
    let mut s = QServer::<u16>::new(config, 1);
    let mut refused = 0;
    for peer in 0..1000 {
        let mut m = put(0, 200);
        m.options.retain(|(n, _)| *n != N::SIZE1);
        m = m.option_uint(N::SIZE1, 20_000);
        if let Event::Send(b) = s.receive(peer, &m.to_vec().unwrap(), 0) {
            assert_eq!(Message::parse(&b).unwrap().code, Code::SERVICE_UNAVAILABLE);
            refused += 1;
        }
    }
    assert!((995..1000).contains(&refused), "{refused}");
    // The time of the old ones ends.
    s.poll(300_000);
    let event = s.receive(1, &put(0, 200).to_vec().unwrap(), 300_000);
    assert_eq!(event, Event::None);
}

/// A finished transfer stays only for a client that asks again. One sensor with five of them each
/// second, and then 1,000 sensors.
#[test]
fn finished_transfers_make_place_for_new_ones() {
    for peers in [1, 1000] {
        let config = Config {
            verify_addresses: false,
            ..Config::default()
        };
        let mut s = QServer::<u16>::new(config, 1);
        for i in 0..1000 {
            let (peer, now) = (i % peers, u64::from(i) * 200);
            let mut ask = |mut m: Message, num: u16| {
                m.message_id.0 = i * 4 + num;
                m.token = i.to_be_bytes().to_vec();
                if let Event::Request(id, r) = s.receive(peer, &m.to_vec().unwrap(), now) {
                    s.complete(id, &answer(&r), now);
                }
                let sent = s.poll(now).into_iter();
                let sent = sent.map(|(_, b)| Message::parse(&b).unwrap());
                sent.filter(|r| r.token == m.token).count()
            };
            for num in 0..3 {
                let mut m = put(num, 40);
                m.options.retain(|(n, _)| *n != N::REQUEST_TAG);
                let m = m.option(N::REQUEST_TAG, &i.to_be_bytes());
                assert_eq!(ask(m, num.into()), usize::from(num == 2), "upload {i}");
            }
            let get = request(Type::NonConfirmable, Code::GET, 0, "x");
            let get = get.option(N::URI_QUERY, i.to_string().as_bytes());
            assert_eq!(ask(get.option(N::Q_BLOCK2, &[0x0e]), 3), 10, "download {i}");
        }
    }
}

/// Its client can send the last block again, and then the request must not run two times.
#[test]
fn an_upload_with_a_slow_handler_keeps_its_place() {
    let config = Config {
        max_per_peer: 2,
        ..Config::default()
    };
    let mut s = QServer::<u16>::new(config, 1);
    s.endpoint().trust(1, 0);
    let mut upload = |mid: u16, tag: u8| {
        let mut m = put(0, 10);
        m.message_id.0 = mid;
        m.options.retain(|(n, _)| *n != N::REQUEST_TAG);
        let event = s.receive(1, &m.option(N::REQUEST_TAG, &[tag]).to_vec().unwrap(), 0);
        if let (Event::Request(id, r), true) = (&event, tag > 1) {
            s.complete(*id, &answer(r), 0);
        }
        event
    };
    for tag in 1..9 {
        assert!(
            matches!(upload(tag.into(), tag), Event::Request(..)),
            "{tag}"
        );
    }
    assert_eq!(upload(100, 1), Event::None);
}

#[test]
fn confirmable_blocks_are_acknowledged_and_lost_answers_come_again() {
    let mut s = new_server();
    let con = |num: u8| Message {
        msg_type: Type::Confirmable,
        ..put(num, 40)
    };
    for num in [0, 1, 1, 0] {
        let (out, _) = give(&mut s, &con(num), 0);
        assert_eq!(
            (out.len(), out[0].msg_type, out[0].code),
            (1, Type::Acknowledgement, Code::EMPTY)
        );
    }
    let (out, calls) = give(&mut s, &con(2), 0);
    assert_eq!((out[0].code, calls), (Code::CHANGED, 1));
    let (again, calls) = give(&mut s, &con(2), 10);
    assert_eq!((again[0].code, calls), (Code::CHANGED, 0));
    // A large response goes out as Confirmable messages, and lost ones come again.
    let get = request(Type::Confirmable, Code::GET, 50, "x").option(N::Q_BLOCK2, &[0x0e]);
    let (out, _) = give(&mut s, &get, 20);
    assert_eq!(out.len(), 10);
    assert_eq!(out[0].msg_type, Type::Acknowledgement);
    assert!(out[1..].iter().all(|m| m.msg_type == Type::Confirmable));
    for m in &out[1..9] {
        let ack = Message::new(Type::Acknowledgement, Code::EMPTY, m.message_id.0);
        assert_eq!(give(&mut s, &ack, 30), (vec![], 0));
    }
    let at = s.next_deadline().unwrap();
    let again = s.poll(at.max(3100));
    assert!(again
        .iter()
        .any(|(_, b)| Message::parse(b).unwrap() == out[9]));
}

/// libcoap looks for the option in the answer to find out if the server knows it.
#[test]
fn a_small_response_also_has_the_option() {
    let mut s = new_server();
    let m = request(Type::Confirmable, Code::FETCH, 1, "x")
        .option(N::Q_BLOCK2, &[0x0e])
        .payload(b"small");
    let (out, _) = give(&mut s, &m, 0);
    assert_eq!((out.len(), &out[0].payload[..]), (1, &b"llams"[..]));
    assert_eq!(find(&out[0], N::Q_BLOCK2), [&[6][..]]);
    assert_eq!(find(&out[0], N::SIZE2), [&[5][..]]);
    assert!(
        s.next_deadline().is_some_and(|at| at > 100_000),
        "no data waits"
    );
}

#[test]
fn the_client_refuses_an_unknown_critical_option() {
    for (option, accepted) in [(65001, false), (65000, true)] {
        let request = Message::new(Type::NonConfirmable, Code::GET, 0);
        let mut c = QRequest::new(request, 7, 1000, 0);
        let sent = Message::parse(&c.transmit(0).unwrap()).unwrap();
        let answer = Message::new(Type::NonConfirmable, Code::CONTENT, 9)
            .token(&sent.token)
            .option(option, b"x");
        c.receive(&answer.to_vec().unwrap(), 1);
        let event = c.event();
        assert_eq!(
            matches!(event, Some(QEvent::Response(_))),
            accepted,
            "{event:?}"
        );
    }
}

/// libcoap 4.3.5b does this when block 0 is lost and the client asks for it again.
#[test]
fn a_block_without_an_etag_does_not_end_the_transfer() {
    let data = body(40, 3);
    let mut c = QRequest::new(request(Type::NonConfirmable, Code::GET, 0, "x"), 7, 1000, 0);
    let token = Message::parse(&c.transmit(0).unwrap()).unwrap().token;
    let block = |num: u8, etag: bool| {
        let start = usize::from(num) * 16;
        let end = (start + 16).min(40);
        let m = Message::new(Type::NonConfirmable, Code::CONTENT, 9)
            .token(&token)
            .option_uint(N::Q_BLOCK2, u32::from(num) << 4 | u32::from(end < 40) << 3)
            .payload(&data[start..end]);
        let m = if etag {
            m.option(N::ETAG, b"1").option_uint(N::SIZE2, 40)
        } else {
            m
        };
        m.to_vec().unwrap()
    };
    c.receive(&block(1, true), 1);
    // It is not used, and the client asks for the full body, 4 times at most.
    let mut questions = 0;
    for _ in 0..9 {
        c.receive(&block(0, false), 2);
        while let Some(b) = c.transmit(2) {
            let m = Message::parse(&b).unwrap();
            assert!(m.options.contains(&(N::Q_BLOCK2, vec![8])));
            questions += 1;
        }
    }
    assert_eq!((questions, c.event()), (4, None));
    // The other blocks without an ETag are not used either.
    c.receive(&block(2, false), 3);
    c.receive(&block(0, true), 3);
    assert_eq!(c.event(), None);
    c.receive(&block(2, true), 4);
    let Some(QEvent::Response(r)) = c.event() else {
        panic!()
    };
    assert_eq!(r.payload, data);
}

#[test]
fn the_client_ignores_a_payload_without_a_meaning() {
    for (code, payload) in [(Code::VALID, &b""[..]), (Code::CONTENT, b"x")] {
        let request = Message::new(Type::NonConfirmable, Code::GET, 0);
        let mut c = QRequest::new(request, 7, 1000, 0);
        let sent = Message::parse(&c.transmit(0).unwrap()).unwrap();
        let m = Message::new(Type::NonConfirmable, code, 9).token(&sent.token);
        c.receive(&m.payload(b"x").to_vec().unwrap(), 1);
        let Some(QEvent::Response(r)) = c.event() else {
            panic!()
        };
        assert_eq!(r.payload, payload, "{code}");
    }
}
