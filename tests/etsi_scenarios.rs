//! Server side of the ETSI CoAP#4 test descriptions (github.com/cabo/td-coap4), run against
//! the real endpoint. This is our own reading of them, not an official ETSI certification.
//!
//! Not covered: CORE_21 and 22 (ETag validation is a decision of the handler) and all
//! OBS tests (Observe has its own tests, and `etsi.py` runs them with the Californium checker).

mod common;
use coap_verified::endpoint::Event;
use coap_verified::*;
use common::*;
use OptionNumber as N;

fn server() -> Server {
    let mut config = trusted();
    config.policy.recognize.push(N::IF_NONE_MATCH);
    Server::new(config)
}

fn check(t: Type, code: Code, path: &str, expected: Code) -> Message {
    let req = request(t, code, 77, path).payload(if code == Code::GET { b"" } else { b"x" });
    let r = server().ask(req.clone());
    assert_eq!(r.code, expected);
    assert_eq!(r.token, req.token);
    if t == Type::Confirmable {
        assert_eq!(
            (r.msg_type, r.message_id),
            (Type::Acknowledgement, req.message_id)
        );
    } else {
        assert_eq!(r.msg_type, Type::NonConfirmable);
    }
    r
}

#[test]
fn core_01_to_04_confirmable_methods() {
    let r = check(Type::Confirmable, Code::GET, "test", Code::CONTENT);
    assert_eq!(r.payload, b"test body");
    check(Type::Confirmable, Code::DELETE, "test", Code::DELETED);
    check(Type::Confirmable, Code::PUT, "test", Code::CHANGED);
    check(Type::Confirmable, Code::POST, "test", Code::CREATED);
}

#[test]
fn core_05_to_08_non_confirmable_methods() {
    check(Type::NonConfirmable, Code::GET, "test", Code::CONTENT);
    check(Type::NonConfirmable, Code::DELETE, "test", Code::DELETED);
    check(Type::NonConfirmable, Code::PUT, "test", Code::CHANGED);
    check(Type::NonConfirmable, Code::POST, "test", Code::CREATED);
}

#[test]
fn core_09_and_11_separate_response() {
    let mut s = server();
    let req = con(Code::GET, 9, "test");
    let (id, r) = s.start(req.clone(), 0);
    // The handler is slow: the endpoint acknowledges before the client's timeout.
    assert_eq!(s.endpoint.next_deadline(), Some(1000));
    let acks = s.endpoint.poll(1000);
    assert_eq!(acks, [(1, vec![0x60, 0, 0, 9])]);
    let (_, bytes) = s.endpoint.complete(id, &handle(&r), 3000).unwrap();
    let m = Message::parse(&bytes).unwrap();
    assert_eq!((m.msg_type, m.code), (Type::Confirmable, Code::CONTENT));
    assert_eq!(m.token, req.token);
    // The client acknowledges, so nothing is sent again.
    let [hi, lo] = m.message_id.0.to_be_bytes();
    assert_eq!(s.endpoint.receive(1, &[0x60, 0, hi, lo], 3100), Event::None);
    assert!(s.endpoint.poll(200_000).is_empty());
}

#[test]
fn core_10_and_12_tokens() {
    for token in [&[][..], &[1], &[0xff; 8]] {
        let r = server().ask(con(Code::GET, 1, "test").token(token));
        assert_eq!(r.token, token);
    }
}

#[test]
fn core_13_and_14_several_path_and_query_options() {
    assert_eq!(
        server().ask(con(Code::GET, 1, "seg1/seg2/seg3")).payload,
        b"deep"
    );
    let req = con(Code::GET, 1, "query")
        .option(N::URI_QUERY, b"first=1")
        .option(N::URI_QUERY, b"second=2");
    assert_eq!(server().ask(req).payload, b"first=1&second=2");
}

#[test]
fn core_15_lost_piggybacked_response() {
    let mut s = server();
    let bytes = con(Code::POST, 5, "test").to_vec().unwrap();
    let first = s.send(&bytes, 0);
    let second = s.send(&bytes, 2500);
    assert_eq!(first, second);
    assert_eq!(s.calls, 1, "the handler must run one time");
}

#[test]
fn core_16_lost_separate_response() {
    let mut s = server();
    let req = con(Code::GET, 5, "test");
    let (id, r) = s.start(req.clone(), 0);
    s.endpoint.poll(1000);
    let (_, sent) = s.endpoint.complete(id, &handle(&r), 1500).unwrap();
    // The client never acknowledges: 4 retransmissions with growing gaps, then silence.
    let mut times = vec![1500];
    while let Some(at) = s.endpoint.next_deadline().filter(|t| *t < 200_000) {
        for (_, bytes) in s.endpoint.poll(at) {
            assert_eq!(bytes, sent);
            times.push(at);
        }
    }
    let gaps: Vec<_> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps.len(), 4);
    assert!((2000..=3000).contains(&gaps[0]));
    assert!(gaps.windows(2).all(|g| g[1] == 2 * g[0]));
    // A repeated request gets the empty acknowledgement again.
    let again = s.send(&req.to_vec().unwrap(), 150_000).unwrap();
    assert!(again.code.is_empty() && again.msg_type == Type::Acknowledgement);
}

#[test]
fn core_17_slow_non_confirmable() {
    let mut s = server();
    let (id, r) = s.start(request(Type::NonConfirmable, Code::GET, 5, "test"), 0);
    assert!(s.endpoint.poll(5000).is_empty());
    let (_, b) = s.endpoint.complete(id, &handle(&r), 5000).unwrap();
    assert_eq!(Message::parse(&b).unwrap().msg_type, Type::NonConfirmable);
}

#[test]
fn core_18_and_19_location_options() {
    let r = server().ask(con(Code::POST, 1, "test"));
    assert_eq!(find(&r, N::LOCATION_PATH), [b"location1", b"location2"]);
    let r = server().ask(con(Code::POST, 1, "location-query"));
    assert_eq!(find(&r, N::LOCATION_QUERY), [&b"first=1"[..], b"second=2"]);
}

#[test]
fn core_20_accept() {
    let ask = |format| {
        server()
            .ask(con(Code::GET, 1, "test").option_uint(N::ACCEPT, format))
            .code
    };
    assert_eq!(ask(0), Code::CONTENT);
    assert_eq!(ask(50), Code::NOT_ACCEPTABLE);
}

#[test]
fn core_23_if_none_match() {
    let req = con(Code::PUT, 1, "create1").option(N::IF_NONE_MATCH, b"");
    assert_eq!(server().ask(req.clone()).code, Code::PRECONDITION_FAILED);
    // A server that does not process the condition must refuse it.
    assert_eq!(Server::new(trusted()).ask(req).code, Code::BAD_OPTION);
}

#[test]
fn core_31_ping() {
    let r = server().send(&[0x40, 0, 0xab, 0xcd], 0).unwrap();
    assert_eq!((r.msg_type, r.message_id), (Type::Reset, MessageId(0xabcd)));
}

/// Reads all blocks. `ask_first` sends Block2 in the first request (early negotiation).
fn download(s: &mut Server, first: Message, ask_first: Option<u8>) -> Vec<u8> {
    let block = |num, szx| {
        let b = BlockValue::new(num, false, szx).unwrap();
        b.encode(&mut [0; 4]).to_vec()
    };
    let mut req = first.clone();
    if let Some(szx) = ask_first {
        req = req.option(N::BLOCK2, &block(0, szx));
    }
    let (mut body, mut etag) = (Vec::new(), None);
    loop {
        let r = s.ask(req);
        assert_eq!(r.code.class, 2);
        let b = BlockValue::decode(find(&r, N::BLOCK2)[0]).unwrap();
        assert_eq!(b.offset(), body.len());
        // The server can use a smaller block than the client asks for, never a larger one.
        assert!(b.szx() <= ask_first.unwrap_or(6) && r.payload.len() <= b.size());
        let tag = find(&r, N::ETAG)[0].to_vec();
        assert_eq!(*etag.get_or_insert(tag.clone()), tag);
        body.extend(&r.payload);
        if !b.more() {
            return body;
        }
        req = first
            .clone()
            .option(N::BLOCK2, &block(b.num() + 1, b.szx()));
        req.payload.clear();
        req.message_id = MessageId(1000 + b.num() as u16);
    }
}

fn upload(s: &mut Server, code: Code, path: &str, body: &[u8], szx: u8) -> Message {
    let chunks: Vec<_> = body.chunks(16 << szx).collect();
    let mut last = None;
    // A message ID must not repeat in the exchange lifetime.
    let base = 2000 + 500 * s.calls as u16;
    for (i, chunk) in chunks.iter().enumerate() {
        let more = i + 1 < chunks.len();
        let b = BlockValue::new(i as u32, more, szx).unwrap();
        let r = s.ask(
            con(code, base + i as u16, path)
                .option(N::BLOCK1, b.encode(&mut [0; 4]))
                .payload(chunk),
        );
        assert_eq!(BlockValue::decode(find(&r, N::BLOCK1)[0]), Ok(b));
        assert_eq!(r.code == Code::CONTINUE, more);
        last = Some(r);
    }
    last.unwrap()
}

#[test]
fn block_01_02_06_large_get() {
    for szx in [None, Some(6), Some(2), Some(0)] {
        let body = download(&mut server(), con(Code::GET, 1, "large"), szx);
        assert_eq!(body, large(), "szx {szx:?}");
    }
}

#[test]
fn block_03_and_04_large_put_and_post() {
    let mut s = server();
    assert_eq!(
        upload(&mut s, Code::PUT, "large-update", &large(), 6).code,
        Code::CHANGED
    );
    assert_eq!(
        upload(&mut s, Code::POST, "test", &large(), 3).code,
        Code::CREATED
    );
    assert_eq!(s.calls, 2, "one call for each complete body");
}

#[test]
fn block_05_two_way_post_runs_one_time() {
    let mut s = server();
    let first = upload(&mut s, Code::POST, "large-post", &large(), 6);
    let mut expected = large();
    expected.reverse();
    let b = BlockValue::decode(find(&first, N::BLOCK2)[0]).unwrap();
    assert!(b.more());
    let mut body = first.payload;
    for num in 1..3 {
        let next = BlockValue::new(num, false, 6).unwrap();
        let r = s.ask(
            con(Code::POST, 3000 + num as u16, "large-post")
                .option(N::BLOCK2, next.encode(&mut [0; 4])),
        );
        body.extend(r.payload);
    }
    assert_eq!(body, expected);
    assert_eq!(s.calls, 1, "later blocks must not run the POST again");
}
