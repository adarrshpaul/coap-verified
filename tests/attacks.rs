//! Attacks that use well-formed messages. Each test plays the attacker.
//! `docs/SECURITY.md` lists them by area. "IETF 2.x" is a section of
//! draft-ietf-core-attacks-on-coap-07.
#![cfg(feature = "oscore")]

mod common;
use common::*;

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::oscore::Context;
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{BlockValue, Code, Message, OptionNumber as N, Type};

fn upload(body: &[u8]) -> Message {
    Message::new(Type::Confirmable, Code::PUT, 0)
        .option(N::URI_PATH, b"pay")
        .payload(body)
}

fn sent(c: &mut Client) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| c.transmit()).collect()
}

/// IETF 2.5: the attacker holds back and reorders blocks of two uploads to make a third body
/// that the client never sent.
#[test]
fn blocks_of_two_uploads_never_mix() {
    let mut client = Client::new(1, 1 << 20);
    let mut server = Endpoint::<u8>::new(Config::default(), 1);
    server.trust(1, 0);
    let first = client.send(upload(&[b'A'; 2000]), 0);
    let a0 = sent(&mut client).remove(0);
    let Event::Send(ok) = server.receive(1, &a0, 0) else {
        panic!()
    };
    client.receive(&ok, 0);
    let a1 = sent(&mut client).remove(0); // The attacker holds this one.
    client.cancel(first, 0); // The network looked dead.
    client.send(upload(&[b'B'; 2000]), 0);
    let b0 = sent(&mut client).remove(0);
    server.receive(1, &b0, 0);
    if let Event::Request(_, r) = server.receive(1, &a1, 0) {
        let first = r.payload[0];
        assert!(
            r.payload.iter().all(|b| *b == first),
            "a body with parts of A and B"
        );
    }
}

/// IETF 2.4: a late response to an old message must not answer a new one.
#[test]
fn each_message_has_a_fresh_token() {
    let mut client = Client::new(1, 1 << 20);
    let mut server = Endpoint::<u8>::new(Config::default(), 1);
    server.trust(1, 0);
    client.send(upload(&[1; 5000]), 0);
    let mut tokens = Vec::new();
    loop {
        let out = sent(&mut client);
        if out.is_empty() {
            break;
        }
        for bytes in out {
            tokens.push(Message::parse(&bytes).unwrap().token);
            if let Event::Send(b) = server.receive(1, &bytes, 0) {
                client.receive(&b, 0);
            }
        }
    }
    let all = tokens.len();
    tokens.sort();
    tokens.dedup();
    assert!(all >= 5);
    assert_eq!(tokens.len(), all, "a token was used two times");
}

/// A request with a false sender address must not cause a large answer to the victim.
#[test]
fn default_settings_do_not_amplify() {
    let mut server = Server::new(Config::default());
    let request = con(Code::GET, 1, "large").to_vec().unwrap();
    let answer = server.send(&request, 0).unwrap().to_vec().unwrap();
    // RFC 9175 section 2.4 calls 136 bytes a safe default.
    assert!(
        answer.len() <= 136,
        "{} bytes for {}",
        answer.len(),
        request.len()
    );
}

/// One peer must not use all places for uploads.
#[test]
fn one_peer_cannot_block_the_uploads_of_others() {
    let mut server = Endpoint::<u8>::new(Config::default(), 1);
    server.trust(1, 0);
    server.trust(2, 0);
    let block = |mid: u16| {
        con(Code::PUT, mid, "x")
            .option(N::BLOCK1, &[0x0e])
            .option(N::REQUEST_TAG, &mid.to_be_bytes())
            .payload(&[1; 1024])
            .to_vec()
            .unwrap()
    };
    for mid in 0..1000 {
        server.receive(1, &block(mid), 0);
    }
    let Event::Send(answer) = server.receive(2, &block(1), 0) else {
        panic!()
    };
    assert_ne!(
        Message::parse(&answer).unwrap().code,
        Code::SERVICE_UNAVAILABLE
    );
}

/// A flood of bad datagrams from one peer (CVE-2026-107924 cancelled the requests of others).
#[test]
fn bad_datagrams_do_not_touch_other_exchanges() {
    let mut server = Server::new(Config::default());
    let (id, _) = server.start(con(Code::GET, 1, "test"), 0);
    let mut client = Client::new(1, 1 << 20);
    client.send(con(Code::GET, 0, "test"), 0);
    let request = sent(&mut client).remove(0);
    for bad in [
        &[][..],
        &[0x40],
        &[0x4f, 1, 0, 1],
        &[0x40, 1, 0, 1, 0xff],
        &[0xff; 40],
        &[0x40, 0, 0, 1, 9],
    ] {
        server.endpoint.receive(2, bad, 0);
        client.receive(bad, 0);
    }
    assert!(client.event().is_none(), "a bad datagram ended a request");
    assert!(server
        .endpoint
        .complete(id, &Response::content(0, b"x"), 0)
        .is_some());
    let answer = server.send(&request, 0).unwrap();
    client.receive(&answer.to_vec().unwrap(), 0);
    assert!(matches!(client.event(), Some(ClientEvent::Response(..))));
}

/// IETF 2.1: an acknowledgement is not a result. The program hears nothing until the response
/// or a clear timeout.
#[test]
fn an_acknowledgement_is_not_success() {
    let mut client = Client::new(1, 1 << 20);
    let id = client.send(upload(b"lock"), 0);
    let m = Message::parse(&sent(&mut client)[0]).unwrap();
    let [hi, lo] = m.message_id.0.to_be_bytes();
    client.receive(&[0x60, 0, hi, lo], 0);
    assert!(client.event().is_none());
    while let Some(at) = client.next_deadline() {
        client.poll(at);
    }
    assert_eq!(client.event(), Some(ClientEvent::TimedOut(id)));
}

fn keys(sender: &[u8], recipient: &[u8]) -> Context {
    Context::new(&[7; 16], b"", sender, recipient, None).unwrap()
}

fn outer(m: &Message) -> Request {
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let mut e = Endpoint::<u8>::new(
        Config {
            policy,
            ..Config::default()
        },
        1,
    );
    match e.receive(1, &m.to_vec().unwrap(), 0) {
        Event::Request(_, r) => r,
        e => panic!("{e:?}"),
    }
}

/// The server loses power and starts with an old copy of its state. The attacker plays a
/// recorded request again. A second answer would use the same nonce for different content.
#[test]
fn a_recorded_message_is_refused_after_a_crash() {
    let (mut client, mut server) = (keys(b"c", b"s"), keys(b"s", b"c"));
    let saved = server.state();
    let (recorded, _) = client
        .protect_request(&con(Code::PUT, 1, "unlock"))
        .unwrap();
    assert!(server.open(&outer(&recorded), &Policy::default()).is_ok());
    let mut server = keys(b"s", b"c");
    server.restore(saved, [9; 8]);
    server.reserve(100);
    assert!(
        server.open(&outer(&recorded), &Policy::default()).is_err(),
        "the lock opened again"
    );
}

/// A forward proxy that nobody asked for lets an attacker reach internal hosts.
#[test]
fn a_server_is_never_a_proxy() {
    for (number, value) in [
        (N::PROXY_URI, &b"coap://169.254.169.254/"[..]),
        (N::PROXY_SCHEME, b"coap"),
    ] {
        let mut server = Server::new(Config::default());
        let answer = server.ask(con(Code::GET, 1, "test").option(number, value));
        assert_eq!(
            (answer.code, server.calls),
            (Code::PROXYING_NOT_SUPPORTED, 0)
        );
    }
}

/// Two copies of an option that may occur one time: a proxy could read the first and a
/// server the second.
#[test]
fn repeated_options_cannot_be_used_for_smuggling() {
    for number in [N::URI_HOST, N::URI_PORT, N::ACCEPT, N::BLOCK1, N::BLOCK2] {
        let value: &[u8] = if number == N::URI_HOST { b"a" } else { &[] };
        let m = con(Code::GET, 1, "test")
            .option(number, value)
            .option(number, value);
        let mut server = Server::new(Config::default());
        assert_eq!(
            (server.ask(m).code, server.calls),
            (Code::BAD_OPTION, 0),
            "{number}"
        );
    }
}

/// One peer starts many slow requests. Other peers must still get service.
#[test]
fn one_peer_cannot_take_all_places_for_slow_requests() {
    let config = Config {
        max_exchanges: 200,
        ..Config::default()
    };
    let mut server = Endpoint::<u8>::new(config, 1);
    let ask = |mid| con(Code::GET, mid, "slow").to_vec().unwrap();
    let started =
        (0..1000).filter(|m| matches!(server.receive(1, &ask(*m), 0), Event::Request(..)));
    assert_eq!(started.count(), Config::default().max_per_peer);
    assert!(matches!(server.receive(2, &ask(1), 0), Event::Request(..)));
}

/// False addresses can use only half of the space for uploads. Then they must prove who they
/// are, and a real client still gets service.
#[test]
fn false_addresses_cannot_take_all_upload_space() {
    let mut server = Endpoint::<u16>::new(Config::default(), 1);
    let block = |mid| {
        let m = con(Code::PUT, mid, "x").option(N::BLOCK1, &[0x0e]);
        m.payload(&[1; 1024])
    };
    let ask = |server: &mut Endpoint<u16>, peer, m: Message| {
        let Event::Send(b) = server.receive(peer, &m.to_vec().unwrap(), 0) else {
            panic!()
        };
        assert!(b.len() < 40);
        Message::parse(&b).unwrap()
    };
    let accepted = (0..1000).filter(|i| ask(&mut server, *i, block(1)).code == Code::CONTINUE);
    assert_eq!(accepted.count(), Config::default().max_transfers / 2);
    let challenge = ask(&mut server, 5000, block(1));
    assert_eq!(challenge.code, Code::UNAUTHORIZED);
    let echo = find(&challenge, N::ECHO)[0].to_vec();
    let again = block(2).option(N::ECHO, &echo);
    assert_eq!(ask(&mut server, 5000, again).code, Code::CONTINUE);
}

/// An observation sends messages without a new request, so it always needs the proof.
#[test]
fn a_false_address_cannot_observe() {
    let mut server = Endpoint::<u8>::new(
        Config {
            max_observers: 9,
            ..Config::default()
        },
        1,
    );
    let mut ask = |m: Message| {
        let Event::Request(id, _) = server.receive(1, &m.to_vec().unwrap(), 0) else {
            panic!()
        };
        let r = Response::content(0, b"x").option(N::OBSERVE, &[]);
        let answer = Message::parse(&server.complete(id, &r, 0).unwrap().1).unwrap();
        (answer, server.observers().count())
    };
    let observe = |mid| con(Code::GET, mid, "x").option(N::OBSERVE, &[]);
    let (answer, count) = ask(observe(1));
    assert_eq!((answer.code, count), (Code::CONTENT, 0));
    assert!(find(&answer, N::OBSERVE).is_empty());
    let echo = find(&answer, N::ECHO)[0].to_vec();
    let (answer, count) = ask(observe(2).option(N::ECHO, &echo));
    assert_eq!((find(&answer, N::OBSERVE).len(), count), (1, 1));
}

/// The address check must not run a POST two times.
#[test]
fn a_large_answer_to_an_unverified_post_runs_it_once() {
    let mut client = Client::new(1, 1 << 20);
    let mut server = Endpoint::<u8>::new(Config::default(), 1);
    let post = Message::new(Type::Confirmable, Code::POST, 0).option(N::URI_PATH, b"x");
    client.send(post, 0);
    let mut calls = 0;
    let body: Vec<u8> = (0..3000).map(|i| i as u8).collect();
    loop {
        let out = sent(&mut client);
        if out.is_empty() {
            break;
        }
        for bytes in out {
            let answer = match server.receive(1, &bytes, 0) {
                Event::Send(b) => b,
                Event::Request(id, _) => {
                    calls += 1;
                    server
                        .complete(id, &Response::new(Code::CHANGED).payload(&body), 0)
                        .unwrap()
                        .1
                }
                Event::None => continue,
            };
            assert!(answer.len() <= 136, "{}", answer.len());
            client.receive(&answer, 0);
        }
    }
    let Some(ClientEvent::Response(_, r)) = client.event() else {
        panic!()
    };
    assert_eq!((calls, r.payload == body), (1, true));
}

/// Many new clients, or false addresses, must not take the large answers of the next clients. And an
/// address without a proof never ends the answer of one with a proof.
#[test]
fn many_new_clients_each_get_their_large_answer() {
    let mut server = Endpoint::<u32>::new(Config::default(), 1);
    let body = [7; 3000];
    let mut ask = |peer: u32, num: u32, trusted: bool| {
        if trusted {
            server.trust(peer, 0);
        }
        let szx = if trusted { 6 } else { 2 };
        let block = BlockValue::new(num, false, szx).unwrap();
        let m = Message::new(Type::Confirmable, Code::POST, num as u16)
            .option(N::URI_PATH, b"x")
            .option(N::BLOCK2, block.encode(&mut [0; 4]));
        let answer = match server.receive(peer, &m.to_vec().unwrap(), 0) {
            Event::Send(b) => b,
            Event::Request(id, _) => {
                let r = Response::new(Code::CHANGED).payload(&body);
                server.complete(id, &r, 0).unwrap().1
            }
            Event::None => panic!(),
        };
        Message::parse(&answer).unwrap().code
    };
    assert_eq!(ask(0, 0, true), Code::CHANGED);
    for peer in 1..1000 {
        assert_eq!(ask(peer, 0, false), Code::CHANGED);
        assert_eq!(ask(peer, 1, false), Code::CHANGED, "client {peer}");
    }
    assert_eq!(ask(0, 1, true), Code::CHANGED, "the one with a proof");
    for peer in 2000..3000 {
        assert_eq!(ask(peer, 0, true), Code::CHANGED);
        assert_eq!(
            ask(peer, 1, true),
            Code::CHANGED,
            "client {peer} with a proof"
        );
    }
}

/// RFC 7252 section 4.7: one request without an answer at a time.
#[test]
fn the_client_does_not_flood_the_server() {
    let mut client = Client::new(1, 1 << 20);
    for _ in 0..5 {
        client.send(con(Code::GET, 0, "test"), 0);
    }
    let mut server = Server::new(Config::default());
    for _ in 0..5 {
        let mut out = sent(&mut client);
        assert_eq!(out.len(), 1);
        let answer = server.send(&out.remove(0), 0).unwrap();
        client.receive(&answer.to_vec().unwrap(), 0);
    }
    assert_eq!(std::iter::from_fn(|| client.event()).count(), 5);
}

/// IETF 2.3: the attacker blocks notifications. The program must hear that its value is old.
#[test]
fn blocked_notifications_become_a_stale_event() {
    let mut client = Client::new(1, 1 << 20);
    let id = client.send(con(Code::GET, 0, "door").option(N::OBSERVE, &[]), 0);
    let m = Message::parse(&sent(&mut client)[0]).unwrap();
    let mut first = Message::new(Type::Acknowledgement, Code::CONTENT, m.message_id.0)
        .option(N::OBSERVE, &[1])
        .option(N::MAX_AGE, &[5])
        .payload(b"closed");
    first.token = m.token;
    client.receive(&first.to_vec().unwrap(), 0);
    assert!(matches!(client.event(), Some(ClientEvent::Response(..))));
    client.poll(4_999);
    assert!(client.event().is_none());
    assert_eq!(client.next_deadline(), Some(5_000));
    client.poll(5_000);
    assert_eq!(client.event(), Some(ClientEvent::Stale(id)));
}

/// Power loss at any time: no sequence number is used two times, because each one is reserved
/// in permanent memory first (RFC 8613 Appendix B.1.1).
#[test]
fn power_loss_never_repeats_a_nonce() {
    let mut used = std::collections::HashSet::new();
    let mut saved = coap_verified::oscore::State::default();
    let mut random = 7u64;
    for _ in 0..200 {
        let mut c = keys(b"c", b"s");
        c.restore(saved, [1; 8]);
        assert!(
            c.protect_request(&con(Code::GET, 1, "x")).is_err(),
            "nothing is reserved yet"
        );
        saved = c.reserve(10);
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        for i in 0..(random >> 60) {
            let sent = c.protect_request(&con(Code::GET, 1, "x"));
            assert_eq!(sent.is_ok(), i < 10);
            if let Ok((m, _)) = sent {
                let option = m.options.into_iter().find(|(n, _)| *n == N::OSCORE);
                assert!(used.insert(option.unwrap().1), "nonce used two times");
            }
        }
    }
    assert!(used.len() > 500);
}

/// Appendix B.1.2: after a crash the correct client continues, and the attacker does not.
#[test]
fn a_client_proves_that_it_is_fresh_after_a_server_crash() {
    let (mut client, mut server) = (keys(b"c", b"s"), keys(b"s", b"c"));
    let policy = Policy::default();
    let (recorded, _) = client
        .protect_request(&con(Code::PUT, 1, "unlock"))
        .unwrap();
    server.restore(server.state(), [9; 8]);
    server.reserve(100);
    let (m, mut binding) = client.protect_request(&con(Code::PUT, 2, "lock")).unwrap();
    let refused = server.open(&outer(&m), &policy).unwrap_err();
    let mut answer = con(refused.code, 2, "");
    answer.options = refused.options;
    answer.payload = refused.payload;
    let answer = client.unprotect_response(&mut binding, &answer).unwrap();
    assert_eq!(answer.code, Code::UNAUTHORIZED);
    let echo = answer
        .options
        .iter()
        .find(|(n, _)| *n == N::ECHO)
        .unwrap()
        .1
        .clone();
    let again = con(Code::PUT, 3, "lock").option(N::ECHO, &echo);
    let (m, _) = client.protect_request(&again).unwrap();
    assert!(server.open(&outer(&m), &policy).is_ok());
    assert!(server.open(&outer(&m), &policy).is_err(), "replay");
    assert!(
        server.open(&outer(&recorded), &policy).is_err(),
        "older than the proof"
    );
}

/// Options that must be encrypted have no effect outside (RFC 8613 section 4.1).
#[test]
fn a_proxy_cannot_add_options_to_an_encrypted_request() {
    let (mut client, mut server) = (keys(b"c", b"s"), keys(b"s", b"c"));
    let (m, _) = client.protect_request(&con(Code::GET, 1, "test")).unwrap();
    let m = m
        .option(N::URI_PATH, b"admin")
        .option(N::URI_QUERY, b"force")
        .option(N::ACCEPT, &[50]);
    let (inner, _) = server.open(&outer(&m), &Policy::default()).unwrap();
    assert_eq!(
        (inner.path(), inner.query().len()),
        (vec!["test".to_string()], 0)
    );
    assert!(inner.option(N::ACCEPT).is_none());
}

/// Each size of answer, with and without a wish to observe. The fuzzer found that the Echo
/// value itself could go over the limit.
#[test]
fn no_answer_to_an_unverified_address_is_above_the_limit() {
    for size in 0..1200 {
        for observe in [false, true] {
            let mut server = Endpoint::<u8>::new(Config::default(), 1);
            let mut m = con(Code::GET, 1, "x");
            if observe {
                m = m.option(N::OBSERVE, &[]);
            }
            let Event::Request(id, _) = server.receive(1, &m.to_vec().unwrap(), 0) else {
                panic!()
            };
            let r = Response::content(0, &vec![1; size]);
            let (_, bytes) = server.complete(id, &r, 0).unwrap();
            assert!(bytes.len() <= 136, "{size} {observe}: {}", bytes.len());
        }
    }
}

/// IETF 2.6: the attacker delivers block 1 of an old response after block 0 of a new one.
#[test]
fn blocks_of_two_responses_never_mix() {
    let mut client = Client::new(1, 1 << 20);
    let id = client.send(con(Code::GET, 0, "door"), 0);
    let answer = |client: &mut Client, block: u8, etag: &[u8], body: u8| {
        let m = Message::parse(&sent(client)[0]).unwrap();
        let mut r = Message::new(Type::Acknowledgement, Code::CONTENT, m.message_id.0)
            .option(N::ETAG, etag)
            .option(N::BLOCK2, &[block])
            .payload(&[body; 64]);
        r.token = m.token;
        client.receive(&r.to_vec().unwrap(), 0);
    };
    answer(&mut client, 0x0a, b"new", b'N');
    answer(&mut client, 0x12, b"old", b'O');
    assert_eq!(client.event(), Some(ClientEvent::Failed(id)));
    assert!(client.event().is_none());
}

/// The address check must not make the client repeat an encrypted request: that is a replay.
/// The proof goes with the next request.
#[test]
fn the_address_check_never_repeats_an_encrypted_request() {
    let mut oscore = (keys(b"c", b"s"), keys(b"s", b"c"));
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let config = Config {
        policy: policy.clone(),
        max_observers: 9,
        ..Config::default()
    };
    let mut server = Endpoint::<u8>::new(config, 1);
    let mut client = Client::new(1, 1 << 20);
    for round in 0..2 {
        let get = con(Code::GET, 0, "door").option(N::OBSERVE, &[]);
        let (protected, mut at_client) = oscore.0.protect_request(&get).unwrap();
        client.send(protected, 0);
        let mut out = sent(&mut client);
        let Event::Request(id, r) = server.receive(1, &out.remove(0), 0) else {
            panic!()
        };
        let (_, mut binding) = oscore.1.open(&r, &policy).expect("not a replay");
        let answer = Response::content(0, b"closed").option(N::OBSERVE, &[]);
        let sealed = oscore.1.seal(&mut binding, &answer);
        client.receive(&server.complete(id, &sealed, 0).unwrap().1, 0);
        assert!(sent(&mut client).is_empty(), "sent again");
        let Some(ClientEvent::Response(_, r)) = client.event() else {
            panic!()
        };
        assert_eq!(server.observers().count(), round);
        let mut m = con(r.code, 0, "");
        m.options = r.options;
        m.payload = r.payload;
        let plain = oscore.0.unprotect_response(&mut at_client, &m).unwrap();
        assert_eq!(plain.payload, b"closed");
    }
}

fn observe(token: u8, mid: u16) -> Vec<u8> {
    let m = Message::new(Type::Confirmable, Code::GET, mid).token(&[token]);
    m.option(N::OBSERVE, b"")
        .option(N::URI_PATH, b"t")
        .to_vec()
        .unwrap()
}

/// Many registrations with one token, all in progress at the same time, count as one. The
/// attacker wants all places for observers.
#[test]
fn registrations_at_the_same_time_cannot_pass_the_limit() {
    let config = Config {
        max_observers: 100,
        max_per_peer: 4,
        ..Config::default()
    };
    let mut server = Endpoint::<u8>::new(config, 1);
    server.trust(1, 0);
    let accept = Response::content(0, b"1").option(N::OBSERVE, b"");
    for round in 0..20 {
        let mut open = Vec::new();
        for i in 0..4 {
            match server.receive(1, &observe(7, round * 4 + i), 0) {
                Event::Request(id, _) => open.push(id),
                other => panic!("{other:?}"),
            }
        }
        for id in open {
            server.complete(id, &accept, 0);
        }
    }
    assert_eq!(
        server.observers().count(),
        1,
        "one token is one observation"
    );
    // The client can still end it.
    let end = Message::new(Type::Confirmable, Code::GET, 999).token(&[7]);
    let end = end.option(N::OBSERVE, &[1]).option(N::URI_PATH, b"t");
    server.receive(1, &end.to_vec().unwrap(), 0);
    assert_eq!(server.observers().count(), 0);
}

/// A flood from false addresses must not make the server forget what a real client sent.
/// Else a repeated packet opens the door a second time.
#[test]
fn a_flood_from_false_addresses_cannot_cause_a_second_run() {
    let config = Config {
        max_exchanges: 100,
        ..Config::default()
    };
    let mut server = Endpoint::<u32>::new(config, 1);
    server.trust(1, 0);
    let post = |mid| {
        let m = Message::new(Type::Confirmable, Code::POST, mid);
        m.option(N::URI_PATH, b"open").to_vec().unwrap()
    };
    let Event::Request(id, _) = server.receive(1, &post(1), 0) else {
        panic!()
    };
    server.complete(id, &Response::new(Code::CHANGED), 0);
    for address in 1000..2000 {
        if let Event::Request(id, _) = server.receive(address, &post(1), 1) {
            server.complete(id, &Response::new(Code::CHANGED), 1);
        }
    }
    let again = server.receive(1, &post(1), 2);
    assert!(matches!(again, Event::Send(_)), "it ran again: {again:?}");
}

/// Slow requests from false addresses must leave places for real clients.
#[test]
fn slow_requests_from_false_addresses_cannot_take_all_places() {
    let config = Config {
        max_exchanges: 100,
        ..Config::default()
    };
    let mut server = Endpoint::<u32>::new(config, 1);
    server.trust(1, 0);
    let get = Message::new(Type::Confirmable, Code::GET, 1).to_vec();
    let get = get.unwrap();
    for address in 1000..2000 {
        server.receive(address, &get, 0);
    }
    assert!(matches!(server.receive(1, &get, 0), Event::Request(..)));
}

fn answer(to: &[u8], code: Code) -> Message {
    let m = Message::parse(to).unwrap();
    Message::new(Type::Acknowledgement, code, m.message_id.0).token(&m.token)
}

/// A bad server adds Observe to each answer, so that the client keeps each request for ever.
#[test]
fn an_observe_option_that_nobody_asked_for_keeps_no_state() {
    let mut client = Client::new(1, 1000);
    for i in 0..10 {
        client.send(Message::new(Type::Confirmable, Code::GET, 0), i);
        let request = sent(&mut client).remove(0);
        let bad = answer(&request, Code::CONTENT).option(N::OBSERVE, &[5]);
        client.receive(&bad.to_vec().unwrap(), i);
        assert!(matches!(client.event(), Some(ClientEvent::Response(..))));
    }
    assert_eq!(client.next_deadline(), None, "requests stay in memory");
}

/// A message ID is free again after 247 s. A new notification with an old ID is not a duplicate.
#[test]
fn an_old_message_id_does_not_hide_a_new_notification() {
    let mut client = Client::new(1, 1000);
    let get = Message::new(Type::Confirmable, Code::GET, 0).option(N::OBSERVE, b"");
    client.send(get, 0);
    let request = Message::parse(&sent(&mut client).remove(0)).unwrap();
    let state = |n: u8| {
        let m = Message::new(Type::Confirmable, Code::CONTENT, 77).token(&request.token);
        m.option(N::OBSERVE, &[n]).payload(&[n]).to_vec().unwrap()
    };
    client.receive(&state(1), 0);
    assert!(client.event().is_some());
    client.receive(&state(1), 100_000);
    assert!(client.event().is_none(), "a duplicate");
    client.receive(&state(2), 400_000);
    let event = std::iter::from_fn(|| client.event()).last();
    assert!(
        matches!(&event, Some(ClientEvent::Response(_, r)) if r.payload == [2]),
        "{event:?}"
    );
}

/// A server can ask for a new proof of the address at any time, also between two parts of its
/// answer. The client must repeat only the request for that part.
#[test]
fn a_challenge_between_two_blocks_repeats_only_that_block() {
    for (code, body) in [(Code::PUT, 3000), (Code::GET, 0)] {
        let mut c = Client::new(1, 10_000);
        let request = Message::new(Type::Confirmable, code, 0).payload(&vec![7; body]);
        let id = c.send(request, 0);
        let mut challenged = false;
        for step in 0..20u32 {
            let Some(bytes) = c.transmit() else { break };
            let m = Message::parse(&bytes).unwrap();
            let block = |number| {
                let o = m.options.iter().find(|(n, _)| *n == number);
                o.map(|(_, v)| BlockValue::decode(v).unwrap())
            };
            let part = |num: u32| {
                let r = answer(&bytes, Code::CHANGED).option(N::ETAG, b"1");
                r.option_uint(N::BLOCK2, num << 4 | u32::from(num < 2) << 3)
                    .payload(&[num as u8; 16])
            };
            let r = match (block(N::BLOCK1), block(N::BLOCK2)) {
                (Some(b), _) if b.more() => {
                    let value = b.num() << 4 | 8 | u32::from(b.szx());
                    answer(&bytes, Code::CONTINUE).option_uint(N::BLOCK1, value)
                }
                (_, Some(b)) if b.num() == 1 && !challenged => {
                    challenged = true;
                    answer(&bytes, Code::UNAUTHORIZED).option(N::ECHO, b"new")
                }
                (_, Some(b)) => part(b.num()),
                (last, None) => {
                    let first = !challenged && (code == Code::GET || last.is_some());
                    assert!(first, "{code}: the request ran again without its body");
                    part(0)
                }
            };
            c.receive(&r.to_vec().unwrap(), u64::from(step));
        }
        let expected = [[0; 16], [1; 16], [2; 16]].concat();
        match c.event() {
            Some(ClientEvent::Response(i, r)) => assert!(i == id && r.payload == expected),
            e => panic!("{code}: {e:?}"),
        }
    }
}

/// A bad server that always asks for a proof does not get an endless loop.
#[test]
fn endless_challenges_end() {
    let mut c = Client::new(1, 1000);
    c.send(Message::new(Type::Confirmable, Code::POST, 0), 0);
    let mut count = 0;
    while let Some(b) = c.transmit() {
        count += 1;
        assert!(count < 10, "it does not end");
        let r = answer(&b, Code::UNAUTHORIZED).option(N::ECHO, &[count]);
        c.receive(&r.to_vec().unwrap(), 0);
    }
    assert_eq!(count, 5);
    assert!(matches!(c.event(), Some(ClientEvent::Response(_, r)) if r.code.class == 4));
}

/// One real client, or one stolen key, sends very many requests, or a few with large answers.
/// The server must forget the requests of that client, and not those of the others.
#[test]
fn a_busy_client_cannot_cause_a_second_run_for_others() {
    for (count, size) in [(1000, 0), (100, 30_000)] {
        let config = Config {
            max_exchanges: 200,
            max_exchange_bytes: 1_000_000,
            verify_addresses: false,
            ..Config::default()
        };
        let mut server = Endpoint::<u32>::new(config, 1);
        let post = |mid| Message::new(Type::Confirmable, Code::POST, mid).to_vec();
        let mut run = |peer, mid, size| match server.receive(peer, &post(mid).unwrap(), 0) {
            Event::Request(id, _) => {
                let mut r = Response::new(Code::CHANGED).payload(&vec![1; size]);
                r.options.push((N::ETAG, vec![1]));
                server.complete(id, &r, 0);
                true
            }
            _ => false,
        };
        assert!(run(1, 1, 0));
        for mid in 0..count {
            assert!(run(2, mid, size), "the busy client still works");
        }
        assert!(!run(1, 1, 0), "it ran again after {count} requests");
    }
}

/// A GET that runs again changes nothing. So it must not take the place of a command.
#[test]
fn many_reads_cannot_cause_a_second_run_of_a_command() {
    for verify_addresses in [false, true] {
        let config = Config {
            max_exchanges: 200,
            verify_addresses,
            ..Config::default()
        };
        let mut server = Endpoint::<u32>::new(config, 1);
        let mut run = |peer, code, mid| {
            let m = Message::new(Type::Confirmable, code, mid).payload(if code == Code::GET {
                b""
            } else {
                b"x"
            });
            match server.receive(peer, &m.to_vec().unwrap(), 0) {
                Event::Request(id, _) => server
                    .complete(id, &Response::new(Code::CONTENT), 0)
                    .is_some(),
                _ => false,
            }
        };
        assert!(run(1, Code::POST, 1));
        // The same client, and many others.
        for i in 0..5000 {
            let code = if i % 2 == 0 { Code::GET } else { Code::FETCH };
            assert!(run(1 + i % 50, code, 100 + i as u16));
        }
        assert!(!run(1, Code::POST, 1), "it ran again");
    }
}

/// Also a client with many commands, or without a proof of its address, keeps them as long as there are reads.
#[test]
fn a_read_of_any_client_goes_before_a_command() {
    for verify_addresses in [false, true] {
        let config = Config {
            max_exchanges: 200,
            verify_addresses,
            ..Config::default()
        };
        let mut server = Endpoint::<u32>::new(config, 1);
        for peer in 2..200 {
            server.trust(peer, 0);
        }
        let mut run = |peer, code, mid| {
            let m = Message::new(Type::Confirmable, code, mid).to_vec();
            match server.receive(peer, &m.unwrap(), 0) {
                Event::Request(id, _) => server.complete(id, &Response::new(Code::CONTENT), 0),
                _ => None,
            }
            .is_some()
        };
        for mid in 0..60 {
            assert!(run(1, Code::POST, mid));
        }
        for peer in 2..200 {
            assert!(run(peer, Code::GET, 1));
        }
        assert!(run(1, Code::POST, 60));
        assert!(!run(1, Code::POST, 0), "it ran again, {verify_addresses}");
    }
}

/// A FETCH can run again and a command cannot, so many large answers to FETCH must not take the
/// place of the answer to a command.
#[test]
fn answers_to_fetch_leave_room_for_those_to_commands() {
    let config = Config {
        verify_addresses: false,
        ..Config::default()
    };
    let mut server = Endpoint::<u16>::new(config, 1);
    let mut ask = |peer: u16, code, num| {
        let block = BlockValue::new(num, false, 2).unwrap();
        let mut m = Message::new(Type::Confirmable, code, num as u16)
            .option(N::URI_PATH, b"x")
            .option(N::BLOCK2, block.encode(&mut [0; 4]));
        if num == 0 {
            m = m.payload(b"question");
        }
        let bytes = match server.receive(peer, &m.to_vec().unwrap(), 0) {
            Event::Send(bytes) => bytes,
            Event::Request(id, _) => {
                let r = Response::new(Code::CONTENT).payload(&[7; 2000]);
                server.complete(id, &r, 0).unwrap().1
            }
            Event::None => panic!(),
        };
        Message::parse(&bytes).unwrap().code
    };
    for peer in 0..2000 {
        assert_eq!(ask(peer, Code::FETCH, 0), Code::CONTENT);
    }
    assert_eq!(ask(5000, Code::POST, 0), Code::CONTENT);
    assert_eq!(ask(5000, Code::POST, 1), Code::CONTENT);
}

/// (device, session). All sessions of one device are one client.
fn devices(config: Config) -> Endpoint<(u8, u16)> {
    let mut server = Endpoint::new(config, 1);
    server.set_owner(|(device, _)| (*device, 0));
    server
}

fn part(num: u32, more: bool, mid: u16) -> Vec<u8> {
    let block = BlockValue::new(num, more, 6).unwrap();
    Message::new(Type::Confirmable, Code::POST, mid)
        .option(N::BLOCK1, block.encode(&mut [0; 4]))
        .payload(&[7; 1024])
        .to_vec()
        .unwrap()
}

/// A thief has the key of one sensor. It opens many sessions and starts uploads without an end, before and
/// during the upload of an honest device.
#[test]
fn one_stolen_key_cannot_stop_the_uploads_of_others() {
    let config = Config {
        verify_addresses: false,
        ..Config::default()
    };
    // Few sessions with many uploads each, then the opposite.
    for sessions in [5, 1000] {
        let mut server = devices(config.clone());
        let mut code = |peer, bytes: &[u8]| match server.receive(peer, bytes, 0) {
            Event::Send(b) => Message::parse(&b).unwrap().code,
            Event::Request(..) => Code::CHANGED,
            Event::None => Code::EMPTY,
        };
        let start = |i: u16| {
            let mut m = Message::parse(&part(0, true, i)).unwrap();
            m.options.insert(0, (N::URI_PATH, i.to_be_bytes().to_vec()));
            ((0, i % sessions), m.to_vec().unwrap())
        };
        for (thief, first) in (0..1000).map(start) {
            code(thief, &first);
        }
        for num in 0..64 {
            let want = if num == 63 {
                Code::CHANGED
            } else {
                Code::CONTINUE
            };
            assert_eq!(
                code((1, 0), &part(num, num < 63, num as u16)),
                want,
                "{num}"
            );
            let more = 1000 + num as u16 * 50;
            for (thief, first) in (more..more + 50).map(start) {
                code(thief, &first);
            }
        }
    }
}

/// More uploads than places, all from honest devices: the first ones must end, and not push out each other.
#[test]
fn equal_clients_do_not_end_the_uploads_of_each_other() {
    let mut server = devices(Config {
        verify_addresses: false,
        max_transfers: 10,
        ..Config::default()
    });
    let mut done = 0;
    let mut open: Vec<u8> = (0..30).collect();
    for num in 0..3 {
        open.retain(|&device| {
            match server.receive((device, 0), &part(num, num < 2, num as u16), 0) {
                Event::Send(b) => Message::parse(&b).unwrap().code == Code::CONTINUE,
                Event::Request(..) => {
                    done += 1;
                    false
                }
                Event::None => false,
            }
        });
    }
    assert_eq!(done, 10);
}

/// The memory for repeated commands: one key with many sessions fills it, but only its own part.
#[test]
fn one_stolen_key_cannot_make_the_server_forget_the_commands_of_others() {
    let mut server = devices(Config {
        verify_addresses: false,
        max_exchanges: 200,
        ..Config::default()
    });
    let mut run = |peer, mid| {
        let m = Message::new(Type::Confirmable, Code::POST, mid);
        match server.receive(peer, &m.to_vec().unwrap(), 0) {
            Event::Request(id, _) => {
                let _ = server.complete(id, &Response::new(Code::CHANGED), 0);
                true
            }
            _ => false,
        }
    };
    assert!(run((1, 0), 1));
    for i in 0..2000 {
        assert!(run((0, i), 1));
    }
    assert!(!run((1, 0), 1), "it ran again");
}

/// The rest of a large answer stays, also while one stolen key asks for many large answers.
#[test]
fn one_stolen_key_cannot_end_the_large_answers_of_others() {
    let mut server = devices(Config {
        verify_addresses: false,
        ..Config::default()
    });
    let mut post = |peer, mid: u16, num, now| {
        let block = BlockValue::new(num, false, 6).unwrap();
        let m = Message::new(Type::Confirmable, Code::POST, mid)
            .option(N::URI_PATH, b"history")
            .option(N::BLOCK2, block.encode(&mut [0; 4]))
            .to_vec();
        match server.receive(peer, &m.unwrap(), now) {
            Event::Request(id, _) if num == 0 => {
                let r = Response::content(0, &[1; 5000]);
                server.complete(id, &r, now).map(|(_, b)| b)
            }
            // The server still has the answer. It does not run the command again.
            Event::Send(b) => Some(b),
            _ => None,
        }
        .map(|b| Message::parse(&b).unwrap().code)
    };
    assert_eq!(post((1, 0), 1, 0, 0), Some(Code::CONTENT));
    for i in 0..2000 {
        assert_eq!(post((0, i), 1, 0, i.into()), Some(Code::CONTENT));
    }
    assert_eq!(post((1, 0), 2, 1, 2000), Some(Code::CONTENT));
}

/// One key with many sessions, and requests that never end or observations.
#[test]
fn one_stolen_key_cannot_take_all_places_for_requests_and_observations() {
    for observe in [false, true] {
        let mut server = devices(Config {
            verify_addresses: false,
            max_exchanges: 400,
            max_observers: 400,
            ..Config::default()
        });
        let mut get = |peer| {
            let mut m = Message::new(Type::Confirmable, Code::GET, 1);
            if observe {
                m = m.option(N::OBSERVE, b"");
            }
            let Event::Request(id, _) = server.receive(peer, &m.to_vec().unwrap(), 0) else {
                return false;
            };
            if !observe {
                return true;
            }
            let r = Response::content(0, b"on").option(N::OBSERVE, b"");
            let (_, bytes) = server.complete(id, &r, 0).unwrap();
            let answer = Message::parse(&bytes).unwrap();
            // A client that cannot observe still gets the value.
            assert_eq!(answer.code, Code::CONTENT);
            answer.options.iter().any(|(n, _)| *n == N::OBSERVE)
        };
        let thief = (0..1000).filter(|i| get((0, *i))).count();
        assert_eq!(thief, 300, "observe: {observe}");
        assert!((1..4).all(|device| get((device, 0))));
    }
}

/// All clients behind one router are one owner. Without an attack, they can use most places.
#[test]
fn many_clients_of_one_network_can_observe_and_wait() {
    for observe in [false, true] {
        let mut server: Endpoint<u32> = Endpoint::new(
            Config {
                verify_addresses: false,
                max_exchanges: 400,
                max_observers: 400,
                ..Config::default()
            },
            1,
        );
        server.set_owner(|_| 0);
        let accepted = (0..300).filter(|peer| {
            let mut m = Message::new(Type::Confirmable, Code::GET, 1);
            if observe {
                m = m.option(N::OBSERVE, b"");
            }
            let Event::Request(id, _) = server.receive(*peer, &m.to_vec().unwrap(), 0) else {
                return false;
            };
            if !observe {
                return true;
            }
            let r = Response::content(0, b"on").option(N::OBSERVE, b"");
            let (_, bytes) = server.complete(id, &r, 0).unwrap();
            let answer = Message::parse(&bytes).unwrap();
            answer.options.iter().any(|(n, _)| *n == N::OBSERVE)
        });
        assert_eq!(accepted.count(), 300, "observe: {observe}");
    }
}

/// The peer answers the question of the server, so the server knows that its address is real.
fn prove(server: &mut Endpoint<(u8, u16)>, peer: (u8, u16), now: u64) -> bool {
    let ask = |mid| Message::new(Type::Confirmable, Code::GET, mid);
    let first = ask(1).option(N::OBSERVE, b"").to_vec().unwrap();
    let Event::Request(id, _) = server.receive(peer, &first, now) else {
        panic!()
    };
    let (_, bytes) = server
        .complete(id, &Response::content(0, b"on"), now)
        .unwrap();
    let answer = Message::parse(&bytes).unwrap();
    let echo = answer.options.iter().find(|(n, _)| *n == N::ECHO).unwrap();
    let again = ask(2).option(N::ECHO, &echo.1).to_vec().unwrap();
    let Event::Request(id, _) = server.receive(peer, &again, now) else {
        panic!()
    };
    server
        .complete(id, &Response::content(0, b"on"), now)
        .unwrap();
    server.is_trusted(&peer, now)
}

/// A computer with many ports proves the address of each one.
#[test]
fn many_proofs_of_one_computer_do_not_hide_those_of_others() {
    let config = Config {
        max_exchanges: 100,
        ..Config::default()
    };
    let mut server: Endpoint<(u8, u16)> = Endpoint::new(config, 1);
    assert!((0..1000).all(|port| prove(&mut server, (0, port), 0)));
    assert!((1..20).all(|device| prove(&mut server, (device, 0), 0)));
}

/// The devices proved their addresses first. An attacker can have one network, or many.
#[test]
fn many_proofs_of_an_attacker_do_not_end_those_of_others() {
    for networks in [1, 50] {
        let mut server = devices(Config {
            max_exchanges: 100,
            ..Config::default()
        });
        assert!((1..20).all(|device| prove(&mut server, (device, 0), 0)));
        let attacker = |port: u16| (100 + (port % networks) as u8, port);
        assert!((0..1000).all(|port| prove(&mut server, attacker(port), 1000)));
        let left = (1..20).filter(|device| server.is_trusted(&(*device, 0), 1000));
        assert_eq!(left.count(), 19, "against {networks} networks");
    }
}
