//! Observe, No-Response, Echo and the client, with the real endpoint on the other side.
mod common;

use coap_verified::client::{Client, ClientEvent, RequestId};
use coap_verified::endpoint::{Config, Endpoint, Event, ObserverId};
use coap_verified::server::{accept, Incoming, Policy, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use common::{con, find, handle, request, trusted, Server};

fn observe(mid: u16) -> Message {
    con(Code::GET, mid, "test").option(N::OBSERVE, &[])
}

/// Registers an observer and returns the first response.
fn register(e: &mut Endpoint<u16>, m: &Message, now: u64) -> Message {
    let Event::Request(id, _) = e.receive(1, &m.to_vec().unwrap(), now) else {
        panic!("expected a request");
    };
    let r = Response::content(0, b"v0").option(N::OBSERVE, &[]);
    Message::parse(&e.complete(id, &r, now).unwrap().1).unwrap()
}

fn ids(e: &Endpoint<u16>) -> Vec<ObserverId> {
    e.observers().map(|(id, _, _)| id).collect()
}

fn ack(t: Type, mid: u16) -> Vec<u8> {
    Message::new(t, Code::EMPTY, mid).to_vec().unwrap()
}

fn endpoint() -> Endpoint<u16> {
    let config = Config {
        max_observers: 10,
        ..trusted()
    };
    Endpoint::new(config, 99)
}

#[test]
fn observe_is_off_by_default() {
    let mut e = Endpoint::new(trusted(), 99);
    let r = register(&mut e, &observe(1), 0);
    assert_eq!(r.code, Code::CONTENT);
    assert!(find(&r, N::OBSERVE).is_empty() && ids(&e).is_empty());
}

#[test]
fn notifications_have_rising_numbers_and_the_same_token() {
    let mut e = endpoint();
    let first = register(&mut e, &observe(1), 0);
    let mut last = *find(&first, N::OBSERVE)[0].last().unwrap();
    let id = ids(&e)[0];
    for i in 0..3 {
        let (_, b) = e.notify(id, &Response::content(0, b"v"), i).unwrap();
        let m = Message::parse(&b).unwrap();
        assert_eq!((m.msg_type, &m.token), (Type::Confirmable, &first.token));
        let value = *find(&m, N::OBSERVE)[0].last().unwrap();
        assert!(value > last);
        last = value;
        assert_eq!(
            e.receive(1, &ack(Type::Acknowledgement, m.message_id.0), i),
            Event::None
        );
    }
}

#[test]
fn a_change_before_the_ack_sends_only_the_newest_state() {
    let mut e = endpoint();
    register(&mut e, &observe(1), 0);
    let id = ids(&e)[0];
    let (_, b) = e.notify(id, &Response::content(0, b"a"), 0).unwrap();
    assert!(e.notify(id, &Response::content(0, b"b"), 1).is_none());
    assert!(e.notify(id, &Response::content(0, b"c"), 2).is_none());
    let mid = Message::parse(&b).unwrap().message_id.0;
    let Event::Send(b) = e.receive(1, &ack(Type::Acknowledgement, mid), 3) else {
        panic!("the newest state must follow");
    };
    assert_eq!(Message::parse(&b).unwrap().payload, b"c");
}

#[test]
fn observations_end() {
    // Reset, cancel request, error response, silence.
    let mut e = endpoint();
    register(&mut e, &observe(1), 0);
    let (_, b) = e
        .notify(ids(&e)[0], &Response::content(0, b"a"), 0)
        .unwrap();
    e.receive(
        1,
        &ack(Type::Reset, Message::parse(&b).unwrap().message_id.0),
        0,
    );
    assert!(ids(&e).is_empty());

    register(&mut e, &observe(2), 0);
    let mut cancel = con(Code::GET, 3, "test").option(N::OBSERVE, &[1]);
    cancel.token = observe(2).token;
    let Event::Request(id, _) = e.receive(1, &cancel.to_vec().unwrap(), 0) else {
        panic!();
    };
    assert!(ids(&e).is_empty());
    let r = Response::content(0, b"x").option(N::OBSERVE, &[]);
    let (_, b) = e.complete(id, &r, 0).unwrap();
    assert!(find(&Message::parse(&b).unwrap(), N::OBSERVE).is_empty());
    assert!(ids(&e).is_empty());

    register(&mut e, &observe(4), 0);
    let (_, b) = e
        .notify(ids(&e)[0], &Response::new(Code::NOT_FOUND), 0)
        .unwrap();
    assert!(find(&Message::parse(&b).unwrap(), N::OBSERVE).is_empty());
    assert!(ids(&e).is_empty());
    // The last message is still retransmitted.
    assert_eq!(e.poll(3_000).len(), 1);

    let mut e = endpoint();
    register(&mut e, &observe(5), 0);
    e.notify(ids(&e)[0], &Response::content(0, b"a"), 0)
        .unwrap();
    let sent: usize = (1..100).map(|s| e.poll(s * 1000).len()).sum();
    assert_eq!((sent, ids(&e).len()), (4, 0));
}

#[test]
fn the_same_token_replaces_an_observation_and_the_limit_holds() {
    let mut e = Endpoint::new(
        Config {
            max_observers: 2,
            ..trusted()
        },
        1,
    );
    for mid in 0..5 {
        let mut m = observe(mid);
        m.token = vec![7];
        register(&mut e, &m, 0);
        assert_eq!(ids(&e).len(), 1);
    }
    register(&mut e, &observe(10), 0);
    let r = register(&mut e, &observe(11), 0);
    assert_eq!(ids(&e).len(), 2);
    // Over the limit: a normal response without Observe.
    assert!(find(&r, N::OBSERVE).is_empty());
}

#[test]
fn no_response_option() {
    let send = |t, value: &[u8], path| {
        let m = request(t, Code::PUT, 1, path).option(N::NO_RESPONSE, value);
        Server::new(trusted()).send(&m.to_vec().unwrap(), 0)
    };
    // 26 = no 2.xx, 4.xx or 5.xx. A CON still gets an empty acknowledgement.
    assert_eq!(send(Type::NonConfirmable, &[26], "test"), None);
    let r = send(Type::Confirmable, &[26], "test").unwrap();
    assert_eq!((r.msg_type, r.code), (Type::Acknowledgement, Code::EMPTY));
    // 8 = no 4.xx: this 2.04 is wanted.
    assert_eq!(
        send(Type::NonConfirmable, &[8], "test").unwrap().code,
        Code::CHANGED
    );
    assert_eq!(
        send(Type::NonConfirmable, &[], "test").unwrap().code,
        Code::CHANGED
    );

    // The stateless layer and its own errors follow the same rule.
    let m = con(Code::GET, 1, "x")
        .option(9999, b"")
        .option(N::NO_RESPONSE, &[8]);
    let Incoming::Reply(b) = accept(&m.to_vec().unwrap(), &Policy::default()) else {
        panic!();
    };
    assert_eq!(b, ack(Type::Acknowledgement, 1));
}

#[test]
fn echo_stops_false_addresses() {
    let config = Config {
        ..Config::default()
    };
    let mut e: Endpoint<u16> = Endpoint::new(config, 1);
    let m = con(Code::GET, 1, "large");
    let ask = |e: &mut Endpoint<u16>, peer, m: &Message, now| match e.receive(
        peer,
        &m.to_vec().unwrap(),
        now,
    ) {
        Event::Send(b) => Err((b.len(), Message::parse(&b).unwrap())),
        Event::Request(id, r) => {
            let bytes = e.complete(id, &handle(&r), now).unwrap().1;
            let answer = Message::parse(&bytes).unwrap();
            if !find(&answer, N::ECHO).is_empty() {
                Err((bytes.len(), answer))
            } else {
                Ok(())
            }
        }
        Event::None => panic!(),
    };
    let (len, r) = ask(&mut e, 1, &m, 0).unwrap_err();
    assert!(r.payload.len() == 64 && len <= 136);
    let with = |echo: &[u8], mid| con(Code::GET, mid, "large").option(N::ECHO, echo);
    let echo = find(&r, N::ECHO)[0].to_vec();
    assert!(
        ask(&mut e, 2, &with(&echo, 2), 0).is_err(),
        "value of a different peer"
    );
    assert!(ask(&mut e, 1, &with(&[0; 8], 3), 0).is_err());
    assert!(ask(&mut e, 1, &with(&echo, 4), 200_000).is_err(), "too old");
    assert!(ask(&mut e, 1, &with(&echo, 5), 1_000).is_ok());
    assert!(ask(&mut e, 1, &con(Code::GET, 6, "large"), 2_000).is_ok());
    assert!(ask(&mut e, 1, &con(Code::GET, 7, "large"), 400_000).is_err());
}

/// Runs a client and a server over a network that loses and repeats datagrams.
struct Net {
    client: Client,
    server: Server,
    wire: Vec<(u64, bool, Vec<u8>)>,
    now: u64,
    random: u64,
    loss: u64,
}

impl Net {
    fn new(config: Config, seed: u64, loss: u64) -> Self {
        Self {
            client: Client::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15), 1 << 20),
            server: Server::new(config),
            wire: Vec::new(),
            now: 0,
            random: seed | 1,
            loss,
        }
    }

    fn roll(&mut self) -> u64 {
        self.random = self
            .random
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.random >> 33
    }

    fn put(&mut self, to_server: bool, bytes: Vec<u8>) {
        for _ in 0..1 + u64::from(self.roll().is_multiple_of(10)) {
            if self.roll() % 100 >= self.loss {
                let at = self.now + 10 + self.roll() % 90;
                self.wire.push((at, to_server, bytes.clone()));
            }
        }
    }

    /// Runs until the client has an event.
    fn run(&mut self) -> ClientEvent {
        loop {
            while let Some(b) = self.client.transmit() {
                self.put(true, b);
            }
            if let Some(event) = self.client.event() {
                return event;
            }
            let wire = self.wire.iter().map(|w| w.0).min();
            let timers = [
                wire,
                self.client.next_deadline(),
                self.server.endpoint.next_deadline(),
            ];
            self.now = timers
                .into_iter()
                .flatten()
                .min()
                .expect("something must happen")
                .max(self.now);
            let now = self.now;
            let (due, later) = self
                .wire
                .drain(..)
                .partition(|w: &(u64, bool, Vec<u8>)| w.0 <= now);
            self.wire = later;
            for (_, to_server, bytes) in due {
                if !to_server {
                    self.client.receive(&bytes, now);
                } else if let Some(m) = self.server.send(&bytes, now) {
                    self.put(false, m.to_vec().unwrap());
                }
            }
            self.client.poll(now);
            for (_, b) in self.server.endpoint.poll(now) {
                self.put(false, b);
            }
        }
    }
}

fn plain(code: Code, path: &str) -> Message {
    Message::new(Type::Confirmable, code, 0).option(N::URI_PATH, path.as_bytes())
}

#[test]
fn client_moves_large_bodies_over_a_bad_network() {
    let upload: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 256) as u8).collect();
    let mut answered = 0;
    for seed in 0..60 {
        let mut net = Net::new(Config::default(), seed, 15);
        net.client.send(plain(Code::GET, "large"), 0);
        if let ClientEvent::Response(_, r) = net.run() {
            assert_eq!((r.code, r.payload), (Code::CONTENT, common::large()));
            answered += 1;
        }
        let calls = net.server.calls;
        let now = net.now;
        net.client
            .send(plain(Code::POST, "large-post").payload(&upload), now);
        if let ClientEvent::Response(_, r) = net.run() {
            assert_eq!(r.code, Code::CHANGED);
            assert!(r.payload.iter().rev().eq(&upload));
            assert_eq!(net.server.calls, calls + 1, "a POST ran more than one time");
            answered += 1;
        }
    }
    assert!(answered > 100, "{answered} of 120");
}

#[test]
fn client_answers_the_echo_challenge() {
    let config = Config {
        ..Config::default()
    };
    let mut net = Net::new(config, 5, 0);
    net.client.send(plain(Code::GET, "large"), 0);
    let ClientEvent::Response(_, r) = net.run() else {
        panic!()
    };
    assert_eq!(r.code, Code::CONTENT);
    assert!(r.payload.len() > 1024 && net.server.calls > 1);
}

#[test]
fn client_gives_up_and_ignores_false_responses() {
    let mut c = Client::new(1, 1000);
    let id = c.send(plain(Code::GET, "x"), 0);
    let sent = Message::parse(&c.transmit().unwrap()).unwrap();
    // The correct message ID with a wrong token.
    let mut wrong = Message::new(Type::Acknowledgement, Code::CONTENT, sent.message_id.0);
    wrong.token = vec![1, 2, 3];
    c.receive(&wrong.to_vec().unwrap(), 1);
    // An unknown Confirmable response gets a Reset.
    wrong.msg_type = Type::Confirmable;
    c.receive(&wrong.to_vec().unwrap(), 1);
    assert_eq!(
        Message::parse(&c.transmit().unwrap()).unwrap().msg_type,
        Type::Reset
    );
    let mut copies = 0;
    for t in 0..200 {
        c.poll(t * 500);
        copies += std::iter::from_fn(|| c.transmit()).count();
    }
    assert_eq!((copies, c.event()), (4, Some(ClientEvent::TimedOut(id))));
    assert_eq!(c.next_deadline(), None);
}

#[test]
fn client_observes_and_drops_old_notifications() {
    let mut c = Client::new(77, 1000);
    let id = c.send(plain(Code::GET, "t").option(N::OBSERVE, &[]), 0);
    let sent = Message::parse(&c.transmit().unwrap()).unwrap();
    let notify = |mid, n: u8, body: &[u8]| {
        Message::new(Type::Confirmable, Code::CONTENT, mid)
            .token(&sent.token)
            .option(N::OBSERVE, &[n])
            .payload(body)
            .to_vec()
            .unwrap()
    };
    for (mid, n, body) in [
        (1, 5, b"a"),
        (2, 7, b"b"),
        (3, 6, b"c"),
        (2, 7, b"b"),
        (4, 8, b"d"),
    ] {
        c.receive(&notify(mid, n, body), 10);
        assert_eq!(c.transmit().unwrap(), ack(Type::Acknowledgement, mid));
    }
    let bodies: Vec<_> = std::iter::from_fn(|| c.event())
        .map(|e| match e {
            ClientEvent::Response(RequestId(i), r) if i == id.0 => r.payload,
            e => panic!("{e:?}"),
        })
        .collect();
    assert_eq!(bodies, [b"a", b"b", b"d"]);
    c.cancel(id, 20);
    assert_eq!(
        find(&Message::parse(&c.transmit().unwrap()).unwrap(), N::OBSERVE),
        [&[1u8][..]]
    );
    c.receive(&notify(9, 9, b"e"), 30);
    assert_eq!(c.transmit().unwrap(), ack(Type::Reset, 9));
}

/// The gateway sends this form to a function. It must keep all options except those that
/// describe the way from the client to the gateway.
#[test]
fn forwarded_requests_keep_their_options() {
    let m = con(Code::GET, 1, "a/b")
        .option(N::URI_QUERY, b"x=1")
        .option(N::ACCEPT, &[50])
        .option(N::BLOCK2, &[2])
        .option(N::NO_RESPONSE, &[2]);
    let Incoming::Request(r) = accept(&m.to_vec().unwrap(), &Policy::default()) else {
        panic!();
    };
    let numbers: Vec<u16> = r.to_message().options.iter().map(|(n, _)| *n).collect();
    assert_eq!(numbers, [N::URI_PATH, N::URI_PATH, N::URI_QUERY, N::ACCEPT]);
}

fn sent(c: &mut Client) -> Message {
    Message::parse(&c.transmit().expect("a message")).unwrap()
}

fn reply(to: &Message, code: Code) -> Message {
    let mut m = Message::new(Type::Acknowledgement, code, to.message_id.0);
    m.token.clone_from(&to.token);
    m
}

fn give(c: &mut Client, m: &Message, now: u64) {
    c.receive(&m.to_vec().unwrap(), now);
}

/// A server that always asks for a proof must not keep the client busy for ever.
#[test]
fn a_client_proves_its_address_a_limited_number_of_times() {
    for code in [Code::UNAUTHORIZED, Code::CONTENT] {
        let mut c = Client::new(5, 1000);
        c.send(con(Code::GET, 0, "x"), 0);
        let mut messages = 0;
        while let Some(b) = c.transmit() {
            messages += 1;
            assert!(messages < 20, "endless");
            let m = reply(&Message::parse(&b).unwrap(), code);
            // Block 0 of more blocks: the client asks again from the start with its proof.
            let m = m.option(N::ECHO, &[messages]).option(N::BLOCK2, &[8]);
            give(&mut c, &m.payload(&[1; 16]), 0);
        }
        assert!((2..10).contains(&messages), "{code:?}: {messages}");
    }
}

#[test]
fn a_client_asks_for_a_block_size_only_if_it_needs_one() {
    for (size, option) in [(1024, None), (512, Some(5)), (16, Some(0))] {
        let mut c = Client::new(5, 5000).block_size(size);
        c.send(con(Code::GET, 0, "x"), 0);
        let expected: Vec<Vec<u8>> = option
            .into_iter()
            .map(|n: u8| if n == 0 { vec![] } else { vec![n] })
            .collect();
        assert_eq!(find(&sent(&mut c), N::BLOCK2), expected, "{size}");
    }
    // In an upload of three blocks, only the last one asks.
    let mut c = Client::new(5, 5000).block_size(16);
    c.send(con(Code::PUT, 0, "x").payload(&[1; 40]), 0);
    for num in 0..3 {
        let m = sent(&mut c);
        assert_eq!(find(&m, N::BLOCK2).len(), usize::from(num == 2), "{num}");
        let block = find(&m, N::BLOCK1)[0].to_vec();
        give(
            &mut c,
            &reply(&m, Code::CONTINUE).option(N::BLOCK1, &block),
            0,
        );
    }
}

#[test]
fn a_client_accepts_oscore_only_in_an_answer_to_oscore() {
    for (asked, option, good) in [
        (true, N::OSCORE, true),
        (false, N::OSCORE, false),
        (true, 65001, false),
        (false, 65001, false),
    ] {
        let mut c = Client::new(5, 1000);
        let m = con(Code::POST, 0, "x");
        c.send(if asked { m.option(N::OSCORE, &[9]) } else { m }, 0);
        let m = reply(&sent(&mut c), Code::CHANGED).option(option, &[]);
        give(&mut c, &m, 0);
        let event = c.event().unwrap();
        assert_eq!(
            matches!(event, ClientEvent::Response(..)),
            good,
            "{asked} {option}"
        );
    }
}

/// An Observe option in an answer means something only if the client asked for it.
#[test]
fn an_answer_cannot_start_an_observation() {
    for option in [None, Some(&[][..]), Some(&[1][..])] {
        let mut c = Client::new(5, 1000);
        let m = con(Code::GET, 0, "x").option(N::URI_PORT, &[]);
        c.send(option.map_or(m.clone(), |v| m.option(N::OBSERVE, v)), 0);
        let m = reply(&sent(&mut c), Code::CONTENT).option(N::OBSERVE, &[4]);
        give(&mut c, &m, 0);
        let Some(ClientEvent::Response(_, r)) = c.event() else {
            panic!()
        };
        let observing = option == Some(&[]);
        assert_eq!(r.options.iter().any(|(n, _)| *n == N::OBSERVE), observing);
        assert_eq!(c.next_deadline().is_some(), observing, "{option:?}");
    }
}

/// Notifications come with the first token, also after the client got a body in blocks.
#[test]
fn a_late_token_of_a_block_does_not_end_an_observation() {
    let mut c = Client::new(5, 1000);
    c.send(con(Code::GET, 0, "x").option(N::OBSERVE, &[]), 0);
    let first = sent(&mut c);
    let m = reply(&first, Code::CONTENT)
        .option(N::OBSERVE, &[1])
        .option(N::BLOCK2, &[8]);
    give(&mut c, &m.payload(&[1; 16]), 0);
    let second = sent(&mut c);
    assert_ne!(first.token, second.token);
    give(
        &mut c,
        &reply(&second, Code::CONTENT)
            .option(N::BLOCK2, &[0x10])
            .payload(&[2]),
        0,
    );
    assert!(matches!(c.event(), Some(ClientEvent::Response(..))));
    let mut m = Message::new(Type::Confirmable, Code::CONTENT, 77).token(&first.token);
    m = m.option(N::OBSERVE, &[2]).payload(b"new");
    give(&mut c, &m, 1);
    assert_eq!(sent(&mut c).msg_type, Type::Acknowledgement);
    assert!(matches!(c.event(), Some(ClientEvent::Response(_, r)) if r.payload == b"new"));
}

#[test]
fn a_client_refuses_a_second_block_option_but_not_a_second_path() {
    for (option, value, good) in [(N::BLOCK2, &[][..], false), (N::LOCATION_PATH, b"a", true)] {
        let mut c = Client::new(5, 1000).recognize(&[N::LOCATION_PATH]);
        c.send(con(Code::GET, 0, "x"), 0);
        let m = reply(&sent(&mut c), Code::CONTENT)
            .option(option, value)
            .option(option, value);
        give(&mut c, &m, 0);
        let event = c.event().unwrap();
        assert_eq!(matches!(event, ClientEvent::Response(..)), good, "{option}");
    }
    // An option that can come many times and that is critical: If-Match.
    let mut c = Client::new(5, 1000).recognize(&[N::IF_MATCH]);
    c.send(con(Code::GET, 0, "x"), 0);
    let m = reply(&sent(&mut c), Code::CONTENT)
        .option(N::IF_MATCH, &[1])
        .option(N::IF_MATCH, &[2]);
    give(&mut c, &m, 0);
    assert!(matches!(c.event(), Some(ClientEvent::Response(..))));
}

/// With a round trip of 230 ms, a file of 1 MB needs four minutes. An alarm cannot wait for its end.
#[test]
fn an_alarm_goes_between_two_blocks() {
    let upload = con(Code::POST, 0, "large-post").payload(&common::large());
    for (long, answers) in [(con(Code::GET, 0, "large"), 3), (upload, 5)] {
        let mut server = Server::new(trusted());
        let mut c = Client::new(1, 10_000);
        let long = c.send(long, 0);
        let mut alarm = None;
        let mut events = vec![];
        for number in 1.. {
            let Some(b) = c.transmit() else { break };
            alarm = alarm.or_else(|| Some(c.send(con(Code::PUT, 0, "alarm"), 0)));
            give(&mut c, &server.send(&b, 0).unwrap(), 0);
            events.extend(c.event().map(|e| (number, e)));
        }
        let [(2, ClientEvent::Response(first, _)), (last, ClientEvent::Response(second, r))] =
            &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!((Some(*first), *second), (alarm, long));
        assert_eq!((*last, r.payload.len()), (answers + 1, 3000));
    }
}

/// Ten files of twelve blocks and fifty small requests. The files must also end, and only four of them can
/// need memory.
#[test]
fn large_files_end_when_there_are_always_other_requests() {
    let mut server = Server::new(trusted());
    let mut c = Client::new(1, 10_000).block_size(256);
    for n in 0..10 {
        let file = con(Code::GET, 0, "large");
        c.send(file.option(N::URI_QUERY, &[n]), 0);
    }
    for _ in 0..50 {
        c.send(con(Code::PUT, 0, "alarm"), 0);
    }
    let mut asked = std::collections::BTreeSet::new();
    let (mut ends, mut most) = (vec![], 0);
    for number in 1.. {
        let Some(b) = c.transmit() else { break };
        let m = Message::parse(&b).unwrap();
        asked.extend(find(&m, N::URI_QUERY).first().map(|q| q[0]));
        most = most.max(asked.len() - ends.len());
        give(&mut c, &server.send(&b, 0).unwrap(), 0);
        if let Some(ClientEvent::Response(_, r)) = c.event() {
            ends.extend((r.payload.len() == 3000).then_some(number));
        }
    }
    // The first one gets the messages 1, 3, 5 and so on.
    assert_eq!((ends.len(), ends[0], most), (10, 23, 4), "{ends:?}");
}

/// A server without Request-Tag mixes two uploads for one resource (RFC 7959 section 2.5), and a small
/// server has one place for all of them.
#[test]
fn one_upload_does_not_mix_with_the_next_one() {
    let post = |path, n, len| con(Code::POST, 0, path).payload(&vec![n; len]);
    let first = |b: &[u8]| Message::parse(b).unwrap().payload[0];
    let mut c = Client::new(1, 10_000);
    for (path, n, len) in [
        ("x", 1, 3000),
        ("x", 2, 3000),
        ("x", 3, 9),
        ("y", 4, 3000),
        ("z", 5, 9),
    ] {
        c.send(post(path, n, len), 0);
    }
    let mut wire = std::collections::VecDeque::from([c.transmit().unwrap()]);
    let (mut order, mut before_the_answer) = (vec![], vec![]);
    while let Some(b) = wire.pop_front() {
        let m = Message::parse(&b).unwrap();
        order.push(m.payload[0]);
        // A slow server: it has the message, and answers later.
        c.receive(&ack(Type::Acknowledgement, m.message_id.0), 0);
        let next = c.transmit();
        before_the_answer.extend(next.iter().map(|b| first(b)));
        wire.extend(next);
        let more = find(&m, N::BLOCK1).first().is_some_and(|v| v[0] & 8 > 0);
        let code = if more { Code::CONTINUE } else { Code::CHANGED };
        let answer = Message::new(Type::NonConfirmable, code, 7);
        give(&mut c, &answer.token(&m.token), 0);
        wire.extend(c.transmit());
    }
    assert_eq!(order, [1, 5, 1, 1, 2, 2, 2, 3, 4, 4, 4]);
    // The next upload can start when the server has the last block.
    assert_eq!(before_the_answer, [5, 1, 2, 3, 4]);

    // The program permits two at the same time.
    let mut c = Client::new(1, 10_000).nstart(2);
    for n in 1..=3 {
        c.send(post("x", n, 3000), 0);
    }
    let two = [c.transmit(), c.transmit(), c.transmit()];
    assert_eq!(two.map(|b| b.map(|b| first(&b))), [Some(1), Some(2), None]);
}

/// A server refuses an encrypted request if it already has one with a number that is 32 higher (RFC 8613
/// section 7.4). So only 31 newer ones pass an upload, also while it waits for the upload of another device.
#[test]
fn few_encrypted_requests_go_between_the_blocks_of_an_upload() {
    let secret = |device, number: u16, len| {
        let [high, low] = number.to_be_bytes();
        let m = Message::new(Type::Confirmable, Code::POST, 0);
        m.option(N::OSCORE, &[8 | 2, high, low, device])
            .payload(&vec![0; len])
    };
    for nstart in [1, 2] {
        let mut c = Client::new(1, 10_000).block_size(16).nstart(nstart);
        let uploads = [(1, 250), (2, 9000)];
        for (device, number) in uploads {
            c.send(secret(device, number, 3000), 0);
        }
        for i in 1..=50 {
            for (device, number) in uploads {
                c.send(secret(device, number + i, 1), 0);
            }
        }
        let mut complete = vec![];
        while let Some(b) = c.transmit() {
            let m = Message::parse(&b).unwrap();
            let v = find(&m, N::OSCORE)[0];
            let block = find(&m, N::BLOCK1).first().map(|v| v[v.len() - 1]);
            let more = block.is_some_and(|b| b & 8 != 0);
            if !more {
                complete.push((v[3], u16::from_be_bytes([v[1], v[2]])));
            }
            let code = if more { Code::CONTINUE } else { Code::CHANGED };
            give(&mut c, &reply(&m, code), 0);
        }
        assert_eq!(complete.len(), 2 * 51);
        // The upload of the first device does not stop the requests of the second one.
        assert_eq!(complete[..2], [(1, 251), (2, 9001)]);
        for (device, number) in uploads {
            let own = complete.iter().filter(|(d, _)| *d == device);
            let before = own.map(|(_, n)| *n).take_while(|n| *n != number);
            assert!(before.eq(number + 1..number + 32), "{nstart} {complete:?}");
        }
    }
}

/// The next block waits for its turn, and until then no old message can change what it is.
#[test]
fn a_block_that_waits_for_its_turn_is_sent_one_time() {
    let upload = con(Code::PUT, 0, "x");
    let observing = con(Code::FETCH, 0, "x").option(N::OBSERVE, &[]);
    for request in [upload, observing] {
        let mut c = Client::new(1, 10_000);
        c.send(request.payload(&[1; 3000]), 0);
        let first = sent(&mut c);
        c.send(con(Code::GET, 0, "y"), 0);
        let next = Message::new(Type::NonConfirmable, Code::CONTINUE, 9).token(&first.token);
        give(&mut c, &next, 0);
        let y = sent(&mut c);
        assert_eq!(find(&y, N::URI_PATH), [b"y"]);
        give(&mut c, &next, 0);
        give(&mut c, &reply(&y, Code::CONTENT), 0);
        assert_eq!(find(&sent(&mut c), N::BLOCK1), [[1 << 4 | 8 | 6]]);
    }

    // A Non-confirmable request does not wait, and no other request waits for it.
    let mut c = Client::new(1, 10_000);
    let mut m = con(Code::PUT, 0, "x").payload(&[1; 3000]);
    m.msg_type = Type::NonConfirmable;
    c.send(m, 0);
    let first = sent(&mut c);
    c.send(con(Code::GET, 0, "x"), 0);
    sent(&mut c);
    let next = Message::new(Type::NonConfirmable, Code::CONTINUE, 9).token(&first.token);
    give(&mut c, &next, 0);
    assert_eq!(find(&sent(&mut c), N::BLOCK1), [[1 << 4 | 8 | 6]]);

    // An observation: while the next block waits, there is a newer state. The request for the same address
    // starts after the end of the body.
    let get = |path| con(Code::GET, 0, path);
    let with = |m: Message, token: &[u8]| m.token(token).payload(&[2; 16]);
    for small in [false, true] {
        let mut c = Client::new(1, 10_000);
        for request in [get("x").option(N::OBSERVE, &[]), get("y"), get("x")] {
            c.send(request, 0);
        }
        let x = sent(&mut c);
        let state = reply(&x, Code::CONTENT).option(N::OBSERVE, &[1]);
        give(&mut c, &state.option(N::BLOCK2, &[8]).payload(&[1; 16]), 0);
        let y = sent(&mut c);
        assert_eq!(find(&y, N::URI_PATH), [b"y"]);
        let content = Message::new(Type::NonConfirmable, Code::CONTENT, 9);
        let mut newer = content.clone().option(N::OBSERVE, &[2]);
        if !small {
            newer = newer.option(N::BLOCK2, &[8]);
        }
        give(&mut c, &with(newer, &x.token), 0);
        give(&mut c, &reply(&y, Code::CONTENT), 0);
        if !small {
            let block = sent(&mut c);
            assert_eq!(find(&block, N::BLOCK2), [[0x10]]);
            c.receive(&ack(Type::Acknowledgement, block.message_id.0), 0);
            assert_eq!(c.transmit(), None);
            give(
                &mut c,
                &with(content.option(N::BLOCK2, &[0x10]), &block.token),
                0,
            );
        }
        let last = sent(&mut c);
        assert_eq!(find(&last, N::URI_PATH), [b"x"]);
        assert!(find(&last, N::OBSERVE).is_empty() && find(&last, N::BLOCK2).is_empty());
        give(&mut c, &reply(&last, Code::CONTENT), 0);
        assert_eq!(c.transmit(), None);
        let events = std::iter::from_fn(|| c.event());
        let bodies: Vec<_> = events
            .map(|e| match e {
                ClientEvent::Response(_, r) => r.payload,
                e => panic!("{e:?}"),
            })
            .collect();
        let state = vec![2; if small { 16 } else { 32 }];
        assert!(bodies.len() == 3 && bodies.contains(&state), "{bodies:?}");
    }
}
