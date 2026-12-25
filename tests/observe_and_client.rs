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
