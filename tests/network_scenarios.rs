//! Many clients behind a simulated bad network: loss, duplicates, delay and reordering.
//! Time is simulated, so the tests do not sleep. Each seed gives the same run each time.

mod common;
use common::{trusted, Peer};
use std::collections::{BTreeMap, BTreeSet};

use coap_verified::endpoint::*;
use coap_verified::server::Response;
use coap_verified::*;
use OptionNumber as N;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

struct Network {
    loss: u64,
    duplicate: u64,
    max_delay: u64,
}

enum Job {
    ToServer(Peer, Vec<u8>),
    ToClient(Peer, Vec<u8>),
    HandlerDone(ExchangeId, Vec<u8>),
    ClientTimeout(Peer, u16),
    PollServer,
}

/// One client that uploads a body in blocks.
struct Client {
    body: Vec<u8>,
    block: u32,
    request: Vec<u8>,
    mid: u16,
    tries: u32,
    timeout: u64,
    acked: bool,
    answer: Option<Message>,
    failed: bool,
}

const SZX: u8 = 2; // 64 bytes

impl Client {
    fn prepare(&mut self, peer: Peer, timeout: u64) {
        let chunks = self.body.len().div_ceil(64) as u32;
        let from = self.block as usize * 64;
        let to = self.body.len().min(from + 64);
        self.mid = self.mid.wrapping_add(1);
        let mut m = Message::new(Type::Confirmable, Code::POST, self.mid)
            .token(&[peer as u8, self.block as u8])
            .option(N::URI_PATH, b"jobs")
            .payload(&self.body[from..to]);
        if chunks > 1 {
            let b = BlockValue::new(self.block, self.block + 1 < chunks, SZX).unwrap();
            m = m.option(N::BLOCK1, b.encode(&mut [0; 4]));
        }
        self.request = m.to_vec().unwrap();
        (self.tries, self.timeout, self.acked) = (0, timeout, false);
    }
}

struct Sim {
    now: u64,
    seq: u64,
    jobs: BTreeMap<(u64, u64), Job>,
    rng: Rng,
    net: Network,
    server: Endpoint<Peer>,
    clients: Vec<Client>,
    runs: BTreeMap<Vec<u8>, u32>,
}

impl Sim {
    fn at(&mut self, time: u64, job: Job) {
        self.seq += 1;
        self.jobs.insert((time, self.seq), job);
    }

    fn transmit(&mut self, make: impl Fn() -> Job) {
        let copies = 1 + u64::from(self.rng.below(100) < self.net.duplicate);
        for _ in 0..copies {
            if self.rng.below(100) >= self.net.loss {
                let at = self.now + 1 + self.rng.below(self.net.max_delay);
                self.at(at, make());
            }
        }
    }

    fn client_send(&mut self, peer: Peer) {
        let c = &mut self.clients[peer as usize];
        c.tries += 1;
        let (bytes, mid) = (c.request.clone(), c.mid);
        let timeout = self.now + (c.timeout << (c.tries - 1));
        self.at(timeout, Job::ClientTimeout(peer, mid));
        self.transmit(|| Job::ToServer(peer, bytes.clone()));
    }

    fn start(&mut self, peer: Peer) {
        let timeout = 2000 + self.rng.below(1001);
        self.clients[peer as usize].prepare(peer, timeout);
        self.client_send(peer);
    }

    fn client_receive(&mut self, peer: Peer, bytes: &[u8]) {
        let m = Message::parse(bytes).expect("the server sends valid messages");
        if m.msg_type == Type::Confirmable {
            let [hi, lo] = m.message_id.0.to_be_bytes();
            self.transmit(|| Job::ToServer(peer, vec![0x60, 0, hi, lo]));
        }
        let c = &mut self.clients[peer as usize];
        if m.code.is_empty() {
            c.acked |= m.message_id.0 == c.mid;
            return;
        }
        if c.answer.is_some() || m.token != [peer as u8, c.block as u8] {
            return;
        }
        if m.code == Code::CONTINUE {
            c.block += 1;
            self.start(peer);
        } else {
            c.answer = Some(m);
        }
    }

    fn run(&mut self) {
        while let Some(((now, _), job)) = self.jobs.pop_first() {
            self.now = now;
            match job {
                Job::ToServer(peer, bytes) => match self.server.receive(peer, &bytes, now) {
                    Event::None => {}
                    Event::Send(b) => self.transmit(|| Job::ToClient(peer, b.clone())),
                    Event::Request(id, r) => {
                        *self.runs.entry(r.payload.clone()).or_default() += 1;
                        let at = now + self.rng.below(6000);
                        self.at(at, Job::HandlerDone(id, r.payload));
                    }
                },
                Job::HandlerDone(id, body) => {
                    let r = Response::new(Code::CHANGED).payload(&body[..body.len().min(40)]);
                    if let Some((peer, b)) = self.server.complete(id, &r, now) {
                        self.transmit(|| Job::ToClient(peer, b.clone()));
                    }
                }
                Job::ToClient(peer, bytes) => self.client_receive(peer, &bytes),
                Job::PollServer => {
                    for (peer, b) in self.server.poll(now) {
                        self.transmit(|| Job::ToClient(peer, b.clone()));
                    }
                }
                Job::ClientTimeout(peer, mid) => {
                    let c = &mut self.clients[peer as usize];
                    if c.mid == mid && !c.acked && c.answer.is_none() {
                        if c.tries > 4 {
                            c.failed = true;
                        } else {
                            self.client_send(peer);
                        }
                    }
                }
            }
            if let Some(at) = self.server.next_deadline() {
                let pending = self.jobs.range(..=(at, u64::MAX));
                if !pending
                    .into_iter()
                    .any(|(_, j)| matches!(j, Job::PollServer))
                {
                    self.at(at.max(now), Job::PollServer);
                }
            }
        }
    }
}

fn simulate(seed: u64, clients: u16, net: Network) -> Sim {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let clients = (0..clients)
        .map(|i| {
            // The first bytes make each body unique. The length gives 1 to 5 blocks.
            let mut body = [i.to_be_bytes().to_vec(), seed.to_be_bytes().to_vec()].concat();
            let len = 10 + rng.below(300) as usize;
            body.resize(len, 0xff);
            Client {
                body,
                block: 0,
                request: vec![],
                mid: rng.below(65536) as u16,
                tries: 0,
                timeout: 0,
                acked: false,
                answer: None,
                failed: false,
            }
        })
        .collect();
    let mut sim = Sim {
        now: 0,
        seq: 0,
        jobs: BTreeMap::new(),
        rng,
        net,
        server: Endpoint::new(trusted(), u128::from(seed)),
        clients,
        runs: BTreeMap::new(),
    };
    for peer in 0..sim.clients.len() as u16 {
        sim.start(peer);
    }
    sim.run();
    sim
}

/// The rules that must hold on any network.
fn check_safety(sim: &Sim) {
    let bodies: BTreeSet<_> = sim.clients.iter().map(|c| c.body.clone()).collect();
    for (body, runs) in &sim.runs {
        assert!(bodies.contains(body), "the handler got a damaged body");
        assert_eq!(*runs, 1, "a request ran more than one time");
    }
    for c in &sim.clients {
        if let Some(a) = &c.answer {
            assert_eq!(a.code, Code::CHANGED);
            assert_eq!(a.payload, &c.body[..c.body.len().min(40)]);
            assert!(sim.runs.contains_key(&c.body));
        }
    }
    assert!(sim.server.is_empty(), "all memory must be free at the end");
}

fn answered(sim: &Sim) -> usize {
    sim.clients.iter().filter(|c| c.answer.is_some()).count()
}

#[test]
fn good_network_answers_every_client() {
    for seed in 1..=20 {
        let sim = simulate(
            seed,
            50,
            Network {
                loss: 0,
                duplicate: 0,
                max_delay: 50,
            },
        );
        check_safety(&sim);
        assert_eq!(answered(&sim), 50);
    }
}

#[test]
fn duplicates_and_reordering_answer_every_client() {
    for seed in 1..=50 {
        let sim = simulate(
            seed,
            50,
            Network {
                loss: 0,
                duplicate: 60,
                max_delay: 900,
            },
        );
        check_safety(&sim);
        assert_eq!(answered(&sim), 50, "seed {seed}");
    }
}

#[test]
fn heavy_loss_never_runs_a_request_twice() {
    let mut ok = 0;
    for seed in 1..=100 {
        let sim = simulate(
            seed,
            50,
            Network {
                loss: 25,
                duplicate: 20,
                max_delay: 1500,
            },
        );
        check_safety(&sim);
        ok += answered(&sim);
    }
    // With 5 tries in each direction, few of the 5000 transfers fail.
    println!("answered with 25% loss: {ok} of 5000");
    assert!(ok > 4500, "only {ok} of 5000 were answered");
}

fn get(mid: u16) -> Vec<u8> {
    let m = Message::new(Type::Confirmable, Code::GET, mid).option(N::URI_PATH, b"x");
    m.to_vec().unwrap()
}

#[test]
fn a_flood_of_false_peers_has_a_memory_limit() {
    let config = Config {
        max_exchanges: 100,
        ..trusted()
    };
    let mut e: Endpoint<u32> = Endpoint::new(config, 1);
    for peer in 0..50_000 {
        let Event::Request(id, _) = e.receive(peer, &get(1), 0) else {
            panic!()
        };
        e.complete(id, &Response::new(Code::CONTENT), 0).unwrap();
        assert!(e.len() <= 100);
    }
    // With every slot in use by a running handler, new requests wait for a retry.
    let mut e: Endpoint<u32> = Endpoint::new(
        Config {
            max_exchanges: 2,
            ..trusted()
        },
        1,
    );
    let Event::Request(first, _) = e.receive(0, &get(1), 0) else {
        panic!()
    };
    assert!(matches!(e.receive(1, &get(1), 0), Event::Request(..)));
    assert_eq!(e.receive(2, &get(1), 0), Event::None);
    e.complete(first, &Response::new(Code::CONTENT), 0).unwrap();
    assert!(matches!(e.receive(2, &get(1), 0), Event::Request(..)));
}

#[test]
fn message_ids_are_free_after_the_exchange_lifetime() {
    let mut e: Endpoint<u32> = Endpoint::new(trusted(), 1);
    let Event::Request(id, _) = e.receive(1, &get(7), 0) else {
        panic!()
    };
    e.complete(id, &Response::new(Code::CONTENT), 0).unwrap();
    assert!(matches!(
        e.receive(1, &get(7), EXCHANGE_LIFETIME_MS - 1),
        Event::Send(_)
    ));
    // Another peer with the same message ID is a different request.
    assert!(matches!(e.receive(2, &get(7), 1), Event::Request(..)));
    assert!(matches!(
        e.receive(1, &get(7), EXCHANGE_LIFETIME_MS),
        Event::Request(..)
    ));
    // The old exchange cannot be completed.
    assert!(e
        .complete(id, &Response::new(Code::CONTENT), EXCHANGE_LIFETIME_MS)
        .is_none());
}

/// A sensor with a battery starts again for each reading, and some libraries then begin with the same
/// message ID each time. The next reading is not a copy of the first one.
#[test]
fn a_sensor_that_starts_again_loses_no_reading() {
    let mut e: Endpoint<u32> = Endpoint::new(trusted(), 1);
    let mut got = vec![];
    // The network can also repeat an old one late.
    for value in ["21.5", "21.5", "21.6", "ALARM", "ALARM", "21.5", "21.6"] {
        let m = Message::new(Type::Confirmable, Code::POST, 1).payload(value.as_bytes());
        if let Event::Request(id, r) = e.receive(1, &m.to_vec().unwrap(), 0) {
            got.push(String::from_utf8(r.payload).unwrap());
            e.complete(id, &Response::new(Code::CHANGED), 0).unwrap();
        }
    }
    assert_eq!(got, ["21.5", "21.6", "ALARM"]);
}

/// RFC 7252 section 4.4: the client would ignore a notification with an ID that it knows.
#[test]
fn a_busy_server_does_not_use_a_message_id_again_for_one_client() {
    let config = Config {
        max_observers: 1,
        ..trusted()
    };
    let mut e: Endpoint<u32> = Endpoint::new(config, 1);
    let ask = |t| Message::new(t, Code::GET, 1);
    let watch = ask(Type::Confirmable).option(N::OBSERVE, b"");
    let Event::Request(id, _) = e.receive(0, &watch.to_vec().unwrap(), 0) else {
        panic!()
    };
    let on = Response::content(0, b"on").option(N::OBSERVE, b"");
    e.complete(id, &on, 0).unwrap();
    let observer = e.observers().next().unwrap().0;
    let notify = |e: &mut Endpoint<u32>| {
        let (_, bytes) = e.notify(observer, &on, 0).unwrap();
        let mid = Message::parse(&bytes).unwrap().message_id.0;
        let ack = Message::new(Type::Acknowledgement, Code::EMPTY, mid);
        e.receive(0, &ack.to_vec().unwrap(), 0);
        mid
    };
    let first = notify(&mut e);
    let other = ask(Type::NonConfirmable).to_vec().unwrap();
    for client in 1..=65_535 {
        let Event::Request(id, _) = e.receive(client, &other, 0) else {
            panic!()
        };
        e.complete(id, &Response::new(Code::CONTENT), 0).unwrap();
    }
    assert_ne!(notify(&mut e), first);
}

fn block(mid: u16, num: u32, more: bool, payload: &[u8]) -> Vec<u8> {
    let b = BlockValue::new(num, more, 0).unwrap();
    Message::new(Type::Confirmable, Code::PUT, mid)
        .option(N::BLOCK1, b.encode(&mut [0; 4]))
        .payload(payload)
        .to_vec()
        .unwrap()
}

fn code(e: Event) -> Code {
    match e {
        Event::Send(b) => Message::parse(&b).unwrap().code,
        other => panic!("{other:?}"),
    }
}

#[test]
fn bad_uploads() {
    let config = Config {
        max_body: 40,
        max_transfers: 2,
        ..trusted()
    };
    let mut e: Endpoint<u32> = Endpoint::new(config, 1);
    let b = [1; 16];
    // A later block with no first block, a wrong length, and a body above the limit.
    assert_eq!(
        code(e.receive(1, &block(1, 1, true, &b), 0)),
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    assert_eq!(
        code(e.receive(1, &block(2, 0, true, &b[..9]), 0)),
        Code::BAD_REQUEST
    );
    assert_eq!(
        code(e.receive(1, &block(3, 0, true, &b), 0)),
        Code::CONTINUE
    );
    assert_eq!(
        code(e.receive(1, &block(4, 1, true, &b), 0)),
        Code::CONTINUE
    );
    assert_eq!(
        code(e.receive(1, &block(5, 2, true, &b), 0)),
        Code::REQUEST_ENTITY_TOO_LARGE
    );
    // Peers do not share uploads, and the number of uploads has a limit.
    assert_eq!(
        code(e.receive(2, &block(1, 0, true, &b), 0)),
        Code::CONTINUE
    );
    assert_eq!(
        code(e.receive(3, &block(1, 1, false, &b), 0)),
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    assert_eq!(
        code(e.receive(3, &block(2, 0, true, &b), 0)),
        Code::CONTINUE
    );
    assert_eq!(
        code(e.receive(4, &block(1, 0, true, &b), 0)),
        Code::SERVICE_UNAVAILABLE
    );
    // An old upload expires and makes space.
    assert_eq!(
        code(e.receive(4, &block(2, 0, true, &b), 300_000)),
        Code::CONTINUE
    );
}

#[test]
fn a_skipped_block_does_not_damage_the_body() {
    let mut e: Endpoint<u32> = Endpoint::new(trusted(), 1);
    let b = |n: u8| [n; 16];
    assert_eq!(
        code(e.receive(1, &block(1, 0, true, &b(0)), 0)),
        Code::CONTINUE
    );
    let skipped = e.receive(1, &block(2, 2, false, &b(2)), 0);
    assert_eq!(code(skipped), Code::REQUEST_ENTITY_INCOMPLETE);
    // The upload can continue from the correct block.
    assert_eq!(
        code(e.receive(1, &block(3, 1, true, &b(1)), 0)),
        Code::CONTINUE
    );
    let Event::Request(_, r) = e.receive(1, &block(4, 2, false, &b(2)), 0) else {
        panic!()
    };
    assert_eq!(r.payload, [b(0), b(1), b(2)].concat());
}

#[test]
fn uploads_share_one_byte_limit() {
    let config = Config {
        max_transfer_bytes: 32,
        ..trusted()
    };
    let mut e: Endpoint<u32> = Endpoint::new(config, 1);
    let b = [1; 16];
    for peer in 1..=2 {
        assert_eq!(
            code(e.receive(peer, &block(1, 0, true, &b), 0)),
            Code::CONTINUE
        );
    }
    assert_eq!(
        code(e.receive(3, &block(1, 0, true, &b), 0)),
        Code::SERVICE_UNAVAILABLE
    );
}
