//! Days of virtual time in one thread: an encrypted client and server on a bad network, with
//! crashes, torn writes to the permanent memory, new addresses and an attacker who repeats
//! recorded messages. A failure prints its seed. The same seed gives the same run.
#![cfg(feature = "oscore")]

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::oscore::{Binding, Context, State, STATE_LEN};
use coap_verified::server::{Policy, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use std::collections::{BTreeMap, HashMap, HashSet};

const DAY: u64 = 24 * 3600 * 1000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }
    fn percent(&mut self, p: u64) -> bool {
        self.next() % 100 < p
    }
}

/// Two places in flash memory.
struct Flash([[u8; STATE_LEN]; 2]);

impl Flash {
    fn new() -> Self {
        Self([State::default().to_bytes(), [0xff; STATE_LEN]])
    }

    fn load(&self) -> State {
        State::newest(&self.0[0], &self.0[1]).expect("one copy is always good")
    }

    /// False: the power failed in the middle.
    fn save(&mut self, state: State, rng: &mut Rng) -> bool {
        let age = |i: usize| State::from_bytes(&self.0[i]).map(|s| s.sender_sequence);
        let older = usize::from(age(1) < age(0));
        let new = state.to_bytes();
        let torn = rng.percent(20);
        let len = if torn {
            rng.next() as usize % STATE_LEN
        } else {
            STATE_LEN
        };
        self.0[older][..len].copy_from_slice(&new[..len]);
        !torn
    }
}

/// The keys of one side, its flash memory and each nonce that it ever used.
struct Side {
    ids: [&'static [u8]; 2],
    keys: Context,
    limit: u64,
    flash: Flash,
    nonces: HashSet<Vec<u8>>,
}

impl Side {
    fn new(ids: [&'static [u8]; 2]) -> Self {
        let keys = Context::new(&[7; 16], b"salt", ids[0], ids[1], None).unwrap();
        Self {
            ids,
            keys,
            limit: 0,
            flash: Flash::new(),
            nonces: HashSet::new(),
        }
    }

    fn restart(&mut self, rng: &mut Rng) {
        self.keys = Context::new(&[7; 16], b"salt", self.ids[0], self.ids[1], None).unwrap();
        let state = self.flash.load();
        self.keys.restore(state, rng.next().to_be_bytes());
        self.limit = state.sender_sequence;
    }

    /// False: crash. Nothing may be sent.
    fn ready(&mut self, rng: &mut Rng) -> bool {
        if self.keys.state().sender_sequence < self.limit {
            return true;
        }
        let state = self.keys.reserve(5);
        self.limit = state.sender_sequence;
        self.flash.save(state, rng)
    }

    /// Notes the sequence number in the OSCORE option, if there is one.
    fn note(&mut self, options: &[(u16, Vec<u8>)], seed: u64) {
        let (_, v) = options.iter().find(|(n, _)| *n == N::OSCORE).unwrap();
        let len = v.first().map_or(0, |flags| usize::from(flags & 7));
        if len > 0 {
            assert!(
                self.nonces.insert(v[1..=len].to_vec()),
                "seed {seed}: nonce used two times"
            );
        }
    }
}

enum Job {
    /// Address and datagram.
    ToServer(u16, Vec<u8>),
    ToClient(u16, Vec<u8>),
    Tick,
}

#[derive(Default, Debug)]
struct Count {
    commands: u64,
    confirmed: u64,
    ran: u64,
    /// Ran again, because the server crashed before the client got the answer.
    again: u64,
    crashes: u64,
    replays: u64,
}

fn send(jobs: &mut BTreeMap<(u64, u64), Job>, rng: &mut Rng, now: u64, job: impl Fn() -> Job) {
    if rng.percent(15) {
        return;
    }
    for _ in 0..1 + u64::from(rng.percent(10)) {
        // Most packets are fast. Some arrive after a much newer one.
        let delay = if rng.percent(5) {
            rng.next() % 60_000
        } else {
            rng.next() % 300
        };
        let key = (now + delay, rng.next());
        jobs.insert(key, job());
    }
}

fn simulate(seed: u64, days: u64, start: u64) -> Count {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let config = || Config {
        policy: Policy {
            recognize: vec![N::OSCORE],
            ..Policy::default()
        },
        ..Config::default()
    };
    let mut server = Endpoint::<u16>::new(config(), rng.next().into());
    let mut client = Client::new(rng.next(), 1000);
    let mut device = Side::new([b"s", b"c"]);
    let mut phone = Side::new([b"c", b"s"]);
    let mut address = 1u16;
    let mut jobs = BTreeMap::from([((start, 0), Job::Tick)]);
    let mut recorded: Vec<Vec<u8>> = Vec::new();
    let mut runs: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut open: Option<(Binding, Vec<u8>)> = None;
    let mut seen = HashSet::new();
    let mut boots = 0;
    let mut count = Count::default();
    let end = start + days * DAY;

    while let Some(((now, _), job)) = jobs.pop_first() {
        if now > end {
            break;
        }
        let mut server_crash = false;
        let mut client_crash = false;
        let mut command: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
        match job {
            Job::ToServer(from, bytes) => {
                match server.receive(from, &bytes, now) {
                    Event::None => {}
                    Event::Send(b) => {
                        send(&mut jobs, &mut rng, now, || Job::ToClient(from, b.clone()))
                    }
                    Event::Request(id, outer) => {
                        if device.ready(&mut rng) {
                            let policy = config().policy;
                            let reply = match device.keys.open(&outer, &policy) {
                                Ok((inner, mut binding)) => {
                                    assert_eq!(inner.method, Code::PUT);
                                    let option = outer.option(N::OSCORE).unwrap().to_vec();
                                    assert!(seen.insert(option), "seed {seed}: a replay ran");
                                    // A server that lost its memory cannot know that it ran the
                                    // command. It asks for an Echo, and the client sends the
                                    // command again (RFC 8613 appendix B.1.2).
                                    if let Some(boot) = runs.insert(inner.payload.clone(), boots) {
                                        assert!(boot < boots, "seed {seed}: ran two times");
                                        assert!(inner.option(N::ECHO).is_some());
                                        count.again += 1;
                                    }
                                    count.ran += 1;
                                    let r = Response::new(Code::CHANGED).payload(&inner.payload);
                                    device.keys.seal(&mut binding, &r)
                                }
                                Err(refusal) => refusal,
                            };
                            if reply.options.iter().any(|(n, _)| *n == N::OSCORE) {
                                device.note(&reply.options, seed);
                            }
                            if let Some((to, b)) = server.complete(id, &reply, now) {
                                send(&mut jobs, &mut rng, now, || Job::ToClient(to, b.clone()));
                            }
                        } else {
                            server_crash = true;
                        }
                    }
                }
                server_crash |= rng.next().is_multiple_of(300);
            }
            Job::ToClient(to, bytes) => {
                if to == address {
                    client.receive(&bytes, now);
                }
            }
            Job::Tick => {
                for (to, b) in server.poll(now) {
                    send(&mut jobs, &mut rng, now, || Job::ToClient(to, b.clone()));
                }
                client.poll(now);
                if open.is_none() && rng.percent(20) {
                    count.commands += 1;
                    let name = count.commands.to_be_bytes().to_vec();
                    command = Some((name, None));
                }
                if !recorded.is_empty() && rng.percent(5) {
                    // The attacker sends an old message from the true or a different address.
                    count.replays += 1;
                    let i = rng.next() as usize % recorded.len();
                    let from = if rng.percent(50) { address } else { 60_000 };
                    let mut b = recorded[i].clone();
                    if rng.percent(50) {
                        b[3] ^= 0x55; // A new message ID passes the deduplication.
                    }
                    jobs.insert((now + 1, rng.next()), Job::ToServer(from, b));
                }
                client_crash = rng.next().is_multiple_of(2000);
                server_crash = rng.next().is_multiple_of(2000);
                if rng.next().is_multiple_of(500) {
                    address += 1; // The router gives a new port.
                }
                jobs.insert((now + 1000 + rng.next() % 9000, rng.next()), Job::Tick);
            }
        }
        while let Some(event) = client.event() {
            let Some((mut binding, name)) = open.take() else {
                continue;
            };
            let ClientEvent::Response(_, r) = event else {
                continue;
            };
            let mut m = Message::new(Type::Acknowledgement, r.code, 0).payload(&r.payload);
            m.options = r.options;
            let Ok(inner) = phone.keys.unprotect_response(&mut binding, &m) else {
                continue;
            };
            let echo = inner.options.iter().find(|(n, _)| *n == N::ECHO);
            match (inner.code, echo) {
                (Code::CHANGED, _) => {
                    assert_eq!(
                        inner.payload, name,
                        "seed {seed}: answer for a different command"
                    );
                    assert!(
                        runs.contains_key(&name),
                        "seed {seed}: confirmed but it never ran"
                    );
                    count.confirmed += 1;
                }
                (Code::UNAUTHORIZED, Some((_, echo))) => command = Some((name, Some(echo.clone()))),
                other => panic!("seed {seed}: {other:?}"),
            }
        }
        if let Some((name, echo)) = command {
            if phone.ready(&mut rng) {
                let mut m = Message::new(Type::Confirmable, Code::PUT, 0)
                    .option(N::URI_PATH, b"lock")
                    .payload(&name);
                if let Some(echo) = echo {
                    m = m.option(N::ECHO, &echo);
                }
                let (m, binding) = phone.keys.protect_request(&m).unwrap();
                phone.note(&m.options, seed);
                client.send(m, now);
                open = Some((binding, name));
            } else {
                client_crash = true;
            }
        }
        if client_crash {
            count.crashes += 1;
            client = Client::new(rng.next(), 1000);
            phone.restart(&mut rng);
            open = None;
        }
        if server_crash {
            count.crashes += 1;
            boots += 1;
            server = Endpoint::new(config(), rng.next().into());
            device.restart(&mut rng);
        }
        while let Some(b) = client.transmit() {
            if recorded.len() < 500 {
                recorded.push(b.clone());
            } else {
                let i = rng.next() as usize % 500;
                recorded[i] = b.clone();
            }
            send(&mut jobs, &mut rng, now, || {
                Job::ToServer(address, b.clone())
            });
        }
    }
    count
}

#[test]
fn days_with_crashes_replays_and_torn_writes() {
    let days = if cfg!(debug_assertions) { 1 } else { 10 };
    let mut total = Count::default();
    let first = std::env::var("SIMULATION_SEED").map_or(0, |v| v.parse().unwrap());
    for seed in first..first + 12 {
        // Also start just before 32 bits of milliseconds overflow, after 49.7 days.
        let start = if seed % 2 == 0 {
            0
        } else {
            u64::from(u32::MAX) - 60_000
        };
        let c = simulate(seed, days, start);
        assert!(c.confirmed * 10 > c.commands * 8, "seed {seed}: {c:?}");
        total.commands += c.commands;
        total.confirmed += c.confirmed;
        total.ran += c.ran;
        total.again += c.again;
        total.crashes += c.crashes;
        total.replays += c.replays;
    }
    println!("{} days: {total:?}", 12 * days);
    // A simulation that never reaches the difficult cases proves nothing.
    assert!(
        total.crashes > 0 && total.replays > 0 && total.again > 0,
        "{total:?}"
    );
}

/// Each cut of a write gives the old state or the new one, never a mixture.
#[test]
fn a_torn_write_never_gives_a_false_state() {
    let old = State {
        sender_sequence: 0x0102_0304,
        received: 77,
        window: 9,
    };
    let new = State {
        sender_sequence: 0x0506_0708,
        received: 0xffff_ffff,
        window: !0,
    };
    for cut in 0..=STATE_LEN {
        let mut b = old.to_bytes();
        b[..cut].copy_from_slice(&new.to_bytes()[..cut]);
        let expected = [old, new].into_iter().find(|s| s.to_bytes() == b);
        assert_eq!(State::from_bytes(&b), expected, "{cut}");
    }
    assert_eq!(State::from_bytes(&[0xff; STATE_LEN]), None);
    assert_eq!(State::from_bytes(&[0; STATE_LEN]), None);
    assert_eq!(State::newest(&old.to_bytes(), &new.to_bytes()), Some(new));
    assert_eq!(State::newest(&new.to_bytes(), &[0; STATE_LEN]), Some(new));
}

/// Tries each sequence of 5 messages from 8 kinds on an encrypted server: 32,768 sequences.
#[test]
fn each_short_sequence_of_messages_is_safe() {
    let policy = Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    };
    let mut phone = Side::new([b"c", b"s"]).keys;
    let mut secret = |name: &[u8]| {
        let m = Message::new(Type::Confirmable, Code::PUT, 0).option(N::URI_PATH, b"lock");
        phone.protect_request(&m.payload(name)).unwrap().0
    };
    let (a, b, last) = (secret(b"a"), secret(b"b"), secret(b"last"));
    let mut damaged = b.clone();
    damaged.payload[0] ^= 1;
    let plain = |n: u32| {
        Message::new(Type::Confirmable, Code::PUT, 0)
            .option(N::URI_PATH, b"upload")
            .option_uint(N::BLOCK1, n)
            .payload(if n == 8 { &[1; 16] } else { &[2; 5] })
    };
    let kinds = [
        Some(a),
        Some(b),
        Some(damaged),
        Some(Message::new(Type::Confirmable, Code::PUT, 0).option(N::URI_PATH, b"lock")),
        Some(plain(8)),
        Some(plain(16)),
        Some(Message::new(Type::Reset, Code::EMPTY, 0)),
        None,
    ];
    let mut ran_all = 0;
    for sequence in 0..8u32.pow(5) {
        let config = Config {
            policy: policy.clone(),
            verify_addresses: false,
            ..Config::default()
        };
        let mut server = Endpoint::<u8>::new(config, 5);
        let mut keys = Side::new([b"s", b"c"]).keys;
        let mut ran = Vec::new();
        let mut first_block = false;
        let mut now = 0;
        let steps = (0..5).map(|i| (sequence >> (3 * i) & 7) as usize);
        for (i, kind) in steps
            .map(|k| kinds[k].as_ref())
            .chain([Some(&last)])
            .enumerate()
        {
            let Some(m) = kind else {
                now += 300_000; // Each stored item expires.
                first_block = false;
                server.poll(now);
                continue;
            };
            let mut m = m.clone();
            m.message_id.0 = i as u16 + 1;
            m.token = if m.code.is_empty() {
                vec![]
            } else {
                vec![i as u8]
            };
            let block = m
                .options
                .iter()
                .find(|(n, _)| *n == N::BLOCK1)
                .map(|(_, v)| v[0]);
            if let Event::Request(id, r) = server.receive(1, &m.to_vec().unwrap(), now) {
                let reply = if r.option(N::OSCORE).is_some() {
                    match keys.open(&r, &policy) {
                        Ok((inner, mut binding)) => {
                            ran.push(inner.payload);
                            keys.seal(&mut binding, &Response::new(Code::CHANGED))
                        }
                        Err(refusal) => refusal,
                    }
                } else if r.path() == ["upload"] {
                    assert!(
                        first_block && block == Some(16),
                        "{sequence}: incomplete upload"
                    );
                    assert_eq!(r.payload, [[1; 16].to_vec(), vec![2; 5]].concat());
                    Response::new(Code::CHANGED)
                } else {
                    Response::new(Code::UNAUTHORIZED)
                };
                server.complete(id, &reply, now);
            }
            match block {
                Some(8) => first_block = true,
                Some(_) => first_block = false,
                None => {}
            }
        }
        // No false or repeated command, and the server still works.
        assert_eq!(ran.pop().as_deref(), Some(&b"last"[..]), "{sequence}");
        let unique: HashSet<_> = ran.iter().collect();
        assert_eq!(unique.len(), ran.len(), "{sequence}: a replay ran");
        assert!(ran.iter().all(|r| r == b"a" || r == b"b"));
        ran_all += ran.len();
    }
    assert!(ran_all > 20_000, "{ran_all}");
}
