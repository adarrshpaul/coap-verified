//! A cluster in virtual time: four servers that share only a store, behind a load balancer that
//! sends packets to any of them. Servers stop for many seconds between any two steps, crash,
//! and continue with old data. Devices get new addresses, and an operator removes some of them.
//!
//! An observer sees each packet of all servers. A failure prints its seed.
//! `CLUSTER_SEED` and `CLUSTER_RUNS` select the runs.
#![cfg(feature = "oscore")]

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::oscore::{Binding, Context, State};
use coap_verified::route::{routing_key, select};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use std::collections::{BTreeMap, HashMap};

const NODES: usize = 4;
const DEVICES: usize = 3;
const END: u64 = 1_800_000;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) % n
    }
    fn percent(&mut self, p: u64) -> bool {
        self.below(100) < p
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Store {
    /// As the documentation says.
    Conditional,
    /// The mistake that the rules forbid: the last writer wins.
    Blind,
}

/// What the store has for one device.
#[derive(Clone, Default)]
struct Record {
    version: u64,
    state: State,
    /// Newest last. `None` while the handler runs.
    replies: Vec<(Vec<u8>, Option<Response>)>,
    removed: bool,
}

#[derive(Clone)]
struct Work {
    device: usize,
    exchange: ExchangeId,
    outer: Request,
    id: Vec<u8>,
    tries: u32,
}

enum Step {
    Datagram(u16, Vec<u8>),
    Load(Work),
    Open(Work, Record),
    Commit(Work, u64, Record, Result<(Request, Binding), Response>),
    Run(Work, Request, Binding),
    Send(Work, Response),
}

enum Job {
    /// For the process that had this start number.
    Node(usize, u64, Box<Step>),
    Device(usize, u16, Vec<u8>),
    Tick,
}

struct Node {
    boot: u64,
    endpoint: Endpoint<u16>,
    /// One context for each device, for all requests of this process.
    keys: Vec<Context>,
    paused_until: u64,
}

struct Device {
    client: Client,
    keys: Context,
    address: u16,
    open: Option<(Binding, Vec<u8>)>,
    number: u64,
}

#[derive(Default, Debug)]
struct Seen {
    commands: u64,
    confirmed: u64,
    unknown: u64,
    conflicts: u64,
    stored_answers: u64,
    crashes_in_handler: u64,
    late_commits: u64,
    refused_after_removal: u64,
    on_other_node: u64,
}

fn keys(device: usize, server: bool) -> Context {
    let (d, s) = (&[device as u8][..], &b"srv"[..]);
    let (a, b) = if server { (s, d) } else { (d, s) };
    Context::new(&[device as u8 + 1; 16], b"", a, b, None).unwrap()
}

fn config() -> Config {
    Config {
        policy: Policy {
            recognize: vec![N::OSCORE],
            ..Policy::default()
        },
        ..Config::default()
    }
}

fn node(rng: &mut Rng, boot: u64) -> Node {
    Node {
        boot,
        endpoint: Endpoint::new(config(), rng.below(u64::MAX).into()),
        keys: (0..DEVICES).map(|d| keys(d, true)).collect(),
        paused_until: 0,
    }
}

/// Partial IV of an OSCORE option.
fn piv(option: &[u8]) -> Vec<u8> {
    let len = option.first().map_or(0, |f| usize::from(f & 7));
    option.get(1..=len).unwrap_or_default().to_vec()
}

/// Stops at the first broken rule.
fn simulate(seed: u64, store: Store) -> Result<Seen, String> {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut seen = Seen::default();
    let sticky = seed.is_multiple_of(2);
    let secret = [seed as u8; 16];
    let mut boot = 0;
    let mut nodes: Vec<Node> = (0..NODES).map(|_| node(&mut rng, 0)).collect();
    let mut records = vec![Record::default(); DEVICES];
    let mut devices: Vec<Device> = (0..DEVICES)
        .map(|d| Device {
            client: Client::new(rng.below(u64::MAX), 1000),
            keys: keys(d, false),
            address: d as u16 * 1000,
            open: None,
            number: 0,
        })
        .collect();
    let mut jobs = BTreeMap::from([((0, 0), Job::Tick)]);
    let mut runs: HashMap<(usize, Vec<u8>), usize> = HashMap::new();
    let mut nonces: HashMap<(usize, bool, Vec<u8>), Vec<u8>> = HashMap::new();

    while let Some(((now, _), job)) = jobs.pop_first() {
        if now > END {
            break;
        }
        match job {
            Job::Node(n, b, step) => {
                let step = *step;
                if nodes[n].boot != b {
                    seen.crashes_in_handler +=
                        u64::from(matches!(step, Step::Run(..) | Step::Send(..)));
                    continue; // This process does not exist now.
                }
                if nodes[n].paused_until > now {
                    let at = nodes[n].paused_until;
                    jobs.insert((at, rng.below(u64::MAX)), Job::Node(n, b, Box::new(step)));
                    continue;
                }
                let mut next = Vec::new();
                let me = &mut nodes[n];
                match step {
                    Step::Datagram(from, bytes) => match me.endpoint.receive(from, &bytes, now) {
                        Event::None => {}
                        Event::Send(b) => {
                            let to = Job::Device(usize::from(from / 1000), from, b);
                            jobs.insert((now + rng.below(100), rng.below(u64::MAX)), to);
                        }
                        Event::Request(exchange, outer) => {
                            let option = outer.option(N::OSCORE).unwrap();
                            let id = [option, &outer.payload].concat();
                            next.push(Step::Load(Work {
                                device: usize::from(from / 1000),
                                exchange,
                                outer,
                                id,
                                tries: 0,
                            }));
                        }
                    },
                    Step::Load(w) => {
                        let r = records[w.device].clone();
                        next.push(Step::Open(w, r));
                    }
                    Step::Open(mut w, r) => {
                        let known = r.replies.iter().find(|(id, _)| *id == w.id);
                        match known {
                            _ if r.removed => {
                                seen.refused_after_removal += 1;
                                next.push(Step::Send(w, Response::new(Code::UNAUTHORIZED)));
                            }
                            Some((_, Some(answer))) => {
                                seen.stored_answers += 1;
                                next.push(Step::Send(w, answer.clone()));
                            }
                            // A different server runs it now, or stopped while it ran.
                            Some((_, None)) if w.tries < 40 => {
                                w.tries += 1;
                                next.push(Step::Load(w));
                            }
                            Some((_, None)) => {
                                let r = Response::error(Code::SERVICE_UNAVAILABLE, "unknown");
                                next.push(Step::Send(w, r));
                            }
                            None => {
                                let c = &mut me.keys[w.device];
                                let policy = Policy::default();
                                let claim = c.open_shared(r.state, &w.outer, &policy, 1);
                                match (claim.save, claim.result) {
                                    (None, Err(refusal)) => next.push(Step::Send(w, refusal)),
                                    (None, Ok(_)) => return Err("ran without a claim".into()),
                                    (Some(state), result) => {
                                        let mut new = r.clone();
                                        new.state = state;
                                        new.version += 1;
                                        new.replies.push((w.id.clone(), None));
                                        if new.replies.len() > 4 {
                                            new.replies.remove(0);
                                        }
                                        let job = Step::Commit(w, r.version, new, result);
                                        next.push(job);
                                    }
                                }
                            }
                        }
                    }
                    Step::Commit(w, version, new, result) => {
                        let stored = &mut records[w.device];
                        let is_old = stored.version != version;
                        if is_old && store == Store::Conditional {
                            seen.conflicts += 1;
                            next.push(Step::Load(w));
                        } else {
                            seen.late_commits += u64::from(is_old);
                            *stored = new;
                            match result {
                                Ok((inner, binding)) => next.push(Step::Run(w, inner, binding)),
                                Err(refusal) => next.push(Step::Send(w, refusal)),
                            }
                        }
                    }
                    Step::Run(w, inner, mut binding) => {
                        let command = (w.device, inner.payload.clone());
                        if let Some(first) = runs.insert(command, n) {
                            return Err(format!("ran on node {first} and on node {n}"));
                        }
                        // The answers of two servers are different, as real ones are.
                        let text = [&inner.payload[..], &[n as u8], &now.to_be_bytes()].concat();
                        let r = Response::new(Code::CHANGED).payload(&text);
                        let sealed = me.keys[w.device].seal(&mut binding, &r);
                        // This write needs no condition: the entry belongs to this request.
                        let entry = records[w.device]
                            .replies
                            .iter_mut()
                            .find(|(id, _)| *id == w.id);
                        if let Some((_, answer)) = entry {
                            *answer = Some(sealed.clone());
                        }
                        next.push(Step::Send(w, sealed));
                    }
                    Step::Send(w, r) => {
                        if let Some((_, v)) = r.options.iter().find(|(n, _)| *n == N::OSCORE) {
                            let own = piv(v);
                            let key = if own.is_empty() {
                                (w.device, false, piv(w.outer.option(N::OSCORE).unwrap()))
                            } else {
                                (w.device, true, own)
                            };
                            let before = nonces.entry(key).or_insert_with(|| r.payload.clone());
                            if *before != r.payload {
                                return Err("one nonce, two messages".into());
                            }
                        }
                        if let Some((to, b)) = me.endpoint.complete(w.exchange, &r, now) {
                            if !rng.percent(15) {
                                let to = Job::Device(w.device, to, b);
                                jobs.insert((now + rng.below(100), rng.below(u64::MAX)), to);
                            }
                        }
                    }
                }
                for step in next {
                    let at = now + rng.below(60);
                    jobs.insert((at, rng.below(u64::MAX)), Job::Node(n, b, Box::new(step)));
                    if rng.percent(3) {
                        // The process stops between two steps, for longer than a failover.
                        nodes[n].paused_until = now + 5_000 + rng.below(20_000);
                    }
                }
            }
            Job::Device(d, to, bytes) => {
                if devices[d].address == to {
                    devices[d].client.receive(&bytes, now);
                }
            }
            Job::Tick => {
                for n in &mut nodes {
                    if rng.below(150) == 0 {
                        boot += 1;
                        *n = node(&mut rng, boot);
                    }
                    if n.paused_until <= now {
                        for (to, b) in n.endpoint.poll(now) {
                            jobs.insert(
                                (now, rng.below(u64::MAX)),
                                Job::Device(usize::from(to / 1000), to, b),
                            );
                        }
                    }
                }
                // The operator removes one device. This is a write to the same record.
                if now > END / 2 && !records[0].removed {
                    records[0].removed = true;
                    records[0].version += 1;
                }
                for (i, d) in devices.iter_mut().enumerate() {
                    d.client.poll(now);
                    if rng.below(30) == 0 {
                        d.address = i as u16 * 1000 + rng.below(1000) as u16;
                    }
                    if d.open.is_none() {
                        d.number += 1;
                        seen.commands += 1;
                        let name = d.number.to_be_bytes().to_vec();
                        let m = Message::new(Type::Confirmable, Code::POST, 0)
                            .option(N::URI_PATH, b"lock")
                            .payload(&name);
                        let (m, binding) = d.keys.protect_request(&m).unwrap();
                        d.client.send(m, now);
                        d.open = Some((binding, name));
                    }
                }
                jobs.insert(
                    (now + 500 + rng.below(1500), rng.below(u64::MAX)),
                    Job::Tick,
                );
            }
        }
        for d in &mut devices {
            while let Some(event) = d.client.event() {
                let Some((mut binding, name)) = d.open.take() else {
                    continue;
                };
                let ClientEvent::Response(_, r) = event else {
                    seen.unknown += 1;
                    continue;
                };
                let mut m = Message::new(Type::Acknowledgement, r.code, 0).payload(&r.payload);
                m.options = r.options;
                match d.keys.unprotect_response(&mut binding, &m) {
                    Ok(inner) if inner.payload.starts_with(&name) => seen.confirmed += 1,
                    Ok(_) => return Err("answer for a different command".into()),
                    Err(_) => seen.unknown += 1,
                }
            }
            while let Some(b) = d.client.transmit() {
                for _ in 0..1 + rng.below(2) {
                    if rng.percent(15) {
                        continue;
                    }
                    // An empty acknowledgement has no key, so its address selects the server.
                    let home = match routing_key(&b, 8) {
                        Some(key) => select(&key, &[0, 1, 2, 3], &secret),
                        None => select(&d.address, &[0, 1, 2, 3], &secret),
                    };
                    let home = home.unwrap();
                    // The load balancer does not know which server has stopped.
                    let n = if sticky && rng.percent(90) {
                        home
                    } else {
                        rng.below(4) as usize
                    };
                    seen.on_other_node += u64::from(n != home);
                    let job = Job::Node(
                        n,
                        nodes[n].boot,
                        Box::new(Step::Datagram(d.address, b.clone())),
                    );
                    jobs.insert((now + 1 + rng.below(300), rng.below(u64::MAX)), job);
                }
            }
        }
    }
    Ok(seen)
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

#[test]
fn no_command_runs_two_times_and_no_nonce_has_two_messages() {
    let first = number("CLUSTER_SEED", 0);
    let runs = number(
        "CLUSTER_RUNS",
        if cfg!(debug_assertions) { 20 } else { 400 },
    );
    let mut all = Seen::default();
    for seed in first..first + runs {
        let s = simulate(seed, Store::Conditional).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        all.commands += s.commands;
        all.confirmed += s.confirmed;
        all.unknown += s.unknown;
        all.conflicts += s.conflicts;
        all.stored_answers += s.stored_answers;
        all.crashes_in_handler += s.crashes_in_handler;
        all.refused_after_removal += s.refused_after_removal;
        all.on_other_node += s.on_other_node;
    }
    println!("{runs} clusters: {all:?}");
    assert!(all.confirmed * 10 > all.commands * 7, "{all:?}");
    // A simulation that never reaches the difficult cases proves nothing.
    let reached = [
        all.conflicts,
        all.stored_answers,
        all.crashes_in_handler,
        all.refused_after_removal,
        all.on_other_node,
    ];
    assert!(!reached.contains(&0), "{all:?}");
}

/// The observer must see the faults that the condition prevents.
#[test]
fn without_the_condition_the_observer_finds_both_faults() {
    let errors: Vec<String> = (0..60)
        .filter_map(|s| simulate(s, Store::Blind).err())
        .collect();
    assert!(
        errors.iter().any(|e| e.starts_with("ran on node")),
        "{errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.starts_with("one nonce")),
        "{errors:?}"
    );
    assert!(errors.len() > 30, "only {} runs failed", errors.len());
}

/// Why `open_shared` exists: with `open`, two servers encrypt with the nonce of the request.
#[test]
fn two_servers_that_use_open_repeat_a_nonce() {
    let m = Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"a");
    let bytes = keys(0, false)
        .protect_request(&m)
        .unwrap()
        .0
        .to_vec()
        .unwrap();
    let mut endpoint = Endpoint::<u8>::new(config(), 1);
    let Event::Request(_, outer) = endpoint.receive(1, &bytes, 0) else {
        panic!()
    };
    let (texts, policy) = ([b"open  ", b"closed"], Policy::default());
    let xor = |a: &[u8], b: &[u8]| -> Vec<u8> { a.iter().zip(b).map(|(x, y)| x ^ y).collect() };

    let old = texts.map(|text| {
        let mut server = keys(0, true);
        let (_, mut binding) = server.open(&outer, &policy).unwrap();
        server.seal(&mut binding, &Response::new(Code::CONTENT).payload(text))
    });
    // Code and payload marker, then the text. An attacker gets the difference of both texts.
    let leak = xor(&old[0].payload[2..8], &old[1].payload[2..8]);
    assert_eq!(leak, xor(texts[0], texts[1]));

    let mut stored = State::default();
    let new = texts.map(|text| {
        let mut server = keys(0, true);
        let claim = server.open_shared(stored, &outer, &policy, 1);
        // The second server gets the state of the first one, and refuses the repetition.
        let Ok((_, mut binding)) = claim.result else {
            assert!(claim.save.is_none());
            return None;
        };
        stored = claim.save.unwrap();
        Some(server.seal(&mut binding, &Response::new(Code::CONTENT).payload(text)))
    });
    assert!(new[0].is_some() && new[1].is_none());
}

/// One process has two requests at the same time, and the claim of the second one fails.
#[test]
fn numbers_belong_to_one_request() {
    let mut phone = keys(0, false);
    let mut request = |mid| {
        let m = Message::new(Type::Confirmable, Code::GET, mid).option(N::URI_PATH, b"a");
        let bytes = phone.protect_request(&m).unwrap().0.to_vec().unwrap();
        match Endpoint::<u8>::new(config(), 1).receive(1, &bytes, 0) {
            Event::Request(_, r) => r,
            other => panic!("{other:?}"),
        }
    };
    let (a, b) = (request(1), request(2));
    let policy = Policy::default();
    let mut server = keys(0, true);
    let first = server.open_shared(State::default(), &a, &policy, 2);
    let saved = first.save.unwrap();
    assert_eq!(saved.sender_sequence, 2);
    // A different server saves first, so this claim is dropped.
    drop(server.open_shared(saved, &b, &policy, 1));
    let (_, mut binding) = first.result.unwrap();
    let mut seal = || {
        let r = server.seal(&mut binding, &Response::new(Code::CONTENT));
        r.options
            .iter()
            .find(|(n, _)| *n == N::OSCORE)
            .map(|(_, v)| piv(v))
    };
    assert_eq!(seal(), Some(vec![0]));
    assert_eq!(seal(), Some(vec![1]));
    assert_eq!(
        seal(),
        None,
        "a third answer would take a number of the other server"
    );
    assert!(server
        .protect_request(&Message::new(Type::Confirmable, Code::GET, 1))
        .is_err());
}
