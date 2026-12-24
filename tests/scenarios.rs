//! The real client and the real server together, with random small limits, on a bad network. The
//! server restarts and the client changes its address in the middle of transfers. No list of
//! expected messages: each body says which request it belongs to, so a wrong one is visible.

use coap_verified::client::{Client, ClientEvent, RequestId};
use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use std::collections::BTreeMap;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % n
    }

    fn percent(&mut self, p: u64) -> bool {
        self.below(100) < p
    }
}

/// Bytes that belong to one request only.
fn body(tag: u32, len: usize) -> Vec<u8> {
    let byte = |i: usize| (tag as usize * 31 + i * 7 + (i >> 8) * 13) as u8;
    let mut b: Vec<u8> = (0..len).map(byte).collect();
    b.splice(..0, tag.to_be_bytes());
    b
}

fn tag_of(r: &Request) -> u32 {
    r.query()[0].parse().unwrap()
}

/// The answer of the application. It says what the handler saw.
fn handle(r: &Request, sizes: &BTreeMap<u32, (usize, usize)>) -> Response {
    let tag = tag_of(r);
    let (up, down) = sizes[&tag];
    if r.method == Code::GET {
        return Response::content(42, &body(tag, down));
    }
    assert!(r.payload == body(tag, up), "the handler got a wrong body");
    Response::new(Code::CHANGED).payload(&body(tag, down))
}

struct Net {
    loss: u64,
    duplicates: u64,
    delay: u64,
}

/// To the server or not, the address of the client, and the bytes.
type Datagram = (bool, u16, Vec<u8>);
/// By time of arrival. The second number keeps datagrams with the same time apart.
type Wire = BTreeMap<(u64, u64), Datagram>;

fn put(wire: &mut Wire, at: u64, datagram: Datagram) {
    let last = wire.range(..=(at, u64::MAX)).next_back();
    let n = last.filter(|(k, _)| k.0 == at).map_or(0, |(k, _)| k.1 + 1);
    wire.insert((at, n), datagram);
}

impl Net {
    fn send(&self, rng: &mut Rng, wire: &mut Wire, now: u64, datagram: Datagram) {
        for _ in 0..1 + u32::from(rng.percent(self.duplicates)) {
            if !rng.percent(self.loss) {
                put(wire, now + 1 + rng.below(self.delay), datagram.clone());
            }
        }
    }
}

#[derive(Default, Debug)]
struct Total {
    answered: u32,
    other: u32,
    lost: u32,
    restarts: u32,
    moves: u32,
}

fn run(seed: u64, total: &mut Total) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let net = Net {
        loss: rng.below(30),
        duplicates: rng.below(30),
        delay: 1 + rng.below(3000),
    };
    let restart = [0, 0, 1, 3][rng.below(4) as usize];
    let moves = [0, 0, 1, 3][rng.below(4) as usize];
    // With few places, the server must forget requests, and a repetition can run again.
    let roomy = rng.percent(50);
    let config = Config {
        policy: Policy {
            block_szx: Some(rng.below(7) as u8),
            ..Policy::default()
        },
        max_exchanges: if roomy {
            10_000
        } else {
            1 + rng.below(8) as usize
        },
        max_per_peer: 1 + rng.below(3) as usize,
        max_transfers: 1 + rng.below(3) as usize,
        ack_delay_ms: rng.below(1900),
        verify_addresses: rng.percent(70),
        ..Config::default()
    };
    let size = 16 << rng.below(7);
    let mut client = Client::new(seed ^ 0x55aa, 100_000)
        .block_size(size)
        .nstart(1 + rng.below(3) as usize);
    let mut server = Endpoint::<u16>::new(config.clone(), seed.into());
    let (mut peer, mut now) = (1u16, u64::from(u32::MAX) - 10_000);
    let mut wire = Wire::new();
    let mut slow: Vec<(u64, ExchangeId, Response)> = Vec::new();
    let mut sizes = BTreeMap::new();
    let mut open: BTreeMap<RequestId, (u32, bool)> = BTreeMap::new();
    // Without OSCORE, a request that arrives from two addresses is two requests.
    let mut runs: BTreeMap<(u16, u32), u32> = BTreeMap::new();
    let mut events = 0;

    for tag in 0..5u32 {
        let get = rng.percent(50);
        let len = |rng: &mut Rng| {
            let most = [30, 2000][rng.below(2) as usize];
            rng.below(most) as usize
        };
        let up = if get { 0 } else { len(&mut rng) };
        sizes.insert(tag, (up, len(&mut rng)));
        let code = if get { Code::GET } else { Code::POST };
        let mut m = Message::new(Type::Confirmable, code, 0)
            .option(N::URI_QUERY, tag.to_string().as_bytes());
        if !get {
            m.payload = body(tag, up);
        }
        // An unknown elective option changes nothing.
        if rng.percent(30) {
            m = m.option(2050, b"?").option(2050, b"?");
        }
        let id = client.send(m, now);
        open.insert(id, (tag, get));
    }
    while !open.is_empty() {
        while let Some(b) = client.transmit() {
            assert!(
                b.len() <= size + 80,
                "seed {seed}: a message of {}",
                b.len()
            );
            net.send(&mut rng, &mut wire, now, (true, peer, b));
        }
        while let Some(e) = client.event() {
            let (id, answer) = match e {
                ClientEvent::Response(id, r) => (id, Some(r)),
                ClientEvent::TimedOut(id) => (id, None),
                other => panic!("seed {seed}: {other:?}"),
            };
            let (tag, get) = open.remove(&id).expect("one result for each request");
            let right = if get { Code::CONTENT } else { Code::CHANGED };
            match answer {
                Some(r) if r.code == right => {
                    let all = body(tag, sizes[&tag].1);
                    assert!(r.payload == all, "seed {seed}: a wrong answer to {tag}");
                    total.answered += 1;
                }
                // The server forgot a part, or it has no room.
                Some(r) => {
                    let known = [
                        Code::REQUEST_ENTITY_INCOMPLETE,
                        Code::SERVICE_UNAVAILABLE,
                        Code::BAD_REQUEST,
                        // More new addresses than the client can prove for one request.
                        Code::UNAUTHORIZED,
                    ];
                    assert!(known.contains(&r.code), "seed {seed}: {}", r.code);
                    total.other += 1;
                }
                None => total.lost += 1,
            }
        }
        if open.is_empty() {
            break;
        }
        // The next thing that happens.
        let times = [
            wire.keys().next().map(|k| k.0),
            slow.iter().map(|(at, ..)| *at).min(),
            client.next_deadline(),
            server.next_deadline(),
        ];
        now =
            now.max(times.into_iter().flatten().min().unwrap_or_else(|| {
                panic!("seed {seed}: nothing waits, but {open:?} have no result")
            }));
        events += 1;
        assert!(events < 100_000, "seed {seed}: it does not end");
        if rng.percent(restart) {
            // The memory is lost, and handlers that were running have no effect any more.
            total.restarts += 1;
            server = Endpoint::new(config.clone(), u128::from(rng.0));
            slow.clear();
            runs.clear();
        }
        if rng.percent(moves) {
            total.moves += 1;
            peer += 1;
        }
        client.poll(now);
        for (to, b) in server.poll(now) {
            net.send(&mut rng, &mut wire, now, (false, to, b));
        }
        while let Some(e) = wire.first_entry().filter(|e| e.key().0 <= now) {
            let (to_server, address, bytes) = e.remove();
            if !to_server {
                // The router does not know the old address any more.
                if address == peer {
                    client.receive(&bytes, now);
                }
                continue;
            }
            match server.receive(address, &bytes, now) {
                Event::Request(id, r) => {
                    if r.method == Code::POST {
                        let n = runs.entry((address, tag_of(&r))).or_default();
                        *n += 1;
                        assert!(
                            *n == 1 || !roomy,
                            "seed {seed}: request {} ran again",
                            tag_of(&r)
                        );
                    }
                    let at = now + rng.below(4000);
                    slow.push((at, id, handle(&r, &sizes)));
                }
                Event::Send(b) => {
                    put(&mut wire, now + 1, (false, address, b));
                }
                Event::None => {}
            }
        }
        for (at, id, r) in std::mem::take(&mut slow) {
            if at > now {
                slow.push((at, id, r));
            } else if let Some((to, b)) = server.complete(id, &r, now) {
                put(&mut wire, now + 1, (false, to, b));
            }
        }
    }
}

#[test]
fn bodies_are_right_with_small_limits_restarts_and_new_addresses() {
    let env = |name: &str| std::env::var(name).ok().map(|v| v.parse::<u64>().unwrap());
    let first = env("SCENARIO_SEED").unwrap_or(0);
    let runs = env("SCENARIO_RUNS").unwrap_or(if cfg!(miri) { 2 } else { 2000 });
    let mut total = Total::default();
    for seed in first..first + runs {
        run(seed, &mut total);
    }
    println!("{runs} runs: {total:?}");
    if runs >= 1000 {
        let t = &total;
        assert!(t.answered > t.other + t.lost && t.restarts > 100 && t.moves > 100);
    }
}

/// The same request in one message and in blocks of each size gives the same result.
#[test]
fn the_block_size_does_not_change_the_result() {
    let sizes = BTreeMap::from([(7, (900, 2500))]);
    let mut results = vec![];
    for server_szx in 0..7 {
        for exponent in 4..11 {
            let config = Config {
                policy: Policy {
                    block_szx: Some(server_szx),
                    ..Policy::default()
                },
                verify_addresses: false,
                ..Config::default()
            };
            let mut server = Endpoint::<u8>::new(config, 1);
            let mut client = Client::new(1, 10_000).block_size(1 << exponent);
            let post = Message::new(Type::Confirmable, Code::POST, 0).option(N::URI_QUERY, b"7");
            client.send(post.payload(&body(7, 900)), 0);
            let mut runs = 0;
            while let Some(b) = client.transmit() {
                let reply = match server.receive(1, &b, 0) {
                    Event::Request(id, r) => {
                        runs += 1;
                        server.complete(id, &handle(&r, &sizes), 0).unwrap().1
                    }
                    Event::Send(b) => b,
                    Event::None => panic!("no answer"),
                };
                let limit = (16 << server_szx).min(1 << exponent) + 40;
                assert!(reply.len() <= limit, "{} bytes above {limit}", reply.len());
                client.receive(&reply, 0);
            }
            assert_eq!(runs, 1);
            results.push(client.event());
        }
    }
    let first = results[0].clone();
    assert!(matches!(&first, Some(ClientEvent::Response(_, r)) if r.payload == body(7, 2500)));
    let same = |e: &Option<ClientEvent>| match (e, &first) {
        (Some(ClientEvent::Response(_, a)), Some(ClientEvent::Response(_, b))) => {
            (a.code, &a.payload) == (b.code, &b.payload)
        }
        _ => false,
    };
    assert!(results.iter().all(same));
}

/// 1,000 clients observe. The power fails for 800 of them, and nobody sends a Reset.
#[test]
fn silent_observers_disappear_and_the_others_miss_nothing() {
    let config = Config {
        max_observers: 1000,
        verify_addresses: false,
        ..Config::default()
    };
    let mut server = Endpoint::<u16>::new(config, 1);
    let state = |n: u8| Response::content(0, &[n]).option(N::OBSERVE, b"");
    for peer in 0..1000u16 {
        let m = Message::new(Type::Confirmable, Code::GET, 1).option(N::OBSERVE, b"");
        let Event::Request(id, _) = server.receive(peer, &m.to_vec().unwrap(), 0) else {
            panic!()
        };
        server.complete(id, &state(0), 0).unwrap();
    }
    assert_eq!(server.observers().count(), 1000);
    let mut newest = vec![0u8; 1000];
    let mut now = 1000;
    for n in 1..=100u8 {
        let ids: Vec<_> = server.observers().map(|(id, ..)| id).collect();
        let mut out: Vec<_> = ids
            .iter()
            .filter_map(|id| server.notify(*id, &state(n), now))
            .collect();
        // Clients 0 to 199 answer at once, so each change reaches them at once.
        while let Some((peer, bytes)) = out.pop() {
            if peer < 200 {
                let m = Message::parse(&bytes).unwrap();
                newest[usize::from(peer)] = m.payload[0];
                let ack = Message::new(Type::Acknowledgement, Code::EMPTY, m.message_id.0);
                match server.receive(peer, &ack.to_vec().unwrap(), now) {
                    Event::None => {}
                    e => panic!("{e:?}"),
                }
            }
        }
        assert!(newest[..200].iter().all(|v| *v == n));
        now += 5000;
        server.poll(now);
    }
    assert_eq!(server.observers().count(), 200, "the silent ones are gone");
    assert!(server.is_empty(), "no request stays in memory");
}

/// Datagrams with nothing in them, or almost nothing, from each address.
#[test]
fn empty_and_short_datagrams_do_nothing() {
    let mut server = Endpoint::<u8>::new(Config::default(), 1);
    for len in 0..4 {
        for first in 0..=255 {
            let datagram = [first, 1, 2, 3];
            assert!(matches!(
                server.receive(1, &datagram[..len], 0),
                Event::None
            ));
        }
    }
    assert!(server.is_empty() && server.next_deadline().is_none());
}
