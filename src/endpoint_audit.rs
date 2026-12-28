//! Counts everything again after each random step. A counter that is wrong would turn a memory
//! limit off without a sign, so no test from outside would see it.

use super::*;
use crate::owned::Message;
use alloc::vec;

fn audit(e: &Endpoint<u8>) {
    let c = &e.config;
    assert_eq!(
        (e.len(), e.is_empty()),
        (e.exchanges.len(), e.exchanges.is_empty())
    );
    let bytes: usize = e.exchanges.values().map(|x| x.size).sum();
    assert_eq!(e.exchange_bytes, bytes, "exchange bytes");
    let mut busy = BTreeMap::new();
    for (id, x) in &e.exchanges {
        let real = match &x.state {
            State::Processing {
                context, observe, ..
            } => {
                let key = x.store_as.as_ref().unwrap();
                busy.entry(x.peer).or_insert_with(BTreeSet::new).insert(*id);
                let each = core::mem::size_of::<OwnedOption>();
                let size = |o: &[OwnedOption]| o.iter().map(|o| each + o.1.len()).sum::<usize>();
                let copy = observe.as_ref().map_or(0, |r| {
                    r.context.token().len() + size(&r.options) + r.payload.len()
                });
                context.token().len() + size(&key.2) + copy
            }
            State::Done { reply } => reply.as_ref().map_or(0, Vec::len),
        };
        assert_eq!(x.size, real, "size of an exchange");
    }
    assert_eq!(e.busy, busy, "requests in progress");
    let (mut busy_of, mut observers_of) = (Used::new(), Used::new());
    for x in e.exchanges.values() {
        if matches!(x.state, State::Processing { .. }) {
            busy_of.take(e.owner(&x.peer), x.size);
        }
    }
    for o in e.observers.values() {
        observers_of.take(e.owner(&o.peer), o.size);
    }
    assert_eq!(e.busy_of, busy_of, "requests in progress of an owner");
    assert_eq!(e.observers_of, observers_of, "observations of an owner");
    let all = || e.exchanges.values();
    let sum = |list: &mut dyn Iterator<Item = &Exchange<u8>>| {
        list.fold((0, 0), |(n, bytes), x| (n + 1, bytes + x.size))
    };
    let unverified = sum(&mut all().filter(|x| x.unverified));
    assert_eq!(e.unverified, unverified, "addresses without proof");
    assert!(unverified.0 <= c.max_exchanges.div_ceil(2));
    let done = |x: &&Exchange<u8>| !x.unverified && matches!(x.state, State::Done { .. });
    assert_eq!(e.finished.len(), all().filter(done).count());
    for (place, id) in &e.finished {
        assert_eq!(e.exchanges[id].place, Some(*place));
    }
    let false_ones = |x: &&Exchange<u8>| x.unverified && matches!(x.state, State::Done { .. });
    assert_eq!(
        e.finished_unverified.len(),
        all().filter(false_ones).count()
    );
    let mut finished = 0;
    for (peer, (places, bytes)) in &e.finished_of {
        let real = sum(&mut all().filter(done).filter(|x| e.owner(&x.peer) == *peer));
        assert_eq!((places.len(), *bytes), real, "finished requests of a peer");
        assert!(places.iter().all(|p| e.finished.contains_key(p)));
        finished += places.len();
    }
    assert_eq!(finished, e.finished.len());
    assert!(busy.values().all(|n| n.len() <= c.max_per_peer));
    let bytes: usize = e.observers.values().map(|o| o.size).sum();
    assert_eq!(e.observer_bytes, bytes, "observer bytes");
    assert!(e
        .observers
        .values()
        .all(|o| o.size == request_size(&o.request)));
    for bytes in [e.exchange_bytes, e.observer_bytes] {
        assert!(bytes <= c.max_exchange_bytes);
    }
    let uploads = e.uploads.map.iter().map(|(k, t)| {
        assert_eq!(
            t.size,
            t.value.len() + options_size(&k.2),
            "size of an upload"
        );
        (k.0, t.size)
    });
    let sizes = |all: &Transfers<u8, Response>| {
        let one = |(k, t): (&TransferKey<u8>, &Transfer<Response>)| {
            assert_eq!(t.size, t.value.payload.len() + options_size(&k.2));
            (k.0, t.size)
        };
        (all.map.iter().map(one).collect(), all.bytes)
    };
    let all: [(Vec<(u8, usize)>, usize); 3] = [
        (uploads.collect(), e.uploads.bytes),
        sizes(&e.responses),
        sizes(&e.fetched),
    ];
    for (list, bytes) in all {
        assert_eq!(list.iter().map(|t| t.1).sum::<usize>(), bytes, "bytes");
        assert!(list.len() <= c.max_transfers && bytes <= c.max_transfer_bytes);
        for (peer, _) in &list {
            assert!(list.iter().filter(|t| t.0 == *peer).count() <= c.max_per_peer);
        }
    }
    assert!(e.exchanges.len() <= c.max_exchanges && e.proofs.all.len() <= c.max_exchanges);
    let proofs = || e.proofs.all.iter();
    let of_peer = proofs().map(|(n, (peer, _))| (*peer, *n)).collect();
    assert_eq!(e.proofs.of_peer, of_peer, "one proof for each peer");
    let mut of_owner = BTreeMap::<u8, BTreeSet<u64>>::new();
    for (n, (peer, _)) in proofs() {
        of_owner.entry(e.owner(peer)).or_default().insert(*n);
    }
    let most = of_owner.iter();
    let most = most.map(|(owner, its)| (its.len(), Reverse(*its.first().unwrap()), *owner));
    assert_eq!(e.proofs.most, most.collect(), "owners by count");
    assert_eq!(e.proofs.of_owner, of_owner, "proofs of an owner");
    assert!(proofs().is_sorted_by_key(|(_, (_, until))| *until));
    assert_eq!(e.outgoing.len(), e.outgoing_by_mid.len());
    let timers = e.exchanges.len()
        + e.exchanges.values().filter(|x| x.ack_at.is_some()).count()
        + e.outgoing.len();
    assert_eq!(e.timers.len(), timers, "each timer has an owner");
}

#[test]
fn every_counter_is_correct_after_every_step() {
    let (seeds, steps): (u64, u32) = if cfg!(miri) { (4, 80) } else { (60, 600) };
    let mut cancelled = 0;
    for seed in 1..seeds {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 11) % n
        };
        let config = Config {
            max_exchanges: 20,
            max_exchange_bytes: 4000,
            max_observers: 6,
            max_per_peer: 3,
            max_transfers: 8,
            max_transfer_bytes: 1500,
            max_body: 700,
            verify_addresses: seed % 2 == 0,
            ..Config::default()
        };
        let mut e = Endpoint::<u8>::new(config, seed.into());
        if seed % 3 == 0 {
            e.set_owner(|peer| peer / 2);
        }
        let (mut now, mut open) = (0, vec![]);
        for _ in 0..steps {
            let peer = below(6) as u8;
            match below(10) {
                0..=5 => {
                    let code = [Code::GET, Code::PUT, Code::POST, Code::FETCH][below(4) as usize];
                    let t = [Type::Confirmable, Type::NonConfirmable][below(2) as usize];
                    let mut m = Message::new(t, code, below(300) as u16)
                        .token(&vec![1; below(3) as usize * 6])
                        .option(N::URI_PATH, &vec![b'a'; below(40) as usize]);
                    let mut size = below(300) as usize;
                    let observe = (below(4) == 0).then(|| below(2) as u32);
                    if let Some(value) = observe {
                        m = m.option_uint(N::OBSERVE, value);
                    }
                    if below(3) == 0 {
                        let more = below(2) == 1;
                        size = if more { 64 } else { size.min(64) };
                        let block = BlockValue::new(below(3) as u32, more, 2).unwrap();
                        m = m.option(N::BLOCK1, block.encode(&mut [0; 4]));
                    } else if below(4) == 0 {
                        let block = BlockValue::new(below(3) as u32, false, 2).unwrap();
                        m = m.option(N::BLOCK2, block.encode(&mut [0; 4]));
                    }
                    let token = m.token.clone();
                    let bytes = m.payload(&vec![1; size]).to_vec().unwrap();
                    let before = starting(&e, peer, Some(&token));
                    if let Event::Request(id, _) = e.receive(peer, &bytes, now) {
                        open.push(id);
                        if observe == Some(1) {
                            cancelled += before;
                            assert_eq!(starting(&e, peer, Some(&token)), 0);
                        }
                    }
                }
                6 | 7 if !open.is_empty() => {
                    let id = open.swap_remove(below(open.len() as u64) as usize);
                    let mut r = Response::content(0, &vec![1; below(500) as usize]);
                    if below(2) == 0 {
                        r = r.option(N::OBSERVE, &[]);
                    }
                    e.complete(id, &r, now);
                }
                8 if below(4) == 0 => {
                    cancelled += starting(&e, peer, None);
                    e.end_peer(&peer);
                    assert_eq!(starting(&e, peer, None), 0);
                }
                8 => e.trust(peer, now),
                _ => {
                    let first = e.observers.keys().next().copied();
                    if let Some(id) = first {
                        let r = [Code::CONTENT, Code::NOT_FOUND][usize::from(below(4) == 0)];
                        e.notify(ObserverId(id), &Response::new(r), now);
                    }
                    now += below(20_000);
                    e.poll(now);
                }
            }
            audit(&e);
        }
        while let Some(at) = e.next_deadline() {
            e.poll(at);
            audit(&e);
        }
        e.poll(now + 10_000_000);
        audit(&e);
        assert_eq!(
            (
                e.exchange_bytes,
                e.uploads.bytes,
                e.responses.bytes + e.fetched.bytes
            ),
            (0, 0, 0)
        );
        assert!(e.is_empty() && e.busy.is_empty() && e.uploads.map.is_empty());
    }
    assert!(cfg!(miri) || cancelled > 50, "the test is too easy");
}

/// Observations of a peer that begin after the answer, and those that are open.
fn starting(e: &Endpoint<u8>, peer: u8, token: Option<&[u8]>) -> usize {
    let is_it = |p: u8, t: &[u8]| p == peer && token.is_none_or(|token| token == t);
    let waiting = e.exchanges.values().filter(|x| {
        matches!(&x.state, State::Processing { observe: Some(r), .. } if is_it(x.peer, r.context.token()))
    });
    let open = e.observers.values();
    waiting.count()
        + open
            .filter(|o| is_it(o.peer, o.request.context.token()))
            .count()
}

/// The limit itself is permitted, and one more byte or place is not.
#[test]
fn transfer_limits_are_exact() {
    let config = Config {
        max_transfers: 4,
        max_transfer_bytes: 100,
        max_per_peer: 2,
        ..Config::default()
    };
    let t = |size| Transfer {
        unverified: false,
        size,
        value: vec![0; size],
        expires: 10,
    };
    let key = |peer: u8, method| (peer, method, vec![]);
    let new = || Transfers::<u8, Vec<u8>> {
        map: BTreeMap::new(),
        bytes: 0,
        owner: Clone::clone,
    };
    let mut all = new();
    assert!(all.insert(key(1, Code::PUT), t(100), &config, false, 0));
    assert!(!all.insert(key(2, Code::PUT), t(1), &config, false, 0));
    // The time of the first one is over at 10, not before.
    assert!(!all.insert(key(2, Code::PUT), t(1), &config, false, 9));
    assert!(all.insert(key(2, Code::PUT), t(1), &config, false, 10));
    // An address without proof gets half.
    let mut all = new();
    assert!(!all.insert(key(1, Code::PUT), t(51), &config, true, 0));
    assert!(all.insert(key(1, Code::PUT), t(50), &config, true, 0));
    let mut all = new();
    assert!(all.insert(key(1, Code::PUT), t(1), &config, true, 0));
    assert!(all.insert(key(2, Code::PUT), t(1), &config, true, 0));
    assert!(!all.insert(key(3, Code::PUT), t(1), &config, true, 0));
    // Two places for one peer.
    assert!(all.insert(key(1, Code::POST), t(1), &config, false, 0));
    assert!(!all.insert(key(1, Code::FETCH), t(1), &config, false, 0));
    assert!(all.insert(key(3, Code::FETCH), t(1), &config, false, 0));
}

#[test]
fn a_proof_of_address_has_a_limited_life() {
    const PERIOD: u64 = 65_536;
    let mut e = Endpoint::<u8>::new(Config::default(), 5);
    let start = 10 * PERIOD;
    let echo = e.challenge(&1, start).options[0].1.clone();
    let mut ask = |peer, now| {
        let m = Message::new(Type::Confirmable, Code::GET, 1).option(N::ECHO, &echo);
        let policy = Policy::default();
        let Incoming::Request(r) = classify(&m.to_vec().unwrap(), &policy) else {
            panic!()
        };
        e.distrust(&peer);
        e.is_verified(&peer, &r, now)
    };
    assert!(ask(1, start) && ask(1, start + 2 * PERIOD - 1));
    assert!(!ask(1, start + 2 * PERIOD) && !ask(1, start - 1) && !ask(2, start));

    let config = Config {
        max_exchanges: 2,
        ..Config::default()
    };
    let mut e = Endpoint::<u8>::new(config, 5);
    let plain = Message::new(Type::Confirmable, Code::GET, 1);
    let Incoming::Request(plain) = classify(&plain.to_vec().unwrap(), &Policy::default()) else {
        panic!()
    };
    e.trust(1, 0);
    assert!(e.is_verified(&1, &plain, 299_999) && !e.is_verified(&1, &plain, 300_000));
    e.trust(2, 1);
    e.trust(1, 2);
    e.trust(3, 3);
    let known = |e: &mut Endpoint<u8>, now| [1, 2, 3].map(|p| e.is_verified(&p, &plain, now));
    assert_eq!(known(&mut e, 3), [true, false, true], "the oldest one goes");
    assert_eq!(known(&mut e, 300_002), [false, false, true]);
    e.trust(2, 300_003);
    assert_eq!(e.proofs.all.len(), 1, "old ones need no memory");
}

/// The same rule with a list that is searched each time, which is slow but simple.
#[test]
fn proofs_are_the_same_as_in_a_simple_list() {
    const MAX: usize = 12;
    let (seeds, steps): (u64, u32) = if cfg!(miri) { (2, 60) } else { (40, 2000) };
    let mut ended = [0, 0];
    for seed in 1..=seeds {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 11) % n
        };
        let mut proofs = Proofs::<u8>::new();
        proofs.owner = |peer| peer / 8;
        let (mut simple, mut now) = (Vec::<(u8, u64)>::new(), 0);
        for _ in 0..steps {
            // The first owner has the most peers.
            let peers = [8, 40][below(2) as usize];
            let peer = below(peers) as u8;
            now += below(30);
            simple.retain(|(p, _)| *p != peer);
            if below(8) == 0 {
                proofs.remove(&peer);
            } else {
                proofs.insert(peer, now + 200, MAX, now);
                simple.push((peer, now + 200));
                simple.retain(|(_, until)| *until > now);
                while simple.len() > MAX {
                    let count = |p: u8| simple.iter().filter(|(q, _)| q / 8 == p / 8).count();
                    let most = simple.iter().map(|(p, _)| count(*p)).max().unwrap();
                    let old = simple.iter().position(|(p, _)| count(*p) == most).unwrap();
                    ended[usize::from(old > 0)] += 1;
                    simple.remove(old);
                }
            }
            for p in 0..40 {
                let valid = simple.iter().any(|(q, until)| *q == p && *until > now);
                assert_eq!(proofs.is_valid(&p, now), valid, "{p} at {now}, seed {seed}");
            }
            assert!(proofs.all.len() <= MAX && proofs.of_owner.len() == proofs.most.len());
        }
    }
    assert!(cfg!(miri) || ended.iter().all(|n| *n > 500), "{ended:?}");
}

/// RFC 7252 section 4.8: the first repeat after 2 to 3 seconds, and then two times as long.
#[test]
fn retransmission_times() {
    let mut first = BTreeSet::new();
    for secret in 0..200 {
        let mut e = Endpoint::<u8>::new(Config::default(), secret);
        e.send_reliably(1, 1, 7, vec![1], 0);
        let mut at = e.next_deadline().unwrap();
        assert!((2000..=3000).contains(&at), "{at}");
        let start = at;
        first.insert(start);
        for i in 1..=4 {
            assert_eq!(e.poll(at).len(), 1);
            let next = e.next_deadline().unwrap();
            assert_eq!(next - at, start << i);
            at = next;
        }
        assert!(e.poll(at).is_empty() && e.next_deadline().is_none());
    }
    assert!(
        first.len() > 100,
        "the times must be random: {}",
        first.len()
    );
    assert!(*first.first().unwrap() < 2100 && *first.last().unwrap() > 2900);
}

fn done(e: &mut Endpoint<u8>, peer: u8, mid: u16, size: usize, unverified: bool) -> Option<u64> {
    let state = State::Done {
        reply: Some(vec![0; size]),
    };
    e.remember(
        peer,
        (mid, ANY),
        true,
        None,
        None,
        state,
        size,
        unverified,
        0,
    )
}

#[test]
fn the_table_of_requests_is_used_to_the_last_byte() {
    let new = || {
        Endpoint::<u8>::new(
            Config {
                max_exchanges: 8,
                max_exchange_bytes: 100,
                ..Config::default()
            },
            1,
        )
    };
    let mids = |e: &Endpoint<u8>| e.by_mid.keys().map(|k| k.1 .0).collect::<Vec<_>>();
    // One entry can have all bytes, but not one more.
    assert!(done(&mut new(), 1, 1, 100, false).is_some());
    assert!(done(&mut new(), 1, 1, 101, false).is_none());
    // Two entries with exactly all bytes stay. One more byte removes the first.
    let mut e = new();
    done(&mut e, 1, 1, 60, false);
    done(&mut e, 2, 2, 40, false);
    assert_eq!(mids(&e), [1, 2]);
    done(&mut e, 3, 3, 1, false);
    assert_eq!(mids(&e), [2, 3]);
    audit(&e);
    // Without a proof: half of the bytes, or one large entry.
    let mut e = new();
    done(&mut e, 1, 1, 70, true);
    assert_eq!(mids(&e), [1]);
    done(&mut e, 2, 2, 20, true);
    assert_eq!(mids(&e), [2]);
    done(&mut e, 3, 3, 30, true);
    assert_eq!(mids(&e), [2, 3], "50 bytes are half");
    done(&mut e, 4, 4, 1, true);
    assert_eq!(mids(&e), [3, 4]);
    audit(&e);
    // A peer with a quarter of the bytes loses its own entry, not the older one of a different peer.
    for (size, left) in [(25, [1, 3]), (24, [2, 3])] {
        let mut e = new();
        done(&mut e, 1, 1, 60, false);
        done(&mut e, 2, 2, size, false);
        done(&mut e, 2, 3, 30, false);
        assert_eq!(mids(&e), left, "{size}");
    }
}

#[test]
fn a_pushed_response_has_its_own_place() {
    let mut e = Endpoint::<u8>::new(Config::default(), 1);
    e.trust(1, 0);
    e.push_reliably(&1, &[1], &Response::new(Code::CONTENT), 0);
    let m = Message::new(Type::Confirmable, Code::GET, 7).option(N::URI_PATH, b"x");
    let Event::Request(id, _) = e.receive(1, &m.to_vec().unwrap(), 0) else {
        panic!()
    };
    // The acknowledgement goes out first, so the answer is a separate message.
    let wait = e.config.ack_delay_ms;
    assert_eq!(e.poll(wait).len(), 1);
    e.complete(id, &Response::new(Code::CONTENT), wait);
    assert_eq!(e.outgoing.len(), 2, "both wait for an acknowledgement");
    for n in 3..8 {
        e.push_reliably(&1, &[n], &Response::new(Code::CONTENT), wait);
        done(&mut e, 2, u16::from(n), 1, false);
        assert_eq!(e.outgoing.len(), usize::from(n));
    }
    let shared = e.outgoing.keys().filter(|id| e.exchanges.contains_key(id));
    assert!(
        shared.count() <= 1,
        "only the answer has the number of its request"
    );
}

#[test]
fn trust_can_end_and_random_numbers_differ() {
    let mut e = Endpoint::<u8>::new(Config::default(), 1);
    e.trust(1, 0);
    e.trust(2, 0);
    e.distrust(&1);
    assert_eq!([1, 2].map(|p| e.is_trusted(&p, 1)), [false, true]);
    let mut numbers: Vec<u64> = (0..50).map(|_| e.random()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    assert!(numbers.len() > 40, "{numbers:?}");
}

#[test]
fn answers_move_to_a_different_server() {
    let config = || Config {
        ack_delay_ms: 100,
        ..Config::default()
    };
    let (mut old, mut new) = (
        Endpoint::<u8>::new(config(), 1),
        Endpoint::<u8>::new(config(), 2),
    );
    let ask = |mid| {
        Message::new(Type::Confirmable, Code::POST, mid)
            .token(&[mid as u8])
            .to_vec()
            .unwrap()
    };
    let mut open = |mid| {
        old.trust(1, 0);
        match old.receive(1, &ask(mid), 0) {
            Event::Request(id, _) => id,
            e => panic!("{e:?}"),
        }
    };
    let first = open(1);
    open(2);
    let (_, reply) = old
        .complete(first, &Response::new(Code::CHANGED), 0)
        .unwrap();
    old.trust(3, 0);
    old.receive(3, &ask(5), 0);
    let list = old.answered(&1, 10);
    let expected = [(2, None), (1, Some(reply.clone()))];
    let expected = expected.map(|(message_id, reply)| Answered { message_id, reply });
    assert_eq!(list, expected, "not the requests of others");
    assert_eq!(old.answered(&1, EXCHANGE_LIFETIME_MS), []);
    new.trust(9, 0);
    // The device already sent a new request, which stays.
    assert!(matches!(new.receive(9, &ask(2), 0), Event::Request(..)));
    new.restore(&9, list, 0);
    audit(&new);
    assert_eq!(
        new.receive(9, &ask(1), 0),
        Event::Send(reply),
        "the old answer, and no second run"
    );
    assert!(matches!(new.receive(9, &ask(3), 0), Event::Request(..)));
}

#[test]
fn one_peer_gets_half_of_the_bytes_or_one_transfer() {
    let config = Config {
        max_transfer_bytes: 100,
        ..Config::default()
    };
    for (first, second, good) in [
        (20, 30, true),
        (20, 31, false),
        (1, 49, true),
        (1, 50, false),
        (60, 1, false),
    ] {
        for peer in [1, 2] {
            let mut all = Transfers::<u8, ()>::new();
            let t = |size| Transfer {
                unverified: false,
                size,
                value: (),
                expires: 10,
            };
            assert!(all.insert((1, Code::PUT, vec![]), t(first), &config, false, 0));
            let done = all.insert((peer, Code::POST, vec![]), t(second), &config, false, 0);
            assert_eq!(done, good || peer == 2, "{first} + {second} for {peer}");
        }
    }
}

#[test]
fn an_upload_ends_exactly_at_its_time() {
    let part = |num: u32, more: bool, mid| {
        let block = BlockValue::new(num, more, 0).unwrap();
        let m = Message::new(Type::Confirmable, Code::PUT, mid).option(N::URI_PATH, b"x");
        let m = m
            .option(N::BLOCK1, block.encode(&mut [0; 4]))
            .payload(&[1; 16]);
        m.to_vec().unwrap()
    };
    for (late, good) in [(0, false), (1, true)] {
        let mut e = Endpoint::<u8>::new(
            Config {
                verify_addresses: false,
                ..Config::default()
            },
            1,
        );
        e.receive(1, &part(0, true, 1), 0);
        let now = e.config.transfer_lifetime_ms - late;
        let event = e.receive(1, &part(1, false, 2), now);
        assert_eq!(matches!(event, Event::Request(..)), good, "{late}");
    }
}

#[test]
fn an_answer_with_exactly_the_free_size_is_not_changed() {
    let full = |verify_addresses, len| {
        let mut e = Endpoint::<u8>::new(
            Config {
                verify_addresses,
                ..Config::default()
            },
            1,
        );
        let m = Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"x");
        let Event::Request(id, _) = e.receive(1, &m.to_vec().unwrap(), 0) else {
            panic!()
        };
        e.complete(id, &Response::content(42, &vec![1; len]), 0)
            .unwrap()
            .1
    };
    let mut exact = false;
    for len in UNVERIFIED_LIMIT - 30..UNVERIFIED_LIMIT + 5 {
        let (free, normal) = (full(false, len), full(true, len));
        assert!(normal.len() <= UNVERIFIED_LIMIT);
        assert_eq!(normal == free, free.len() <= UNVERIFIED_LIMIT, "{len}");
        exact |= free.len() == UNVERIFIED_LIMIT;
    }
    assert!(exact);
}

#[test]
fn observations_use_a_limited_number_of_bytes() {
    for (extra, good) in [(0, true), (1, false)] {
        let mut e = Endpoint::<u8>::new(
            Config {
                max_observers: 9,
                verify_addresses: false,
                ..Config::default()
            },
            1,
        );
        let mut observe = |mid: u16, less: usize| {
            let m = Message::new(Type::Confirmable, Code::GET, mid).token(&[mid as u8]);
            let m = m.option(N::URI_PATH, b"x").option(N::OBSERVE, &[]);
            let Event::Request(id, _) = e.receive(1, &m.to_vec().unwrap(), 0) else {
                panic!()
            };
            if e.observer_bytes > 0 {
                e.config.max_exchange_bytes = 2 * e.observer_bytes - less;
            }
            e.complete(id, &Response::new(Code::CONTENT).option(N::OBSERVE, &[]), 0);
            e.observers.len()
        };
        assert_eq!(observe(1, 0), 1);
        assert_eq!(observe(2, extra), 1 + usize::from(good));
    }
}

#[test]
fn old_places_of_strangers_are_forgotten() {
    let mut e = Endpoint::<u8>::new(Config::default(), 1);
    done(&mut e, 1, 1, 5, true);
    e.poll(1);
    assert_eq!(e.finished_unverified.len(), 1);
    e.poll(EXCHANGE_LIFETIME_MS);
    assert_eq!((e.finished_unverified.len(), e.len()), (0, 0));
}
