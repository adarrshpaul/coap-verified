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
    for x in e.exchanges.values() {
        let real = match &x.state {
            State::Processing {
                context, observe, ..
            } => {
                let key = x.store_as.as_ref().unwrap();
                *busy.entry(x.peer).or_insert(0) += 1;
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
    let mut finished = 0;
    for (peer, (places, bytes)) in &e.finished_of {
        let real = sum(&mut all().filter(done).filter(|x| x.peer == *peer));
        assert_eq!((places.len(), *bytes), real, "finished requests of a peer");
        assert!(places.iter().all(|p| e.finished.contains_key(p)));
        finished += places.len();
    }
    assert_eq!(finished, e.finished.len());
    assert!(busy.values().all(|n| *n <= c.max_per_peer));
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
    let responses = e.responses.map.iter().map(|(k, t)| {
        assert_eq!(t.size, t.value.payload.len() + options_size(&k.2));
        (k.0, t.size)
    });
    let all: [(Vec<(u8, usize)>, usize); 2] = [
        (uploads.collect(), e.uploads.bytes),
        (responses.collect(), e.responses.bytes),
    ];
    for (list, bytes) in all {
        assert_eq!(list.iter().map(|t| t.1).sum::<usize>(), bytes, "bytes");
        assert!(list.len() <= c.max_transfers && bytes <= c.max_transfer_bytes);
        for (peer, _) in &list {
            assert!(list.iter().filter(|t| t.0 == *peer).count() <= c.max_per_peer);
        }
    }
    assert!(e.exchanges.len() <= c.max_exchanges && e.verified.len() <= c.max_exchanges);
    assert_eq!(e.outgoing.len(), e.outgoing_by_mid.len());
    let timers = e.exchanges.len()
        + e.exchanges.values().filter(|x| x.ack_at.is_some()).count()
        + e.outgoing.len();
    assert_eq!(e.timers.len(), timers, "each timer has an owner");
}

#[test]
fn every_counter_is_correct_after_every_step() {
    let (seeds, steps): (u64, u32) = if cfg!(miri) { (4, 80) } else { (60, 600) };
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
                    if below(4) == 0 {
                        m = m.option(N::OBSERVE, &[]);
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
                    let bytes = m.payload(&vec![1; size]).to_vec().unwrap();
                    if let Event::Request(id, _) = e.receive(peer, &bytes, now) {
                        open.push(id);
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
            (e.exchange_bytes, e.uploads.bytes, e.responses.bytes),
            (0, 0, 0)
        );
        assert!(e.is_empty() && e.busy.is_empty() && e.uploads.map.is_empty());
    }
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
        size,
        value: vec![0; size],
        expires: 10,
    };
    let key = |peer: u8, method| (peer, method, vec![]);
    let new = || Transfers::<u8, Vec<u8>> {
        map: BTreeMap::new(),
        bytes: 0,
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
        e.verified.clear();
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
    e.trust(2, 1);
    e.trust(3, 2);
    // The table is full, and a peer that is in it can stay.
    assert!(e.verified.len() == 2 && !e.is_verified(&3, &plain, 2));
    assert!(e.is_verified(&1, &plain, 299_999) && !e.is_verified(&1, &plain, 300_000));
    e.trust(2, 3);
    assert!(e.is_verified(&2, &plain, 300_002));
    e.trust(3, 300_000);
    assert!(
        e.is_verified(&3, &plain, 300_001),
        "an old entry makes place"
    );
}

/// RFC 7252 section 4.8: the first repeat after 2 to 3 seconds, and then two times as long.
#[test]
fn retransmission_times() {
    let mut first = BTreeSet::new();
    for secret in 0..200 {
        let mut e = Endpoint::<u8>::new(Config::default(), secret);
        e.send_reliably(1, 1, e.next_mid, vec![1], 0);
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
