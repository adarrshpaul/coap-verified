//! Each claim on the demo page, checked without a browser.

use coap_demo::{Packet, Place, World};

fn world(secure: bool) -> World {
    let mut random = [0; 40];
    for (i, b) in random.iter_mut().enumerate() {
        *b = (i * 37 + 11) as u8;
    }
    let mut w = World::create(&random, secure);
    w.watch_lock(0);
    settle(&mut w, 0);
    assert_eq!(w.phone_sees(), Some(true));
    w
}

/// Delivers everything at once. Returns what was on the network.
fn settle(w: &mut World, now: u64) -> Vec<Packet> {
    let mut all = Vec::new();
    loop {
        let sent = w.outbox();
        if sent.is_empty() {
            return all;
        }
        for p in sent {
            if p.to != Place::You {
                w.deliver(p.from, p.to, &p.bytes, now);
            }
            all.push(p);
        }
    }
}

fn unlock(w: &mut World, locked: bool) -> Vec<u8> {
    w.set_lock(locked, 10);
    let sent = settle(w, 10);
    assert_eq!(w.phone_sees(), Some(locked));
    sent[0].bytes.clone()
}

#[test]
fn a_replay_opens_the_lock_only_without_encryption() {
    for secure in [false, true] {
        let mut w = world(secure);
        let recorded = unlock(&mut w, false);
        unlock(&mut w, true);
        assert_eq!((w.is_locked(), w.runs()), (true, 2));
        w.deliver(Place::You, Place::Lock, &recorded, 20);
        settle(&mut w, 20);
        assert_eq!(w.is_locked(), secure);
        assert_eq!(w.refused(), u32::from(secure));
    }
}

#[test]
fn a_changed_bit_turns_the_command_around_only_without_encryption() {
    for secure in [false, true] {
        let mut w = world(secure);
        let mut changed = unlock(&mut w, true);
        *changed.last_mut().unwrap() ^= 1;
        w.deliver(Place::You, Place::Lock, &changed, 20);
        settle(&mut w, 20);
        assert_eq!(w.is_locked(), secure);
    }
}

#[test]
fn lost_and_repeated_packets_run_the_command_one_time() {
    for secure in [false, true] {
        let mut w = world(secure);
        w.set_lock(false, 0);
        let first = w.outbox().remove(0);
        // The command arrives two times and both answers get lost.
        w.deliver(first.from, first.to, &first.bytes, 5);
        w.deliver(first.from, first.to, &first.bytes, 6);
        w.outbox();
        let mut now = 0;
        while w.phone_sees() != Some(false) {
            now = w.deadline().unwrap().max(now);
            w.run_timers(now);
            settle(&mut w, now);
        }
        assert_eq!((w.is_locked(), w.runs(), w.refused()), (false, 1, 0));
    }
}

#[test]
fn the_inspector_covers_every_byte() {
    for secure in [false, true] {
        let mut w = world(secure);
        w.set_lock(false, 0);
        for p in settle(&mut w, 0) {
            let (_, fields, inside) = w.explain(&p.bytes);
            assert_eq!(fields[0].start, 0);
            assert!(fields.windows(2).all(|f| f[0].end == f[1].start));
            assert_eq!(fields.last().unwrap().end, p.bytes.len());
            let encrypted = fields.iter().any(|f| f.name == "Ciphertext");
            assert_eq!(encrypted, inside.is_some());
        }
        assert_eq!(w.explain(&[0x45]).0, "Broken packet");
    }
}
