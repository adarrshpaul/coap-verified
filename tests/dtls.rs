//! DTLS sessions: loss, false addresses, floods, damaged records and restarts.
#![cfg(feature = "dtls")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use coap_verified::dtls::{
    ClientEvent, DtlsClient, DtlsError, DtlsServer, Limits, ServerEvent, SessionId,
};

const KEY: &[u8] = b"0123456789abcdef";

fn server(limits: Limits) -> DtlsServer<u32> {
    let key = |id: &[u8]| match id {
        b"short" => Some(vec![1; 15]),
        id if id.starts_with(b"lamp") => Some(KEY.to_vec()),
        _ => None,
    };
    DtlsServer::new(limits, key, 0).unwrap()
}

fn client(now: u64) -> DtlsClient {
    DtlsClient::new(b"lamp", KEY, now).unwrap()
}

/// Exchanges datagrams until nobody has one. Returns the events of the server.
fn run(s: &mut DtlsServer<u32>, c: &mut DtlsClient, from: u32, now: u64) -> Vec<ServerEvent> {
    loop {
        let mut quiet = true;
        while let Some(d) = c.transmit() {
            s.receive(from, &d, now);
            quiet = false;
        }
        while let Some((to, d)) = s.transmit() {
            if to == from {
                c.receive(&d, now);
            }
            quiet = false;
        }
        if quiet {
            return std::iter::from_fn(|| s.event()).collect();
        }
    }
}

fn connect(s: &mut DtlsServer<u32>, from: u32, now: u64) -> (DtlsClient, SessionId) {
    connect_as(s, b"lamp", from, now)
}

fn connect_as(
    s: &mut DtlsServer<u32>,
    name: &[u8],
    from: u32,
    now: u64,
) -> (DtlsClient, SessionId) {
    let mut c = DtlsClient::new(name, KEY, now).unwrap();
    let events = run(s, &mut c, from, now);
    assert_eq!(c.event(), Some(ClientEvent::Connected));
    let id = events.iter().find_map(|e| match e {
        ServerEvent::Connected(id, who) if who == name => Some(*id),
        _ => None,
    });
    (c, id.unwrap())
}

/// The message arrives on both sides.
fn works(s: &mut DtlsServer<u32>, c: &mut DtlsClient, id: SessionId, from: u32, now: u64) -> bool {
    c.send(b"question", now);
    let events = run(s, c, from, now);
    let asked = events.contains(&ServerEvent::Message(id, b"question".to_vec()));
    s.send(id, b"answer", now);
    run(s, c, from, now);
    let answers: Vec<_> = std::iter::from_fn(|| c.event()).collect();
    asked && answers.contains(&ClientEvent::Message(b"answer".to_vec()))
}

/// xorshift, so that a failure repeats.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[test]
fn messages_go_both_ways_and_a_close_reaches_the_other_side() {
    let mut s = server(Limits::default());
    let (mut c, id) = connect(&mut s, 1, 0);
    assert_eq!(s.identity(id), Some(&b"lamp"[..]));
    assert!(works(&mut s, &mut c, id, 1, 5));
    // The largest message that one datagram of ours carries.
    assert!(c.send(&[7; 1100], 6));
    let events = run(&mut s, &mut c, 1, 6);
    assert_eq!(events, [ServerEvent::Message(id, vec![7; 1100])]);

    c.close(7);
    assert_eq!(run(&mut s, &mut c, 1, 7), [ServerEvent::Closed(id)]);
    assert!(!c.send(b"late", 8) && !s.send(id, b"late", 8) && s.is_empty());

    let (mut c, id) = connect(&mut s, 1, 9);
    s.close(id);
    run(&mut s, &mut c, 1, 9);
    assert_eq!(c.event(), Some(ClientEvent::Closed));
}

#[test]
fn a_message_before_the_handshake_ends_waits() {
    let mut s = server(Limits::default());
    let mut c = client(0);
    assert!(c.send(b"early", 0));
    let events = run(&mut s, &mut c, 1, 0);
    assert!(events.contains(&ServerEvent::Message(SessionId(0), b"early".to_vec())));
}

#[test]
fn wrong_keys_short_keys_and_unknown_names_are_refused() {
    let weak = DtlsClient::new(b"lamp", &KEY[..15], 0);
    assert_eq!(weak.err(), Some(DtlsError::WeakKey));
    for (name, key) in [
        (&b"lamp"[..], &b"0123456789abcdeX"[..]),
        (b"nobody", KEY),
        (b"short", KEY),
    ] {
        let mut s = server(Limits::default());
        let mut c = DtlsClient::new(name, key, 0).unwrap();
        c.send(b"secret", 0);
        let mut now = 0;
        while let Some(at) = c.next_deadline() {
            assert!(run(&mut s, &mut c, 1, now).is_empty(), "{name:?}");
            now = at.max(now + 1);
            assert!(now < 300_000, "the client never gives up");
            c.poll(now);
            s.poll(now);
        }
        assert_eq!(c.event(), Some(ClientEvent::Closed));
        assert!(s.is_empty());
    }
}

#[test]
fn a_handshake_survives_loss_duplicates_and_reordering() {
    let mut connected = 0;
    for seed in 1..=60 {
        let mut r = Random(seed);
        let mut s = server(Limits::default());
        let mut c = client(0);
        c.send(b"question", 0);
        let mut net: Vec<(bool, Vec<u8>)> = Vec::new();
        let (mut now, mut asked) = (0, false);
        while now < 40_000 && !asked {
            let up = std::iter::from_fn(|| c.transmit()).map(|d| (true, d));
            let up: Vec<_> = up.collect();
            let down = std::iter::from_fn(|| s.transmit()).map(|(_, d)| (false, d));
            for d in up.into_iter().chain(down) {
                if r.below(100) >= 20 {
                    net.push(d.clone());
                }
                if r.below(100) < 10 {
                    net.push(d);
                }
            }
            if net.is_empty() {
                let next = [c.next_deadline(), s.next_deadline()];
                now = next.into_iter().flatten().min().unwrap().max(now + 1);
                c.poll(now);
                s.poll(now);
            } else {
                let (to_server, d) = net.swap_remove(r.below(net.len()));
                if to_server {
                    s.receive(1, &d, now);
                } else {
                    c.receive(&d, now);
                }
            }
            while let Some(e) = s.event() {
                asked |= matches!(e, ServerEvent::Message(_, m) if m == b"question");
            }
        }
        connected += usize::from(c.event() == Some(ClientEvent::Connected));
    }
    println!("{connected} of 60 connected");
    assert!(connected >= 57, "{connected} of 60");
}

#[test]
fn a_false_address_gets_a_small_answer_and_no_session() {
    let mut s = server(Limits::default());
    let mut c = client(0);
    let hello = c.transmit().unwrap();
    s.receive(1, &hello, 0);
    // The server repeats nothing to an address that did not answer.
    for now in (0..60_000).step_by(500) {
        s.poll(now);
    }
    let sent: usize = std::iter::from_fn(|| s.transmit())
        .map(|(_, d)| d.len())
        .sum();
    assert!(sent <= hello.len(), "{sent} bytes for {}", hello.len());
    assert_eq!(s.next_deadline(), None);

    // A cookie is good for one address only.
    s.receive(1, &hello, 60_000);
    c.receive(&s.transmit().unwrap().1, 0);
    let with_cookie = c.transmit().unwrap();
    s.receive(2, &with_cookie, 60_000);
    while let Some((_, d)) = s.transmit() {
        assert_eq!(d[13], 3, "only a new cookie");
    }
}

#[test]
fn a_flood_of_hellos_does_not_stop_a_real_handshake_or_a_session() {
    let limits = Limits {
        handshakes: 50,
        ..Limits::default()
    };
    let mut s = server(limits);
    let (mut old, id) = connect(&mut s, 1, 0);
    let mut c = client(0);
    let false_hello = client(0).transmit().unwrap();
    // The real device returns its cookie, then the flood starts.
    s.receive(2, &c.transmit().unwrap(), 0);
    c.receive(&s.transmit().unwrap().1, 0);
    s.receive(2, &c.transmit().unwrap(), 0);
    let answer: Vec<_> = std::iter::from_fn(|| s.transmit()).collect();
    for address in 100..1000 {
        s.receive(address, &false_hello, 1);
        while s.transmit().is_some() {}
    }
    for (_, d) in answer {
        c.receive(&d, 2);
    }
    let events = run(&mut s, &mut c, 2, 2);
    assert!(
        matches!(events[..], [ServerEvent::Connected(..)]),
        "{events:?}"
    );
    assert!(works(&mut s, &mut old, id, 1, 3));
}

#[test]
fn damaged_random_and_repeated_datagrams_do_not_hurt_a_session() {
    let mut r = Random(99);
    let mut s = server(Limits::default());
    let mut c = client(0);
    // Everything that the network saw, also from the handshake.
    let mut seen = Vec::new();
    loop {
        let up: Vec<_> = std::iter::from_fn(|| c.transmit()).collect();
        let down: Vec<_> = {
            up.iter().for_each(|d| s.receive(1, d, 0));
            std::iter::from_fn(|| s.transmit())
                .map(|(_, d)| d)
                .collect()
        };
        down.iter().for_each(|d| c.receive(d, 0));
        if up.is_empty() && down.is_empty() {
            break;
        }
        seen.extend(up);
        seen.extend(down);
    }
    let Some(ServerEvent::Connected(id, _)) = s.event() else {
        panic!("no session");
    };
    assert_eq!(c.event(), Some(ClientEvent::Connected));
    for round in 0..200 {
        c.send(b"once", round);
        let d = c.transmit().unwrap();
        s.receive(1, &d, round);
        assert_eq!(s.event(), Some(ServerEvent::Message(id, b"once".to_vec())));
        seen.push(d);
        for _ in 0..20 {
            let mut d = seen[r.below(seen.len())].clone();
            match r.below(4) {
                0 => {}
                1 => {
                    let at = r.below(d.len());
                    d[at] ^= 1 << r.below(8);
                }
                2 => d.truncate(r.below(d.len())),
                _ => d = (0..r.below(200)).map(|_| r.below(256) as u8).collect(),
            }
            s.receive(1, &d, round);
            c.receive(&d, round);
            while s.transmit().is_some() {}
            while c.transmit().is_some() {}
            assert_eq!(s.event(), None, "round {round}");
            assert_eq!(c.event(), None, "round {round}");
        }
        assert!(works(&mut s, &mut c, id, 1, round), "round {round}");
    }
}

#[test]
fn a_restarted_device_replaces_its_session_only_when_it_proves_its_key() {
    let mut s = server(Limits::default());
    let (mut old, first) = connect(&mut s, 1, 0);
    // A false sender starts a handshake with the address of the device.
    let hello = client(0).transmit().unwrap();
    s.receive(1, &hello, 1);
    while s.transmit().is_some() {}
    assert!(works(&mut s, &mut old, first, 1, 2));

    let mut c = client(3);
    let events = run(&mut s, &mut c, 1, 3);
    let [ServerEvent::Closed(gone), ServerEvent::Connected(second, _)] = events[..] else {
        panic!("{events:?}");
    };
    assert!(gone == first && second != first && s.len() == 1);
    assert_eq!(c.event(), Some(ClientEvent::Connected));
    assert!(works(&mut s, &mut c, second, 1, 4));
    // An answer for the old session does not go to the new one.
    assert!(!s.send(first, b"old", 5));
    assert_eq!(s.transmit(), None);
}

#[test]
fn one_device_cannot_push_out_the_others() {
    let limits = Limits {
        sessions: 5,
        ..Limits::default()
    };
    let mut s = server(limits);
    let (mut quiet, id) = connect_as(&mut s, b"lamp-quiet", 1, 0);
    for address in 2..30 {
        connect_as(&mut s, b"lamp-busy", address, u64::from(address));
        assert!(s.len() <= 5);
    }
    assert!(works(&mut s, &mut quiet, id, 1, 100));
}

#[test]
fn idle_and_revoked_sessions_end() {
    let allowed = Arc::new(AtomicBool::new(true));
    let flag = allowed.clone();
    let key = move |_: &[u8]| flag.load(Ordering::Relaxed).then(|| KEY.to_vec());
    let limits = Limits {
        idle: 1000,
        ..Limits::default()
    };
    let mut s = DtlsServer::new(limits, key, 0).unwrap();
    let (mut a, first) = connect_as(&mut s, b"lamp-a", 1, 0);
    let (_b, second) = connect_as(&mut s, b"lamp-b", 2, 0);
    assert!(works(&mut s, &mut a, first, 1, 900));
    assert!(s.next_deadline().unwrap() <= 1000);
    s.poll(1000);
    assert_eq!(s.event(), Some(ServerEvent::Closed(second)));

    allowed.store(false, Ordering::Relaxed);
    s.revoke(b"lamp-a");
    assert_eq!(s.event(), Some(ServerEvent::Closed(first)));
    run(&mut s, &mut a, 1, 1001);
    assert_eq!(a.event(), Some(ClientEvent::Closed));
    let mut again = DtlsClient::new(b"lamp-a", KEY, 1002).unwrap();
    assert_eq!(run(&mut s, &mut again, 1, 1002), []);
}

#[test]
fn a_false_hello_does_not_stop_a_handshake_of_the_same_address() {
    let mut s = server(Limits::default());
    let mut c = client(0);
    s.receive(1, &c.transmit().unwrap(), 0);
    c.receive(&s.transmit().unwrap().1, 0);
    s.receive(1, &c.transmit().unwrap(), 0);
    // The real device returned its cookie. Now somebody sends a hello with its address.
    s.receive(1, &client(0).transmit().unwrap(), 1);
    let events = run(&mut s, &mut c, 1, 2);
    assert!(
        matches!(events[..], [ServerEvent::Connected(..)]),
        "{events:?}"
    );
}

/// Devices on a slow network: many strangers say hello before each datagram arrives.
#[test]
fn a_flood_of_first_hellos_does_not_stop_a_new_device() {
    let mut s = server(Limits::default());
    let strange = client(0).transmit().unwrap();
    let mut c = client(0);
    let mut now = 0;
    let mut connected = false;
    while !connected && now < 60_000 {
        c.poll(now);
        let sent: Vec<_> = core::iter::from_fn(|| c.transmit()).collect();
        for port in 1000..3000 {
            s.receive(port, &strange, now);
        }
        while s.transmit().is_some() {}
        for d in sent {
            s.receive(1, &d, now);
        }
        while let Some((_, d)) = s.transmit() {
            c.receive(&d, now);
        }
        while let Some(e) = c.event() {
            connected |= e == ClientEvent::Connected;
        }
        now += 200;
    }
    assert!(connected);
}

/// The power comes back, and all devices of a plant say hello at the same moment.
#[test]
fn more_devices_than_places_all_connect() {
    let limits = Limits {
        handshakes: 20,
        ..Limits::default()
    };
    let mut s = server(limits);
    let mut all: Vec<_> = (0..50).map(|_| client(0)).collect();
    let mut connected = 0;
    for now in (0..60_000).step_by(200) {
        // All datagrams of one moment cross each other.
        let mut sent = Vec::new();
        for (port, c) in (0..).zip(&mut all) {
            c.poll(now);
            sent.extend(core::iter::from_fn(|| c.transmit()).map(|d| (port, d)));
        }
        for (port, d) in sent {
            s.receive(port, &d, now);
        }
        s.poll(now);
        while let Some((port, d)) = s.transmit() {
            all[port as usize].receive(&d, now);
        }
        for c in &mut all {
            while let Some(e) = c.event() {
                connected += usize::from(e == ClientEvent::Connected);
            }
        }
    }
    assert_eq!((connected, s.len()), (50, 50));
}

/// Else somebody could record the cookies of many addresses and use all of them later.
#[test]
fn a_recorded_cookie_soon_has_no_use() {
    for (wait, good) in [(0, true), (59_000, true), (119_000, false)] {
        let (mut s, mut c, start) = (server(Limits::default()), client(0), 50_000);
        s.receive(1, &c.transmit().unwrap(), start);
        c.receive(&s.transmit().unwrap().1, 0);
        s.receive(1, &c.transmit().unwrap(), start + wait);
        let answer = s.transmit().unwrap().1;
        assert_eq!(answer[13] != 3, good, "after {wait} ms");
    }
}

/// Our client gives up before its cookie is too old. Others can wait longer.
#[test]
fn a_device_with_an_old_cookie_gets_one_that_works() {
    let (mut s, mut c) = (server(Limits::default()), client(0));
    s.receive(1, &c.transmit().unwrap(), 0);
    c.receive(&s.transmit().unwrap().1, 0);
    let mut hello = c.transmit().unwrap();
    s.receive(1, &hello, 130_000);
    let question = s.transmit().unwrap().1;
    assert_eq!(question[13], 3);
    // The cookie comes after the random number and the session ID. This is the next message.
    let at = 25 + 35 + usize::from(hello[25 + 34]) + 1;
    hello[at..at + 32].copy_from_slice(&question[28..60]);
    hello[18] += 1;
    s.receive(1, &hello, 130_010);
    assert_eq!(s.transmit().unwrap().1[13], 2, "the hello of the server");
}

/// One computer returns the cookie from many ports, and never ends a handshake.
#[test]
fn one_client_cannot_take_all_places_for_handshakes() {
    let mut s = server(Limits {
        handshakes: 20,
        ..Limits::default()
    });
    s.set_owner(|address| address / 1000);
    let mut c = client(0);
    let mut connected = false;
    for step in 0..4 {
        let now = 450 * step;
        for port in 0..30 {
            let mut stranger = client(0);
            for _ in 0..2 {
                while let Some(d) = stranger.transmit() {
                    s.receive(1000 + 30 * step as u32 + port, &d, now);
                }
                while let Some((_, d)) = s.transmit() {
                    stranger.receive(&d, 0);
                    // Only the question for a cookie gets an answer.
                    if d[13] != 3 {
                        while stranger.transmit().is_some() {}
                    }
                }
            }
        }
        while let Some(d) = c.transmit() {
            s.receive(1, &d, now);
        }
        while let Some((_, d)) = s.transmit() {
            c.receive(&d, now);
        }
        connected |= std::iter::from_fn(|| c.event()).any(|e| e == ClientEvent::Connected);
    }
    assert!(connected);
}

/// A hello in two pieces, as a device sends it on a network with small packets.
fn pieces(d: &[u8]) -> [Vec<u8>; 2] {
    let half = (d.len() - 25) / 2 + 20;
    [(0, half), (half, d.len() - 25)].map(|(from, to)| {
        let mut piece = d[..25].to_vec();
        // The client uses the next numbers itself.
        piece[10] = 40 + u8::from(from > 0);
        piece[12] = (12 + to - from) as u8;
        piece[21] = from as u8;
        piece[24] = (to - from) as u8;
        piece.extend(&d[25 + from..25 + to]);
        piece
    })
}

#[test]
fn a_second_hello_in_pieces_connects() {
    // At 60 seconds a new period starts, and the cookie from the one before is good too.
    for now in [0, 59_990] {
        let (mut s, mut c) = (server(Limits::default()), client(now));
        let mut connected = false;
        for step in 0..12 {
            let now = now + 20 * step;
            while let Some(d) = c.transmit() {
                let second = d[13] == 1 && d[18] == 1;
                let parts = if second { pieces(&d).to_vec() } else { vec![d] };
                parts.iter().for_each(|d| s.receive(1, d, now));
            }
            while let Some((_, d)) = s.transmit() {
                c.receive(&d, now);
            }
            connected |= std::iter::from_fn(|| c.event()).any(|e| e == ClientEvent::Connected);
        }
        assert!(connected, "{now}");
    }
}

#[test]
fn a_late_copy_of_the_hello_does_not_take_the_messages_of_a_new_session() {
    let (mut s, mut c) = (server(Limits::default()), client(0));
    let mut hellos = Vec::new();
    while s.is_empty() {
        while let Some(d) = c.transmit() {
            s.receive(1, &d, 0);
            hellos.extend((d[13] == 1).then_some(d));
        }
        while let Some((_, d)) = s.transmit().filter(|_| s.is_empty()) {
            c.receive(&d, 0);
        }
    }
    // The last messages of the server get lost, and then copies of the hellos arrive.
    while s.transmit().is_some() {}
    hellos.iter().for_each(|d| s.receive(1, d, 10));
    assert_eq!(s.transmit(), None);
    let Some(ServerEvent::Connected(id, _)) = s.event() else {
        panic!("not connected");
    };
    let later = c.next_deadline().unwrap();
    c.poll(later);
    run(&mut s, &mut c, 1, later);
    assert_eq!(c.event(), Some(ClientEvent::Connected));
    assert!(works(&mut s, &mut c, id, 1, later));
    // A device that restarts with the same random numbers can connect again.
    s.receive(1, &hellos[0], later + 5000);
    assert!(s.transmit().is_some());
}

/// Without the alert, it repeats its hello for a minute (RFC 5246 section 7.4.1.3).
#[test]
fn a_device_without_a_common_cipher_gets_an_alert() {
    let (mut s, mut c) = (server(Limits::default()), client(0));
    s.receive(1, &c.transmit().unwrap(), 0);
    c.receive(&s.transmit().unwrap().1, 0);
    let mut hello = c.transmit().unwrap();
    // After the version, the random numbers, no session ID and the cookie.
    let ciphers = 25 + 35 + 1 + 32;
    let len = usize::from(hello[ciphers + 1]);
    hello[ciphers + 2..][..len].fill(0xee);
    s.receive(1, &hello, 0);
    let (_, alert) = s.transmit().unwrap();
    assert_eq!((alert[0], &alert[13..]), (21, &[2, 40][..]));
    c.receive(&alert, 0);
    assert_eq!(c.event(), Some(ClientEvent::Closed));
}
