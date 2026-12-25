//! EDHOC under attack. The RFC 9529 vectors are in `src/edhoc_vectors.rs`.
#![cfg(feature = "edhoc")]

use coap_verified::edhoc::*;
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::{Policy, Request};
use coap_verified::*;
use OptionNumber as N;

fn lock() -> Identity {
    Identity::new(&[5; 32], b"lock", "door 1").unwrap()
}

fn phone() -> Identity {
    Identity::new(&[6; 32], b"phone", "Anna").unwrap()
}

fn server() -> Responder {
    Responder::new(lock(), vec![phone().credential().clone()], 4)
}

struct Run {
    server: Responder,
    client: Initiator,
    message_1: Vec<u8>,
    message_2: Vec<u8>,
}

fn run() -> Run {
    let mut server = server();
    let (client, message_1) = Initiator::new(phone(), &[1], [11; 32]).unwrap();
    let (r, _) = server.receive(&message_1, true, [22; 32], 0);
    assert_eq!(r.code, Code::CHANGED);
    Run {
        server,
        client,
        message_1,
        message_2: r.payload,
    }
}

fn known() -> [Credential; 1] {
    [lock().credential().clone()]
}

/// Gives the request to a server that knows the options 9 and 21.
fn as_request(m: &Message) -> Request {
    let policy = Policy {
        recognize: vec![N::OSCORE, N::EDHOC],
        ..Policy::default()
    };
    let config = Config {
        policy,
        ..Config::default()
    };
    match Endpoint::new(config, 1).receive(1u8, &m.to_vec().unwrap(), 0) {
        Event::Request(_, r) => r,
        e => panic!("{e:?}"),
    }
}

#[test]
fn one_changed_bit_ends_the_exchange() {
    let Run {
        server,
        client,
        message_1,
        message_2,
    } = run();
    let session = client.receive(&known(), &message_2).unwrap();
    let message_3 = session.message_3();
    for bit in 0..message_2.len() * 8 {
        let mut bad = message_2.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(
            client.receive(&known(), &bad).is_err(),
            "message 2, bit {bit}"
        );
    }
    for bit in 0..message_3.len() * 8 {
        let mut bad = message_3.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        let (r, new) = server.clone().receive(&bad, true, [3; 32], 0);
        assert!(
            new.is_none() && r.code == Code::BAD_REQUEST,
            "message 3, bit {bit}"
        );
    }
    // A change of message 1 is visible at the latest when the client reads message 2. The first
    // byte is not a part of message 1.
    for bit in 8..message_1.len() * 8 {
        let mut bad = message_1.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        let (r, _) = self::server().receive(&bad, true, [22; 32], 0);
        assert!(
            client.receive(&known(), &r.payload).is_err(),
            "message 1, bit {bit}"
        );
    }
    let (message_4, new) = server.clone().receive(&message_3, true, [3; 32], 0);
    assert!(new.is_some());
    session.check_message_4(&message_4.payload).unwrap();
    for bit in 0..message_4.payload.len() * 8 {
        let mut bad = message_4.payload.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(
            session.check_message_4(&bad).is_err(),
            "message 4, bit {bit}"
        );
    }
}

#[test]
fn only_known_keys_get_in() {
    // Same names, other keys.
    let thief = Identity::new(&[7; 32], b"phone", "Anna").unwrap();
    let false_lock = Identity::new(&[8; 32], b"lock", "door 1").unwrap();
    let (client, m1) = Initiator::new(thief, &[1], [11; 32]).unwrap();
    let mut s = server();
    let (m2, _) = s.receive(&m1, true, [22; 32], 0);
    let session = client.receive(&known(), &m2.payload).unwrap();
    let (r, new) = s.receive(&session.message_3(), true, [3; 32], 0);
    assert!(new.is_none() && r.code == Code::BAD_REQUEST);

    let mut s = Responder::new(false_lock, vec![], 4);
    let (client, m1) = Initiator::new(phone(), &[1], [11; 32]).unwrap();
    let (m2, _) = s.receive(&m1, true, [22; 32], 0);
    let e = client.receive(&known(), &m2.payload).err();
    assert_eq!(e, Some(EdhocError::NotAuthenticated));

    // Two keys with the same name: the right one is found.
    let other = Identity::new(&[9; 32], b"lock", "door 1").unwrap();
    let two = [other.credential().clone(), lock().credential().clone()];
    let r = run();
    assert_eq!(r.client.receive(&two, &r.message_2).unwrap().peer, 1);
}

#[test]
fn each_exchange_has_other_keys_and_a_replay_gives_none() {
    let Run {
        mut server,
        client,
        message_1,
        message_2,
    } = run();
    let m3 = client.receive(&known(), &message_2).unwrap().message_3();
    assert!(server.receive(&m3, true, [3; 32], 0).1.is_some());
    assert!(
        server.receive(&m3, true, [3; 32], 0).1.is_none(),
        "message 3 again"
    );
    // The attacker replays the full recorded exchange. The server has new random bytes.
    let (r, _) = server.receive(&message_1, true, [23; 32], 0);
    assert_ne!(r.payload, message_2);
    assert!(server.receive(&m3, true, [3; 32], 0).1.is_none());
}

/// `n` gives the server's identifier too, so message 3 can go to that exchange.
fn start(s: &mut Responder, n: u8, proven: bool, now: u64) -> Option<Vec<u8>> {
    let (client, m1) = Initiator::new(phone(), &[1], [n; 32]).unwrap();
    let (r, _) = s.receive(&m1, proven, [n; 32], now);
    let session = (r.code == Code::CHANGED).then(|| client.receive(&known(), &r.payload));
    session.map(|s| s.unwrap().message_3())
}

/// The server has 4 places. New exchanges end the oldest ones, so nobody can keep others out.
#[test]
fn waiting_exchanges_are_limited_and_nobody_can_block_them() {
    let ends = |s: &mut Responder, m3: &[u8]| s.receive(m3, true, [99; 32], 0).1.is_some();

    // A flood from false addresses cannot end the exchange of a proven client.
    let mut s = server();
    let honest = start(&mut s, 1, true, 0).unwrap();
    for n in 2..60 {
        assert!(start(&mut s, n, false, 0).is_some());
    }
    assert!(ends(&mut s, &honest));

    // False addresses have two places: the third one ends the first one.
    let mut s = server();
    let m3: Vec<_> = (1..4)
        .map(|n| start(&mut s, n, false, 0).unwrap())
        .collect();
    assert!(!ends(&mut s, &m3[0]));
    assert!(ends(&mut s, &m3[1]) && ends(&mut s, &m3[2]));

    // Clients with a proof take the places of the others first, then of the oldest one.
    let mut s = server();
    let false_one = start(&mut s, 1, false, 0).unwrap();
    let proven: Vec<_> = (2..7).map(|n| start(&mut s, n, true, 0).unwrap()).collect();
    assert!(!ends(&mut s, &false_one));
    let open: Vec<_> = proven.iter().map(|m| ends(&mut s, m)).collect();
    assert_eq!(open, [false, true, true, true, true]);

    // All places belong to proven clients: a false address gets nothing.
    let mut s = server();
    for n in 1..5 {
        start(&mut s, n, true, 0).unwrap();
    }
    assert!(start(&mut s, 5, false, 0).is_none());

    let mut none = Responder::new(lock(), vec![phone().credential().clone()], 0);
    assert!(start(&mut none, 1, true, 0).is_none());

    let Run {
        mut server,
        client,
        message_2,
        ..
    } = run();
    let m3 = client.receive(&known(), &message_2).unwrap().message_3();
    assert!(
        server.receive(&m3, true, [3; 32], 60_000).1.is_none(),
        "too late"
    );
}

#[test]
fn a_combined_request_needs_all_parts() {
    let Run {
        server,
        client,
        message_2,
        ..
    } = run();
    let mut session = client.receive(&known(), &message_2).unwrap();
    let plain = Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"a");
    let (protected, _) = session.context.protect_request(&plain).unwrap();
    let combined = session.combine(&protected).unwrap();
    assert!(session.combine(&plain).is_none(), "it must be protected");

    let policy = Policy::default();
    let try_it = |change: &dyn Fn(&mut Message)| {
        let mut m = combined.clone();
        change(&mut m);
        let mut request = as_request(&m);
        let mut new = server.clone().separate(&mut request, 0)?;
        new.context.open(&request, &policy).map(|(r, _)| r)
    };
    let r = try_it(&|_| {}).unwrap();
    assert_eq!((r.method, r.path()), (Code::GET, vec!["a".to_string()]));
    let code = |change: &dyn Fn(&mut Message)| try_it(change).unwrap_err().code;
    assert_eq!(
        code(&|m| m.options.retain(|o| o.0 != N::OSCORE)),
        Code::BAD_REQUEST
    );
    assert_eq!(
        code(&|m| m.payload = session.message_3()[6..].to_vec()),
        Code::BAD_REQUEST
    );
    assert_eq!(code(&|m| m.payload[3] ^= 1), Code::BAD_REQUEST);
    let last = combined.payload.len() - 1;
    assert_eq!(code(&|m| m.payload[last] ^= 1), Code::BAD_REQUEST);
    assert_eq!(code(&|m| m.payload.clear()), Code::BAD_REQUEST);
    // RFC 9668 section 3.1: a value in the option has no meaning.
    let mut m = combined.clone();
    m.options.retain(|o| o.0 != N::EDHOC);
    assert!(try_it(&|x| *x = m.clone().option(N::EDHOC, &[])).is_ok());

    let mut large = protected.clone();
    large.payload = vec![0; 1024];
    assert!(session.combine(&large).is_none());
}

#[test]
fn authorization_data_that_is_not_critical_is_ignored() {
    // Labels 0 (padding), 5 and 300, with and without a value. The message is not protected
    // yet, so a test can add them, and then the server includes them in its hash.
    for (ead, ok) in [
        (&[0][..], true),
        (&[0, 0x41, 7, 5, 0x19, 1, 44, 0x40], true),
        (&[0x20], false),
        (&[5, 0x24, 0x41, 1], false),
        (&[0x41, 1], false),
        (&[5, 0x42, 1], false),
    ] {
        let (_, mut m1) = Initiator::new(phone(), &[1], [11; 32]).unwrap();
        m1.extend(ead);
        let (r, _) = server().receive(&m1, true, [22; 32], 0);
        assert_eq!(r.code == Code::CHANGED, ok, "{ead:x?}");
    }
}

#[test]
fn wrong_keys_and_credentials_are_refused() {
    let bad = |r: Result<Identity, EdhocError>| r.err().unwrap();
    assert_eq!(
        bad(Identity::new(&[0; 32], b"a", "a")),
        EdhocError::InvalidPrivateKey
    );
    assert_eq!(
        bad(Identity::new(&[0xff; 32], b"a", "a")),
        EdhocError::InvalidPrivateKey
    );
    let ccs = lock().credential().ccs().to_vec();
    assert_eq!(
        bad(Identity::from_ccs(&[6; 32], &ccs)),
        EdhocError::InvalidCredential
    );
    for n in 0..ccs.len() {
        assert!(Credential::from_ccs(&ccs[..n]).is_err(), "cut at {n}");
    }
    assert!(Credential::from_ccs(&[&ccs[..], &[0]].concat()).is_err());
    assert!(Initiator::new(phone(), &[1; 8], [1; 32]).is_err());
    assert!(
        !format!("{:?}", lock()).contains("SecretKey"),
        "the key is not printed"
    );
}

/// Logs often show a value with `{:?}`. The keys must not be in it.
#[test]
fn debug_output_has_no_keys() {
    let r = run();
    let session = r.client.receive(&known(), &r.message_2).unwrap();
    for text in [format!("{:?}", r.client), format!("{session:?}")] {
        for hidden in ["prk", "th_4", "[6, 6, 6", "[11, 11, 11"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }
}
