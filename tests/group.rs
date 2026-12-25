//! Group OSCORE (RFC 10021) and multicast (RFC 10020), under attack.
#![cfg(feature = "group")]

use coap_verified::edhoc::{Credential, Identity};
use coap_verified::endpoint::{Config, Endpoint, Event, UNVERIFIED_LIMIT};
use coap_verified::group::{Group, GroupBinding, Settings, To};
use coap_verified::oscore::OscoreError;
use coap_verified::server::{Policy, Request, Response};
use coap_verified::*;
use OptionNumber as N;

fn identity(n: u8) -> Identity {
    Identity::for_group(&[n; 32], "device").unwrap()
}

fn group_of(id: u8, me: Identity, gid: &[u8], manager: &[u8]) -> Group {
    let settings = Settings {
        id: gid,
        master_secret: &[7; 16],
        master_salt: &[],
        manager,
    };
    let mut g = Group::new(&settings, &[id], me).unwrap();
    for n in (1..=3).filter(|n| *n != id) {
        g.add(&[n], identity(n).credential().clone()).unwrap();
    }
    g
}

fn group(id: u8) -> Group {
    group_of(id, identity(id), b"g1", b"gm")
}

fn policy() -> Policy {
    Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    }
}

fn endpoint(change: impl Fn(&mut Config)) -> Endpoint<u8> {
    let mut config = Config {
        policy: policy(),
        ..Config::default()
    };
    change(&mut config);
    Endpoint::new(config, 5)
}

fn put() -> Message {
    Message::new(Type::NonConfirmable, Code::PUT, 9)
        .token(&[4])
        .option(N::URI_PATH, b"lamp")
        .payload(b"on")
}

/// As a multicast request arrives at a server.
fn arrive(m: &Message) -> Request {
    match endpoint(|_| {}).receive_multicast(1, &m.to_vec().unwrap(), 0) {
        Event::Request(_, r) => r,
        e => panic!("{e:?}"),
    }
}

fn message(r: Response) -> Message {
    let mut m = Message::new(Type::NonConfirmable, r.code, 1);
    m.options = r.options;
    m.payload = r.payload;
    m
}

fn answer(server: &mut Group, m: &Message) -> Message {
    let (from, r, mut binding) = server.open(&arrive(m), &policy()).unwrap();
    assert_eq!((&from[..], &r.payload[..]), (&[1][..], &b"on"[..]));
    message(server.seal(&mut binding, &Response::new(Code::CHANGED)))
}

fn flip(bytes: &mut [u8], bit: usize) {
    bytes[bit / 8] ^= 1 << (bit % 8);
}

fn option_of(m: &mut Message) -> &mut Vec<u8> {
    let o = m.options.iter_mut().find(|(n, _)| *n == N::OSCORE);
    &mut o.unwrap().1
}

#[test]
fn all_members_can_answer_and_each_answer_names_its_sender() {
    let mut client = group(1);
    let (m, mut binding) = client.protect_request(&put(), To::Everyone).unwrap();
    for n in [2, 3] {
        let r = answer(&mut group(n), &m);
        let (from, inner) = client.unprotect_response(&mut binding, &r).unwrap();
        assert_eq!((from, inner.code), (vec![n], Code::CHANGED));
        let again = client.unprotect_response(&mut binding, &r);
        assert_eq!(again.unwrap_err(), OscoreError::Replay);
    }
}

#[test]
fn one_changed_bit_is_refused_in_both_modes() {
    for to in [To::Everyone, To::One(&[2])] {
        let mut client = group(1);
        let (m, mut binding) = client.protect_request(&put(), to).unwrap();
        for bit in 0..m.payload.len() * 8 {
            let mut bad = m.clone();
            flip(&mut bad.payload, bit);
            assert!(
                group(2).open(&arrive(&bad), &policy()).is_err(),
                "{to:?} {bit}"
            );
        }
        for bit in 0..option_of(&mut m.clone()).len() * 8 {
            let mut bad = m.clone();
            flip(option_of(&mut bad), bit);
            assert!(
                group(2).open(&arrive(&bad), &policy()).is_err(),
                "{to:?} {bit}"
            );
        }
        let r = answer(&mut group(2), &m);
        for bit in 0..r.payload.len() * 8 {
            let mut bad = r.clone();
            flip(&mut bad.payload, bit);
            assert!(client.unprotect_response(&mut binding, &bad).is_err());
        }
        for bit in 0..option_of(&mut r.clone()).len() * 8 {
            let mut bad = r.clone();
            flip(option_of(&mut bad), bit);
            assert!(client.unprotect_response(&mut binding, &bad).is_err());
        }
        client.unprotect_response(&mut binding, &r).unwrap();
    }
}

/// The attack that a shared key alone allows: member 3 knows all keys of the group, and claims
/// to be member 1.
#[test]
fn a_member_cannot_speak_for_a_different_member() {
    let thief = identity(3);
    for to in [To::Everyone, To::One(&[2])] {
        let settings = Settings {
            id: b"g1",
            master_secret: &[7; 16],
            master_salt: &[],
            manager: b"gm",
        };
        let mut false_one = Group::new(&settings, &[1], thief.clone()).unwrap();
        false_one
            .add(&[2], identity(2).credential().clone())
            .unwrap();
        let (m, _) = false_one.protect_request(&put(), to).unwrap();
        let e = group(2).open(&arrive(&m), &policy()).unwrap_err();
        assert_eq!(e.code, Code::BAD_REQUEST);
    }
}

#[test]
fn a_private_request_stays_private() {
    let mut client = group(1);
    let (m, mut binding) = client.protect_request(&put(), To::One(&[2])).unwrap();
    assert!(group(3).open(&arrive(&m), &policy()).is_err());
    // Member 3 gets a request of its own, and its answer does not fit to the first one.
    let (other, _) = client.protect_request(&put(), To::One(&[3])).unwrap();
    let r = answer(&mut group(3), &other);
    assert!(client.unprotect_response(&mut binding, &r).is_err());
}

#[test]
fn replays_are_refused() {
    let mut client = group(1);
    let mut server = group(2);
    let (m, _) = client.protect_request(&put(), To::Everyone).unwrap();
    answer(&mut server, &m);
    let e = server.open(&arrive(&m), &policy()).unwrap_err();
    assert_eq!(e.code, Code::UNAUTHORIZED);
}

#[test]
fn after_a_restart_a_member_must_prove_that_its_request_is_new() {
    let mut client = group(1);
    let (old, _) = client.protect_request(&put(), To::Everyone).unwrap();
    let mut server = group(2);
    answer(&mut server, &old);
    let saved = server.reserve(10);

    let mut server = group(2);
    server.restore(saved, [6; 16]);
    server.reserve(10);
    let challenge = |r: Result<(Vec<u8>, Request, GroupBinding), Response>| message(r.unwrap_err());
    // The recorded request gets a question and does not run.
    let question = challenge(server.open(&arrive(&old), &policy()));
    let (new, mut binding) = client.protect_request(&put(), To::Everyone).unwrap();
    assert!(client.unprotect_response(&mut binding, &question).is_err());
    let question = challenge(server.open(&arrive(&new), &policy()));
    let (_, inner) = client.unprotect_response(&mut binding, &question).unwrap();
    let echo = inner.options.iter().find(|(n, _)| *n == N::ECHO).unwrap();
    assert_eq!(inner.code, Code::UNAUTHORIZED);

    let with_echo = put().option(N::ECHO, &echo.1);
    // To all: member 3 could send it on to this server. So it does not count.
    let (m, _) = client.protect_request(&with_echo, To::Everyone).unwrap();
    assert!(server.open(&arrive(&m), &policy()).is_err());
    let (m, _) = client.protect_request(&with_echo, To::One(&[2])).unwrap();
    server.open(&arrive(&m), &policy()).unwrap();
    // The old ones stay refused.
    for old in [&old, &new, &m] {
        assert!(server.open(&arrive(old), &policy()).is_err());
    }
    // A member that joins after the restart must prove it too.
    let mut late = Group::new(
        &Settings {
            id: b"g1",
            master_secret: &[7; 16],
            master_salt: &[],
            manager: b"gm",
        },
        &[2],
        identity(2),
    )
    .unwrap();
    late.restore(100, [6; 16]);
    late.reserve(1);
    late.add(&[1], identity(1).credential().clone()).unwrap();
    assert!(late.open(&arrive(&old), &policy()).is_err());
}

#[test]
fn a_different_group_or_manager_does_not_fit() {
    let (m, mut binding) = group(1).protect_request(&put(), To::Everyone).unwrap();
    for (gid, manager) in [(b"g2", b"gm"), (b"g1", b"xx")] {
        let mut server = group_of(2, identity(2), gid, manager);
        assert!(server.open(&arrive(&m), &policy()).is_err());
    }
    // Section 12.2: with new keys, an old binding could use a nonce two times.
    let mut new_keys = group_of(2, identity(2), b"g2", b"gm");
    let r = new_keys.seal(&mut binding, &Response::new(Code::CONTENT));
    assert_eq!((r.code, r.options.len()), (Code::INTERNAL_SERVER_ERROR, 0));
}

#[test]
fn notifications_have_their_own_numbers() {
    let mut client = group(1);
    let mut server = group(2);
    let get = Message::new(Type::NonConfirmable, Code::GET, 9).option(N::OBSERVE, &[]);
    let (m, mut binding) = client.protect_request(&get, To::Everyone).unwrap();
    let (_, _, mut theirs) = server.open(&arrive(&m), &policy()).unwrap();
    let mut news = |text: &[u8]| {
        let r = Response::content(0, text).option(N::OBSERVE, &[]);
        message(server.seal(&mut theirs, &r))
    };
    let (a, b) = (news(b"a"), news(b"b"));
    assert_ne!(a.payload[..5], b.payload[..5]);
    let (_, inner) = client.unprotect_response(&mut binding, &b).unwrap();
    assert_eq!(inner.payload, b"b");
    let late = client.unprotect_response(&mut binding, &a);
    assert_eq!(late.unwrap_err(), OscoreError::Replay);
}

#[test]
fn sequence_numbers_need_a_reservation() {
    let mut g = group(1);
    g.restore(5, [1; 16]);
    let e = g.protect_request(&put(), To::Everyone).unwrap_err();
    assert_eq!(e, OscoreError::NotReserved);
    assert_eq!(g.reserve(1), 6);
    g.protect_request(&put(), To::Everyone).unwrap();
    assert!(g.protect_request(&put(), To::Everyone).is_err());
}

#[test]
fn members_with_a_wrong_id_or_key_are_refused() {
    let mut g = group(1);
    let new = || identity(4).credential().clone();
    assert!(g.add(&[1], new()).is_err(), "own ID");
    assert!(g.add(&[2], new()).is_err(), "a second time");
    assert!(g.add(&[0; 8], new()).is_err(), "too long");
    // Without y, or with a false y, the key cannot check signatures.
    let ccs = new().ccs().to_vec();
    let mut no_y = ccs[..ccs.len() - 35].to_vec();
    let map = no_y.iter().position(|b| *b == 0xa5).unwrap();
    no_y[map] = 0xa4;
    assert!(g.add(&[5], Credential::from_ccs(&no_y).unwrap()).is_err());
    let mut bad = ccs.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(Credential::from_ccs(&bad).is_err());
    g.add(&[5], new()).unwrap();
}

// ---- Multicast ----

fn plain(code: Code) -> Vec<u8> {
    let m = Message::new(Type::NonConfirmable, code, 9).option(N::URI_PATH, b"a");
    m.to_vec().unwrap()
}

#[test]
fn multicast_needs_encryption_and_a_non_confirmable_request() {
    let mut e = endpoint(|_| {});
    assert_eq!(e.receive_multicast(1, &plain(Code::GET), 0), Event::None);
    let mut e = endpoint(|c| c.insecure_multicast = true);
    let con = Message::new(Type::Confirmable, Code::GET, 1);
    let ping = Message::new(Type::Confirmable, Code::EMPTY, 2);
    let block = Message::new(Type::NonConfirmable, Code::PUT, 3)
        .option(N::BLOCK1, &[0x08])
        .payload(&[0; 16]);
    for m in [con, ping, block] {
        assert_eq!(e.receive_multicast(1, &m.to_vec().unwrap(), 0), Event::None);
    }
    for bad in [&b"\x40"[..], b"\x50\x01\x00\x01\xff", b""] {
        assert_eq!(e.receive_multicast(1, bad, 0), Event::None);
    }
    assert!(
        e.is_empty() && e.next_deadline().is_none(),
        "no state for these"
    );
}

#[test]
fn answers_wait_for_a_random_time_and_errors_get_none() {
    let mut times = Vec::new();
    for peer in 0..40 {
        let mut e = endpoint(|c| c.insecure_multicast = true);
        // Another server of the group has another random secret.
        let mut e2 = Endpoint::new(
            Config {
                insecure_multicast: true,
                ..Config::default()
            },
            u128::from(peer) + 77,
        );
        for (e, record) in [(&mut e, false), (&mut e2, true)] {
            let Event::Request(id, r) = e.receive_multicast(peer, &plain(Code::GET), 0) else {
                panic!()
            };
            assert!(r.context.is_multicast());
            assert_eq!(e.receive_multicast(peer, &plain(Code::GET), 1), Event::None);
            assert_eq!(e.complete(id, &Response::content(0, b"x"), 0), None);
            let sent: Vec<u64> = (0..=10_000).filter(|t| !e.poll(*t).is_empty()).collect();
            assert_eq!(sent.len(), 1);
            if record {
                times.push(sent[0]);
            }
        }
    }
    times.sort_unstable();
    let (low, high) = (times[4], times[35]);
    assert!(low < 3_000 && high > 7_000, "spread: {times:?}");

    let mut e = endpoint(|c| c.insecure_multicast = true);
    for (n, code) in [Code::NOT_FOUND, Code::INTERNAL_SERVER_ERROR]
        .into_iter()
        .enumerate()
    {
        let mut bytes = plain(Code::GET);
        bytes[3] = n as u8;
        let Event::Request(id, _) = e.receive_multicast(1, &bytes, 0) else {
            panic!()
        };
        assert_eq!(e.complete(id, &Response::new(code), 0), None);
        assert!(e.poll(20_000).is_empty());
    }
}

/// A false sender address, and one request to many servers: the worst case for a victim.
#[test]
fn multicast_does_not_amplify() {
    let mut e = endpoint(|c| c.insecure_multicast = true);
    let Event::Request(id, _) = e.receive_multicast(1, &plain(Code::GET), 0) else {
        panic!()
    };
    e.complete(id, &Response::content(0, &[1; 1000]), 0);
    let sent = e.poll(20_000);
    assert!(sent.len() == 1 && sent[0].1.len() <= UNVERIFIED_LIMIT);
}

#[test]
fn encrypted_errors_to_a_group_request_are_not_sent() {
    let mut client = group(1);
    let mut server = group(2);
    let mut e = endpoint(|_| {});
    for (code, answers) in [(Code::NOT_FOUND, 0), (Code::CHANGED, 1)] {
        let mut m = client.protect_request(&put(), To::Everyone).unwrap().0;
        m.message_id = MessageId(code.to_u8().into());
        let Event::Request(id, r) = e.receive_multicast(1, &m.to_vec().unwrap(), 0) else {
            panic!()
        };
        let (_, _, mut binding) = server.open(&r, &policy()).unwrap();
        let sealed = server.seal(&mut binding, &Response::new(code));
        assert_eq!(e.complete(id, &sealed, 0), None);
        assert_eq!(e.poll(20_000).len(), answers, "{code:?}");
    }
}

#[test]
fn a_group_reservation_never_goes_back() {
    for start in [1 << 40, u64::MAX - 5, u64::MAX] {
        let mut g = group(1);
        g.restore(start, [1; 16]);
        assert!(g.reserve(100) >= start);
        assert!(g.protect_request(&put(), To::Everyone).is_err());
    }
}

/// A device in two groups uses this to find the right keys.
#[test]
fn a_message_belongs_to_one_group() {
    let (m, _) = group(1).protect_request(&put(), To::Everyone).unwrap();
    let option = &m.options.iter().find(|(n, _)| *n == N::OSCORE).unwrap().1;
    assert!(group(2).matches(option));
    assert!(!group_of(2, identity(2), b"g2", b"gm").matches(option));
    assert!(!group(2).matches(&[]));
}

// The next functions make the bytes of RFC 10021 without the library. If both sides of the library
// had the same fault, the other tests would not see it.

fn cbor(major: u8, bytes: &[u8]) -> Vec<u8> {
    let head = match bytes.len() {
        n @ 0..=23 => vec![major << 5 | n as u8],
        n @ 24..=255 => vec![major << 5 | 24, n as u8],
        n => vec![major << 5 | 25, (n >> 8) as u8, n as u8],
    };
    [&head, bytes].concat()
}

/// Section 3.4 and RFC 9338 section 3.3, for a request of device 1 in the group "g1".
fn text_to_sign(piv: u8, option: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let aad = [
        &[0x89, 1, 0x84, 10, 10, 0x26, 0x38, 26][..],
        &cbor(2, &[1]),
        &cbor(2, &[piv]),
        &[0x40],
        &cbor(2, b"g1"),
        &cbor(2, option),
        &cbor(2, identity(1).credential().ccs()),
        &cbor(2, b"gm"),
    ]
    .concat();
    let name = cbor(3, b"CounterSignature0");
    [
        &[0x85][..],
        &name,
        &[0x40, 0x40],
        &cbor(2, &aad),
        &cbor(2, ciphertext),
    ]
    .concat()
}

/// Section 4.2: the bytes that hide the signature.
fn mask(piv: u8) -> [u8; 64] {
    let info = [&[0x85, 0x40, 0x42][..], b"g1", &[10, 0x65], b"SEKey", &[16]].concat();
    let mut key = [0; 16];
    let kdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&[]), &[7; 16]);
    kdf.expand(&info, &mut key).unwrap();
    let info = [&[0x84, 0x41, 1, 0x42][..], b"g1", &[0xf5, 0x18, 64]].concat();
    let mut out = [0; 64];
    let kdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&[piv]), &key);
    kdf.expand(&info, &mut out).unwrap();
    out
}

#[test]
fn the_signature_covers_the_bytes_of_the_rfc() {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let mut g = group(1);
    let secret = p256::SecretKey::from_slice(&[1; 32]).unwrap();
    let key = VerifyingKey::from(&secret.public_key());
    for piv in 0..3 {
        let (mut m, _) = g.protect_request(&put(), To::Everyone).unwrap();
        // One byte of PIV, a KID, a KID context, and the group flag.
        let option = option_of(&mut m).clone();
        assert_eq!(option, [&[0x39, piv, 2][..], b"g1", &[1]].concat());
        let (text, hidden) = m.payload.split_at(m.payload.len() - 64);
        let clear: Vec<u8> = hidden.iter().zip(mask(piv)).map(|(a, b)| a ^ b).collect();
        let signature = Signature::from_slice(&clear).unwrap();
        key.verify(&text_to_sign(piv, &option, text), &signature)
            .unwrap();
        assert!(key
            .verify(&text_to_sign(piv, &option, &text[1..]), &signature)
            .is_err());
    }
}

#[test]
fn an_answer_must_come_from_the_member_that_got_the_request() {
    let (mut client, mut two, mut three) = (group(1), group(2), group(3));
    let (all, mut to_all) = client.protect_request(&put(), To::Everyone).unwrap();
    let from_three = answer(&mut three, &all);
    let (_, mut to_two) = client.protect_request(&put(), To::One(&[2])).unwrap();
    // An answer with the name of member 3 does not fit to a request for member 2.
    let r = client.unprotect_response(&mut to_two, &from_three);
    assert_eq!(r.unwrap_err(), OscoreError::UnknownContext);
    assert_eq!(
        client
            .unprotect_response(&mut to_all, &from_three)
            .unwrap()
            .0,
        [3]
    );
    // The name of the right member is permitted, also in an answer to a request for one member.
    let from_two = answer(&mut two, &all);
    to_all = client.protect_request(&put(), To::One(&[2])).unwrap().1;
    let r = client.unprotect_response(&mut to_all, &from_two);
    assert_eq!(
        r.unwrap_err(),
        OscoreError::DecryptionFailed,
        "the name fits, the request not"
    );
    let unknown = client.protect_request(&put(), To::One(&[9])).unwrap_err();
    assert_eq!(unknown, OscoreError::UnknownContext);
}

#[test]
fn numbers_end_at_the_last_one() {
    let last = (1 << 40) - 1;
    let mut g = group(1);
    g.restore(last - 1, [0; 16]);
    g.reserve(10);
    for piv in [last - 1, last] {
        let (mut m, _) = g.protect_request(&put(), To::Everyone).unwrap();
        assert_eq!(option_of(&mut m)[1..6], piv.to_be_bytes()[3..]);
    }
    let end = g.protect_request(&put(), To::Everyone).unwrap_err();
    assert_eq!(end, OscoreError::SequenceExhausted);
}

#[test]
fn a_group_finds_its_requests_and_hides_its_keys() {
    let mut g = group(1);
    let (mut m, _) = g.protect_request(&put(), To::Everyone).unwrap();
    let option = option_of(&mut m).clone();
    assert!(group(2).matches(&option));
    assert!(!group_of(2, identity(2), b"g2", b"gm").matches(&option));
    assert!(!group(2).matches(&[]));
    let text = format!("{g:?}");
    assert!(
        text.starts_with("Group {") && text.contains("members: 2"),
        "{text}"
    );
    assert!(!text.contains("key") && !text.contains("prk"), "{text}");
}

/// Two different answers to one request must never use the number of the request two times.
#[test]
fn each_answer_to_one_request_has_its_own_nonce() {
    let (mut client, mut server) = (group(1), group(2));
    let (all, mut binding) = client.protect_request(&put(), To::Everyone).unwrap();
    let (_, _, mut b) = server.open(&arrive(&all), &policy()).unwrap();
    let mut numbers = Vec::new();
    for text in [&b"one"[..], b"two", b"three"] {
        let mut m = message(server.seal(&mut b, &Response::content(0, text)));
        let option = option_of(&mut m).clone();
        let len = usize::from(option.first().map_or(0, |f| f & 7));
        numbers.push(option.get(1..=len).unwrap_or(&[]).to_vec());
        let (_, got) = client.unprotect_response(&mut binding, &m).unwrap();
        assert_eq!(got.payload, text);
    }
    assert_eq!(numbers, [vec![], vec![0], vec![1]]);
}

#[test]
fn ids_have_seven_bytes_at_most_and_the_group_must_fit() {
    let mut g = group(1);
    let key = identity(9).credential().clone();
    assert!(g.add(&[9; 7], key.clone()).is_ok());
    assert_eq!(g.add(&[9; 8], key), Err(OscoreError::InvalidId));
    // The name of a different group in an answer.
    let (mut client, mut server) = (group(1), group(2));
    let (all, mut binding) = client.protect_request(&put(), To::Everyone).unwrap();
    let mut m = answer(&mut server, &all);
    // Flags, KID context "g2", KID 2.
    *option_of(&mut m) = [&[0x18, 2][..], b"g2", &[2]].concat();
    let r = client.unprotect_response(&mut binding, &m);
    assert_eq!(r.unwrap_err(), OscoreError::UnknownContext);
    *option_of(&mut m) = [&[0x18, 2][..], b"g1", &[2]].concat();
    let r = client.unprotect_response(&mut binding, &m);
    assert_eq!(
        r.unwrap_err(),
        OscoreError::DecryptionFailed,
        "the group fits, the bytes do not"
    );
}
