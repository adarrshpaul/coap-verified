//! New keys after a restart (RFC 8613 Appendix B.2).
#![cfg(feature = "oscore")]

use coap_verified::oscore::OscoreError;
use coap_verified::renew::{Answer, Binding, Client, Keys, Server};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use proptest::prelude::*;

fn policy() -> Policy {
    Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    }
}

fn received(m: &Message) -> Request {
    match accept(&m.to_vec().unwrap(), &policy()) {
        Incoming::Request(r) => r,
        other => panic!("{other:?}"),
    }
}

/// Random numbers that do not repeat.
struct Random(u64);

impl Random {
    fn next(&mut self) -> [u8; 8] {
        self.0 += 1;
        (self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15)).to_be_bytes()
    }
    fn client(&mut self) -> Client {
        Client::new(Keys::new(&[7; 16], b"salt", b"c", b"s"), self.next()).unwrap()
    }
    fn server(&mut self) -> Server {
        let r = [self.next(), self.next(), self.next(), self.next()].concat();
        let keys = Keys::new(&[7; 16], b"salt", b"s", b"c");
        Server::new(keys, r.try_into().unwrap()).unwrap()
    }
}

fn post(text: &[u8]) -> Message {
    Message::new(Type::Confirmable, Code::POST, 1).payload(text)
}

/// One request without loss. Returns the messages of the client and the last binding of the server.
fn exchange(c: &mut Client, s: &mut Server, r: &mut Random) -> (Vec<Message>, Binding) {
    let mut sent = Vec::new();
    for _ in 0..3 {
        let (m, mut binding) = c.protect_request(&post(b"on")).unwrap();
        sent.push(m.clone());
        let (answer, bound) = match s.open(&received(&m), &policy(), r.next()) {
            Ok((inner, mut bound)) => {
                assert_eq!(inner.payload, b"on");
                let done = Response::new(Code::CHANGED).payload(b"ok");
                (s.seal(&mut bound, &done).unwrap(), Some(bound))
            }
            Err(refusal) => (refusal, None),
        };
        match c
            .unprotect_response(&mut binding, &answer.into(), r.next())
            .unwrap()
        {
            Answer::Response(m) => {
                assert_eq!((m.code, &m.payload[..]), (Code::CHANGED, &b"ok"[..]));
                return (sent, bound.unwrap());
            }
            Answer::SendAgain => assert!(bound.is_none()),
        }
    }
    panic!("no response")
}

#[test]
fn restarts_of_both_sides() {
    let mut r = Random(0);
    let (mut c, mut s) = (r.client(), r.server());
    assert_eq!(exchange(&mut c, &mut s, &mut r).0.len(), 2, "start");
    assert_eq!(exchange(&mut c, &mut s, &mut r).0.len(), 1, "normal");
    s = r.server();
    assert_eq!(
        exchange(&mut c, &mut s, &mut r).0.len(),
        2,
        "server restarted"
    );
    c = r.client();
    assert_eq!(
        exchange(&mut c, &mut s, &mut r).0.len(),
        2,
        "client restarted"
    );
    assert_eq!(exchange(&mut c, &mut s, &mut r).0.len(), 1);
}

#[test]
fn a_recorded_request_never_runs_again() {
    let mut r = Random(0);
    let (mut c, mut s) = (r.client(), r.server());
    let mut old = exchange(&mut c, &mut s, &mut r).0;
    old.extend(exchange(&mut c, &mut s, &mut r).0);
    let refused = |s: &mut Server, r: &mut Random| {
        old.iter()
            .all(|m| s.open(&received(m), &policy(), r.next()).is_err())
    };
    assert!(refused(&mut s, &mut r));
    // The repetitions did not hurt the device.
    assert_eq!(exchange(&mut c, &mut s, &mut r).0.len(), 1);
    c = r.client();
    exchange(&mut c, &mut s, &mut r);
    assert!(refused(&mut s, &mut r), "after new keys");
    s = r.server();
    assert!(refused(&mut s, &mut r), "after a restart");
    exchange(&mut c, &mut s, &mut r);
}

/// A new client can send several requests before the first answer. Each one runs one time.
#[test]
fn many_first_requests() {
    let mut r = Random(0);
    let (mut c, mut s) = (r.client(), r.server());
    let texts = [b"0", b"1", b"2", b"3"];
    let mut open: Vec<_> = texts
        .map(|t| (t, c.protect_request(&post(t)).unwrap()))
        .into();
    let mut ran = Vec::new();
    for _ in 0..2 {
        let sent = core::mem::take(&mut open);
        let answers: Vec<_> = sent
            .iter()
            .map(
                |(t, (m, _))| match s.open(&received(m), &policy(), r.next()) {
                    Ok((inner, mut bound)) => {
                        ran.push(inner.payload.clone());
                        s.seal(&mut bound, &Response::content(0, *t)).unwrap()
                    }
                    Err(refusal) => refusal,
                },
            )
            .collect();
        for ((t, (_, mut binding)), answer) in sent.into_iter().zip(answers) {
            match c.unprotect_response(&mut binding, &answer.into(), r.next()) {
                Ok(Answer::Response(m)) => assert_eq!(m.payload, t),
                Ok(Answer::SendAgain) => open.push((t, c.protect_request(&post(t)).unwrap())),
                Err(e) => panic!("{e:?}"),
            }
        }
    }
    assert!(open.is_empty());
    assert_eq!(ran, texts);
}

/// Else, two different responses could get one nonce.
#[test]
fn old_bindings_do_not_get_new_keys() {
    let mut r = Random(0);
    let (mut c, mut s) = (r.client(), r.server());
    let mut bound = exchange(&mut c, &mut s, &mut r).1;
    let news = Response::content(0, b"1").option(N::OBSERVE, &[]);
    assert!(s.seal(&mut bound, &news).is_some());
    let (_, mut before) = c.protect_request(&post(b"")).unwrap();
    // A response to a request from before the last keys can still come, but not one from earlier.
    for _ in 0..2 {
        let mut c2 = r.client();
        exchange(&mut c2, &mut s, &mut r);
        assert_eq!(s.seal(&mut bound, &news), None);
        exchange(&mut c, &mut s, &mut r);
    }
    let e = c.unprotect_response(&mut before, &news.into(), r.next());
    assert_eq!(e, Err(OscoreError::UnknownContext));
}

#[test]
fn others_change_nothing() {
    let mut r = Random(0);
    let (mut c, mut s) = (r.client(), r.server());
    exchange(&mut c, &mut s, &mut r);
    let mut stranger = Client::new(Keys::new(&[8; 16], b"salt", b"c", b"s"), r.next()).unwrap();
    let (m, _) = stranger.protect_request(&post(b"on")).unwrap();
    let refusal = s.open(&received(&m), &policy(), r.next()).unwrap_err();
    assert!(
        refusal.options.iter().all(|(n, _)| *n != N::OSCORE),
        "no work for strangers"
    );
    let mut other = Client::new(Keys::new(&[7; 16], b"salt", b"x", b"s"), r.next()).unwrap();
    let (m, _) = other.protect_request(&post(b"on")).unwrap();
    assert_eq!(
        s.open(&received(&m), &policy(), r.next()).unwrap_err().code,
        Code::UNAUTHORIZED
    );

    // A false challenge.
    let (_, mut binding) = c.protect_request(&post(b"on")).unwrap();
    let mut server2 = Server::new(Keys::new(&[8; 16], b"salt", b"s", b"c"), [1; 32]).unwrap();
    let (m, _) = stranger.protect_request(&post(b"on")).unwrap();
    let challenge = server2
        .open(&received(&m), &policy(), r.next())
        .unwrap_err();
    assert!(challenge.options.iter().any(|(n, _)| *n == N::OSCORE));
    let e = c.unprotect_response(&mut binding, &challenge.into(), r.next());
    assert_eq!(e, Err(OscoreError::DecryptionFailed));
    assert_eq!(exchange(&mut c, &mut s, &mut r).0.len(), 1);
    assert!(Server::new(Keys::new(&[7; 16], b"", b"a", b"a"), [0; 32]).is_err());
}

proptest! {
    /// Any order of loss, repetition and restarts. Each request runs one time at most, a response
    /// belongs to its request, and the two sides always find each other again.
    #[test]
    fn any_history(steps in proptest::collection::vec((0..7u8, any::<prop::sample::Index>()), 1..80)) {
        let mut r = Random(0);
        let (mut c, mut s) = (r.client(), r.server());
        let mut requests: Vec<(Message, Binding, u32)> = Vec::new();
        let mut answers: Vec<(usize, Response)> = Vec::new();
        let mut ran = std::collections::BTreeSet::new();
        for (step, (what, pick)) in steps.into_iter().enumerate() {
            match what {
                0 => c = r.client(),
                1 => s = r.server(),
                2 | 3 => {
                    let number = step as u32;
                    let (m, binding) = c.protect_request(&post(&number.to_be_bytes())).unwrap();
                    requests.push((m, binding, number));
                }
                4 | 5 if !requests.is_empty() => {
                    let i = pick.index(requests.len());
                    match s.open(&received(&requests[i].0), &policy(), r.next()) {
                        Ok((inner, mut bound)) => {
                            prop_assert!(ran.insert(inner.payload.clone()), "ran two times");
                            let done = Response::new(Code::CHANGED).payload(&inner.payload);
                            answers.push((i, s.seal(&mut bound, &done).unwrap()));
                        }
                        Err(refusal) => answers.push((i, refusal)),
                    }
                }
                6 if !answers.is_empty() => {
                    let (i, answer) = answers[pick.index(answers.len())].clone();
                    let (_, binding, number) = &mut requests[i];
                    // Bindings of an earlier client are gone in reality. Here their generation can
                    // be equal, and then the keys are different.
                    if let Ok(Answer::Response(m)) = c.unprotect_response(binding, &answer.into(), r.next()) {
                        prop_assert_eq!(m.payload, number.to_be_bytes());
                    }
                }
                _ => {}
            }
        }
        exchange(&mut c, &mut s, &mut r);
    }

    #[test]
    fn hostile_options(option in proptest::collection::vec(any::<u8>(), 0..40), payload in proptest::collection::vec(any::<u8>(), 0..30)) {
        let mut r = Random(0);
        let (mut c, mut s) = (r.client(), r.server());
        let m = post(&payload).option(N::OSCORE, &option);
        prop_assert!(s.open(&received(&m), &policy(), r.next()).is_err());
        let (_, mut binding) = c.protect_request(&post(b"")).unwrap();
        let answer = Response::new(Code::CHANGED).option(N::OSCORE, &option).payload(&payload);
        prop_assert!(c.unprotect_response(&mut binding, &answer.into(), r.next()).is_err());
        exchange(&mut c, &mut s, &mut r);
    }
}
