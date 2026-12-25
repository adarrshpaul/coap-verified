//! DNS over CoAP (RFC 9953).
#![cfg(feature = "alloc")]

use coap_verified::dns::*;
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N};
use hex_literal::hex;
use proptest::prelude::*;

/// Section 4.2.3.
const QUERY: [u8; 29] =
    hex!("00 00 01 00 00 01 00 00 00 00 00 00 07 65 78 61 6d 70 6c 65 03 6f 72 67 00 00 1c 00 01");

fn received(m: &Message) -> Request {
    match accept(&m.to_vec().unwrap(), &Policy::default()) {
        Incoming::Request(r) => r,
        other => panic!("{other:?}"),
    }
}

/// Type, time and data. The name is the one of the question.
type Record<'a> = (u16, u32, &'a [u8]);

fn reply(
    query: &[u8],
    flags: u8,
    answers: &[Record],
    authority: &[Record],
    more: &[Record],
) -> Vec<u8> {
    let mut m = query.to_vec();
    m[2] = 0x81;
    m[3] = flags;
    for (at, part) in [(7, answers), (9, authority), (11, more)] {
        m[at] = part.len() as u8;
        for (kind, ttl, data) in part {
            m.extend([0xc0, 12]);
            m.extend(kind.to_be_bytes());
            m.extend([0, 1]);
            m.extend(ttl.to_be_bytes());
            m.extend((data.len() as u16).to_be_bytes());
            m.extend(*data);
        }
    }
    m
}

fn times(message: &[u8], count: usize, data: usize) -> Vec<u32> {
    let first = QUERY.len() + 6;
    let all = (0..count).map(|i| first + i * (12 + data));
    all.map(|at| u32::from_be_bytes(message[at..at + 4].try_into().unwrap()))
        .collect()
}

#[test]
fn request_of_the_rfc() {
    let made = query("example.org", AAAA).unwrap();
    assert_eq!(made, QUERY);
    assert_eq!(query("example.org.", AAAA).unwrap(), QUERY);
    let mut with_id = QUERY;
    with_id[..2].copy_from_slice(&[7, 7]);
    let m = request(&with_id);
    assert_eq!((m.code, &m.payload[..]), (Code::FETCH, &QUERY[..]));
    assert_eq!(question(&received(&m)).unwrap(), QUERY);
    for wrong in ["", ".", "a..b", &"a".repeat(64), &"a.".repeat(128)] {
        assert_eq!(query(wrong, A), None, "{wrong}");
    }
    assert!(query(&"a".repeat(63), A).is_some());
}

#[test]
fn the_time_moves_to_max_age_and_back() {
    let ip = [1; 16];
    let upstream = reply(
        &QUERY,
        0x80,
        &[(AAAA, 300, &ip), (AAAA, 100, &ip)],
        &[],
        &[],
    );
    let r = response(&QUERY, &upstream);
    assert_eq!((r.code, r.uint(N::MAX_AGE)), (Code::CONTENT, Some(100)));
    assert_eq!(r.uint(N::CONTENT_FORMAT), Some(553));
    assert_eq!(times(&r.payload, 2, 16), [200, 0]);
    assert_eq!(answer(&QUERY, &r).unwrap(), upstream);
    // A cache kept it for 40 seconds.
    let mut old = r.clone();
    old.options.retain(|(n, _)| *n != N::MAX_AGE);
    let old = old.option_uint(N::MAX_AGE, 60);
    assert_eq!(times(&answer(&QUERY, &old).unwrap(), 2, 16), [260, 60]);
    // Without the option, Max-Age is 60.
    let mut none = r;
    none.options.retain(|(n, _)| *n != N::MAX_AGE);
    assert_eq!(times(&answer(&QUERY, &none).unwrap(), 2, 16), [260, 60]);
}

#[test]
fn fields_that_look_like_a_time() {
    let ip = [1; 16];
    // The "time" of an OPT record is an error code and flags.
    let upstream = reply(
        &QUERY,
        0x80,
        &[(AAAA, 100, &ip)],
        &[],
        &[(41, 0x0000_8000, b"")],
    );
    let r = response(&QUERY, &upstream);
    assert_eq!(r.uint(N::MAX_AGE), Some(100));
    assert_eq!(r.payload[r.payload.len() - 6..], hex!("0000 8000 0000"));
    assert_eq!(answer(&QUERY, &r).unwrap(), upstream);
    // A time with the highest bit is 0.
    let r = response(
        &QUERY,
        &reply(&QUERY, 0x80, &[(AAAA, 1 << 31, &ip)], &[], &[]),
    );
    assert_eq!(
        (r.uint(N::MAX_AGE), times(&r.payload, 1, 16)),
        (Some(0), vec![0])
    );
}

#[test]
fn a_name_that_does_not_exist() {
    // SOA with two root names and five numbers. The last one is 30 seconds.
    let mut soa = vec![0; 22];
    soa[21] = 30;
    let r = response(&QUERY, &reply(&QUERY, 0x83, &[], &[(6, 900, &soa)], &[]));
    assert_eq!((r.code, r.uint(N::MAX_AGE)), (Code::CONTENT, Some(30)));
    assert_eq!(r.payload[3] & 15, 3);
    // No records: nobody may keep it.
    let r = response(&QUERY, &reply(&QUERY, 0x83, &[], &[], &[]));
    assert_eq!(r.uint(N::MAX_AGE), Some(0));
}

#[test]
fn answers_to_other_questions() {
    let other = query("example.com", AAAA).unwrap();
    let ip = [1; 16];
    let foreign = reply(&other, 0x80, &[(AAAA, 100, &ip)], &[], &[]);
    let good = reply(&QUERY, 0x80, &[(AAAA, 100, &ip)], &[], &[]);
    let mut capitals = good.clone();
    capitals[13..20].make_ascii_uppercase();
    let mut more = good.clone();
    more.push(0);
    for (upstream, code) in [
        (&foreign[..], SERVER_FAILURE),
        (&more, SERVER_FAILURE),
        (&good[..good.len() - 1], SERVER_FAILURE),
        (&QUERY, SERVER_FAILURE),
        (b"", SERVER_FAILURE),
        (&capitals, 0),
        (&good, 0),
    ] {
        let r = response(&QUERY, upstream);
        assert_eq!(r.code, Code::CONTENT);
        assert_eq!(answer(&QUERY, &r).unwrap()[3] & 15, code, "{upstream:x?}");
    }
    let r = Response::content(553, &foreign);
    assert_eq!(answer(&QUERY, &r), None);
    assert_eq!(answer(&QUERY, &Response::content(0, &good)), None);
    assert_eq!(
        answer(&QUERY, &Response::new(Code::BAD_REQUEST).payload(&good)),
        None
    );
}

#[test]
fn requests_that_are_not_correct() {
    let change = |f: &dyn Fn(&mut Message)| {
        let mut m = request(&QUERY);
        f(&mut m);
        question(&received(&m)).unwrap_err()
    };
    let set = |m: &mut Message, number: u16, value: u8| {
        let option = m.options.iter_mut().find(|(n, _)| *n == number);
        option.unwrap().1 = vec![value];
    };
    assert_eq!(
        change(&|m| m.code = Code::POST).code,
        Code::METHOD_NOT_ALLOWED
    );
    let r = change(&|m| set(m, N::CONTENT_FORMAT, 50));
    assert_eq!(r.code, Code::UNSUPPORTED_CONTENT_FORMAT);
    assert_eq!(
        change(&|m| set(m, N::ACCEPT, 50)).code,
        Code::NOT_ACCEPTABLE
    );
    assert_eq!(change(&|m| m.payload.truncate(20)).code, Code::BAD_REQUEST);
    assert_eq!(change(&|m| m.payload[2] |= 0x80).code, Code::BAD_REQUEST);
    // DNS Update: a DNS error, not a CoAP error (section 4.3.3).
    let r = change(&|m| m.payload[2] = 5 << 3);
    assert_eq!(
        (r.code, r.payload[3] & 15),
        (Code::CONTENT, NOT_IMPLEMENTED)
    );
    assert_eq!(r.payload[2], 0x80 | 5 << 3);
}

proptest! {
    /// The sum rule of section 4.3.2, for each record.
    #[test]
    fn no_record_lives_longer(ttls in proptest::collection::vec(any::<u32>(), 1..5)) {
        let ip = [1; 16];
        let records: Vec<Record> = ttls.iter().map(|t| (AAAA, *t, &ip[..])).collect();
        let r = response(&QUERY, &reply(&QUERY, 0x80, &records, &[], &[]));
        let age = r.uint(N::MAX_AGE).unwrap();
        for (left, first) in times(&r.payload, ttls.len(), 16).iter().zip(&ttls) {
            prop_assert!(left + age <= *first);
        }
    }

    #[test]
    fn hostile_messages(mut bytes in proptest::collection::vec(any::<u8>(), 0..120), like in any::<bool>()) {
        if like {
            let mut start = reply(&QUERY, 0x80, &[], &[], &[]);
            start[7] = 1;
            start.append(&mut bytes);
            bytes = start;
        }
        let r = response(&QUERY, &bytes);
        prop_assert!(answer(&QUERY, &r).is_some());
        let _ = response(&bytes, &QUERY);
        let _ = answer(&bytes, &Response::content(553, &bytes));
        let _ = question(&received(&request(&bytes)));
    }
}
