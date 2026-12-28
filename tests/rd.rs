//! The resource directory (RFC 9176). The numbers in the names are its sections.
#![cfg(feature = "alloc")]

use coap_verified::rd::{Answer, Directory, Registrant, Sender, Settings};
use coap_verified::server::{accept, Incoming, Policy, Response};
use coap_verified::uri::Uri;
use coap_verified::{Code, Message, OptionNumber as N, Type};
use proptest::prelude::*;

const ALICE: Sender = Sender {
    owner: b"alice",
    base: "coap://192.0.2.1",
    link: None,
};
const BOB: Sender = Sender {
    owner: b"bob",
    base: "coap://[2001:db8::2]:61616",
    link: None,
};

fn message(code: Code, uri: &str, payload: &str) -> Message {
    let mut m = Message::new(Type::Confirmable, code, 1).payload(payload.as_bytes());
    m.options = Uri::parse(&format!("coap://192.0.2.9{uri}"))
        .unwrap()
        .options();
    m
}

fn handle(d: &mut Directory, m: &Message, from: &Sender, now: u64) -> Answer {
    let policy = Policy::default();
    let Incoming::Request(request) = accept(&m.to_vec().unwrap(), &policy) else {
        panic!("not a request: {m:?}");
    };
    d.handle(&request, from, now)
}

fn echo(r: &Response) -> Option<Vec<u8>> {
    let mut options = r.options.iter();
    options.find(|(n, _)| *n == N::ECHO).map(|(_, v)| v.clone())
}

/// Like a client: repeats the request with the Echo value.
fn ask(d: &mut Directory, m: Message, from: &Sender, now: u64) -> Response {
    let answer = |d: &mut Directory, m: &Message| match handle(d, m, from, now) {
        Answer::Response(r) => r,
        other => panic!("{other:?}"),
    };
    let first = answer(d, &m);
    match echo(&first).filter(|_| first.code == Code::UNAUTHORIZED) {
        Some(value) => answer(d, &m.option(N::ECHO, &value)),
        None => first,
    }
}

fn post(d: &mut Directory, uri: &str, payload: &str, from: &Sender, now: u64) -> Response {
    ask(d, message(Code::POST, uri, payload), from, now)
}

fn get(d: &mut Directory, uri: &str, now: u64) -> String {
    let r = ask(d, message(Code::GET, uri, ""), &BOB, now);
    assert_eq!(r.code, Code::CONTENT, "{uri}");
    String::from_utf8(r.payload).unwrap()
}

fn location(r: &Response) -> String {
    assert_eq!(r.code, Code::CREATED, "{r:?}");
    let path = r.options.iter().filter(|(n, _)| *n == N::LOCATION_PATH);
    let path = path.map(|(_, v)| format!("/{}", String::from_utf8_lossy(v)));
    path.collect()
}

fn directory() -> Directory {
    Directory::new(Settings::default(), 0x1234)
}

const FIGURE_8: &str = "</sensors/temp>;rt=temperature-c;if=sensor,\
    <http://www.example.com/sensors/temp>;anchor=\"/sensors/temp\";rel=describedby";

/// Figures 8, 14, 15 and 16.
#[test]
fn section_5_the_example_of_the_rfc() {
    let mut d = directory();
    let base = "/rd?ep=endpoint1&lt=500&base=coap://local-proxy-old.example.com";
    let place = location(&post(&mut d, base, FIGURE_8, &ALICE, 0));
    assert_eq!(
        get(&mut d, "/rd-lookup/res?ep=endpoint1", 0),
        "<coap://local-proxy-old.example.com/sensors/temp>;rt=\"temperature-c\";if=\"sensor\",\
         <http://www.example.com/sensors/temp>;\
         anchor=\"coap://local-proxy-old.example.com/sensors/temp\";rel=\"describedby\""
    );
    let update = format!("{place}?base=coaps://new.example.com");
    assert_eq!(post(&mut d, &update, "", &ALICE, 0).code, Code::CHANGED);
    assert_eq!(
        get(&mut d, "/rd-lookup/res?ep=endpoint1", 0),
        "<coaps://new.example.com/sensors/temp>;rt=\"temperature-c\";if=\"sensor\",\
         <http://www.example.com/sensors/temp>;\
         anchor=\"coaps://new.example.com/sensors/temp\";rel=\"describedby\""
    );
}

#[test]
fn section_5_the_same_name_gives_the_same_place() {
    let mut d = directory();
    let first = location(&post(&mut d, "/rd?ep=a", "</old>", &ALICE, 0));
    let again = location(&post(&mut d, "/rd?ep=a", "</new>", &ALICE, 5));
    let sector = location(&post(&mut d, "/rd?ep=a&d=x", "</old>", &ALICE, 5));
    assert_eq!(first, again);
    assert_ne!(first, sector);
    assert_eq!(d.len(), 2);
    let new = get(&mut d, "/rd-lookup/res?href=coap://192.0.2.1/new", 5);
    assert_eq!(new, "<coap://192.0.2.1/new>");
}

#[test]
fn section_5_requests_that_are_wrong() {
    let mut d = directory();
    let long = format!("/rd?ep={}", "a".repeat(64));
    for (uri, links) in [
        ("/rd", ""),
        ("/rd?ep=", ""),
        ("/rd?ep", ""),
        ("/rd?ep=a&ep=b", ""),
        ("/rd?ep=a%01", ""),
        ("/rd?ep=a%C2%85", ""),
        (long.as_str(), ""),
        ("/rd?ep=a&lt=0", ""),
        ("/rd?ep=a&lt=4294967296", ""),
        ("/rd?ep=a&lt=x", ""),
        ("/rd?ep=a&base=/x", ""),
        ("/rd?ep=a&base=coap://h/?q", ""),
        ("/rd?ep=a&base=coap://[fe80::1%25en0]", ""),
        ("/rd?ep=a&rt=x", ""),
        ("/rd?ep=a&%22=x", ""),
        ("/rd?ep=a", "</x"),
        // Appendix C.
        ("/rd?ep=a", "<x>"),
        ("/rd?ep=a", "<//h/x>"),
        ("/rd?ep=a", "<>"),
        ("/rd?ep=a", "</x>;anchor=\"y\""),
    ] {
        let r = post(&mut d, uri, links, &ALICE, 0);
        assert_eq!(r.code, Code::BAD_REQUEST, "{uri} {links}");
    }
    let json = message(Code::POST, "/rd?ep=a", "[]").option_uint(N::CONTENT_FORMAT, 50);
    let r = ask(&mut d, json, &ALICE, 0);
    assert_eq!(r.code, Code::UNSUPPORTED_CONTENT_FORMAT);
    assert!(d.is_empty());
    // The limits themselves are correct.
    let long = format!("/rd?ep={}&lt=4294967295&d={0}", "a".repeat(63));
    location(&post(&mut d, &long, "", &ALICE, 0));
}

#[test]
fn section_5_1_simple_registration() {
    let mut d = directory();
    let m = message(Code::POST, "/.well-known/rd?ep=node1&lt=6000", "");
    let Answer::Fetch(simple) = handle(&mut d, &m, &ALICE, 0) else {
        panic!("the directory must ask the device");
    };
    assert!(d.is_empty());
    let r = d.finish(simple.clone(), b"</sen/temp>", &ALICE, 0);
    assert_eq!(r.code, Code::CHANGED);
    let all = get(&mut d, "/rd-lookup/res", 0);
    assert_eq!(all, "<coap://192.0.2.1/sen/temp>");
    assert_eq!(d.finish(simple, b"\xff", &ALICE, 0).code, Code::BAD_REQUEST);
    let r = post(&mut d, "/.well-known/rd?ep=x&base=coap://h", "", &ALICE, 0);
    assert_eq!(r.code, Code::BAD_REQUEST);
}

#[test]
fn section_5_3_1_an_update_changes_only_what_it_names() {
    let mut d = directory();
    let place = location(&post(
        &mut d,
        "/rd?ep=a&lt=100&et=old&x=1",
        "</t>",
        &ALICE,
        0,
    ));
    let moved = Sender {
        base: "coap://192.0.2.77:7000",
        ..ALICE
    };
    assert_eq!(
        post(&mut d, &format!("{place}?et=new"), "", &moved, 90_000).code,
        Code::CHANGED
    );
    assert_eq!(
        get(&mut d, "/rd-lookup/ep", 189_000),
        format!(
            "<{place}>;base=\"coap://192.0.2.77:7000\";ep=\"a\";x=1;et=\"new\";rt=\"core.rd-ep\""
        )
    );
    assert_eq!(
        get(&mut d, "/rd-lookup/res", 189_000),
        "<coap://192.0.2.77:7000/t>"
    );
    // The lifetime of 100 seconds stays.
    assert_eq!(get(&mut d, "/rd-lookup/res", 190_000), "");
    // After the end, the device can still renew it.
    assert_eq!(
        post(&mut d, &place, "", &ALICE, 200_000).code,
        Code::CHANGED
    );
    assert_eq!(
        get(&mut d, "/rd-lookup/res", 200_000),
        "<coap://192.0.2.1/t>"
    );
    for wrong in ["?ep=b", "?d=b", "?lt=0"] {
        let r = post(&mut d, &format!("{place}{wrong}"), "", &ALICE, 200_000);
        assert_eq!(r.code, Code::BAD_REQUEST);
    }
    let r = post(&mut d, &place, "</x>", &ALICE, 200_000);
    assert_eq!(r.code, Code::BAD_REQUEST);
}

/// Each device renews its registration again and again. The observers of a lookup got the full list
/// each time.
#[test]
fn a_renewal_is_no_change_of_the_lookups() {
    let mut d = directory();
    let register = "/rd?ep=a&lt=100";
    let place = location(&post(&mut d, register, "</x>", &ALICE, 0));
    let mut version = d.version();
    post(&mut d, &place, "", &ALICE, 50_000);
    post(&mut d, register, "</x>", &ALICE, 60_000);
    assert_eq!(d.version(), version);
    // The base, the links, and a registration that was over: the lookups are different.
    let moved = format!("{place}?base=coap://192.0.2.7");
    for (uri, links, now) in [
        (&moved[..], "", 70_000),
        (register, "</y>", 80_000),
        (register, "</y>", 900_000),
    ] {
        post(&mut d, uri, links, &ALICE, now);
        assert_ne!(d.version(), version, "{uri} {now}");
        version = d.version();
    }
}

#[test]
fn section_5_3_2_removal() {
    let mut d = directory();
    let place = location(&post(&mut d, "/rd?ep=a", "</t>", &ALICE, 0));
    let delete = || message(Code::DELETE, &place, "");
    assert_eq!(ask(&mut d, delete(), &BOB, 0).code, Code::FORBIDDEN);
    assert_eq!(ask(&mut d, delete(), &ALICE, 0).code, Code::DELETED);
    assert_eq!(ask(&mut d, delete(), &ALICE, 0).code, Code::NOT_FOUND);
    assert_eq!(post(&mut d, &place, "", &ALICE, 0).code, Code::NOT_FOUND);
    // The place is never used for a different device.
    assert_ne!(location(&post(&mut d, "/rd?ep=b", "", &BOB, 0)), place);
}

/// An attacker holds back a request, and sends it after a newer one.
#[test]
fn section_5_3_4_an_old_request_changes_nothing() {
    let mut d = directory();
    let r = post(&mut d, "/rd?ep=a", "</t>", &ALICE, 0);
    let place = location(&r);
    let known = echo(&r).expect("the value for the next request");
    let held = message(Code::DELETE, &place, "").option(N::ECHO, &known);
    let next = message(Code::POST, &place, "").option(N::ECHO, &known);
    let Answer::Response(r) = handle(&mut d, &next, &ALICE, 0) else {
        panic!()
    };
    assert_eq!(r.code, Code::CHANGED, "one round trip is enough");
    let Answer::Response(r) = handle(&mut d, &held, &ALICE, 0) else {
        panic!()
    };
    assert_eq!(r.code, Code::UNAUTHORIZED);
    // A value from the future is not from this directory.
    let false_value = [b"rd".as_slice(), &u64::MAX.to_be_bytes()].concat();
    let m = message(Code::DELETE, &place, "").option(N::ECHO, &false_value);
    let Answer::Response(r) = handle(&mut d, &m, &ALICE, 0) else {
        panic!()
    };
    assert_eq!(r.code, Code::UNAUTHORIZED);
    assert_eq!(d.len(), 1);
}

#[test]
fn section_6_1_link_local_devices_are_visible_on_their_link() {
    let mut d = directory();
    let on = |link| Sender {
        owner: b"x",
        base: "coap://[fe80::1]",
        link,
    };
    let r = post(&mut d, "/rd?ep=a", "</t>", &on(None), 0);
    assert_eq!(r.code, Code::BAD_REQUEST);
    location(&post(&mut d, "/rd?ep=a", "</t>", &on(Some(4)), 0));
    for (link, visible) in [(Some(4), true), (Some(5), false), (None, false)] {
        for kind in ["ep", "res"] {
            let m = message(Code::GET, &format!("/rd-lookup/{kind}"), "");
            let r = ask(&mut d, m, &on(link), 0);
            assert_eq!(!r.payload.is_empty(), visible, "{link:?} {kind}");
        }
    }
}

#[test]
fn section_6_2_filters() {
    let mut d = directory();
    let a = location(&post(
        &mut d,
        "/rd?ep=a&d=floor1&et=lamp",
        "</t>;rt=\"heat x\",</l>;rt=light",
        &ALICE,
        0,
    ));
    location(&post(
        &mut d,
        "/rd?ep=b&d=floor2",
        "</t>;rt=heat;ct=60",
        &BOB,
        0,
    ));
    let mut count = |uri: &str| {
        let list = get(&mut d, uri, 0);
        coap_verified::link::links(&list)
            .map(Result::unwrap)
            .count()
    };
    for (query, resources, endpoints) in [
        ("rt=heat", 2, 2),
        ("rt=he*", 2, 2),
        ("rt=x", 1, 1),
        ("rt=nothing", 0, 0),
        // The device has the attribute, and the filter also selects its resources.
        ("et=lamp", 2, 1),
        ("ep=b", 1, 1),
        // All filters must match.
        ("ep=a&rt=heat", 1, 1),
        ("ep=b&rt=light", 0, 0),
        ("d=floor*&ct=60", 1, 1),
        // One device has both, but no resource has both.
        ("rt=x&rt=light", 0, 1),
        ("href=coap://192.0.2.1/*", 2, 1),
        ("href=/t", 0, 0),
        (&format!("href={a}"), 2, 1),
        ("rt=core.rd-ep", 3, 2),
        ("count=1", 1, 1),
        ("count=2&page=1", 1, 0),
        ("count=0", 0, 0),
        ("count=9&page=4294967295", 0, 0),
    ] {
        assert_eq!(
            count(&format!("/rd-lookup/res?{query}")),
            resources,
            "res {query}"
        );
        assert_eq!(
            count(&format!("/rd-lookup/ep?{query}")),
            endpoints,
            "ep {query}"
        );
    }
    for wrong in ["page=1", "count=x", "count=-1", "rt"] {
        let m = message(Code::GET, &format!("/rd-lookup/res?{wrong}"), "");
        assert_eq!(ask(&mut d, m, &BOB, 0).code, Code::BAD_REQUEST, "{wrong}");
    }
    let json = message(Code::GET, "/rd-lookup/res", "").option_uint(N::ACCEPT, 50);
    assert_eq!(ask(&mut d, json, &BOB, 0).code, Code::NOT_ACCEPTABLE);
}

#[test]
fn an_equal_lookup_has_no_body() {
    let mut d = directory();
    location(&post(&mut d, "/rd?ep=a", "</t>", &ALICE, 0));
    let look = || message(Code::GET, "/rd-lookup/res", "");
    let first = ask(&mut d, look(), &BOB, 0);
    let tag = first
        .options
        .iter()
        .find(|(n, _)| *n == N::ETAG)
        .unwrap()
        .1
        .clone();
    let again = ask(&mut d, look().option(N::ETAG, &tag), &BOB, 0);
    assert_eq!((again.code, again.payload.len()), (Code::VALID, 0));
    location(&post(&mut d, "/rd?ep=b", "</t>", &BOB, 0));
    let changed = ask(&mut d, look().option(N::ETAG, &tag), &BOB, 0);
    assert_eq!(changed.code, Code::CONTENT);
}

#[test]
fn section_7_5_the_first_owner_keeps_the_name_until_the_end() {
    let mut d = directory();
    let place = location(&post(&mut d, "/rd?ep=a&lt=10", "</t>", &ALICE, 0));
    assert_eq!(
        post(&mut d, "/rd?ep=a", "</evil>", &BOB, 9_999).code,
        Code::FORBIDDEN
    );
    assert_eq!(post(&mut d, &place, "", &BOB, 9_999).code, Code::FORBIDDEN);
    let simple = message(Code::POST, "/.well-known/rd?ep=a", "");
    let Answer::Fetch(simple) = handle(&mut d, &simple, &BOB, 0) else {
        panic!()
    };
    assert_eq!(d.finish(simple, b"", &BOB, 0).code, Code::FORBIDDEN);
    let new = location(&post(&mut d, "/rd?ep=a", "</mine>", &BOB, 10_000));
    assert_ne!(new, place);
    assert_eq!(
        post(&mut d, &place, "", &ALICE, 10_000).code,
        Code::NOT_FOUND
    );
    assert_eq!(d.len(), 1);
}

#[test]
fn the_memory_has_limits() {
    let limits = Settings {
        max_registrations: 5,
        max_per_owner: 3,
        max_bytes: 6_000,
        ..Settings::default()
    };
    let mut d = Directory::new(limits, 0);
    let new = |d: &mut Directory, name: &str, from: &Sender, now| {
        post(d, &format!("/rd?ep={name}&lt=10"), "</t>", from, now).code
    };
    for name in ["a", "b", "c"] {
        assert_eq!(new(&mut d, name, &ALICE, 0), Code::CREATED);
    }
    assert_eq!(new(&mut d, "d", &ALICE, 0), Code::SERVICE_UNAVAILABLE);
    // The same device again needs no more space.
    assert_eq!(new(&mut d, "a", &ALICE, 0), Code::CREATED);
    assert_eq!(new(&mut d, "e", &BOB, 1_000), Code::CREATED);
    assert_eq!(new(&mut d, "f", &BOB, 1_000), Code::CREATED);
    assert_eq!(new(&mut d, "g", &BOB, 1_000), Code::SERVICE_UNAVAILABLE);
    // Registrations that ended make space.
    assert_eq!(new(&mut d, "g", &BOB, 10_000), Code::CREATED);
    assert_eq!(d.len(), 5);
    // Short links with a long base need much more memory than the message. It stops at the limit, so it
    // does not see the fault at the end.
    let base = format!("/rd?ep=g&base=coap://{}", "x".repeat(200));
    let short = "</>,".repeat(100) + "fault";
    for (uri, large) in [
        ("/rd?ep=g", format!("</{}>", "x".repeat(6_000))),
        (&base[..], short),
    ] {
        let r = post(&mut d, uri, &large, &BOB, 10_000);
        assert_eq!(r.code, Code::SERVICE_UNAVAILABLE);
    }
    let kept = get(&mut d, "/rd-lookup/res?ep=g", 10_000);
    assert_eq!(
        kept, "<coap://[2001:db8::2]:61616/t>",
        "a refused change must change nothing"
    );
}

#[test]
fn time() {
    let mut d = directory();
    location(&post(&mut d, "/rd?ep=a&lt=10", "</t>", &ALICE, 0));
    assert_eq!(d.next_deadline(0), Some(10_000));
    assert!(!d.poll(0, 9_999));
    assert!(d.poll(9_999, 10_000), "the lookups changed");
    assert!(!d.poll(10_000, 20_000));
    let forget = d.next_deadline(20_000).unwrap();
    assert!(forget > 20_000);
    d.poll(20_000, forget);
    assert!(d.is_empty());
}

/// Does all requests of the device that are due.
fn run(device: &mut Registrant, d: &mut Directory, now: u64) {
    while let Some(m) = device.request(now) {
        assert!(
            device.request(now).is_none(),
            "only one request at the same time"
        );
        let r = if m.code == Code::GET {
            Response::content(40, format!("</x>;rt=other,{}", Directory::LINKS).as_bytes())
        } else {
            ask(d, m, &ALICE, now)
        };
        device.response(&r, now);
    }
}

#[test]
fn a_device_stays_registered() {
    let mut d = directory();
    let mut device = Registrant::new("n", 1000, "</t>").parameter("d=x");
    run(&mut device, &mut d, 0);
    assert!(device.is_registered());
    for _ in 0..5 {
        let now = device.next_deadline();
        assert!(device.clone().request(now - 1).is_none());
        let m = device.clone().request(now).unwrap();
        assert!(m.payload.is_empty(), "an update is small");
        run(&mut device, &mut d, now);
        assert_ne!(get(&mut d, "/rd-lookup/res", now), "");
    }
    // The directory starts again.
    let mut d = directory();
    let now = device.next_deadline();
    run(&mut device, &mut d, now);
    assert!(device.is_registered());
    device.set_links("</u>");
    run(&mut device, &mut d, now);
    let list = get(&mut d, "/rd-lookup/res", now);
    assert_eq!(list, "<coap://192.0.2.1/u>");
    // No answers: the pauses become longer.
    let mut now = device.next_deadline();
    let mut pauses = Vec::new();
    for _ in 0..10 {
        assert!(device.request(now).is_some());
        device.failed(now);
        pauses.push((device.next_deadline() - now) / 60_000);
        now = device.next_deadline();
    }
    assert_eq!(pauses, [0, 1, 2, 4, 8, 16, 32, 64, 64, 64]);
    // A server without a directory, or one that is busy.
    device.request(now);
    device.response(&Response::content(40, b"</x>"), now);
    assert_eq!(device.next_deadline(), now + 64 * 60_000);
    let now = device.next_deadline();
    device.request(now);
    let busy = Response::new(Code::SERVICE_UNAVAILABLE).option_uint(N::MAX_AGE, 9_000);
    device.response(&busy, now);
    assert_eq!(device.next_deadline(), now + 9_000_000);
}

proptest! {
    /// Any sequence of requests: each name is there once, and lookups are always correct lists.
    #[test]
    fn the_directory_stays_consistent(steps in prop::collection::vec((0u8..6, 0u8..4, any::<bool>(), 0u64..20_000), 1..60)) {
        let limits = Settings { max_registrations: 4, max_per_owner: 3, keep_ms: 5_000, ..Settings::default() };
        let mut d = Directory::new(limits, 0);
        let mut places = vec!["/rd/0".to_string()];
        let (mut now, mut last) = (0, 0);
        for (what, name, bob, wait) in steps {
            let from = if bob { &BOB } else { &ALICE };
            now += wait;
            let place = places[usize::from(name) % places.len()].clone();
            match what {
                0..=2 => {
                    let r = post(&mut d, &format!("/rd?ep={name}&lt=15"), "</a>,</b>;x=\",\"", from, now);
                    if r.code == Code::CREATED {
                        places.push(location(&r));
                    }
                }
                3 => { post(&mut d, &place, "", from, now); }
                4 => { ask(&mut d, message(Code::DELETE, &place, ""), from, now); }
                _ => { d.poll(last, now); last = now; }
            }
            prop_assert!(d.len() <= 4);
            prop_assert!(d.next_deadline(now).is_none_or(|at| at > now || at + 5_000 >= last));
            let list = get(&mut d, "/rd-lookup/ep", now);
            let mut names: Vec<_> = coap_verified::link::links(&list)
                .map(|l| l.unwrap().get("ep").unwrap().to_string()).collect();
            let all = names.len();
            names.sort();
            names.dedup();
            prop_assert_eq!(names.len(), all);
            let list = get(&mut d, "/rd-lookup/res", now);
            prop_assert_eq!(coap_verified::link::links(&list).map(Result::unwrap).count(), 2 * all);
        }
    }
}
