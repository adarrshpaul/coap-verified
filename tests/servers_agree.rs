//! Each rule for a request exists in several servers. Here all of them get the same requests, and must
//! do the same. This is not random: it tries each combination of the values that matter, so a server
//! that forgets a rule fails each time. A random test found such a fault only in 1 of 100 runs.

mod common;
use common::{con, find, trusted};

use std::collections::BTreeMap;

use coap_verified::connection::{Connection, ConnectionEvent, Limits};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::fixed::{self, FixedServer};
use coap_verified::qblock::QServer;
use coap_verified::server::{accept, accept_ws, Incoming, Policy, Request, Response};
use coap_verified::stream::{encode_tcp, encode_ws, StreamPacket};
use coap_verified::*;
use OptionNumber as N;

/// What a client can see, and what the program behind the server got.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Seen {
    ran: Option<Vec<u8>>,
    code: Option<Code>,
    /// `None` for transports without types.
    msg_type: Option<u8>,
    token: Vec<u8>,
    options: Vec<(u16, Vec<u8>)>,
    payload: Vec<u8>,
}

fn seen(ran: Option<Vec<u8>>, answer: Option<Message>) -> Seen {
    let mut s = Seen {
        ran,
        code: answer.as_ref().map(|m| m.code),
        msg_type: answer.as_ref().map(|m| m.msg_type as u8),
        token: answer.as_ref().map_or(vec![], |m| m.token.clone()),
        options: vec![],
        payload: vec![],
    };
    // The text of an error is for people, and each server has its own.
    if let Some(mut m) = answer.filter(|m| m.code.class == 2) {
        m.options.sort();
        for (n, v) in &mut m.options {
            if *n == N::OBSERVE {
                v.clear(); // Each server counts in its own way.
            }
        }
        (s.options, s.payload) = (m.options, m.payload);
    }
    s
}

/// Larger than one block of 64 bytes, and smaller than one message of each server.
fn body() -> Vec<u8> {
    (0..150).collect()
}

fn respond(r: &Request, ran: &mut Option<Vec<u8>>) -> Response {
    *ran = Some(r.payload.clone());
    Response::content(0, &body())
}

fn observable(r: &Request, ran: &mut Option<Vec<u8>>) -> Response {
    respond(r, ran).option(N::OBSERVE, b"")
}

fn config() -> Config {
    Config {
        max_observers: 4,
        ..trusted()
    }
}

fn endpoint(all: &[Message]) -> Seen {
    let mut s = Endpoint::<u8>::new(config(), 7);
    let mut last = seen(None, None);
    for m in all {
        let mut ran = None;
        let answer = match s.receive(1, &m.to_vec().unwrap(), 0) {
            Event::None => None,
            Event::Send(b) => Some(b),
            Event::Request(id, r) => s.complete(id, &observable(&r, &mut ran), 0).map(|a| a.1),
        };
        last = seen(ran, answer.map(|b| Message::parse(&b).unwrap()));
    }
    last
}

/// The payload is one block of RFC 9177.
fn q_block(all: &[Message]) -> Seen {
    let mut s = QServer::<u8>::new(config(), 7);
    let mut m = all[0].clone();
    if !m.payload.is_empty() {
        let len = m.payload.len() as u32;
        m = m.option(N::Q_BLOCK1, &[6]).option_uint(N::SIZE1, len);
        m = m.option(N::REQUEST_TAG, b"tag");
    }
    let mut ran = None;
    let answer = match s.receive(1, &m.to_vec().unwrap(), 0) {
        Event::None => None,
        Event::Send(b) => Some(b),
        Event::Request(id, r) => {
            s.complete(id, &observable(&r, &mut ran), 0);
            s.poll(0).pop().map(|a| a.1)
        }
    };
    seen(ran, answer.map(|b| Message::parse(&b).unwrap()))
}

/// The request and the answer are encrypted with OSCORE.
#[cfg(feature = "oscore")]
fn encrypted(all: &[Message]) -> Seen {
    use coap_verified::oscore::Context;
    let keys = |a: &[u8], b: &[u8]| Context::new(&[7; 16], b"", a, b, None).unwrap();
    let (mut client, mut server) = (keys(b"c", b"s"), keys(b"s", b"c"));
    let mut c = config();
    c.policy.recognize = vec![N::OSCORE];
    let mut s = Endpoint::<u8>::new(c, 7);
    let mut last = seen(None, None);
    for m in all {
        let (outer, mut binding) = client.protect_request(m).unwrap();
        let mut ran = None;
        let answer = match s.receive(1, &outer.to_vec().unwrap(), 0) {
            Event::None => None,
            Event::Send(b) => Some(b),
            Event::Request(id, r) => {
                let sealed = match server.open(&r, &Policy::default()) {
                    Ok((r, mut b)) => server.seal(&mut b, &observable(&r, &mut ran)),
                    Err(r) => r,
                };
                s.complete(id, &sealed, 0).map(|a| a.1)
            }
        };
        let answer = answer.map(|b| Message::parse(&b).unwrap());
        let open = |m: Message| client.unprotect_response(&mut binding, &m).unwrap_or(m);
        last = seen(ran, answer.map(open));
    }
    last
}

fn without_heap(all: &[Message]) -> Seen {
    let mut s = FixedServer::<u8, 8, 512, 2, 1024, 4>::new(7);
    let mut out = [0; 512];
    let large = |_: &fixed::Request, r: &mut fixed::Reply| r.content(0, &[1; 400]);
    let hello = con(Code::GET, 60_000, "x").to_vec().unwrap();
    let n = s.receive(1, &hello, 0, large, &mut out);
    let echo = find(&Message::parse(&out[..n]).unwrap(), N::ECHO)[0].to_vec();
    let mut last = seen(None, None);
    for m in all {
        let mut ran = None;
        let handler = |r: &fixed::Request, reply: &mut fixed::Reply| {
            ran = Some(r.payload().to_vec());
            reply.content(0, &body());
            reply.observe = Some(1);
        };
        let bytes = m.clone().option(N::ECHO, &echo).to_vec().unwrap();
        let n = s.receive(1, &bytes, 0, handler, &mut out);
        last = seen(ran, (n > 0).then(|| Message::parse(&out[..n]).unwrap()));
    }
    last
}

fn from_stream(p: &StreamPacket) -> Message {
    let mut m = Message::new(Type::Acknowledgement, p.code, 0)
        .token(p.token)
        .payload(p.payload);
    m.options = p
        .options()
        .map(|o| o.unwrap())
        .map(|o| (o.number, o.value.to_vec()))
        .collect();
    m
}

fn options(m: &Message) -> Vec<CoapOption<'_>> {
    let mut all: Vec<_> = m
        .options
        .iter()
        .map(|(number, value)| CoapOption {
            number: *number,
            value,
        })
        .collect();
    all.sort_by_key(|o| o.number);
    all
}

fn tcp(all: &[Message]) -> Seen {
    let mut c = Connection::new(
        Policy::default(),
        Limits {
            max_observers: 4,
            ..Limits::default()
        },
    );
    let mut buf = [0; 2048];
    let n = encode_tcp(Code::CSM, b"", &[], b"", &mut buf).unwrap();
    c.receive(&buf[..n]);
    assert_eq!(c.event(), None);
    c.take_output();
    let mut last = seen(None, None);
    for m in all {
        let n = encode_tcp(m.code, &m.token, &options(m), &m.payload, &mut buf).unwrap();
        c.receive(&buf[..n]);
        let mut ran = None;
        if let Some(ConnectionEvent::Request(ticket, r)) = c.event() {
            assert!(c.respond(ticket, &observable(&r, &mut ran)));
        }
        let bytes = c.take_output();
        let answer = StreamPacket::parse_tcp(&bytes, 4096).unwrap();
        last = seen(ran, answer.map(|(p, _)| from_stream(&p)));
    }
    last
}

fn one_datagram(all: &[Message]) -> Seen {
    let mut ran = None;
    let answer = match accept(&all[0].to_vec().unwrap(), &Policy::default()) {
        Incoming::Request(r) => {
            let response = respond(&r, &mut ran);
            Some(r.context.reply(&response, &Policy::default(), 9)).filter(|b| !b.is_empty())
        }
        Incoming::Reply(b) => Some(b),
        _ => None,
    };
    seen(ran, answer.map(|b| Message::parse(&b).unwrap()))
}

fn web_socket(all: &[Message]) -> Seen {
    let mut buf = [0; 2048];
    let m = &all[0];
    let n = encode_ws(m.code, &m.token, &options(m), &m.payload, &mut buf).unwrap();
    let mut ran = None;
    let answer = match accept_ws(&buf[..n], &Policy::default()) {
        Incoming::Request(r) => {
            let response = respond(&r, &mut ran);
            Some(r.context.reply(&response, &Policy::default(), 9)).filter(|b| !b.is_empty())
        }
        Incoming::Reply(b) => Some(b),
        _ => None,
    };
    seen(
        ran,
        answer.map(|b| from_stream(&StreamPacket::parse_ws(&b).unwrap())),
    )
}

type Extra = (u16, &'static [u8]);

/// One of each kind: correct, too long, too short, wrong text, unknown, critical or not.
const EXTRAS: &[Extra] = &[
    (N::IF_MATCH, b"x"),
    (N::URI_HOST, b"host"),
    (N::URI_HOST, b""),
    (N::URI_HOST, b"\xff"),
    (N::ETAG, b"12345678"),
    (N::ETAG, b"123456789"),
    (N::IF_NONE_MATCH, b""),
    (N::OBSERVE, b""),
    (N::OBSERVE, b"\x01"),
    (N::OBSERVE, b"\x02"),
    (N::OBSERVE, b"1234"),
    (N::URI_PORT, b"\x16\x33"),
    (N::URI_PORT, b"123"),
    (N::LOCATION_PATH, b"x"),
    (N::OSCORE, b""),
    (N::URI_PATH, b".."),
    (N::URI_PATH, b"\xff"),
    (N::URI_PATH, b""),
    (N::CONTENT_FORMAT, b"\x2a"),
    (N::CONTENT_FORMAT, b"123"),
    (N::MAX_AGE, b"\x01"),
    (N::URI_QUERY, b"a=b"),
    (N::URI_QUERY, b"\xff"),
    (N::HOP_LIMIT, b"\x05"),
    (N::HOP_LIMIT, b"\x00"),
    (N::HOP_LIMIT, b""),
    (N::ACCEPT, b""),
    (N::ACCEPT, b"\x2a"),
    (N::ACCEPT, b"123"),
    (N::PROXY_URI, b"coap://x"),
    (N::PROXY_SCHEME, b"coap"),
    (N::SIZE1, b"\x40"),
    (N::SIZE1, b"\x7f\xff\xff\xff"),
    (N::SIZE1, b"12345"),
    (N::NO_RESPONSE, b"\x02"),
    (N::NO_RESPONSE, b"\x08"),
    (N::NO_RESPONSE, b"\x1a"),
    (N::NO_RESPONSE, b"12"),
    (2049, b"unknown critical"),
    (2050, b"unknown elective"),
    (N::BLOCK1, b"1234"),
    (N::BLOCK2, b"1234"),
];

const METHODS: std::ops::RangeInclusive<u8> = 1..=8;

type Server = fn(&[Message]) -> Seen;

/// Differences that are permitted, with the reason. Each one must happen.
fn permitted(name: &str, all: &[Message], got: &Seen, right: &Seen) -> Option<&'static str> {
    let m = all.last().unwrap();
    let block = |n| find(m, n).first().and_then(|v| BlockValue::decode(v).ok());
    let (b1, b2) = (block(N::BLOCK1), block(N::BLOCK2));
    let later = b2.is_some_and(|b| b.num() > 0);
    let nothing_ran = got.ran.is_none() && right.ran.is_none();
    let bodiless = matches!(m.code, Code::GET | Code::DELETE);
    let size = if bodiless { 0 } else { m.payload.len() };
    let wrong = |b: BlockValue| size > 64 || b.more() && size < 64;
    if name == "encrypted" {
        let silent = right.code.is_none_or(|c| c == Code::EMPTY);
        if silent && got.ran == right.ran && !find(m, N::NO_RESPONSE).is_empty() {
            return Some("No-Response is only a wish");
        }
        let refused = got.code.is_some_and(|c| c.class == 4);
        if refused && nothing_ran && right.code.is_none() {
            return Some("the message outside is right, so its sender gets the error");
        }
        let host = find(m, N::URI_HOST);
        if refused && nothing_ran && host.iter().any(|v| v.is_empty() || v[0] == 0xff) {
            return Some("two faults: the one outside comes first");
        }
    }
    if name == "TCP" {
        if nothing_ran && b1.is_some_and(|b| b.num() > 0 && wrong(b)) {
            return Some("two faults, wrong size and wrong place: 4.00 or 4.08");
        }
        if nothing_ran && later && b1.is_some_and(|b| b.num() == 0 && b.more()) {
            return Some("a client cannot start an upload and ask for the end of the answer");
        }
        if got.code == Some(Code::REQUEST_ENTITY_INCOMPLETE) && later && m.code == Code::FETCH {
            return Some("a connection keeps the answer, so a FETCH does not run again");
        }
    }
    None
}

#[derive(Default)]
struct Report {
    different: BTreeMap<String, (usize, String)>,
    permitted: BTreeMap<&'static str, usize>,
}

fn compare(all: &[Message], report: &mut Report) {
    let m = all.last().unwrap();
    let right = endpoint(all);
    let block = |n| find(m, n).first().and_then(|v| BlockValue::decode(v).ok());
    // Some keep nothing between two requests.
    let without_memory = all.len() == 1
        && block(N::BLOCK1).is_none_or(|b| !b.more() && b.num() == 0)
        && block(N::BLOCK2).is_none_or(|b| b.num() == 0);
    let confirmable = m.msg_type == Type::Confirmable;
    let mut servers: Vec<(&str, Server)> = vec![("without heap", without_heap)];
    if confirmable {
        servers.push(("TCP", tcp));
    }
    if without_memory {
        servers.push(("one datagram", one_datagram));
        if confirmable {
            servers.push(("WebSocket", web_socket));
        }
        let mixed = [N::BLOCK1, N::BLOCK2, N::SIZE1];
        if !m.options.iter().any(|(n, _)| mixed.contains(n)) {
            servers.push(("Q-Block", q_block));
        }
        #[cfg(feature = "oscore")]
        if find(m, N::OSCORE).is_empty() {
            servers.push(("encrypted", encrypted));
        }
    }
    for (name, server) in servers {
        let (got, mut right) = (server(all), right.clone());
        if matches!(name, "one datagram" | "WebSocket") {
            // Here the program decides about observations.
            right.options.retain(|(n, _)| *n != N::OBSERVE);
        }
        let mut got = got;
        if matches!(name, "TCP" | "WebSocket") {
            (got.msg_type, right.msg_type) = (None, None);
            // There are no empty acknowledgements.
            right.code = right.code.filter(|c| *c != Code::EMPTY);
        }
        if got == right {
            continue;
        }
        if let Some(reason) = permitted(name, all, &got, &right) {
            *report.permitted.entry(reason).or_default() += 1;
            continue;
        }
        let text = |s: &Seen| {
            let code = s.code.map_or("nothing".into(), |c| c.to_string());
            let ran = s.ran.as_ref().map(Vec::len);
            format!(
                "{code} type {:?} token {:?} {:?}, ran {ran:?}",
                s.msg_type, s.token, s.options
            )
        };
        let key = format!("{name}: {}\n     Endpoint: {}", text(&got), text(&right));
        let example = (0, format!("{all:?}"));
        report.different.entry(key).or_insert(example).0 += 1;
    }
}

impl Report {
    fn check(self, permitted: usize) {
        for (what, (count, example)) in &self.different {
            println!("{count} x {what}\n     {example}");
        }
        assert!(
            self.different.is_empty(),
            "{} differences",
            self.different.len()
        );
        assert_eq!(self.permitted.len(), permitted, "{:?}", self.permitted);
    }
}

#[test]
fn blocks_with_each_method_and_payload() {
    let mut report = Report::default();
    let block = |num, more| BlockValue::new(num, more, 2).unwrap();
    let blocks = [
        None,
        Some((0, true)),
        Some((0, false)),
        Some((1, true)),
        Some((1, false)),
    ];
    for code in METHODS {
        for msg_type in [Type::Confirmable, Type::NonConfirmable] {
            for b1 in blocks {
                for b2 in blocks {
                    for len in [0, 1, 63, 64, 65] {
                        for first in [false, true] {
                            let code = Code::new(0, code).unwrap();
                            let new = |mid| {
                                let mut m = con(code, mid, "x").token(&[mid as u8]);
                                m.msg_type = msg_type;
                                m
                            };
                            let mut m = new(2).payload(&vec![7; len]);
                            if let Some((num, more)) = b1 {
                                m = m.option(N::BLOCK1, block(num, more).encode(&mut [0; 4]));
                            }
                            if let Some((num, more)) = b2 {
                                m = m.option(N::BLOCK2, block(num, more).encode(&mut [0; 4]));
                            }
                            let mut all = vec![m];
                            if first {
                                let start = block(0, true);
                                let start = start.encode(&mut [0; 4]).to_vec();
                                all.insert(0, new(1).payload(&[8; 64]).option(N::BLOCK1, &start));
                            }
                            compare(&all, &mut report);
                        }
                    }
                }
            }
        }
    }
    report.check(if cfg!(feature = "oscore") { 4 } else { 3 });
}

#[test]
fn two_options_with_each_method() {
    let mut report = Report::default();
    for code in METHODS {
        for msg_type in [Type::Confirmable, Type::NonConfirmable] {
            for (i, a) in EXTRAS.iter().enumerate() {
                for b in EXTRAS[i..].iter().map(Some).chain([None]) {
                    let code = Code::new(0, code).unwrap();
                    let mut m = con(code, 2, "x").token(b"t").payload(b"abc");
                    m.msg_type = msg_type;
                    for (number, value) in [Some(a), b].into_iter().flatten() {
                        m = m.option(*number, value);
                    }
                    compare(&[m], &mut report);
                }
            }
        }
    }
    report.check(if cfg!(feature = "oscore") { 3 } else { 0 });
}

/// A client can leave out the payload when it asks for the next part of the answer (RFC 7959 section
/// 3.3), and aiocoap does. The part must not come from a FETCH with an empty query.
#[test]
fn the_parts_of_a_fetch_come_from_one_query() {
    let ask = |mid, num| {
        let block = BlockValue::new(num, false, 2).unwrap();
        con(Code::FETCH, mid, "x").option(N::BLOCK2, block.encode(&mut [0; 4]))
    };
    #[allow(unused_mut)]
    let mut servers = vec![endpoint, without_heap, tcp];
    #[cfg(feature = "oscore")]
    servers.push(encrypted);
    for (i, server) in servers.into_iter().enumerate() {
        let got = server(&[ask(1, 0).payload(b"query"), ask(2, 1)]);
        assert_eq!((got.ran, &got.payload[..]), (None, &body()[64..128]), "{i}");
        // Without the first request, nothing to continue.
        let got = server(&[ask(2, 1)]);
        assert_eq!(
            (got.ran, got.code),
            (None, Some(Code::REQUEST_ENTITY_INCOMPLETE)),
            "{i}"
        );
    }
}

/// The same for the parts of a notification.
#[test]
fn the_parts_of_a_notification_of_a_fetch() {
    let mut s = Endpoint::<u8>::new(config(), 7);
    let block = |num| {
        BlockValue::new(num, false, 2)
            .unwrap()
            .encode(&mut [0; 4])
            .to_vec()
    };
    let m = con(Code::FETCH, 1, "x")
        .payload(b"query")
        .option(N::BLOCK2, &block(0));
    let m = m.option(N::OBSERVE, b"").to_vec().unwrap();
    let Event::Request(id, r) = s.receive(1, &m, 0) else {
        panic!()
    };
    s.complete(id, &observable(&r, &mut None), 0).unwrap();
    let observer = s.observers().next().unwrap().0;
    s.notify(observer, &Response::content(0, &[9; 150]), 1)
        .unwrap();
    let m = con(Code::FETCH, 2, "x").option(N::BLOCK2, &block(1));
    let Event::Send(b) = s.receive(1, &m.to_vec().unwrap(), 2) else {
        panic!()
    };
    assert_eq!(Message::parse(&b).unwrap().payload, [9; 64]);
}
