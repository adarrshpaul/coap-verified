//! The same answers for each client: over UDP, over TCP and with Q-Block. Like `servers_agree.rs`,
//! this tries each combination of the values that matter.

use std::collections::BTreeMap;

use coap_verified::client::{Client, ClientEvent};
use coap_verified::connection::{Connection, ConnectionEvent, Limits};
use coap_verified::qblock::{QEvent, QRequest};
use coap_verified::server::{Policy, Response};
use coap_verified::stream::{encode_tcp, StreamPacket};
use coap_verified::*;
use OptionNumber as N;

#[derive(Debug, PartialEq, Clone)]
enum Got {
    Response(Code, Vec<(u16, Vec<u8>)>, Vec<u8>),
    Failed,
    /// It asked for the next part.
    Asks,
    /// It waits for a better answer.
    Waits,
}

fn response(r: Response) -> Got {
    let mut options = r.options;
    options.sort();
    Got::Response(r.code, options, r.payload)
}

fn udp(request: &Message, answer: &Message) -> Got {
    let mut c = Client::new(1, 4096);
    c.send(request.clone(), 0);
    let sent = Message::parse(&c.transmit().unwrap()).unwrap();
    let mut m = answer.clone().token(&sent.token);
    m.message_id = sent.message_id;
    c.receive(&m.to_vec().unwrap(), 1);
    match c.event() {
        Some(ClientEvent::Response(_, r)) => response(r),
        Some(_) => Got::Failed,
        None if c.transmit().is_some() => Got::Asks,
        None => Got::Waits,
    }
}

fn tcp(request: &Message, answer: &Message) -> Got {
    let mut c = Connection::new(Policy::default(), Limits::default());
    let mut buf = [0; 2048];
    let n = encode_tcp(
        Code::CSM,
        b"",
        &[CoapOption {
            number: 4,
            value: b"",
        }],
        b"",
        &mut buf,
    );
    c.receive(&buf[..n.unwrap()]);
    assert_eq!(c.event(), None);
    c.take_output();
    c.request(request.clone()).unwrap();
    let bytes = c.take_output();
    let (sent, _) = StreamPacket::parse_tcp(&bytes, 4096).unwrap().unwrap();
    let mut options: Vec<_> = answer.options.iter().collect();
    options.sort_by_key(|o| o.0);
    let options: Vec<_> = options
        .iter()
        .map(|(number, value)| CoapOption {
            number: *number,
            value,
        })
        .collect();
    let n = encode_tcp(answer.code, sent.token, &options, &answer.payload, &mut buf).unwrap();
    c.receive(&buf[..n]);
    match c.event() {
        Some(ConnectionEvent::Response(_, r)) => response(r),
        Some(_) => Got::Failed,
        None if !c.take_output().is_empty() => Got::Asks,
        None => Got::Waits,
    }
}

fn q_block(request: &Message, answer: &Message) -> Got {
    let mut c = QRequest::new(request.clone(), 1, 4096, 0);
    let sent = Message::parse(&c.transmit(0).unwrap()).unwrap();
    let mut m = answer.clone().token(&sent.token);
    m.msg_type = Type::NonConfirmable;
    c.receive(&m.to_vec().unwrap(), 1);
    match c.event() {
        Some(QEvent::Response(r)) => response(r),
        Some(_) => Got::Failed,
        None => Got::Waits,
    }
}

const OPTIONS: &[(u16, &[u8])] = &[
    (N::IF_MATCH, b"x"),
    (N::URI_HOST, b"host"),
    (N::ETAG, b"12345678"),
    (N::ETAG, b"123456789"),
    (N::OBSERVE, b"\x01"),
    (N::OBSERVE, b"1234"),
    (N::URI_PORT, b"\x16"),
    (N::LOCATION_PATH, b"x"),
    (N::OSCORE, b""),
    (N::URI_PATH, b"x"),
    (N::CONTENT_FORMAT, b"\x2a"),
    (N::CONTENT_FORMAT, b"123"),
    (N::MAX_AGE, b"\x01"),
    (N::MAX_AGE, b"12345"),
    (N::ACCEPT, b""),
    (N::LOCATION_QUERY, b"x"),
    (N::BLOCK2, b"\x02"),
    (N::BLOCK2, b"\x0a"),
    (N::BLOCK2, b"\x12"),
    (N::BLOCK2, b"\x1a"),
    (N::BLOCK2, b"\x07"),
    (N::BLOCK2, b"\x0f"),
    (N::BLOCK2, b"1234"),
    (N::BLOCK1, b"\x02"),
    (N::BLOCK1, b"\x0a"),
    (N::BLOCK1, b"1234"),
    (N::SIZE1, b"\x40"),
    (N::SIZE2, b"\x40"),
    (N::SIZE2, b"12345"),
    (2049, b"unknown critical"),
    (2050, b"unknown elective"),
];

#[test]
fn each_answer_with_two_options() {
    let (mut different, mut late) = (BTreeMap::new(), 0);
    let codes = [201, 202, 203, 204, 205, 231, 400, 404, 408, 413, 503];
    for method in [Code::GET, Code::POST] {
        let request = Message::new(Type::Confirmable, method, 0).option(N::URI_PATH, b"x");
        for code in codes {
            for len in [0, 5, 64, 65] {
                for (i, a) in OPTIONS.iter().enumerate() {
                    for b in OPTIONS[i..].iter().map(Some).chain([None]) {
                        let code = Code::new((code / 100) as u8, (code % 100) as u8).unwrap();
                        let mut m =
                            Message::new(Type::Acknowledgement, code, 0).payload(&vec![7; len]);
                        for (n, v) in [Some(a), b].into_iter().flatten() {
                            m = m.option(*n, v);
                        }
                        let right = udp(&request, &m);
                        let mut others = vec![("TCP", tcp(&request, &m))];
                        if !m
                            .options
                            .iter()
                            .any(|(n, _)| matches!(*n, N::BLOCK1 | N::BLOCK2))
                        {
                            others.push(("Q-Block", q_block(&request, &m)));
                        }
                        for (name, got) in others {
                            let part = m.options.iter().find(|(n, _)| *n == N::BLOCK2);
                            let later = part.is_some_and(|(_, v)| v[0] >> 4 > 0);
                            // Over UDP an old message can arrive late.
                            if (&got, &right, later) == (&Got::Failed, &Got::Waits, true)
                                // Size 7 exists only over TCP: many blocks in one message.
                                || name == "TCP" && part.is_some_and(|(_, v)| v[0] & 7 == 7)
                                || (&got, code) == (&Got::Waits, Code::CONTINUE)
                            {
                                late += 1;
                                continue;
                            }
                            if got != right {
                                let kind = |g: &Got| match g {
                                    Got::Response(c, o, p) => format!(
                                        "{c} {:?} {}",
                                        o.iter().map(|o| o.0).collect::<Vec<_>>(),
                                        p.len()
                                    ),
                                    g => format!("{g:?}"),
                                };
                                let short =
                                    |g: &Got| kind(g).split(' ').next().unwrap().to_string();
                                let key =
                                    format!("{name}: {}, UDP: {}", short(&got), short(&right));
                                let e = different.entry(key).or_insert((0, vec![]));
                                e.0 += 1;
                                e.1.push(format!(
                                    "{method} -> {code} {:?} {len}: {} / {}",
                                    m.options,
                                    kind(&got),
                                    kind(&right)
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    for (what, (count, examples)) in &different {
        println!("{count} x {what}");
        for e in examples.iter().step_by(examples.len().div_ceil(6)) {
            println!("     {e}");
        }
    }
    assert!(different.is_empty(), "{} differences", different.len());
    assert!(late > 0);
}
