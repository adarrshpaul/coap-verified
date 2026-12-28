//! Places where protocol code often breaks: clocks that jump, the largest numbers, text that is
//! not text, and clients that change their address.

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::fixed::{self, FixedServer};
use coap_verified::qblock::QServer;
use coap_verified::server::{accept, Incoming, Policy, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

fn get(mid: u16) -> Message {
    Message::new(Type::Confirmable, Code::GET, mid).option(N::URI_PATH, b"x")
}

fn trusting() -> Endpoint<u8> {
    let config = Config {
        verify_addresses: false,
        max_observers: 10,
        ..Config::default()
    };
    Endpoint::new(config, 1)
}

/// The clock must be monotonic. If it is not, messages can be late, but nothing breaks and
/// nothing stays for ever.
#[test]
fn a_clock_that_jumps_back_breaks_nothing() {
    let (mut server, mut client) = (trusting(), Client::new(1, 10_000));
    let mut now = 10_000_000;
    let mut answers = 0;
    // The emulator of CI needs a second or more for each round.
    let rounds = if cfg!(miri) { 20 } else { 200 };
    for round in 0..rounds {
        client.send(get(0), now);
        // One hour back, then forward again.
        now = if round % 2 == 0 {
            now - 3_600_000
        } else {
            now + 3_700_000
        };
        for _ in 0..20 {
            while let Some(b) = client.transmit() {
                match server.receive(1, &b, now) {
                    Event::Request(id, _) => {
                        let r = Response::content(0, &[1; 3000]);
                        if let Some((_, b)) = server.complete(id, &r, now) {
                            client.receive(&b, now);
                        }
                    }
                    Event::Send(b) => client.receive(&b, now),
                    Event::None => {}
                }
            }
            now += 3_000;
            client.poll(now);
            for (_, b) in server.poll(now) {
                client.receive(&b, now);
            }
        }
        while let Some(e) = client.event() {
            answers += u32::from(matches!(e, ClientEvent::Response(..)));
        }
    }
    assert_eq!(answers, rounds);
    while let Some(at) = server.next_deadline() {
        server.poll(at);
    }
    assert!(server.is_empty());
}

fn hundred(_: &fixed::Request, r: &mut fixed::Reply) {
    r.content(0, &[1; 100]);
}

/// Block number 2^20 - 1 with 1024 bytes is at 1 GiB. All servers must refuse it without
/// memory for it, also with 32-bit addresses.
#[test]
fn the_largest_block_number_is_refused_everywhere() {
    for number in [N::BLOCK1, N::BLOCK2, N::Q_BLOCK1, N::Q_BLOCK2] {
        for szx in 0..8u32 {
            for more in [0, 8] {
                for num in [7, 0x7_ffff, 0xf_ffff] {
                    let value = num << 4 | more | szx;
                    for code in [Code::GET, Code::PUT] {
                        let mut m = get(1).option_uint(number, value).payload(&[1; 16]);
                        m.code = code;
                        m = m
                            .option_uint(N::SIZE1, u32::MAX)
                            .option(N::REQUEST_TAG, b"1");
                        let bytes = m.to_vec().unwrap();
                        let big = Response::content(0, &[1; 100]);
                        let bad = |b: &[u8]| {
                            let code = Message::parse(b).unwrap().code;
                            assert!(code.class != 2, "{number} {value:#x}: {code}");
                        };

                        let mut e = trusting();
                        match e.receive(1, &bytes, 0) {
                            Event::Request(id, _) => bad(&e.complete(id, &big, 0).unwrap().1),
                            Event::Send(b) => bad(&b),
                            Event::None => {}
                        }
                        let config = Config::default();
                        let mut q = QServer::<u8>::new(config, 1);
                        q.endpoint().trust(1, 0);
                        match q.receive(1, &bytes, 0) {
                            Event::Request(id, _) => q.complete(id, &big, 0),
                            Event::Send(b) => bad(&b),
                            Event::None => {}
                        }
                        q.poll(0).iter().for_each(|(_, b)| bad(b));
                        let mut f = FixedServer::<u8, 4, 256, 2, 256, 1>::new(1);
                        let mut out = [0; 256];
                        let len = f.receive(1, &bytes, 0, hundred, &mut out);
                        bad(&out[..len]);
                        match accept(&bytes, &Policy::default()) {
                            Incoming::Request(r) => {
                                bad(&r.context.reply(&big, &Policy::default(), 1));
                            }
                            Incoming::Reply(b) => bad(&b),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

/// Two programs on the way must not read the same path in two ways.
#[test]
fn text_options_must_be_correct_utf_8() {
    let bad: [&[u8]; 7] = [
        b"\xc0\xaf",         // A long form of "/"
        b"\xc0\x80",         // A long form of NUL
        b"\xe0\x80\xae",     // A long form of "."
        b"\xed\xa0\x80",     // Half of a surrogate pair
        b"\xf4\x90\x80\x80", // Above the last character
        b"\xff",
        b"a\xe2\x82", // Cut
    ];
    for value in bad {
        for number in [N::URI_PATH, N::URI_QUERY, N::URI_HOST] {
            let m = Message::new(Type::Confirmable, Code::GET, 1).option(number, value);
            let Incoming::Reply(b) = accept(&m.to_vec().unwrap(), &Policy::default()) else {
                panic!("{number} {value:x?} was accepted")
            };
            assert_eq!(Message::parse(&b).unwrap().code, Code::BAD_REQUEST);
        }
    }
    // NUL and "/" are correct characters. The handler gets them as they are, in one segment.
    let m = Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"a/\0b");
    let Incoming::Request(r) = accept(&m.to_vec().unwrap(), &Policy::default()) else {
        panic!()
    };
    assert_eq!(r.path(), ["a/\0b"]);
}

/// RFC 7252 section 3.2: a receiver must accept zeros at the start of a number.
#[test]
fn numbers_with_zeros_at_the_start_have_the_same_meaning() {
    let mut e = trusting();
    let m = get(1).option(N::ACCEPT, &[0, 50]);
    let Event::Request(id, r) = e.receive(1, &m.to_vec().unwrap(), 0) else {
        panic!()
    };
    assert_eq!(r.option_uint(N::ACCEPT), Some(50));
    let (_, b) = e.complete(id, &Response::content(50, b"{}"), 0).unwrap();
    assert_eq!(Message::parse(&b).unwrap().code, Code::CONTENT);
}

/// The router gives the client a new port in the middle of an upload.
#[test]
fn an_upload_cannot_continue_from_a_different_address() {
    let mut e = trusting();
    let block = |mid, num: u32, more: bool| {
        let mut m = get(mid).option_uint(N::BLOCK1, num << 4 | u32::from(more) << 3);
        m.code = Code::PUT;
        m.payload(&[num as u8; 16]).to_vec().unwrap()
    };
    let code = |e: Event| match e {
        Event::Send(b) => Message::parse(&b).unwrap().code,
        other => panic!("{other:?}"),
    };
    assert_eq!(code(e.receive(1, &block(1, 0, true), 0)), Code::CONTINUE);
    let other = e.receive(2, &block(2, 1, false), 0);
    assert_eq!(code(other), Code::REQUEST_ENTITY_INCOMPLETE);
    // The old address can still finish.
    let Event::Request(_, r) = e.receive(1, &block(2, 1, false), 0) else {
        panic!()
    };
    assert_eq!(r.payload, [[0; 16], [1; 16]].concat());
}
