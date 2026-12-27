//! Pairs of requests that mean the same: one also has options that the server does not know and
//! must ignore (RFC 7252 section 5.4.1). Both servers must send the same bytes, so this test needs
//! no list of correct answers.

use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::server::Response;
use coap_verified::{BlockValue, Code, Message, OptionNumber as N, Type};

fn answer(server: &mut Endpoint<u64>, peer: u64, message: &Message) -> Option<Vec<u8>> {
    match server.receive(peer, &message.to_vec().unwrap(), 0) {
        Event::None => None,
        Event::Send(bytes) => Some(bytes),
        Event::Request(id, request) => {
            let len = request.payload.len();
            let large = request.path().join("/") == "large";
            let size = if large { 3000 } else { 5 + len % 7 };
            let r = Response::new(Code::CONTENT).payload(&vec![len as u8; size]);
            server.complete(id, &r, 0).map(|(_, bytes)| bytes)
        }
    }
}

#[test]
fn unknown_elective_options_change_nothing() {
    let new = || {
        let config = Config {
            verify_addresses: false,
            ..Config::default()
        };
        Endpoint::<u64>::new(config, 9)
    };
    let mut codes = std::collections::BTreeMap::new();
    for seed in 1..=4000u64 {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 11) % n
        };
        let (mut one, mut other) = (new(), new());
        for mid in 0..25u16 {
            let methods = [Code::GET, Code::PUT, Code::POST, Code::FETCH, Code::DELETE];
            let kind = [Type::Confirmable, Type::NonConfirmable][usize::from(below(4) == 0)];
            let mut m = Message::new(kind, methods[below(5) as usize], mid)
                .token(&mid.to_be_bytes())
                .option(N::URI_PATH, [&b"small"[..], b"large"][below(2) as usize]);
            if below(3) == 0 {
                let block = BlockValue::new(below(3) as u32, false, below(7) as u8).unwrap();
                m = m.option(N::BLOCK2, block.encode(&mut [0; 4]));
            }
            let mut len = below(3) * 20;
            if below(3) == 0 {
                let block = BlockValue::new(below(3) as u32, below(2) == 0, 2).unwrap();
                m = m.option(N::BLOCK1, block.encode(&mut [0; 4]));
                len = if block.more() { 64 } else { below(65) };
            }
            m = m.payload(&vec![7; len as usize]);
            let twin = m.clone().option(2000, b"unknown").option(65_000, b"");
            let peer = below(2);
            let expected = answer(&mut one, peer, &m);
            assert_eq!(
                answer(&mut other, peer, &twin),
                expected,
                "seed {seed}, {m:?}"
            );
            let code = expected.map(|b| Message::parse(&b).unwrap().code.to_u8());
            *codes.entry(code).or_insert(0) += 1;
        }
    }
    assert!(codes.len() >= 4, "different kinds of answers: {codes:?}");
}
