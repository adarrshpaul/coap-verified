//! The heap-free server: no panic, no large answer to an address without proof, and no
//! repetition runs a request that changes something.
#![no_main]
use std::collections::HashMap;

use coap_verified::fixed::{FixedServer, Reply, Request};
use coap_verified::{CoapPacket, Code, Message, Type};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut server = FixedServer::<u8, 6, 200, 2, 300, 3>::new(1);
    let (mut rest, mut now, mut out) = (data, 0u64, [0; 200]);
    let mut ran: HashMap<(u8, u16), u64> = HashMap::new();
    while let [what, len, tail @ ..] = rest {
        let (bytes, tail) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = tail;
        let peer = what % 3;
        let handler = |r: &Request, reply: &mut Reply| {
            let p = r.packet();
            if !matches!(p.code, Code::GET | Code::FETCH) {
                let life = if p.msg_type == Type::Confirmable {
                    247_000
                } else {
                    145_000
                };
                let before = ran.insert((peer, p.message_id.0), now + life);
                assert!(before.is_none_or(|until| until <= now), "ran again");
            }
            reply.observe = Some(1);
            reply.write(r.payload());
            for _ in 0..what >> 5 {
                reply.write(&[7; 50]);
            }
        };
        let n = server.receive(peer, bytes, now, handler, &mut out);
        if n > 0 {
            Message::parse(&out[..n]).expect("we sent a bad message");
            let token = CoapPacket::parse(&out[..n]).map_or(0, |p| p.token.len());
            // Nobody in this test can know a valid proof.
            assert!(n <= 136 + token, "{n} bytes to an address without proof");
        }
        now += u64::from(what >> 3) * 1000;
        server.changed(1);
        assert!(
            server.poll(now, |_, _| {}, &mut out).is_none(),
            "observer without proof"
        );
    }
});
