//! A hostile peer on a TCP connection. The fuzzer chooses each message, each cut and our answers.
#![no_main]
use coap_verified::connection::{Connection, ConnectionEvent, Limits};
use coap_verified::server::{Policy, Response};
use coap_verified::stream::{encode_tcp, StreamPacket};
use coap_verified::{decode_uint, CoapOption, Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut data = data.iter().copied();
    let mut byte = || data.next();
    let limits = Limits {
        max_body: 4000,
        max_requests: 3,
        max_observers: 2,
        max_output: 9000,
        ..Limits::default()
    };
    let max_message = limits.max_message;
    let mut c = Connection::new(Policy::default(), limits);
    let mut peer_max = 1152usize;
    // What the connection got and we did not read yet.
    let mut sent = Vec::new();
    let (mut tickets, mut ids, mut token) = (Vec::new(), Vec::new(), vec![0; 8]);
    if byte().is_some_and(|b| b & 1 == 0) {
        feed(&mut c, &mut sent, &[0x00, 0xe1]);
    }
    while let Some(op) = byte() {
        match op % 8 {
            0 => {
                let raw: Vec<u8> = (0..byte().unwrap_or(0)).map_while(|_| byte()).collect();
                feed(&mut c, &mut sent, &raw);
            }
            1 => {
                let size = usize::from(byte().unwrap_or(0)) * 32;
                let value = (size as u32).to_be_bytes();
                let options = [
                    CoapOption {
                        number: 2,
                        value: &value,
                    },
                    CoapOption {
                        number: 4,
                        value: b"",
                    },
                ];
                let mut out = [0; 32];
                let n = encode_tcp(Code::CSM, b"", &options, b"", &mut out).unwrap();
                if c.wants_read() {
                    feed(&mut c, &mut sent, &out[..n]);
                }
            }
            2 => {
                let payload = vec![1; usize::from(byte().unwrap_or(0)) * 32];
                let code = if payload.is_empty() {
                    Code::GET
                } else {
                    Code::PUT
                };
                let mut m = Message::new(Type::Confirmable, code, 0).payload(&payload);
                if op & 8 != 0 {
                    m = m.option(N::OBSERVE, b"");
                }
                ids.extend(c.request(m).ok());
            }
            3 => {
                if let Some(id) = ids.pop() {
                    c.cancel(id);
                }
            }
            4 => {
                let r = Response::content(0, &vec![2; usize::from(byte().unwrap_or(0)) * 64])
                    .option(N::OBSERVE, b"");
                if let Some(t) = tickets.pop() {
                    c.respond(t, &r);
                }
                // A client has one observation for each token.
                let mut tokens: Vec<_> = c.observers().map(|(_, r)| r.context.token()).collect();
                tokens.sort_unstable();
                assert!(tokens.windows(2).all(|t| t[0] != t[1]));
                let all: Vec<_> = c.observers().map(|(t, _)| t).collect();
                assert!(all.len() <= 2);
                for t in all {
                    c.notify(t, &r);
                }
            }
            _ => {
                let codes = [
                    Code::GET,
                    Code::PUT,
                    Code::CONTENT,
                    Code::CONTINUE,
                    Code::CHANGED,
                    Code::FETCH,
                    Code::PING,
                    Code::RELEASE,
                ];
                let code = codes[usize::from(op >> 3 & 7)];
                let [b1, b2, flags] = [(); 3].map(|()| byte().unwrap_or(0));
                let (block1, block2) = ([b1], [b2]);
                let mut options = Vec::new();
                for (bit, number, value) in [
                    (1, N::OBSERVE, &b"\x01"[..usize::from(flags >> 3 & 1)]),
                    (2, N::BLOCK2, &block2[..]),
                    (4, N::BLOCK1, &block1[..]),
                ] {
                    if flags & bit != 0 {
                        options.push(CoapOption { number, value });
                    }
                }
                let payload = vec![3; [0, 16, 1024, 2048][usize::from(flags >> 6)]];
                let mut out = vec![0; 2200];
                let t = if code.is_request() {
                    &token[..1]
                } else {
                    &token[..]
                };
                let n = encode_tcp(code, t, &options, &payload, &mut out).unwrap();
                if c.wants_read() {
                    feed(&mut c, &mut sent, &out[..n]);
                }
            }
        }
        // Any bytes can hold a CSM with a new limit, also the raw ones and in several parts.
        while let Ok(Some((p, used))) = StreamPacket::parse_tcp(&sent, max_message) {
            if p.code == Code::CSM {
                let size = p.options().flatten().find(|o| o.number == 2);
                let size = size.and_then(|o| decode_uint(o.value)).unwrap_or(0);
                peer_max = peer_max.max(size as usize);
            }
            sent.drain(..used);
        }
        while let Some(event) = c.event() {
            match event {
                ConnectionEvent::Request(t, r) => {
                    assert!(r.payload.len() <= 8448);
                    tickets.push(t);
                }
                ConnectionEvent::Response(_, r) => assert!(r.payload.len() <= 8448),
                _ => {}
            }
        }
        if op & 0x80 == 0 {
            // Everything that we write is correct and obeys the limit of the peer.
            let bytes = c.take_output();
            let mut at = 0;
            while let Some((p, used)) = StreamPacket::parse_tcp(&bytes[at..], usize::MAX).unwrap() {
                if !p.code.is_signaling() {
                    assert!(used <= peer_max);
                }
                if p.code.is_request() {
                    token = p.token.to_vec();
                }
                at += used;
            }
            assert_eq!(at, bytes.len());
        }
    }
});

fn feed(c: &mut Connection, sent: &mut Vec<u8>, bytes: &[u8]) {
    c.receive(bytes);
    sent.extend_from_slice(bytes);
}
