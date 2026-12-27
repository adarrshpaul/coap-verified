//! A hostile server answers our client. The fuzzer chooses each field of each answer.
#![no_main]
use coap_verified::client::{Client, ClientEvent};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut data = data.iter().copied();
    let mut byte = || data.next();
    let Some(kind) = byte() else { return };
    let mut request = Message::new(Type::Confirmable, Code::GET, 0).option(N::URI_PATH, b"x");
    match kind % 3 {
        1 => request = request.option(N::OBSERVE, b""),
        2 => {
            request.code = Code::PUT;
            request = request.payload(&[7; 3000]);
        }
        _ => {}
    }
    let mut client = Client::new(1, 4096);
    let id = client.send(request, 0);
    // This one waits for its turn. Until the client sends it, nothing can be its answer.
    let second = client.send(Message::new(Type::Confirmable, Code::GET, 0), 0);
    let (mut now, mut ended, mut second_ended, mut second_sent) = (0, false, false, false);
    let mut last = Message::parse(&client.transmit().unwrap()).unwrap();

    while let Some(op) = byte() {
        if op % 8 == 0 {
            now += u64::from(byte().unwrap_or(0)) * 500;
            client.poll(now);
        } else if op % 8 == 1 {
            let raw: Vec<u8> = (0..byte().unwrap_or(0)).map_while(|_| byte()).collect();
            client.receive(&raw, now);
        } else {
            let t = [
                Type::Acknowledgement,
                Type::Confirmable,
                Type::NonConfirmable,
                Type::Reset,
            ][usize::from(op >> 3 & 3)];
            let codes = [
                Code::CONTENT,
                Code::CONTINUE,
                Code::CHANGED,
                Code::UNAUTHORIZED,
            ];
            let code = codes[usize::from(op >> 5 & 3)];
            let mid = if t == Type::Acknowledgement || t == Type::Reset {
                last.message_id.0
            } else {
                u16::from(byte().unwrap_or(0))
            };
            let mut m = Message::new(t, code, mid);
            if t == Type::Reset || op >> 7 == 1 {
                m.code = Code::EMPTY;
            } else {
                m = m.token(&last.token);
                for number in [N::ETAG, N::OBSERVE, N::BLOCK2, N::BLOCK1, N::ECHO] {
                    let choice = byte().unwrap_or(0);
                    if choice & 1 == 1 {
                        m = m.option(number, &[choice >> 1]);
                    }
                }
                let size = [0, 1, 16, 64, 512, 1024][usize::from(byte().unwrap_or(0) % 6)];
                m = m.payload(&vec![1; size]);
            }
            client.receive(&m.to_vec().unwrap(), now);
        }
        while let Some(sent) = client.transmit() {
            let m = Message::parse(&sent).expect("we sent a bad message");
            if m.code.is_request() {
                second_sent |= m.options.iter().all(|(n, _)| *n != N::URI_PATH);
                last = m;
            }
        }
        while let Some(event) = client.event() {
            let of = match &event {
                ClientEvent::Response(i, _)
                | ClientEvent::Rejected(i)
                | ClientEvent::Failed(i)
                | ClientEvent::TimedOut(i)
                | ClientEvent::Stale(i) => *i,
            };
            if of == second {
                assert!(second_sent, "an answer to a request that nobody sent");
                assert!(!second_ended, "an event after the end: {event:?}");
                second_ended = true;
                continue;
            }
            assert!(!ended, "an event after the end: {event:?}");
            match event {
                ClientEvent::Response(i, r) => {
                    assert_eq!(i, id);
                    assert!(r.payload.len() <= 4096, "larger than max_body");
                    ended = !r.options.iter().any(|(n, _)| *n == N::OBSERVE);
                }
                ClientEvent::Stale(i) => assert_eq!(i, id),
                _ => ended = true,
            }
        }
    }
    // Without more answers, the client gives up in a limited time.
    for _ in 0..20 {
        let Some(at) = client.next_deadline() else {
            return;
        };
        client.poll(at);
    }
    panic!("the client never gives up");
});
