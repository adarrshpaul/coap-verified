#![no_main]

use coap_verified::connection::{Connection, ConnectionEvent, Limits};
use coap_verified::message::{Code, Type};
use coap_verified::option::OptionNumber as N;
use coap_verified::owned::Message;
use coap_verified::server::{Policy, Response};
use coap_verified::stream::StreamPacket;
use libfuzzer_sys::fuzz_target;

fn step_byte(data: &[u8], cursor: &mut usize) -> Option<u8> {
    let b = *data.get(*cursor)?;
    *cursor += 1;
    Some(b)
}

fn step_slice<'a>(data: &'a [u8], cursor: &mut usize, len: usize) -> &'a [u8] {
    let end = data.len().min((*cursor).saturating_add(len));
    let out = &data[*cursor..end];
    *cursor = end;
    out
}

fn check_frames(conn: &mut Connection) {
    for frame in conn.take_frames() {
        assert!(!frame.is_empty());
        assert_eq!(frame[0] >> 4, 0, "outbound WS frame MUST keep Len=0");
        assert!(StreamPacket::parse_ws(&frame).is_ok());
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let max_message = 1152 + (usize::from(data[0]) << 4);
    let limits = Limits {
        max_message,
        max_body: 4096 + (usize::from(data[1]) << 6),
        max_requests: (usize::from(data[2]) & 7).max(1),
        max_observers: usize::from(data[3]) & 3,
        max_output: 2048,
    };
    let mut c = Connection::new_ws(Policy::default(), limits);
    let mut tickets = Vec::new();
    let mut requests = Vec::new();
    let mut cursor = 4;

    while let Some(op) = step_byte(data, &mut cursor) {
        match op % 8 {
            0 => {
                // Arbitrary inbound WebSocket binary frame (including bad Len nibble, pre-CSM, empty, malformed).
                let len = usize::from(step_byte(data, &mut cursor).unwrap_or(0));
                let frame = step_slice(data, &mut cursor, len);
                c.receive(frame);
            }
            1 => {
                // Oversized inbound frame without needing huge fuzzer input bytes.
                let extra = usize::from(step_byte(data, &mut cursor).unwrap_or(1));
                let oversize = vec![0u8; max_message.saturating_add(extra)];
                c.receive(&oversize);
            }
            2 => {
                let len = usize::from(step_byte(data, &mut cursor).unwrap_or(0) & 31);
                let payload = step_slice(data, &mut cursor, len);
                let mut msg = Message::new(Type::Confirmable, Code::PUT, 0);
                if op & 8 != 0 {
                    msg = msg.option(N::OBSERVE, &[]);
                }
                msg = msg.option(N::URI_PATH, b"fuzz").payload(payload);
                if let Ok(id) = c.request(msg) {
                    requests.push(id);
                }
            }
            3 => {
                if let Some(id) = requests.pop() {
                    c.cancel(id);
                }
            }
            4 => {
                if let Some(ticket) = tickets.pop() {
                    let len = usize::from(step_byte(data, &mut cursor).unwrap_or(0) & 63);
                    let payload = step_slice(data, &mut cursor, len);
                    let _ = c.respond(ticket, &Response::content(0, payload).option(N::OBSERVE, &[]));
                }
            }
            5 => {
                if let Some(&ticket) = tickets.last() {
                    let _ = c.notify(ticket, &Response::content(0, b"tick"));
                }
            }
            6 => c.ping(&[op]),
            _ => {
                if op & 16 == 0 {
                    c.release();
                } else {
                    let _ = c.abort("fuzz abort");
                }
            }
        }

        check_frames(&mut c);
        while let Some(ev) = c.event() {
            if let ConnectionEvent::Request(ticket, _) = ev {
                tickets.push(ticket);
            }
            check_frames(&mut c);
        }
        let _ = c.wants_read();
        let _ = c.is_finished();
    }
});
