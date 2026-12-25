//! Reads one datagram in hex per line, and writes how a parser reads it. `tests/libraries/run.py`
//! compares the output of several CoAP libraries.
//!
//! `cargo run --example parse_lines -- coap-verified|coap-lite`

use std::fmt::Write;
use std::io::BufRead;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn line(
    kind: u8,
    code: u8,
    id: u16,
    token: &[u8],
    options: &[(u16, Vec<u8>)],
    payload: &[u8],
) -> String {
    let options: Vec<String> = options
        .iter()
        .map(|(n, v)| format!("{n}={}", hex(v)))
        .collect();
    format!(
        "{kind} {code} {id} {} {} {}",
        hex(token),
        options.join(","),
        hex(payload)
    )
}

fn ours(bytes: &[u8]) -> Option<String> {
    let m = coap_verified::Message::parse(bytes).ok()?;
    let kind = m.msg_type as u8;
    Some(line(
        kind,
        m.code.to_u8(),
        m.message_id.0,
        &m.token,
        &m.options,
        &m.payload,
    ))
}

fn coap_lite(bytes: &[u8]) -> Option<String> {
    let p = coap_lite::Packet::from_bytes(bytes).ok()?;
    let kind = match p.header.get_type() {
        coap_lite::MessageType::Confirmable => 0,
        coap_lite::MessageType::NonConfirmable => 1,
        coap_lite::MessageType::Acknowledgement => 2,
        coap_lite::MessageType::Reset => 3,
    };
    let options: Vec<(u16, Vec<u8>)> = p
        .options()
        .flat_map(|(n, values)| values.iter().map(|v| (*n, v.clone())))
        .collect();
    let code = u8::from(p.header.code);
    Some(line(
        kind,
        code,
        p.header.message_id,
        p.get_token(),
        &options,
        &p.payload,
    ))
}

fn main() {
    let parse = match std::env::args().nth(1).as_deref() {
        Some("coap-verified") => ours,
        Some("coap-lite") => coap_lite,
        _ => panic!("name a library: coap-verified or coap-lite"),
    };
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("text");
        let bytes: Vec<u8> = (0..line.len() / 2)
            .map(|i| u8::from_str_radix(&line[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        match std::panic::catch_unwind(|| parse(&bytes)) {
            Ok(Some(text)) => println!("{text}"),
            Ok(None) => println!("error"),
            Err(_) => println!("other-error"),
        }
    }
}
