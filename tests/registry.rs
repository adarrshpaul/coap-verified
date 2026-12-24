//! Compares our constants with copies of the IANA CoRE Parameters registries (2026-12-24).

use coap_verified::content_format::media_type;
use coap_verified::{CoapPacket, Code, Message, OptionNumber, StreamPacket, Type};

/// Splits one CSV line. Quotes are doubled inside quoted fields.
fn fields(line: &str) -> Vec<String> {
    let (mut out, mut quoted) = (vec![String::new()], false);
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                out.last_mut().unwrap().push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

fn assigned(name: &str) -> Option<&str> {
    let free = name.is_empty() || name.contains("nassigned") || name.contains("eserved");
    (!free).then_some(name)
}

#[test]
fn option_numbers() {
    let mut expected = vec![None; 65536];
    for line in include_str!("data/option-numbers.csv").lines().skip(1) {
        let f = fields(line);
        if let Ok(n) = f[0].parse::<usize>() {
            expected[n] = assigned(&f[1]).map(String::from);
        }
    }
    for (n, name) in expected.iter().enumerate() {
        assert_eq!(OptionNumber::name(n as u16), name.as_deref(), "{n}");
    }
}

#[test]
fn codes() {
    let mut expected = vec![None; 256];
    for text in [
        include_str!("data/method-codes.csv"),
        include_str!("data/response-codes.csv"),
        include_str!("data/signaling-codes.csv"),
    ] {
        for line in text.lines().skip(1) {
            let f = fields(line);
            if f[0].len() == 4 {
                let (class, detail) = f[0].split_once('.').unwrap();
                let code = Code::new(class.parse().unwrap(), detail.parse().unwrap()).unwrap();
                expected[usize::from(code.to_u8())] = assigned(&f[1]).map(String::from);
            }
        }
    }
    for (n, name) in expected.iter().enumerate() {
        assert_eq!(Code::from_u8(n as u8).name(), name.as_deref(), "{n}");
    }
}

#[test]
fn content_formats() {
    let mut expected = vec![None; 65536];
    for line in include_str!("data/content-formats.csv").lines().skip(1) {
        let f = fields(line);
        if let (Some(Ok(n)), Some(name)) = (f.get(3).map(|n| n.parse::<usize>()), assigned(&f[0])) {
            expected[n] = Some((name.trim().to_string(), f[1].trim().to_string()));
        }
    }
    assert!(expected.iter().flatten().count() > 80);
    for (n, row) in expected.iter().enumerate() {
        let got = media_type(n as u16).map(|(a, b)| (a.to_string(), b.to_string()));
        assert_eq!(&got, row, "{n}");
    }
}

/// RFC 8974: tokens of 0 to 65804 bytes.
#[test]
fn extended_tokens() {
    for len in [0, 1, 8, 9, 12, 13, 14, 268, 269, 270, 5000, 65804] {
        let token = vec![0xff; len];
        let m = Message::new(Type::Confirmable, Code::GET, 7)
            .token(&token)
            .option(11, b"a")
            .payload(b"x");
        let bytes = m.to_vec().unwrap();
        assert_eq!(Message::parse(&bytes).unwrap(), m, "{len}");
        for cut in [4, 5, 6, len / 2 + 4] {
            let short = &bytes[..cut.min(bytes.len() - 1)];
            // A cut can leave a valid shorter message only if there is no token to miss.
            assert!(len < 2 || CoapPacket::parse(short).is_err(), "{len} {cut}");
        }
        let mut out = vec![0; len + 100];
        let options = [coap_verified::CoapOption {
            number: 11,
            value: b"a",
        }];
        let n =
            coap_verified::stream::encode_tcp(Code::GET, &token, &options, b"x", &mut out).unwrap();
        for cut in 0..n.min(20) {
            assert_eq!(StreamPacket::parse_tcp(&out[..cut], 1 << 20).unwrap(), None);
        }
        let (p, used) = StreamPacket::parse_tcp(&out[..n], 1 << 20)
            .unwrap()
            .unwrap();
        assert_eq!((p.token, p.payload, used), (&token[..], &b"x"[..], n));
        let n =
            coap_verified::stream::encode_ws(Code::GET, &token, &options, b"x", &mut out).unwrap();
        assert_eq!(StreamPacket::parse_ws(&out[..n]).unwrap().token, token);
    }
    // The 13-byte form for 13 bytes, as in RFC 8974 section 2.1.
    let m = Message::new(Type::Confirmable, Code::GET, 1).token(&[9; 13]);
    assert_eq!(m.to_vec().unwrap()[..6], [0x4d, 1, 0, 1, 0, 9]);
    // The largest length that the 4-bit field holds by itself.
    let m = Message::new(Type::Confirmable, Code::GET, 1).token(&[9; 12]);
    assert_eq!(m.to_vec().unwrap()[..5], [0x4c, 1, 0, 1, 9]);
    let m = Message::new(Type::Confirmable, Code::GET, 1).token(&[0; 65805]);
    assert!(m.to_vec().is_err());
}
