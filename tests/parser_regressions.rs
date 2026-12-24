//! Messages that version 0.1.0 of the parser handled wrongly.

use coap_verified::*;
use hex_literal::hex;

fn encode(options: &[CoapOption], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; CoapEncoder::encoded_len(&[], options, payload)];
    let n = CoapEncoder::encode(
        Type::Confirmable,
        Code::GET,
        MessageId(1),
        &[],
        options,
        payload,
        &mut out,
    )
    .unwrap();
    assert_eq!(n, out.len(), "encoded_len must be exact");
    out
}

#[test]
fn ff_inside_an_option_value_is_data() {
    let etag = CoapOption {
        number: OptionNumber::ETAG,
        value: &[0x01, 0xff, 0x02],
    };
    let bytes = encode(&[etag], b"hi");
    let p = CoapPacket::parse(&bytes).unwrap();
    assert_eq!(p.option(OptionNumber::ETAG), Some(etag.value));
    assert_eq!(p.payload, b"hi");
}

#[test]
fn ff_inside_an_extended_length_or_delta_is_data() {
    // Length 268 = 13 + 0xFF.
    let value = [b'a'; 268];
    let bytes = encode(
        &[CoapOption {
            number: 35,
            value: &value,
        }],
        b"",
    );
    assert_eq!(
        CoapPacket::parse(&bytes).unwrap().option(35),
        Some(&value[..])
    );
    // Delta 268 = 13 + 0xFF.
    let bytes = encode(
        &[CoapOption {
            number: 268,
            value: b"x",
        }],
        b"y",
    );
    let p = CoapPacket::parse(&bytes).unwrap();
    assert_eq!((p.option(268), p.payload), (Some(&b"x"[..]), &b"y"[..]));
}

#[test]
fn option_number_overflow_is_an_error() {
    // One delta of 65278 + 269. Version 0.1.0 panicked here in a debug build.
    let one = hex!("40010001 e0fefe");
    assert_eq!(
        CoapPacket::parse(&one),
        Err(CoapError::OptionNumberOverflow)
    );
    // Two deltas with a sum above 65535. Version 0.1.0 returned option 65535.
    let two = hex!("40010001 e0fe00 e0fe00");
    assert_eq!(
        CoapPacket::parse(&two),
        Err(CoapError::OptionNumberOverflow)
    );
}

#[test]
fn largest_option_number_round_trips() {
    let bytes = encode(
        &[CoapOption {
            number: u16::MAX,
            value: b"z",
        }],
        b"",
    );
    assert_eq!(
        CoapPacket::parse(&bytes).unwrap().option(u16::MAX),
        Some(&b"z"[..])
    );
}

#[test]
fn empty_message_must_be_four_bytes() {
    for bytes in [
        &hex!("41000001 09")[..],
        &hex!("40000001 ff61"),
        &hex!("40000001 b161"),
    ] {
        assert_eq!(
            CoapPacket::parse(bytes),
            Err(CoapError::EmptyMessageWithContent)
        );
    }
    assert!(CoapPacket::parse(&hex!("40000001"))
        .unwrap()
        .code
        .is_empty());
}

#[test]
fn reserved_classes_are_not_responses() {
    for class in [1, 3, 6, 7] {
        assert!(!Code::new(class, 0).unwrap().is_response());
    }
}

#[test]
fn encoder_refuses_what_it_cannot_represent() {
    let mut out = [0; 64];
    let mut run = |code, token: &[u8]| {
        CoapEncoder::encode(
            Type::Confirmable,
            code,
            MessageId(0),
            token,
            &[],
            &[],
            &mut out,
        )
    };
    // Version 0.1.0 masked the class and sent 1.00 for 9.00.
    let bad = Code {
        class: 9,
        detail: 0,
    };
    assert_eq!(
        run(bad, &[]),
        Err(CoapError::InvalidCode {
            class: 9,
            detail: 0
        })
    );
    assert_eq!(
        run(Code::EMPTY, &[1]),
        Err(CoapError::EmptyMessageWithContent)
    );
    assert_eq!(
        run(Code::GET, &[0; 65_805]),
        Err(CoapError::InvalidTokenLength(65_805))
    );
}

#[test]
fn iterator_stops_after_an_error() {
    let mut iter = OptionsIter::new(&[0xf0, 0x11, 0x61]);
    assert!(iter.next().unwrap().is_err());
    assert!(iter.next().is_none());
}

#[test]
fn every_truncation_of_a_valid_message_is_safe() {
    let long = [0xff; 300];
    let options = [
        CoapOption {
            number: 4,
            value: &[0xff; 8],
        },
        CoapOption {
            number: 35,
            value: &long,
        },
        CoapOption {
            number: 2000,
            value: b"",
        },
    ];
    let bytes = encode(&options, b"payload");
    for n in 0..bytes.len() {
        // A cut can still be a valid message. It must never contain more than the input.
        if let Ok(p) = CoapPacket::parse(&bytes[..n]) {
            assert!(p.payload.len() < 7);
        }
    }
}

#[test]
fn a_packet_gives_its_number_options() {
    let m = Message::new(Type::Confirmable, Code::GET, 1)
        .option(OptionNumber::MAX_AGE, &[1, 44])
        .option(OptionNumber::BLOCK2, &[0; 5]);
    let bytes = m.to_vec().unwrap();
    let p = CoapPacket::parse(&bytes).unwrap();
    assert_eq!(p.option_uint(OptionNumber::MAX_AGE), Some(300));
    assert_eq!(p.option_uint(OptionNumber::ACCEPT), None);
    // More than 4 bytes is not a number.
    assert_eq!(p.option_uint(OptionNumber::BLOCK2), None);
}

/// Coverage showed that no test had these two faults alone.
#[test]
fn an_empty_message_cannot_be_written_with_content() {
    let build = |option: bool, payload: &[u8]| {
        let mut m = Message::new(Type::Confirmable, Code::EMPTY, 1).payload(payload);
        if option {
            m = m.option(OptionNumber::URI_PATH, b"a");
        }
        m.to_vec()
    };
    assert_eq!(build(false, b"").unwrap(), [0x40, 0, 0, 1]);
    for (option, payload) in [(true, &b""[..]), (false, b"x")] {
        let e = build(option, payload).unwrap_err();
        assert_eq!(e, CoapError::EmptyMessageWithContent);
    }
}

#[test]
fn codes_out_of_range_do_not_exist() {
    assert!(Code::new(7, 31).is_some());
    assert!(Code::new(8, 0).is_none());
    assert!(Code::new(2, 32).is_none());
}
