//! Property tests, and a comparison with the independent `coap-lite` parser.

use coap_verified::stream::{encode_tcp, encode_ws, max_encoded_len, StreamPacket};
use coap_verified::*;
use proptest::collection::vec;
use proptest::prelude::*;

fn any_message() -> impl Strategy<Value = Message> {
    let value = prop_oneof![
        8 => vec(any::<u8>(), 0..20),
        2 => vec(Just(0xffu8), 0..20),
        1 => vec(any::<u8>(), 250..300),
    ];
    // Small and large steps, so that each delta form occurs.
    let number = prop_oneof![0u16..70, 200u16..600, any::<u16>()];
    let code = (0u8..8, 0u8..32).prop_filter("not empty", |c| *c != (0, 0));
    (
        0u8..4,
        code,
        any::<u16>(),
        vec(any::<u8>(), 0..=8),
        vec((number, value), 0..8),
        vec(any::<u8>(), 0..64),
    )
        .prop_map(|(t, (class, detail), mid, token, mut options, payload)| {
            options.sort_by_key(|o| o.0);
            Message {
                msg_type: Type::from_u8(t).unwrap(),
                code: Code { class, detail },
                message_id: MessageId(mid),
                token,
                options,
                payload,
            }
        })
}

/// `with_cases` ignores PROPTEST_CASES, so read it here.
fn cases() -> u32 {
    let from_env = std::env::var("PROPTEST_CASES").ok();
    from_env.map_or(4000, |n| n.parse().expect("PROPTEST_CASES is a number"))
}

fn refs(m: &Message) -> Vec<CoapOption<'_>> {
    m.options
        .iter()
        .map(|(number, value)| CoapOption {
            number: *number,
            value,
        })
        .collect()
}

fn owned(iter: OptionsIter<'_>) -> Vec<(u16, Vec<u8>)> {
    iter.map(|o| o.unwrap())
        .map(|o| (o.number, o.value.to_vec()))
        .collect()
}

/// Compares every field with `coap-lite`.
fn same_as_coap_lite(bytes: &[u8], ours: &Message) -> Result<(), TestCaseError> {
    if cfg!(target_endian = "big") {
        // coap-lite 0.13 reads option numbers with two extra bytes in the wrong order there.
        return Ok(());
    }
    let theirs = coap_lite::Packet::from_bytes(bytes);
    prop_assert!(theirs.is_ok(), "coap-lite refused {bytes:02x?}");
    let theirs = theirs.unwrap();
    prop_assert_eq!(theirs.header.message_id, ours.message_id.0);
    prop_assert_eq!(u8::from(theirs.header.code), ours.code.to_u8());
    prop_assert_eq!(theirs.get_token(), &ours.token[..]);
    prop_assert_eq!(&theirs.payload, &ours.payload);
    let options: Vec<(u16, Vec<u8>)> = theirs
        .options()
        .flat_map(|(n, values)| values.iter().map(move |v| (*n, v.clone())))
        .collect();
    prop_assert_eq!(options, ours.options.clone());
    Ok(())
}

/// Codes that `coap-lite` stores without a change.
fn common_code(code: Code) -> bool {
    u8::from(coap_lite::MessageClass::from(code.to_u8())) == code.to_u8()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    #[test]
    fn random_bytes_never_panic(bytes in vec(any::<u8>(), 0..200)) {
        let _ = CoapPacket::parse(&bytes);
        let _ = StreamPacket::parse_ws(&bytes);
        let _ = StreamPacket::parse_tcp(&bytes, 1 << 20);
        let _ = server::accept(&bytes, &Default::default());
        let _ = server::accept_ws(&bytes, &Default::default());
    }

    /// Damaged valid messages go deeper into the parser than random bytes.
    #[test]
    fn damaged_messages_never_panic(
        m in any_message(),
        damage in vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let mut bytes = m.to_vec().unwrap();
        for (at, value) in damage {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        if let Ok(m) = Message::parse(&bytes) {
            // Accepted input must survive a second trip.
            prop_assert_eq!(&Message::parse(&m.to_vec().unwrap()).unwrap(), &m);
            // coap-lite does not know the extended tokens of RFC 8974. `registry.rs` tests them.
            if common_code(m.code) && m.token.len() <= 8 {
                same_as_coap_lite(&bytes, &m)?;
            }
        }
        let _ = server::accept(&bytes, &Default::default());
    }

    #[test]
    fn datagram_round_trip(m in any_message()) {
        let bytes = m.to_vec().unwrap();
        prop_assert_eq!(bytes.len(), CoapEncoder::encoded_len(&m.token, &refs(&m), &m.payload));
        prop_assert_eq!(&Message::parse(&bytes).unwrap(), &m);
        if common_code(m.code) {
            same_as_coap_lite(&bytes, &m)?;
        }
    }

    #[test]
    fn stream_round_trip(m in any_message(), extra in vec(any::<u8>(), 0..5)) {
        let options = refs(&m);
        let mut out = vec![0; max_encoded_len(&m.token, &options, &m.payload)];

        let n = encode_ws(m.code, &m.token, &options, &m.payload, &mut out).unwrap();
        let p = StreamPacket::parse_ws(&out[..n]).unwrap();
        prop_assert_eq!((p.code, p.token, p.payload), (m.code, &m.token[..], &m.payload[..]));
        prop_assert_eq!(owned(p.options()), m.options.clone());

        let n = encode_tcp(m.code, &m.token, &options, &m.payload, &mut out).unwrap();
        for cut in 0..n {
            prop_assert_eq!(StreamPacket::parse_tcp(&out[..cut], 1 << 20), Ok(None));
        }
        out.truncate(n);
        out.extend(extra);
        let (p, used) = StreamPacket::parse_tcp(&out, 1 << 20).unwrap().unwrap();
        prop_assert_eq!(used, n);
        prop_assert_eq!((p.code, p.token, p.payload), (m.code, &m.token[..], &m.payload[..]));
        prop_assert_eq!(owned(p.options()), m.options.clone());
    }

    /// A buffer that is too small gives an error and is never overrun.
    #[test]
    fn small_buffers_give_an_error(m in any_message(), at in any::<prop::sample::Index>()) {
        let options = refs(&m);
        let size = at.index(m.to_vec().unwrap().len());
        let r = CoapEncoder::encode(
            m.msg_type, m.code, m.message_id, &m.token, &options, &m.payload, &mut vec![0; size],
        );
        prop_assert_eq!(r, Err(CoapError::BufferTooSmall));
    }

    #[test]
    fn uint_round_trip(n in any::<u32>()) {
        let mut buf = [0; 4];
        let bytes = encode_uint(n, &mut buf);
        prop_assert_ne!(bytes.first(), Some(&0));
        prop_assert_eq!(decode_uint(bytes), Some(n));
    }

    #[test]
    fn block_round_trip(num in 0..=BlockValue::MAX_NUM, more: bool, szx in 0u8..7) {
        let b = BlockValue::new(num, more, szx).unwrap();
        prop_assert_eq!(BlockValue::decode(b.encode(&mut [0; 4])), Ok(b));
    }
}

#[test]
fn tcp_length_forms_and_limit() {
    for len in [
        0usize, 11, 12, 13, 267, 268, 269, 65803, 65804, 65805, 70000,
    ] {
        let payload = vec![7; len];
        let mut out = vec![0; max_encoded_len(&[], &[], &payload)];
        let n = encode_tcp(Code::POST, &[], &[], &payload, &mut out).unwrap();
        let (p, used) = StreamPacket::parse_tcp(&out[..n], 1 << 20)
            .unwrap()
            .unwrap();
        assert_eq!((p.payload.len(), used), (len, n));
    }
    // A peer that announces 4 GB is refused before any body arrives.
    let huge = [0xf0, 0xff, 0xff, 0xff, 0xff];
    assert!(matches!(
        StreamPacket::parse_tcp(&huge, 1 << 20),
        Err(CoapError::TooLong(_))
    ));
}

#[test]
fn reserved_block_values() {
    assert!(BlockValue::decode(&[0x07]).is_err());
    assert!(BlockValue::decode(&[0, 0, 0, 0]).is_err());
    assert!(BlockValue::new(BlockValue::MAX_NUM + 1, false, 0).is_err());
    let b = BlockValue::decode(&[]).unwrap();
    assert_eq!((b.num(), b.more(), b.size()), (0, false, 16));
}
