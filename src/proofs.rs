//! Proofs for the Kani model checker. `cargo kani` checks each one for all possible inputs of
//! the given size, not for examples. Normal builds do not contain this file.

use crate::block::BlockValue;
use crate::codec::{CoapEncoder, CoapPacket};
use crate::message::{Code, MessageId, Type};
use crate::option::{decode_uint, encode_uint, CoapOption, OptionsIter};
use crate::stream::StreamPacket;

/// Any 0 to `N` bytes.
fn any_input<const N: usize>(buf: &mut [u8; N]) -> &[u8] {
    *buf = kani::any();
    let len = kani::any();
    kani::assume(len <= N);
    &buf[..len]
}

/// No datagram of up to 10 bytes can cause a panic, an overflow or a read out of bounds. An
/// accepted datagram has version 1, no reserved token length, no empty payload after a
/// marker, and option numbers that never go down.
#[kani::proof]
#[kani::unwind(12)]
fn datagram_parser() {
    let mut buf = [0; 10];
    let input = any_input(&mut buf);
    if let Ok(p) = CoapPacket::parse(input) {
        assert!(input[0] >> 6 == 1 && input[0] & 15 != 15);
        assert!(!p.code.is_empty() || input.len() == 4);
        let mut last = 0;
        for option in p.options() {
            let option = option.unwrap();
            assert!(option.number >= last);
            last = option.number;
        }
        let marker = usize::from(!p.payload.is_empty());
        let ext = usize::from((input[0] & 15).saturating_sub(12));
        let sum = 4 + ext + p.token.len() + p.raw_options().len() + marker + p.payload.len();
        assert!(sum == input.len(), "each byte belongs to exactly one field");
    }
}

/// One option after any earlier option number: the sum of the numbers never wraps to a small
/// number, which would let a critical option look like a different one.
#[kani::proof]
#[kani::unwind(8)]
fn option_numbers_do_not_wrap() {
    let bytes: [u8; 6] = kani::any();
    // Both options have a two-byte delta and no value.
    kani::assume(bytes[0] == 0xe0 && bytes[3] == 0xe0);
    let delta = |i: usize| u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]])) + 269;
    let mut options = OptionsIter::new(&bytes);
    let first = options.next().unwrap();
    assert!(first.is_ok() == (delta(1) <= 65535));
    if let Ok(first) = first {
        assert!(u32::from(first.number) == delta(1));
        match options.next().unwrap() {
            Ok(second) => assert!(u32::from(second.number) == delta(1) + delta(4)),
            Err(_) => assert!(delta(1) + delta(4) > 65535),
        }
    }
}

/// No TCP input of up to 9 bytes can cause a panic, also with an extended length of 4 bytes.
#[kani::proof]
#[kani::unwind(11)]
fn tcp_parser() {
    let mut buf = [0; 9];
    let input = any_input(&mut buf);
    if let Ok(Some((_, used))) = StreamPacket::parse_tcp(input, kani::any()) {
        assert!(used <= input.len());
    }
}

/// What the encoder writes, the parser reads back: all types, codes, message IDs, option
/// numbers and bytes, for a 2-byte token, a 2-byte option and a 1-byte payload.
#[kani::proof]
#[kani::unwind(14)]
fn round_trip() {
    let msg_type = [
        Type::Confirmable,
        Type::NonConfirmable,
        Type::Acknowledgement,
        Type::Reset,
    ][usize::from(kani::any::<u8>() & 3)];
    let code = Code::from_u8(kani::any());
    let mid = MessageId(kani::any());
    let token: [u8; 2] = kani::any();
    let value: [u8; 2] = kani::any();
    let payload: [u8; 1] = kani::any();
    let option = CoapOption {
        number: kani::any(),
        value: &value,
    };
    let mut out = [0; 16];
    let sent = CoapEncoder::encode(msg_type, code, mid, &token, &[option], &payload, &mut out);
    if let Ok(n) = sent {
        assert!(n == CoapEncoder::encoded_len(&token, &[option], &payload));
        let p = CoapPacket::parse(&out[..n]).unwrap();
        assert!(p.msg_type == msg_type && p.code == code && p.message_id == mid);
        assert!(p.token == token && p.payload == payload);
        assert!(p.options().next() == Some(Ok(option)));
    } else {
        assert!(code.is_empty() || Code::new(code.class, code.detail).is_none());
    }
}

/// All 4,294,967,296 values.
#[kani::proof]
#[kani::unwind(6)]
fn uint_round_trip() {
    let n: u32 = kani::any();
    let mut buf = [0; 4];
    let bytes = encode_uint(n, &mut buf);
    assert!(
        bytes.first() != Some(&0),
        "the shortest form has no leading zero"
    );
    assert!(decode_uint(bytes) == Some(n));
}

/// All Block values of 0 to 4 bytes. The reserved size 7 never passes.
#[kani::proof]
#[kani::unwind(6)]
fn block_values() {
    let mut buf = [0; 4];
    let input = any_input(&mut buf);
    if let Ok(b) = BlockValue::decode(input) {
        assert!(b.szx() <= 6 && b.size() <= 1024 && b.num() <= BlockValue::MAX_NUM);
        assert!(b.offset() == b.num() as usize * b.size());
        assert!(BlockValue::decode(b.encode(&mut [0; 4])) == Ok(b));
    } else {
        assert!(input.len() == 4 || input.last().is_some_and(|b| b & 7 == 7));
    }
}

/// The replay window of OSCORE (RFC 8613 section 7.4), for each possible state and each
/// sequence number. The two steps together are a proof by induction for messages without end:
/// an accepted number is refused from then on.
#[cfg(feature = "oscore")]
#[kani::proof]
fn replay_window() {
    use crate::oscore::{State, MAX_SEQUENCE};
    let mut state = State {
        sender_sequence: 0,
        received: kani::any(),
        window: kani::any(),
    };
    let (a, b): (u64, u64) = (kani::any(), kani::any());
    kani::assume(state.received <= MAX_SEQUENCE + 1 && a <= MAX_SEQUENCE && b <= MAX_SEQUENCE);
    let refused_before = state.is_replay(a);
    if !state.is_replay(b) {
        state.record(b);
        assert!(
            state.is_replay(b),
            "step 1: an accepted number is refused at once"
        );
        assert!(state.received <= MAX_SEQUENCE + 1);
    }
    if refused_before {
        assert!(state.is_replay(a), "step 2: a refused number stays refused");
    }
}
