//! The replay window against a plain list of all accepted numbers, and CBOR lengths.

use super::*;
use alloc::collections::BTreeSet;

#[test]
fn the_replay_window_is_the_same_as_a_list() {
    for seed in 1..if cfg!(miri) { 4 } else { 200u64 } {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 11) % n
        };
        let (mut state, mut accepted) = (State::default(), BTreeSet::new());
        for _ in 0..300 {
            let top = state.received;
            let n = match below(20) {
                0 => top + below(70),
                1..=9 => top + below(4),
                _ => top.saturating_sub(below(40)),
            };
            let old = n + 32 < top;
            let expected = accepted.contains(&n) || old;
            assert_eq!(state.is_replay(n), expected, "seed {seed}: {n} of {top}");
            if !expected {
                state.record(n);
                accepted.insert(n);
                assert_eq!(state.received, accepted.last().unwrap() + 1);
            }
        }
    }
}

#[test]
fn a_tie_between_two_copies_keeps_the_newer_window() {
    let old = State {
        sender_sequence: 100,
        received: 5,
        window: 31,
    };
    let new = State { received: 9, ..old };
    let (a, b) = (old.to_bytes(), new.to_bytes());
    assert_eq!(State::newest(&a, &b), Some(new));
    assert_eq!(State::newest(&b, &a), Some(new));
}

#[test]
fn cbor_lengths_use_the_shortest_form() {
    for (n, expected) in [
        (23, &[0x57][..]),
        (24, &[0x58, 24]),
        (255, &[0x58, 255]),
        (256, &[0x59, 1, 0]),
        (65_535, &[0x59, 255, 255]),
        (65_536, &[0x5a, 0, 1, 0, 0]),
    ] {
        let mut out = Vec::new();
        head(&mut out, 2, n);
        assert_eq!(out, expected);
    }
}
