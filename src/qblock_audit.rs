//! Tests of the private parts: lists of missing blocks, timers, and the order of repetitions.

use super::*;

#[test]
fn a_list_of_missing_blocks_has_the_bytes_of_the_rfc() {
    let nums = [0, 23, 24, 255, 256, 65_535, 65_536, 0xf_ffff];
    let bytes = [
        &[0, 23][..],
        &[24, 24, 24, 255],
        &[25, 1, 0, 25, 255, 255],
        &[26, 0, 1, 0, 0, 26, 0, 15, 255, 255],
    ]
    .concat();
    assert_eq!(encode_missing(&nums), bytes);
    assert_eq!(decode_missing(&bytes).unwrap(), nums);
    // Not in ascending order, cut off, or not an unsigned integer.
    for bad in [
        &[1, 1][..],
        &[2, 1],
        &[24],
        &[25, 1],
        &[26, 0, 0, 1],
        &[27],
        &[32],
    ] {
        assert_eq!(decode_missing(bad), None, "{bad:?}");
    }
}

#[test]
fn a_receiver_asks_later_each_time_and_then_gives_up() {
    let block = |num, more| BlockValue::new(num, more, 0).unwrap();
    // 25 blocks in three sets. The first two sets arrive, then nothing.
    let mut r = Receiver::new(25 * 16, 0, 0).unwrap();
    for num in 0..20 {
        let step = r.insert(block(num, true), &[1; 16], 0).unwrap();
        let full = matches!(step, Step::Continue(n) if n == num + 1);
        assert_eq!(full, num % 10 == 9, "{num}");
    }
    let mut at = 0;
    for tries in 0..NON_MAX_RETRANSMIT {
        at += NON_RECEIVE_TIMEOUT_MS << tries;
        assert!(matches!(r.poll(at - 1), Step::Wait));
        let Step::Missing(lost) = r.poll(at) else {
            panic!("no question")
        };
        assert_eq!(lost, [20, 21, 22, 23, 24]);
    }
    at += NON_RECEIVE_TIMEOUT_MS << NON_MAX_RETRANSMIT;
    assert!(matches!(r.poll(at), Step::GiveUp));
    // A block of the wrong size, place or kind does not count.
    let mut r = Receiver::new(40, 0, 0).unwrap();
    assert!(r.insert(block(0, false), &[1; 16], 0).is_none());
    assert!(r.insert(block(0, true), &[1; 15], 0).is_none());
    assert!(r.insert(block(2, true), &[1; 8], 0).is_none());
    assert!(r.insert(block(3, false), &[], 0).is_none());
    let large = BlockValue::new(0, true, 1).unwrap();
    assert!(r.insert(large, &[1; 32], 0).is_none());
    assert_eq!(r.left, 3);
}

#[test]
fn a_sender_repeats_only_what_it_sent() {
    let mut s = Sender::new(30, 0, 0, 0);
    let sent: Vec<_> = core::iter::from_fn(|| s.take(0)).collect();
    assert_eq!(sent, (0..10).collect::<Vec<_>>());
    assert_eq!(s.deadline(), Some(s.pause));
    // Block 10 was not sent yet. Block 3 is wanted two times.
    s.repeat([3, 9, 10, 3].into_iter(), 5);
    assert_eq!(s.deadline(), Some(0));
    let sent: Vec<_> = core::iter::from_fn(|| s.take(5)).collect();
    assert_eq!(sent, [3, 9]);
    // The wait starts again, so the network can recover.
    assert_eq!(s.deadline(), Some(5 + s.pause));
    s.resume(9, 6);
    assert_eq!(s.take(6), None);
    s.resume(10, 6);
    let sent: Vec<_> = core::iter::from_fn(|| s.take(6)).collect();
    assert_eq!(sent, (10..20).collect::<Vec<_>>());
    // At most one set waits, and an old question does not stop a set that can go now.
    s.repeat(0..20, 7);
    assert_eq!(s.again, (0..10).collect::<Vec<_>>());
    s.again.clear();
    let at = s.at;
    s.repeat(core::iter::empty(), at);
    assert_eq!(s.take(at), Some(20));
}
