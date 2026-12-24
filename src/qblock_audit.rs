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

#[test]
fn a_question_names_the_gaps_up_to_the_end_of_the_newest_set() {
    let block = |num, more| BlockValue::new(num, more, 0).unwrap();
    let ask = |have: &[u32], count: u32| {
        let mut r = Receiver::new(count as usize * 16, 0, 0).unwrap();
        for &num in have {
            r.insert(block(num, num + 1 < count), &[1; 16], 0).unwrap();
        }
        match r.poll(NON_RECEIVE_TIMEOUT_MS) {
            Step::Missing(lost) => lost,
            step => panic!("{step:?}"),
        }
    };
    let but = |skip: &[u32], to: u32| (0..to).filter(|n| !skip.contains(n)).collect::<Vec<_>>();
    // A gap in the first set and the end of the second set. Not the third set, which can be on its way.
    assert_eq!(ask(&but(&[3], 16), 40), [3, 16, 17, 18, 19]);
    assert_eq!(
        ask(&but(&[3, 12], 21), 40),
        [3, 12, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    // The last block of a set, and the first block of the next one.
    assert_eq!(ask(&but(&[], 9), 40), [9]);
    assert_eq!(
        ask(&but(&[], 11), 40),
        but(&(0..11).collect::<Vec<_>>(), 20)
    );
    // Full sets only: the whole next set, or what the body still has.
    assert_eq!(ask(&but(&[], 10), 40), (10..20).collect::<Vec<_>>());
    assert_eq!(ask(&but(&[], 20), 23), [20, 21, 22]);
}

/// Blocks come in any order, some two times. A simple list of numbers must agree with the receiver.
#[test]
fn a_receiver_agrees_with_a_simple_list_in_any_order() {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |below: u32| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u32 % below
    };
    let (mut continued, mut asked) = (0, 0);
    for _ in 0..if cfg!(miri) { 5 } else { 400 } {
        let count = 1 + random(45);
        let tail = 1 + random(16) as usize;
        let size = (count as usize - 1) * 16 + tail;
        let body: Vec<u8> = (0..size).map(|_| random(256) as u8).collect();
        // Almost in order, as on a real network.
        let mut order: Vec<(u32, u32)> = (0..count).map(|n| (n + random(12), n)).collect();
        order.extend((0..random(8)).map(|_| (random(count), random(count))));
        order.sort_unstable();
        let mut r = Receiver::new(size, 0, 0).unwrap();
        let mut have = alloc::collections::BTreeSet::new();
        let mut told = Vec::new();
        for (now, (_, num)) in order.into_iter().enumerate() {
            let now = now as u64;
            let part = &body[num as usize * 16..size.min(num as usize * 16 + 16)];
            let block = BlockValue::new(num, num + 1 < count, 0).unwrap();
            let step = r.insert(block, part, now).unwrap();
            let new = have.insert(num);
            assert_eq!(r.left, count as usize - have.len());
            let all = have.len() == count as usize;
            assert_eq!(step == Step::Complete, all);
            let gaps = |to: u32| -> Vec<u32> {
                (0..to.min(count))
                    .filter(|n| !have.contains(n))
                    .take(10)
                    .collect()
            };
            let set = have.last().unwrap() / 10 * 10;
            match step {
                Step::Continue(next) => {
                    assert!(new && gaps(next).is_empty() && next == set + 10);
                    assert!(!told.contains(&next), "two times");
                    told.push(next);
                    continued += 1;
                }
                Step::Missing(lost) => {
                    assert!(new && !lost.is_empty());
                    assert_eq!(lost, gaps(set));
                    asked += 1;
                }
                Step::Wait | Step::Complete => {}
                Step::GiveUp => panic!("too early"),
            }
            if !all && new {
                assert_eq!(r.poll(now + NON_RECEIVE_TIMEOUT_MS - 1), Step::Wait);
            }
        }
        assert_eq!(r.body, body);
        assert_eq!(r.poll(u64::MAX), Step::Wait, "nothing to ask at the end");
    }
    assert!(
        cfg!(miri) || continued > 50 && asked > 50,
        "{continued} {asked}"
    );
}
