//! Tests of the private parts: lists of missing blocks, timers, and the order of repetitions.

use super::*;
use alloc::{format, vec};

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

/// Compares the memory rule with one that is written in a different way.
#[test]
fn the_memory_limits_are_exact() {
    let config = Config {
        max_transfers: 3,
        max_per_peer: 2,
        max_transfer_bytes: 100,
        ..Config::default()
    };
    let sizes = [1, 10, 25, 49, 50, 51, 99, 100, 101];
    let mut lists: Vec<Vec<(u8, usize)>> = vec![vec![]];
    for _ in 0..if cfg!(miri) { 2 } else { 3 } {
        let longer = lists.iter().flat_map(|l| {
            [1, 2]
                .into_iter()
                .flat_map(move |p| [1, 24, 25, 49].map(|s| [&l[..], &[(p, s)]].concat()))
        });
        let longer: Vec<_> = longer.collect();
        lists = [lists.clone(), longer].concat();
    }
    let fits = |list: &[(u8, usize)], size: usize| {
        let own: Vec<usize> = list.iter().filter(|e| e.0 == 1).map(|e| e.1).collect();
        let all: usize = list.iter().map(|e| e.1).sum();
        let half = own.is_empty() || 2 * (own.iter().sum::<usize>() + size) <= 100;
        list.len() < 3 && own.len() < 2 && all + size <= 100 && half
    };
    let (mut yes, mut no) = (0, 0);
    for (list, size) in lists.iter().flat_map(|l| sizes.map(|s| (l, s))) {
        // Each set of finished ones. These can go, but only if there is no space.
        for finished in 0..1u32 << list.len() {
            let mut all: BTreeMap<_, _> = (0u8..)
                .zip(list)
                .map(|(i, &(peer, size))| {
                    let key = transfer_key(&peer, Code::GET, &[(1, vec![i])]);
                    (key, (size, u64::from(i), finished >> i & 1 == 1))
                })
                .collect();
            let old = all.clone();
            let room = make_room(&mut all, &1, size, &config, |t| *t);
            let sizes = |all: &BTreeMap<TransferKey<u8>, (usize, u64, bool)>, both: bool| {
                let some = all.iter().filter(|(_, t)| both || !t.2);
                some.map(|(k, t)| (k.0, t.0)).collect::<Vec<_>>()
            };
            let text = || format!("{old:?} + {size}: {all:?}");
            assert_eq!(room, fits(&sizes(&old, false), size), "{}", text());
            assert!(!room || fits(&sizes(&all, true), size), "{}", text());
            assert_eq!(sizes(&all, false), sizes(&old, false), "{}", text());
            assert!(!fits(list, size) || all == old, "{}", text());
            *if room { &mut yes } else { &mut no } += 1;
        }
    }
    assert!(yes > 100 && no > 100);
}

#[test]
fn a_message_counts_its_token_and_its_options_two_times() {
    let each = core::mem::size_of::<OwnedOption>();
    let m = Message::new(Type::NonConfirmable, Code::GET, 1);
    assert_eq!(message_size(&m), 0);
    let m = m
        .token(&[1; 5])
        .option(N::URI_PATH, b"abc")
        .option(N::URI_PATH, b"");
    assert_eq!(message_size(&m), 5 + 2 * (each + 3 + each));
}

fn server(config: Config) -> QServer<u8> {
    let mut s = QServer::new(config, 9);
    s.endpoint().trust(1, 0);
    s
}

fn ask(t: Type, code: Code, mid: u16, blocks: &[(u32, bool, u8)]) -> Message {
    let m = Message::new(t, code, mid)
        .token(&mid.to_be_bytes())
        .option(N::URI_PATH, b"x");
    blocks.iter().fold(m, |m, &(num, more, szx)| {
        let block = BlockValue::new(num, more, szx).unwrap();
        m.option(N::Q_BLOCK2, block.encode(&mut [0; 4]))
    })
}

fn upload(mid: u16, num: u32, len: usize) -> Message {
    let start = num as usize * 16;
    let end = len.min(start + 16);
    let block = BlockValue::new(num, end < len, 0).unwrap();
    ask(Type::NonConfirmable, Code::PUT, mid, &[])
        .option(N::Q_BLOCK1, block.encode(&mut [0; 4]))
        .option_uint(N::SIZE1, len as u32)
        .option(N::REQUEST_TAG, b"t")
        .payload(&vec![7; end - start])
}

/// Gives a message, answers with `body`, and returns all messages and if the handler ran.
fn give(s: &mut QServer<u8>, m: &Message, body: &[u8], now: u64) -> (Vec<Message>, bool) {
    let mut out = Vec::new();
    let mut ran = false;
    match s.receive(1, &m.to_vec().unwrap(), now) {
        Event::Request(id, _) => {
            ran = true;
            s.complete(id, &Response::content(42, body), now);
        }
        Event::Send(b) => out.push(b),
        Event::None => {}
    }
    out.extend(s.poll(now).into_iter().map(|p| p.1));
    (
        out.iter().map(|b| Message::parse(b).unwrap()).collect(),
        ran,
    )
}

fn numbers(out: &[Message]) -> Vec<u32> {
    let num = |m: &Message| {
        BlockValue::decode(first(&m.options, N::Q_BLOCK2)?)
            .ok()
            .map(|b| b.num())
    };
    out.iter().filter_map(num).collect()
}

const NON: Type = Type::NonConfirmable;
const CON: Type = Type::Confirmable;

#[test]
fn a_question_gets_exactly_the_blocks_that_it_names() {
    let body: Vec<u8> = (0..45 * 16).map(|i| (i / 16) as u8).collect();
    let mut s = server(Config::default());
    let (out, ran) = give(&mut s, &ask(NON, Code::GET, 1, &[(0, true, 0)]), &body, 0);
    assert_eq!((numbers(&out), ran), ((0..10).collect(), true));
    let old = out[0].token.clone();
    // The next set at once. Then the same question again: the answer was lost.
    for (mid, now) in [(2, 10), (3, 20)] {
        let (out, ran) = give(
            &mut s,
            &ask(NON, Code::GET, mid, &[(10, true, 0)]),
            &body,
            now,
        );
        assert_eq!((numbers(&out), ran), ((10..20).collect(), false), "{now}");
        for (m, n) in out.iter().zip(10..) {
            assert_eq!((&m.token, &m.payload[..]), (&old, &[n; 16][..]));
        }
    }
    // Single blocks and the rest of a set, with the token of the question.
    let m = ask(
        NON,
        Code::GET,
        4,
        &[(3, false, 0), (9, false, 0), (12, true, 0)],
    );
    let (out, ran) = give(&mut s, &m, &body, 30);
    let expected: Vec<u32> = [3, 9].into_iter().chain(12..20).collect();
    assert_eq!((numbers(&out), ran), (expected, false));
    assert!(out.iter().all(|x| x.token == m.token));
    // One block at the start of a set, without M, is one block.
    let (out, _) = give(
        &mut s,
        &ask(NON, Code::GET, 5, &[(10, false, 0)]),
        &body,
        40,
    );
    assert_eq!(numbers(&out), [10]);
    // Blocks that were not sent yet come later.
    let (out, _) = give(
        &mut s,
        &ask(NON, Code::GET, 6, &[(25, false, 0)]),
        &body,
        50,
    );
    assert_eq!(numbers(&out), []);
    // A Confirmable question gets an acknowledgement first.
    let (out, _) = give(&mut s, &ask(CON, Code::GET, 7, &[(4, false, 0)]), &body, 60);
    let ack = Message::new(Type::Acknowledgement, Code::EMPTY, 7);
    assert_eq!((&out[0], numbers(&out)), (&ack, vec![4]));
    // A different block size, or block 0 with M, runs the request again.
    let (_, ran) = give(&mut s, &ask(NON, Code::GET, 8, &[(3, false, 1)]), &body, 70);
    assert!(ran);
    let (out, ran) = give(&mut s, &ask(NON, Code::GET, 9, &[(0, true, 0)]), &body, 80);
    assert_eq!((numbers(&out), ran), ((0..10).collect(), true));
    // So does a question after the end of the stored answer.
    let end = 80 + NON_PARTIAL_TIMEOUT_MS;
    s.endpoint().trust(1, end);
    let (out, ran) = give(
        &mut s,
        &ask(NON, Code::GET, 10, &[(3, false, 0)]),
        &body,
        end,
    );
    assert_eq!((numbers(&out), ran), (vec![3], true));
}

#[test]
fn a_first_question_can_name_blocks() {
    let body = [5; 25 * 16];
    let mut s = server(Config::default());
    let m = ask(
        NON,
        Code::GET,
        1,
        &[(3, false, 0), (24, false, 0), (25, false, 0)],
    );
    let (out, ran) = give(&mut s, &m, &body, 0);
    assert_eq!((numbers(&out), ran), (vec![3, 24], true));
    // Nothing else follows.
    assert_eq!(s.poll(10_000), []);
    let far = ask(NON, Code::GET, 2, &[(25, false, 0)]);
    let (out, _) = give(&mut server(Config::default()), &far, &body, 0);
    assert_eq!((out.len(), out[0].code), (1, Code::BAD_REQUEST));
    // The body fits exactly in one block: nothing is stored.
    let mut s = server(Config::default());
    let (out, _) = give(
        &mut s,
        &ask(NON, Code::GET, 1, &[(0, true, 0)]),
        &body[..16],
        0,
    );
    assert_eq!((numbers(&out), s.downloads.len()), (vec![0], 0));
    // A POST does not run again for a part of its answer.
    for t in [NON, CON] {
        let m = ask(t, Code::POST, 3, &[(3, false, 0)]);
        let (out, ran) = give(&mut server(Config::default()), &m, &body, 0);
        assert_eq!((out[0].code, ran), (Code::REQUEST_ENTITY_INCOMPLETE, false));
        assert_eq!(out[0].token, m.token);
        let ack = out[0].msg_type == Type::Acknowledgement && out[0].message_id == m.message_id;
        assert_eq!(ack, t == CON);
    }
    let whole = ask(NON, Code::POST, 3, &[(0, true, 0)]);
    assert!(give(&mut server(Config::default()), &whole, &body, 0).1);
}

#[test]
fn the_tag_of_the_handler_stays() {
    let r = with_sizes(
        Response::content(42, b"abc")
            .option(N::ETAG, b"mine")
            .option(N::SIZE2, &[9]),
    );
    assert_eq!(first(&r.options, N::ETAG), Some(&b"mine"[..]));
    let sizes: Vec<_> = r.options.iter().filter(|o| o.0 == N::SIZE2).collect();
    assert_eq!(sizes, [&(N::SIZE2, vec![3])]);
}

#[test]
fn a_finished_upload_gives_its_memory_back() {
    let len = 40;
    let config = Config {
        max_body: len,
        ..Config::default()
    };
    let mut s = server(config.clone());
    let memory = |s: &QServer<u8>| s.uploads.values().map(|u| u.size).sum::<usize>();
    give(&mut s, &upload(1, 0, len), b"", 0);
    let rest = message_size(&upload(1, 0, len));
    assert_eq!(
        memory(&s),
        len + 3 + rest,
        "the body, its list of blocks, and the message"
    );
    give(&mut s, &upload(2, 1, len), b"", 0);
    let (out, ran) = give(&mut s, &upload(3, 2, len), b"", 0);
    assert!(ran);
    let reply = out[0].to_vec().unwrap();
    assert_eq!(memory(&s), rest + reply.len());
    // It repeats the answer until its time ends, and not after that.
    let end = NON_PARTIAL_TIMEOUT_MS;
    assert_eq!(
        s.next_deadline().unwrap().min(end),
        s.next_deadline().unwrap()
    );
    s.poll(end - 1);
    assert_eq!(s.uploads.len(), 1);
    s.poll(end);
    assert_eq!(s.uploads.len(), 0);
    let (out, _) = give(&mut server(config), &upload(1, 0, len + 1), b"", 0);
    assert_eq!(out[0].code, Code::REQUEST_ENTITY_TOO_LARGE);
}

#[test]
fn only_the_same_confirmable_block_gets_the_full_answer_again() {
    let con = |mid, num| Message {
        msg_type: CON,
        ..upload(mid, num, 32)
    };
    let mut s = server(Config::default());
    give(&mut s, &con(1, 0), b"", 0);
    let (answer, ran) = give(&mut s, &con(2, 1), b"", 0);
    assert!(ran);
    assert_eq!(give(&mut s, &con(2, 1), b"", 1), (answer.clone(), false));
    // An older block, or the last one with a new message ID, gets only an acknowledgement.
    for m in [con(1, 0), con(3, 1)] {
        let (out, ran) = give(&mut s, &m, b"", 1);
        let ack = Message::new(Type::Acknowledgement, Code::EMPTY, m.message_id.0);
        assert_eq!((out, ran), (vec![ack], false));
    }
    // While the handler works, there is no answer yet.
    let mut s = server(Config::default());
    give(&mut s, &con(1, 0), b"", 0);
    let Event::Request(..) = s.receive(1, &con(2, 1).to_vec().unwrap(), 0) else {
        panic!()
    };
    let again = s.receive(1, &con(2, 1).to_vec().unwrap(), 1);
    assert_eq!(again, Event::Send(empty(Type::Acknowledgement, 2)));
}

fn client(body: usize) -> (QRequest, Vec<Message>) {
    let m = Message::new(NON, Code::PUT, 0)
        .option(N::URI_PATH, b"x")
        .payload(&vec![1; body]);
    let mut c = QRequest::new(m, 0x0123_4567_89ab_cdef << 64 | 5, 48, 0);
    let sent = core::iter::from_fn(|| c.transmit(0)).collect::<Vec<_>>();
    (c, sent.iter().map(|b| Message::parse(b).unwrap()).collect())
}

fn content(token: &[u8], num: u32, more: bool, size: u32, tag: &[u8], len: usize) -> Message {
    let block = BlockValue::new(num, more, 0).unwrap();
    Message::new(NON, Code::CONTENT, 1)
        .token(token)
        .option(N::ETAG, tag)
        .option_uint(N::SIZE2, size)
        .option(N::Q_BLOCK2, block.encode(&mut [0; 4]))
        .payload(&vec![tag[0]; len])
}

#[test]
fn a_client_believes_only_answers_to_its_own_messages() {
    let answer = |c: &mut QRequest, m: Message| {
        c.receive(&m.to_vec().unwrap(), 1);
        c.event()
    };
    let (_, sent) = client(3000);
    assert_eq!(sent.len(), 3);
    let reset = |mid: u16| Message::new(Type::Reset, Code::EMPTY, mid);
    let (low, high) = (sent[0].message_id.0, sent[2].message_id.0);
    assert_eq!(high, low.wrapping_add(2));
    for mid in [
        low.wrapping_sub(1),
        high.wrapping_add(1),
        high.wrapping_add(500),
    ] {
        assert_eq!(answer(&mut client(3000).0, reset(mid)), None, "{mid}");
    }
    for mid in [low, low.wrapping_add(1), high] {
        assert_eq!(
            answer(&mut client(3000).0, reset(mid)),
            Some(QEvent::Rejected)
        );
    }
    let done = |token: &[u8]| Message::new(NON, Code::CHANGED, 1).token(token);
    for m in &sent {
        assert!(answer(&mut client(3000).0, done(&m.token)).is_some());
    }
    let token = |counter: u32, id: &[u8]| [&counter.to_be_bytes(), id].concat();
    let id = &sent[0].token[4..];
    for bad in [
        token(0, id),
        token(4, id),
        token(1, &[0; 4]),
        id.to_vec(),
        vec![],
    ] {
        assert_eq!(answer(&mut client(3000).0, done(&bad)), None, "{bad:?}");
    }
    let request = Message::new(NON, Code::PUT, 1).token(&sent[0].token);
    assert_eq!(answer(&mut client(3000).0, request), None);
}

#[test]
fn a_client_sends_again_only_what_the_server_names() {
    let block = |b: &[u8]| {
        let m = Message::parse(b).unwrap();
        BlockValue::decode(first(&m.options, N::Q_BLOCK1).unwrap())
            .unwrap()
            .num()
    };
    let (mut c, sent) = client(12 * 1024);
    assert_eq!(sent.len(), 10);
    let missing = |format: u16, nums: &[u32]| {
        Message::new(NON, Code::REQUEST_ENTITY_INCOMPLETE, 1)
            .token(&sent[0].token)
            .option_uint(N::CONTENT_FORMAT, u32::from(format))
            .payload(&encode_missing(nums))
    };
    c.receive(
        &missing(MISSING_BLOCKS, &[2, 9, 10, 12, 13])
            .to_vec()
            .unwrap(),
        5,
    );
    let again: Vec<_> = core::iter::from_fn(|| c.transmit(5))
        .map(|b| block(&b))
        .collect();
    assert_eq!(again, [2, 9], "10 was not sent, and 12 does not exist");
    assert_eq!(c.event(), None);
    // The question for the last block of a set does not start the next one, but 2.31 does.
    let go = |num| {
        let b = BlockValue::new(num, true, 6).unwrap();
        let m = Message::new(NON, Code::CONTINUE, 1).token(&sent[0].token);
        m.option(N::Q_BLOCK1, b.encode(&mut [0; 4]))
            .to_vec()
            .unwrap()
    };
    c.receive(&go(8), 6);
    assert_eq!(c.transmit(6), None);
    c.receive(&go(9), 6);
    let next: Vec<_> = core::iter::from_fn(|| c.transmit(6))
        .map(|b| block(&b))
        .collect();
    assert_eq!(next, [10, 11]);
    // A 4.08 in a different format is the final answer.
    c.receive(&missing(0, &[1]).to_vec().unwrap(), 7);
    assert!(matches!(c.event(), Some(QEvent::Response(_))));
}

#[test]
fn a_changed_body_starts_from_the_beginning() {
    // The new body has a different tag, size or block size. No byte of the old one stays.
    for (size, tag, len) in [(48, b"n", 16), (40, b"o", 16), (48, b"o", 32)] {
        let (mut c, sent) = client(0);
        let token = &sent[0].token;
        let old = content(token, 0, true, 48, b"o", 16);
        c.receive(&old.to_vec().unwrap(), 1);
        let count = (size as usize).div_ceil(len);
        for num in (0..count).rev() {
            assert_eq!(c.event(), None, "{size} {tag:?} {len}: {num}");
            let end = size as usize - num * len;
            let mut m = content(token, num as u32, num + 1 < count, size, tag, end.min(len));
            m.options.retain(|o| o.0 != N::Q_BLOCK2);
            let szx = u8::from(len == 32);
            let block = BlockValue::new(num as u32, num + 1 < count, szx).unwrap();
            m = m.option(N::Q_BLOCK2, block.encode(&mut [0; 4]));
            c.receive(&m.to_vec().unwrap(), 2);
        }
        let Some(QEvent::Response(r)) = c.event() else {
            panic!("{size} {tag:?} {len}")
        };
        assert_eq!(r.payload, vec![tag[0]; size as usize]);
    }
    // 48 bytes is the limit of this client.
    let (mut c, sent) = client(0);
    let m = content(&sent[0].token, 0, true, 49, b"o", 16);
    c.receive(&m.to_vec().unwrap(), 1);
    assert_eq!(c.event(), Some(QEvent::Failed));
}

#[test]
fn a_client_without_any_answer_waits_longer_each_time() {
    let (mut c, _) = client(0);
    let mut at = 0;
    for tries in 0..NON_MAX_RETRANSMIT {
        at += NON_RECEIVE_TIMEOUT_MS << tries;
        assert_eq!(c.next_deadline(), Some(at));
        c.poll(at - 1);
        assert_eq!(c.transmit(at - 1), None);
        c.poll(at);
        assert!(c.transmit(at).is_some());
    }
    c.poll(at + (NON_RECEIVE_TIMEOUT_MS << NON_MAX_RETRANSMIT));
    assert_eq!(c.event(), Some(QEvent::TimedOut));
}

/// All times count from the present, not from the start of the server.
#[test]
fn stored_answers_end_at_their_time() {
    let start = 1_000_000;
    let body = vec![5; 25 * 16];
    let mut s = server(Config::default());
    s.endpoint().trust(1, start);
    let all = |mid, path: &[u8]| {
        let mut m = ask(NON, Code::GET, mid, &[(0, true, 0)]);
        m.options[0].1 = path.to_vec();
        m
    };
    give(&mut s, &all(1, b"a"), &body, start);
    let size = body.len()
        + message_size(&Message::from_response(&with_sizes(Response::content(
            42, &body,
        ))));
    assert_eq!(
        s.downloads.values().map(|d| d.size).collect::<Vec<_>>(),
        [size]
    );
    give(&mut s, &all(2, b"b"), &body, start + 10);
    assert_eq!(
        s.downloads.len(),
        2,
        "a second answer does not replace the first"
    );
    give(&mut s, &all(3, b"b"), &body, start + 20);
    assert_eq!(s.downloads.len(), 2, "the same request does");
    let end = start + NON_PARTIAL_TIMEOUT_MS;
    s.poll(end - 1);
    assert_eq!(s.downloads.len(), 2);
    s.poll(end);
    assert_eq!(s.downloads.len(), 1);
    // A question for more keeps an answer.
    let mut more = ask(NON, Code::GET, 4, &[(3, false, 0)]);
    more.options[0].1 = b"b".to_vec();
    s.endpoint().trust(1, end);
    give(&mut s, &more, &body, end);
    s.poll(end + NON_PARTIAL_TIMEOUT_MS - 1);
    assert_eq!(s.downloads.len(), 1);
    s.poll(end + NON_PARTIAL_TIMEOUT_MS);
    assert_eq!(s.downloads.len(), 0);
    // An upload that is not complete has its own full time too.
    give(&mut s, &upload(9, 0, 40), b"", end);
    let times: Vec<_> = s.uploads.values().map(|u| u.expires).collect();
    assert_eq!(times, [end + NON_PARTIAL_TIMEOUT_MS]);
}

/// The rest of the third set, not of the second.
#[test]
fn the_rest_of_a_set_ends_at_the_right_block() {
    let body = vec![5; 40 * 16];
    let mut s = server(Config::default());
    give(&mut s, &ask(NON, Code::GET, 1, &[(0, true, 0)]), &body, 0);
    for (mid, num) in [(2, 10), (3, 20), (4, 30)] {
        give(
            &mut s,
            &ask(NON, Code::GET, mid, &[(num, true, 0)]),
            &body,
            1,
        );
    }
    let (out, _) = give(&mut s, &ask(NON, Code::GET, 5, &[(25, true, 0)]), &body, 2);
    assert_eq!(numbers(&out), (25..30).collect::<Vec<_>>());
}

/// Observe does not work together with Q-Block2, so the handler must not see it.
#[test]
fn observe_is_removed_only_together_with_q_block2() {
    for (blocks, seen) in [(&[(0, true, 0)][..], false), (&[], true)] {
        let mut m = ask(NON, Code::PUT, 1, blocks).option(N::OBSERVE, &[]);
        m.code = Code::GET;
        if blocks.is_empty() {
            m = Message {
                code: Code::GET,
                options: upload(1, 0, 16).options,
                payload: vec![1; 16],
                ..m
            };
            m = m.option(N::OBSERVE, &[]);
        }
        let Event::Request(_, r) = server(Config::default()).receive(1, &m.to_vec().unwrap(), 0)
        else {
            panic!()
        };
        assert_eq!(r.option(N::OBSERVE).is_some(), seen);
        assert!(r.option(N::URI_PATH).is_some());
    }
}

#[test]
fn a_receiver_names_a_gap_one_time_for_each_set() {
    let block = |num| BlockValue::new(num, true, 0).unwrap();
    let mut r = Receiver::new(50 * 16, 0, 0).unwrap();
    let mut questions = Vec::new();
    for num in (1..40).filter(|n| *n != 10) {
        if let Some(Step::Missing(lost)) = r.insert(block(num), &[1; 16], 0) {
            questions.push((num, lost));
        }
    }
    let expected = [(11, vec![0]), (20, vec![0, 10]), (30, vec![0, 10])];
    assert_eq!(questions, expected);
}

/// A client that missed one set gets this set, not everything after it.
#[test]
fn a_repeated_question_gets_one_set() {
    let body = vec![5; 40 * 16];
    let mut s = server(Config::default());
    give(&mut s, &ask(NON, Code::GET, 1, &[(0, true, 0)]), &body, 0);
    for (mid, num) in [(2, 10), (3, 20), (4, 30)] {
        give(
            &mut s,
            &ask(NON, Code::GET, mid, &[(num, true, 0)]),
            &body,
            1,
        );
    }
    let (out, _) = give(&mut s, &ask(NON, Code::GET, 5, &[(10, true, 0)]), &body, 2);
    assert_eq!(numbers(&out), (10..20).collect::<Vec<_>>());
}

#[test]
fn the_program_sees_the_options_but_not_the_block() {
    let (mut c, sent) = client(3);
    let m = content(&sent[0].token, 0, false, 5, b"t", 5).option(N::LOCATION_PATH, b"p");
    c.receive(&m.to_vec().unwrap(), 1);
    let Some(QEvent::Response(r)) = c.event() else {
        panic!()
    };
    let has = |n| r.options.iter().any(|(k, _)| *k == n);
    assert!(has(N::LOCATION_PATH) && has(N::ETAG) && !has(N::Q_BLOCK2));
}

#[test]
fn a_client_counts_its_time_from_the_start() {
    let start = 1_000_000;
    let m = Message::new(NON, Code::GET, 0).option(N::URI_PATH, b"x");
    let mut c = QRequest::new(m, 7, 48, start);
    assert!(c.transmit(start).is_some());
    let mut now = start;
    let mut waits = Vec::new();
    while let Some(at) = c.next_deadline() {
        waits.push(at - now);
        now = at;
        c.poll(now);
        while c.transmit(now).is_some() {}
        assert!(waits.len() < 20);
    }
    let first = NON_RECEIVE_TIMEOUT_MS;
    let expected: Vec<_> = (0..=NON_MAX_RETRANSMIT).map(|n| first << n).collect();
    assert_eq!(waits, expected);
}

/// The endpoint forgets such a request, so this layer must do the same.
#[test]
fn a_request_that_the_program_never_answers_does_not_stay() {
    let mut s = QServer::<u8>::new(Config::default(), 1);
    s.endpoint().trust(1, 0);
    let m = Message::new(Type::Confirmable, Code::GET, 1).option(N::Q_BLOCK2, &[0x0e]);
    let event = s.receive(1, &m.to_vec().unwrap(), 0);
    assert!(matches!(event, Event::Request(..)));
    s.poll(300_000);
    assert!(s.wanted.is_empty());
}
