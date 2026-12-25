//! Tests of the CBOR reader: one valid form for each value, no name two times, no deep recursion.

use super::*;
use alloc::format;

/// Reads the head of an item in the simplest way, with the rules of RFC 8949 section 4.2.1.
fn simple_head(b: &[u8]) -> Option<(u8, usize, usize)> {
    let (major, low) = (b.first()? >> 5, b[0] & 31);
    let (value, len) = match low {
        0..=23 => (usize::from(low), 1),
        24 => (usize::from(*b.get(1)?), 2),
        25 => (usize::from(*b.get(1)?) * 256 + usize::from(*b.get(2)?), 3),
        _ => return None,
    };
    let shortest = match value {
        0..=23 => 1,
        24..=255 => 2,
        _ => 3,
    };
    (len == shortest).then_some((major, value, len))
}

#[test]
fn each_head_has_one_form() {
    let step = if cfg!(miri) { 85 } else { 1 };
    for a in 0..=255u8 {
        assert_eq!(Reader(&[a]).head().is_some(), simple_head(&[a]).is_some());
        for b in (0..=255u8).step_by(step) {
            for c in [0, 1, 0x17, 0x18, 0xff] {
                let bytes = [a, b, c];
                let mut r = Reader(&bytes);
                let got = r.head().map(|(m, n)| (m, n, 3 - r.0.len()));
                assert_eq!(got, simple_head(&bytes), "{bytes:x?}");
            }
        }
    }
}

#[test]
fn each_identifier_has_one_form() {
    for id in (0..=255u8)
        .map(|b| vec![b])
        .chain([vec![], vec![1, 2], vec![9; 30]])
    {
        let sent = identifier(&id);
        let mut r = Reader(&sent);
        assert_eq!(r.identifier(), Some(&id[..]));
        assert!(r.0.is_empty());
        let small = matches!(id[..], [0..=23 | 32..=55]);
        assert_eq!(sent.len() == 1, small || id.is_empty(), "{id:x?}");
        if small {
            assert_eq!(Reader(&bstr(&id)).identifier(), None, "{id:x?}: two forms");
        }
    }
}

/// `{2: subject, 8: {1: {pairs}}}`
fn credential(claims: &[&[u8]], pairs: &[&[u8]]) -> Vec<u8> {
    let key = [&[0xa0 | pairs.len() as u8][..], &pairs.concat()].concat();
    let count = 0xa1 + claims.len() as u8;
    [&[count][..], &claims.concat(), &[8, 0xa1, 1], &key].concat()
}

#[test]
fn a_credential_with_a_name_two_times_is_refused() {
    let me = Identity::new(&[5; 32], b"k", "s").unwrap();
    let full = me.credential().key.to_sec1_point(false);
    let x = [&[0x21][..], &bstr(full.x().unwrap())].concat();
    let y = [&[0x22][..], &bstr(full.y().unwrap())].concat();
    let subject = &[2, 0x61, b's'][..];
    let pairs = [
        &[1, 2][..],
        &[2, 0x41, b'k'],
        &[3, 0x26],
        &[0x20, 1],
        &x,
        &y,
    ];
    let parsed = Credential::from_ccs(&credential(&[subject], &pairs)).unwrap();
    assert_eq!(parsed.kid.as_deref(), Some(&b"k"[..]));
    assert!(parsed.full);
    for again in pairs
        .iter()
        .chain([&&[2, 0x41, b'z'][..], &&[0x22, 0xf4][..]])
    {
        let pairs = [&pairs[..], &[*again]].concat();
        let bad = Credential::from_ccs(&credential(&[subject], &pairs));
        assert_eq!(bad, Err(EdhocError::InvalidCredential), "{again:x?}");
    }
    let bad = Credential::from_ccs(&credential(&[subject, subject], &pairs));
    assert_eq!(bad, Err(EdhocError::InvalidCredential));
    // Two keys: which one is right?
    let mut two = credential(&[subject], &pairs);
    let key = two[4..].to_vec();
    two[0] += 1;
    two.extend(key);
    assert_eq!(
        Credential::from_ccs(&two),
        Err(EdhocError::InvalidCredential)
    );
    // Each part except `kid`, the algorithm and y is necessary. Other values do not count.
    for (i, needed) in [true, false, false, true, true, false]
        .into_iter()
        .enumerate()
    {
        let mut fewer = pairs.to_vec();
        fewer.remove(i);
        let r = Credential::from_ccs(&credential(&[subject], &fewer));
        assert_eq!(r.is_err(), needed, "without pair {i}");
    }
    for (i, other) in [(0, &[1, 1][..]), (2, &[3, 0x27]), (3, &[0x20, 2])] {
        let mut wrong = pairs.to_vec();
        wrong[i] = other;
        assert!(
            Credential::from_ccs(&credential(&[], &wrong)).is_err(),
            "{other:x?}"
        );
    }
}

#[test]
fn deep_and_long_items_do_not_use_the_stack() {
    // 100,000 lists in lists. A reader that calls itself would crash here.
    let mut deep = vec![0x81; 100_000];
    assert_eq!(claims_len(&deep), None);
    deep.push(0);
    assert_eq!(claims_len(&deep), Some(deep.len()));
    // Lists that say that they are very long.
    assert_eq!(claims_len(&[0x99, 0xff, 0xff].repeat(10_000)), None);
    assert_eq!(claims_len(&[0xb9, 0xff, 0xff].repeat(10_000)), None);
    // Indefinite lengths, tags and 32-bit lengths.
    for bad in [
        &[0x9f, 0xff][..],
        &[0x5f, 0xff],
        &[0xc0, 0],
        &[0x5a, 0, 0, 0, 1, 0],
        &[0x42, 1],
        &[],
    ] {
        assert_eq!(claims_len(bad), None, "{bad:x?}");
    }
    assert_eq!(claims_len(&[0xa1, 1, 0x82, 0x20, 0x61, b'a', 9]), Some(6));
}

#[test]
fn only_critical_data_ends_the_exchange() {
    let check = |b: &[u8]| Reader(b).no_critical_data();
    for good in [
        &[][..],
        &[0],
        &[0, 0x41, 7],
        &[5, 6, 0x40],
        &[0x18, 24, 0x41, 1],
    ] {
        assert_eq!(check(good), Ok(()), "{good:x?}");
    }
    for critical in [&[0x20][..], &[0, 0x20], &[5, 0x41, 1, 0x20]] {
        assert_eq!(
            check(critical),
            Err(EdhocError::CriticalData),
            "{critical:x?}"
        );
    }
    for bad in [
        &[0x41, 1][..],
        &[0, 0x42, 1],
        &[0, 0x40, 0x40],
        &[0x18, 5],
        &[0xf6],
    ] {
        assert_eq!(check(bad), Err(EdhocError::InvalidMessage), "{bad:x?}");
    }
}

/// Two wrong bytes must not cancel each other out.
#[test]
fn a_mac_with_two_equal_changes_is_wrong() {
    let mac = [7; 8];
    assert!(equal(&mac, &mac));
    for (i, j) in (0..8).flat_map(|i| (0..8).map(move |j| (i, j))) {
        let mut bad = mac;
        bad[i] ^= 1;
        bad[j] ^= if i == j { 0 } else { 1 };
        assert!(!equal(&bad, &mac), "{i} {j}");
    }
    assert!(!equal(&mac[..7], &mac));
}

fn me(kid: &[u8]) -> Identity {
    Identity::new(&[1; 32], kid, "a").unwrap()
}

#[test]
fn sizes_are_exact() {
    // An OSCORE ID has 7 bytes at most.
    assert!(Initiator::new(me(&[5]), &[9; 7], [2; 32]).is_ok());
    let long = Initiator::new(me(&[5]), &[9; 8], [2; 32]);
    assert_eq!(long.unwrap_err(), EdhocError::InvalidId);

    // Data that is not critical fills message 1 up to the limit, and one byte more.
    let (_, message_1) = Initiator::new(me(&[5]), &[9; 7], [2; 32]).unwrap();
    for (size, good) in [
        (MAX_MESSAGE - 1, true),
        (MAX_MESSAGE, true),
        (MAX_MESSAGE + 1, false),
    ] {
        let mut m = message_1.clone();
        let data = size + 1 - m.len() - 4;
        m.extend([0, 0x59, (data >> 8) as u8, data as u8]);
        m.extend(vec![1; data]);
        assert_eq!(m.len(), size + 1);
        let mut server = Responder::new(me(&[6]), vec![], 4);
        let (r, _) = server.receive(&m, true, [3; 32], 0);
        assert_eq!(r.code == Code::CHANGED, good, "{size}");
    }
    // The server must not take an ID of 8 bytes.
    let mut m = vec![0xf5, 3, 2, 0x58, 32];
    m.extend(x_of(&me(&[5]).credential().key));
    for (id, good) in [(vec![0x47; 8], true), (vec![0x48; 9], false)] {
        let m = [&m[..], &id].concat();
        let (r, _) = Responder::new(me(&[6]), vec![], 4).receive(&m, true, [3; 32], 0);
        assert_eq!(r.code == Code::CHANGED, good, "{}", id.len());
    }
}

#[test]
fn a_combined_request_has_a_size_limit_and_an_oscore_option() {
    let (client, message_1) = Initiator::new(me(&[5]), &[9], [2; 32]).unwrap();
    let mut server = Responder::new(Identity::new(&[4; 32], &[6], "b").unwrap(), vec![], 4);
    let known = [server.me.credential().clone()];
    let (message_2, _) = server.receive(&message_1, true, [3; 32], 0);
    let session = client.receive(&known, &message_2.payload).unwrap();
    let request = Message::new(crate::Type::Confirmable, Code::POST, 1);
    let protected = request.clone().option(N::OSCORE, &[9]);
    let space = MAX_MESSAGE - session.message_3.len();
    assert!(session
        .combine(&protected.clone().payload(&vec![1; space]))
        .is_some());
    assert!(session
        .combine(&protected.payload(&vec![1; space + 1]))
        .is_none());
    assert!(session.combine(&request.payload(&[1])).is_none());
}

#[test]
fn the_sign_of_y_decides_the_key() {
    // The same x with both signs, as a coordinate and as a truth value.
    for private in [[1; 32], [2; 32], [3; 32], [4; 32]] {
        let key = SecretKey::from_slice(&private).unwrap().public_key();
        let sec1 = key.to_sec1_point(false);
        let (x, y) = (sec1.x().unwrap(), sec1.y().unwrap());
        let odd = y[31] & 1;
        let build = |y: &[u8]| {
            let start = [0xa1, 8, 0xa1, 1, 0xa4, 1, 2, 0x20, 1, 0x21, 0x58, 32];
            [&start[..], x, &[0x22], y].concat()
        };
        let full = Credential::from_ccs(&build(&[&[0x58, 32], &y[..]].concat())).unwrap();
        assert!(full.full && full.key == key);
        let sign = Credential::from_ccs(&build(&[0xf4 | odd])).unwrap();
        assert!(sign.full && sign.key == key);
        let other = Credential::from_ccs(&build(&[0xf4 | (odd ^ 1)])).unwrap();
        assert!(other.key != key && x_of(&other.key) == x_of(&key));
        assert!(Credential::from_ccs(&build(&[0xf6])).is_err());
    }
}

#[test]
fn a_credential_has_a_size_limit() {
    let build = |name: usize| {
        let key = x_of(&me(&[5]).credential().key);
        let head = [0xa2, 2, 0x79, (name >> 8) as u8, name as u8];
        let rest = [8, 0xa1, 1, 0xa3, 1, 2, 0x20, 1, 0x21, 0x58, 32];
        [&head[..], &vec![b'a'; name], &rest, &key].concat()
    };
    let others = build(300).len() - 300;
    let largest = MAX_MESSAGE / 2 - others;
    assert!(Credential::from_ccs(&build(largest)).is_ok());
    assert!(Credential::from_ccs(&build(largest + 1)).is_err());
}

#[test]
fn errors_and_names_can_be_read() {
    assert!(format!("{}", EdhocError::InvalidId).len() > 5);
    let text = format!("{:?}", Identity::new(&[77; 32], &[5], "a").unwrap());
    assert!(
        text.starts_with("Identity") && !text.contains("77, 77, 77"),
        "{text}"
    );
}

/// `message_2` of a server that selects any ID.
fn second(id: &[u8]) -> (Initiator, Vec<u8>, [Credential; 1]) {
    let server = Responder::new(Identity::new(&[4; 32], &[6], "b").unwrap(), vec![], 4);
    let (client, message_1) = Initiator::new(me(&[5]), &[9], [2; 32]).unwrap();
    let g_x = point(2, &x_of(&client.x.public_key())).unwrap();
    let y = private_key(&[3; 32]).unwrap();
    let (message_2, _, _) = server.second(&y, &g_x, &hash(&[&message_1[1..]]), id);
    (client, message_2, [server.me.credential().clone()])
}

#[test]
fn a_client_checks_the_id_of_the_server() {
    for (id, good) in [
        (vec![8], true),
        (vec![0x30; 7], true),
        (vec![0x30; 8], false),
        (vec![9], false), // The ID of the client.
    ] {
        let (client, message_2, known) = second(&id);
        let got = client.receive(&known, &message_2).map(|s| s.c_r);
        let expected = if good {
            Ok(id)
        } else {
            Err(EdhocError::InvalidId)
        };
        assert_eq!(got, expected);
    }
}

#[test]
fn nothing_can_follow_a_message() {
    let (client, message_2, known) = second(&[8]);
    let long = [&message_2[..], &[0]].concat();
    let r = client.receive(&known, &long).map(|s| s.peer);
    assert_eq!(r, Err(EdhocError::InvalidMessage));
    let mut server = Responder::new(
        Identity::new(&[4; 32], &[6], "b").unwrap(),
        vec![me(&[5]).credential().clone()],
        4,
    );
    let (client, message_1) = Initiator::new(me(&[5]), &[9], [2; 32]).unwrap();
    for (extra, good) in [(&[0][..], false), (&[], true)] {
        let (r, _) = server.receive(&message_1, true, [3; 32], 0);
        let session = client.receive(&known, &r.payload).unwrap();
        let m = [&session.message_3()[..], extra].concat();
        assert_eq!(server.receive(&m, true, [7; 32], 0).1.is_some(), good);
    }
}

#[test]
fn the_list_of_suites_ends_with_ours() {
    for (suites, code) in [
        (&[2][..], None),
        (&[0x82, 6, 2], None),
        (&[0x83, 0x34, 6, 2], None),
        (&[3], Some(EdhocError::UnsupportedSuite)),
        (&[0x82, 2, 6], Some(EdhocError::UnsupportedSuite)),
        // Our suite comes before the last one: somebody removed the others.
        (&[0x82, 2, 2], Some(EdhocError::UnsupportedSuite)),
        (&[0x81, 2], Some(EdhocError::InvalidMessage)),
        (&[0x82, 0x60, 2], Some(EdhocError::InvalidMessage)),
        (&[0x82, 0x40, 2], Some(EdhocError::InvalidMessage)),
    ] {
        let (_, m) = Initiator::with_suites(me(&[5]), &[9], [2; 32], suites).unwrap();
        let mut server = Responder::new(me(&[6]), vec![], 4);
        assert_eq!(server.first(&m[1..], [3; 32], 0).err(), code, "{suites:x?}");
    }
}

#[test]
fn a_server_does_not_use_one_id_two_times() {
    let hello = |c_i: &[u8]| Initiator::new(me(&[5]), c_i, [2; 32]).unwrap().1;
    let mut server = Responder::new(me(&[6]), vec![], 4);
    let own = hash(&[b"C_R", &[3; 32]]);
    let r = server.first(&hello(&own[..5])[1..], [3; 32], 0);
    assert_eq!(r, Err(EdhocError::InvalidId), "the ID of the client");
    assert!(server.first(&hello(&[9])[1..], [3; 32], 0).is_ok());
    let r = server.first(&hello(&[9])[1..], [3; 32], 0);
    assert_eq!(r, Err(EdhocError::InvalidId), "the same random bytes");
    // The exchange ends exactly at its time.
    server.receive(&hello(&[9]), true, [8; 32], SESSION_LIFETIME_MS - 1);
    assert_eq!(server.pending.len(), 2);
    server.receive(&hello(&[9]), true, [9; 32], SESSION_LIFETIME_MS);
    assert_eq!(server.pending.len(), 2, "the first one is gone");
}

#[test]
fn a_credential_without_a_name_goes_by_value() {
    let phone = || Identity::for_group(&[1; 32], "phone").unwrap();
    let lock = Identity::for_group(&[4; 32], "lock").unwrap();
    let (phones, locks) = ([phone().credential().clone()], [lock.credential().clone()]);
    let mut server = Responder::new(lock, phones.to_vec(), 4);
    let (client, message_1) = Initiator::new(phone(), &[9], [2; 32]).unwrap();
    let (message_2, _) = server.receive(&message_1, true, [3; 32], 0);
    let session = client.receive(&locks, &message_2.payload).unwrap();
    let (_, done) = server.receive(&session.message_3(), true, [7; 32], 0);
    assert_eq!(done.unwrap().peer, 0);
}
