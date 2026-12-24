//! Tests of the CBOR reader: one valid form for each value, no name two times, no deep recursion.

use super::*;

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
