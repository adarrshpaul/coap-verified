//! Which server has the state of a device: a routing key for load balancers.
//!
//! A load balancer usually selects a server from the address and port of the device. Routers
//! change those while a device sleeps. This module reads an identifier that stays the same, from
//! the first bytes of a datagram, without keys and without memory.
//!
//! **The key is a hint, not a proof.** Anybody can write any key into a datagram. Use it only to
//! select a server, and let that server decrypt the message. Do not make state, or a billed
//! object, for a key that you do not know.

use core::hash::Hash;

use crate::codec::CoapPacket;
use crate::hash::echo_value;
use crate::option::OptionNumber as N;

/// An identifier that does not depend on the address of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteKey<'a> {
    /// The connection ID that the server chose (RFC 9146 for DTLS 1.2, RFC 9147 for 1.3).
    ConnectionId(&'a [u8]),
    /// The sender of an OSCORE request (RFC 8613). Different contexts can use the same `kid`.
    Oscore {
        kid: &'a [u8],
        kid_context: Option<&'a [u8]>,
    },
}

/// Reads the key. `cid_len` is the length of the connection IDs that your server gives, because
/// a DTLS record does not contain it.
///
/// `None` for messages that carry no identifier: plain CoAP, OSCORE responses, empty
/// acknowledgements and resets, and the DTLS handshake. Select a server from the address then.
pub fn routing_key(datagram: &[u8], cid_len: usize) -> Option<RouteKey<'_>> {
    let connection_id = |start: usize| {
        let id = datagram.get(start..start.checked_add(cid_len)?)?;
        (!id.is_empty()).then_some(RouteKey::ConnectionId(id))
    };
    match *datagram.first()? {
        // tls12_cid. The ID is after type, version, epoch and sequence number.
        25 => connection_id(11),
        // DTLS 1.3: 001CSLEE. The ID is directly after this byte, if C is 1.
        b if b >> 5 == 1 && b & 0x10 != 0 => connection_id(1),
        b if b >> 6 == 1 => {
            let packet = CoapPacket::parse(datagram).ok()?;
            let option = packet.options().flatten().find(|o| o.number == N::OSCORE)?;
            oscore(option.value)
        }
        _ => None,
    }
}

/// RFC 8613 section 6.1: flags, partial IV, length of the context, context, kid.
fn oscore(value: &[u8]) -> Option<RouteKey<'_>> {
    let (&flags, rest) = value.split_first()?;
    if flags & 0xc0 != 0 || flags & 7 > 5 || flags & 8 == 0 {
        return None;
    }
    let (piv, rest) = rest.split_at_checked(usize::from(flags & 7))?;
    if piv.len() > 1 && piv[0] == 0 {
        return None;
    }
    let (kid_context, kid) = if flags & 0x10 != 0 {
        let (&len, rest) = rest.split_first()?;
        let (context, kid) = rest.split_at_checked(usize::from(len))?;
        (Some(context), kid)
    } else {
        (None, rest)
    };
    Some(RouteKey::Oscore { kid, kid_context })
}

/// Selects one of `nodes` for a key (rendezvous hashing). Returns its index.
///
/// All load balancers with the same list and secret select the same node, in any order of the
/// list. If a node is added or removed, only the devices of that node move. `secret` must be
/// random: else an attacker can choose keys that all go to one node.
pub fn select<K: Hash, T: Hash>(key: &K, nodes: &[T], secret: &[u8; 16]) -> Option<usize> {
    let weight = |node: &T| echo_value(secret, &(key, node), 0);
    (0..nodes.len()).max_by_key(|&i| weight(&nodes[i]))
}

#[cfg(all(test, feature = "oscore"))]
mod tests {
    use super::*;
    use crate::oscore::{Context, Header};
    use crate::{Code, Message, Type};
    use alloc::vec::Vec;

    fn get() -> Message {
        Message::new(Type::Confirmable, Code::GET, 1).option(N::URI_PATH, b"a")
    }

    #[test]
    fn dtls_records() {
        let mut r = [&[25, 0xfe, 0xfd][..], &[0; 8], &[7; 8], &[0, 1, 9]].concat();
        assert_eq!(
            routing_key(&r, 8),
            Some(RouteKey::ConnectionId(&[7; 8])),
            "DTLS 1.2"
        );
        assert_eq!(routing_key(&r[..18], 8), None, "the ID is not complete");
        assert_eq!(routing_key(&r, 0), None);
        assert_eq!(routing_key(&r, usize::MAX), None);
        for kind in [20, 21, 22, 23, 26] {
            r[0] = kind;
            assert_eq!(routing_key(&r, 8), None);
        }
        let short = [&[0b0011_0000][..], &[5; 8], &[1, 2, 3]].concat();
        assert_eq!(
            routing_key(&short, 8),
            Some(RouteKey::ConnectionId(&[5; 8])),
            "DTLS 1.3"
        );
        assert_eq!(routing_key(&[0b0010_0000, 5, 5], 2), None, "no C bit");
    }

    #[test]
    fn oscore_requests_and_nothing_else() {
        for context in [None, Some(&b"room"[..]), Some(b"")] {
            let mut c = Context::new(&[1; 16], b"", b"phone", b"s", context).unwrap();
            let (m, _) = c.protect_request(&get()).unwrap();
            let expected = RouteKey::Oscore {
                kid: b"phone",
                kid_context: context,
            };
            assert_eq!(routing_key(&m.to_vec().unwrap(), 8), Some(expected));
        }
        assert_eq!(routing_key(&get().to_vec().unwrap(), 8), None);
        assert_eq!(routing_key(&[0x40, 0, 0, 1], 8), None, "ping");
        assert_eq!(routing_key(&[], 8), None);
    }

    /// The parser here and the one that decrypts must never see a different device.
    #[test]
    fn both_parsers_agree_on_each_short_option() {
        for flags in 0..=255u8 {
            for len in 0..9usize {
                for second in [0, 1, 2, 3, 200] {
                    let mut v = alloc::vec![flags];
                    v.extend((0..len).map(|i| if i % 3 == 0 { second } else { i as u8 }));
                    let full = Header::parse_any(&v).filter(|h| h.kid.is_some());
                    let expected = full.map(|h| (h.kid.unwrap(), h.kid_context));
                    let got = oscore(&v).map(|k| match k {
                        RouteKey::Oscore { kid, kid_context } => (kid, kid_context),
                        RouteKey::ConnectionId(_) => unreachable!(),
                    });
                    assert_eq!(got, expected, "{v:?}");
                }
            }
        }
    }

    #[test]
    fn a_new_node_takes_only_its_own_part() {
        let secret = [3; 16];
        let four = ["a", "b", "c", "d"];
        let five = ["e", "d", "c", "b", "a"];
        let (mut moved, mut load) = (0, [0; 4]);
        for device in 0..10_000u32 {
            let old = select(&device, &four, &secret).unwrap();
            let new = five[select(&device, &five, &secret).unwrap()];
            load[old] += 1;
            if new != four[old] {
                assert_eq!(new, "e", "a device moved between two old nodes");
                moved += 1;
            }
        }
        assert!((1_800..2_200).contains(&moved), "{moved}");
        assert!(load.iter().all(|n| (2_300..2_700).contains(n)), "{load:?}");
        assert_eq!(select(&1, &[] as &[u8], &secret), None);
        let other: Vec<_> = (0..100u32)
            .map(|d| select(&d, &four, &secret) == select(&d, &four, &[4; 16]))
            .collect();
        assert!(other.contains(&false), "the secret has no effect");
    }
}
