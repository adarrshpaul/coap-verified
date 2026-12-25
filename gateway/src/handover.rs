//! A DTLS session on its way from a gateway that stops to a different one.
//!
//! OpenSSL cannot export a session. But for a device with a connection ID, `cid.rs` has the keys of
//! the records, and after the handshake nothing more is necessary: keys, counters and the name.
//!
//! No counter may be used two times with the same key. So a gateway removes a session before it
//! sends it, sends it to one gateway only, and never takes it back. If the message is lost, the
//! session is lost, and the device makes a new handshake.

use std::net::SocketAddr;

use coap_verified::endpoint::Answered;

use crate::cid::{Cid, Link, LinkParts, LEN};
use crate::cluster::{put_address, take_address};
use crate::net::Route;

/// Answers above this size stay behind. The new gateway then ignores the repeated request.
const MAX_ANSWERS: usize = 8 * 1024;

pub struct Moving {
    pub cid: Cid,
    pub link: Link,
    /// The next record number and the next nonce of this server.
    pub next: (u64, u64),
    /// The highest record number of the device. All numbers up to it are refused.
    pub seen: u64,
    pub address: Route,
    pub proven: bool,
    pub identity: String,
    /// SHA-256 of the pre-shared key, or `None` for a certificate.
    pub key: Option<[u8; 32]>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }
    fn short(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    fn long(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
}

fn put_short_text(out: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    out.push(u8::try_from(bytes.len()).ok()?);
    out.extend(bytes);
    Some(())
}

impl Moving {
    /// `None` if a part has no place in the format. The session then ends.
    pub fn encode(&self, answers: &[Answered]) -> Option<Vec<u8>> {
        let parts = self.link.parts();
        let mut out = vec![parts.suite];
        out.extend(parts.keys);
        out.extend(self.cid);
        put_short_text(&mut out, &parts.client_cid)?;
        for n in [self.next.0, self.next.1, self.seen] {
            out.extend(n.to_be_bytes());
        }
        put_address(&mut out, Some(self.address.peer.ip()));
        out.extend(self.address.peer.port().to_be_bytes());
        put_address(&mut out, self.address.local);
        out.push(u8::from(self.proven));
        put_short_text(&mut out, self.identity.as_bytes())?;
        out.push(u8::from(self.key.is_some()));
        out.extend(self.key.unwrap_or_default());
        let mut space = MAX_ANSWERS;
        for a in answers {
            out.extend(a.message_id.to_be_bytes());
            let reply = a.reply.as_ref().filter(|r| r.len() <= space);
            space -= reply.map_or(0, Vec::len);
            out.extend((reply.map_or(0, Vec::len) as u16).to_be_bytes());
            out.extend(reply.map_or(&[][..], |r| r));
        }
        Some(out)
    }

    pub fn decode(bytes: &[u8]) -> Option<(Self, Vec<Answered>)> {
        let mut r = Reader(bytes);
        let (suite, keys, cid) = (r.byte()?, r.array::<40>()?, r.array::<LEN>()?);
        let len = r.byte()?;
        let client_cid = r.take(usize::from(len))?.to_vec();
        let parts = LinkParts {
            suite,
            keys,
            client_cid,
        };
        let link = Link::from_parts(&parts, cid)?;
        let (next, seen) = ((r.long()?, r.long()?), r.long()?);
        let (ip, rest) = take_address(r.0)?;
        r.0 = rest;
        let port = r.short()?;
        let (local, rest) = take_address(r.0)?;
        r.0 = rest;
        let address = Route {
            peer: SocketAddr::new(ip?, port),
            local,
            via: None,
        };
        let proven = r.byte()? == 1;
        let len = r.byte()?;
        let identity = String::from_utf8(r.take(usize::from(len))?.to_vec()).ok()?;
        let (has_key, key) = (r.byte()? == 1, r.array()?);
        let mut answers = Vec::new();
        while !r.0.is_empty() {
            let message_id = r.short()?;
            let len = r.short()?;
            let reply = r.take(usize::from(len))?;
            answers.push(Answered {
                message_id,
                reply: (!reply.is_empty()).then(|| reply.to_vec()),
            });
        }
        let moving = Self {
            cid,
            link,
            next,
            seen,
            address,
            proven,
            identity,
            key: has_key.then_some(key),
        };
        Some((moving, answers))
    }
}

/// The record layer of a session that came from a different gateway. It has no handshake and no
/// renegotiation: only data and alerts.
pub struct Records {
    next: (u64, u64),
    highest: u64,
    /// Bit n: the number `highest - n` was used.
    window: u64,
}

pub const DATA: u8 = 23;
pub const ALERT: u8 = 21;
/// The first number of epoch 2. Epoch 1 has all records after the handshake.
const END: u64 = 2 << 48;

impl Records {
    pub fn new(next: (u64, u64), seen: u64) -> Self {
        Self {
            next,
            highest: seen,
            window: u64::MAX,
        }
    }

    pub fn counters(&self) -> ((u64, u64), u64) {
        (self.next, self.highest)
    }

    /// `None` after 2^48 records.
    pub fn write(&mut self, link: &Link, kind: u8, text: &[u8]) -> Option<Vec<u8>> {
        let (number, nonce) = self.next;
        if number >= END {
            return None;
        }
        self.next = (number + 1, nonce.wrapping_add(1));
        link.write(kind, number, nonce, text)
    }

    /// Says if a record with this number is new. Call it only for a record that decrypts.
    pub fn is_new(&mut self, number: u64) -> bool {
        if !(1 << 48..END).contains(&number) {
            return false;
        }
        if number > self.highest {
            let step = number - self.highest;
            self.window = self.window.checked_shl(step as u32).unwrap_or(0);
            if step >= 64 {
                self.window = 0;
            }
            self.window |= 1;
            self.highest = number;
            return true;
        }
        let back = self.highest - number;
        let bit = if back < 64 { 1 << back } else { 0 };
        let new = bit != 0 && self.window & bit == 0;
        self.window |= bit;
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const E1: u64 = 1 << 48;

    #[test]
    fn window() {
        let mut r = Records::new((E1, 0), E1 + 100);
        for old in [E1 + 100, E1 + 99, E1 + 37, E1 + 36, E1, 0, 5, END, END + 1] {
            assert!(!r.is_new(old), "{old}");
        }
        assert!(r.is_new(E1 + 103));
        assert!(!r.is_new(E1 + 103));
        assert!(!r.is_new(E1 + 100), "used at the old gateway");
        assert!(r.is_new(E1 + 101) && r.is_new(E1 + 102));
        assert!(!r.is_new(E1 + 101));
        // Compare with a list of all numbers, for steps around the size of the window.
        for step in [1, 2, 62, 63, 64, 65, 200, 1 << 32, 1 << 40] {
            let mut r = Records::new((E1, 0), E1 + 1);
            assert!(r.is_new(E1 + 1 + step));
            for n in E1 + 2..E1 + 1 + step.min(300) {
                let inside = E1 + 1 + step - n < 64;
                assert_eq!(r.is_new(n), inside, "step {step}, number {}", n - E1);
                assert!(!r.is_new(n));
            }
        }
    }

    #[test]
    fn no_record_after_the_last_number() {
        let parts = LinkParts {
            suite: 0,
            keys: [1; 40],
            client_cid: vec![],
        };
        let link = Link::from_parts(&parts, [0; LEN]).unwrap();
        let mut r = Records::new((END - 1, u64::MAX), 0);
        assert!(r.write(&link, DATA, b"x").is_some());
        assert!(r.write(&link, DATA, b"x").is_none());
    }

    #[test]
    fn a_session_is_the_same_after_the_move() {
        let answers = vec![
            Answered {
                message_id: 7,
                reply: Some(vec![1; 5000]),
            },
            Answered {
                message_id: 8,
                reply: Some(vec![2; 5000]),
            },
            Answered {
                message_id: 9,
                reply: None,
            },
        ];
        for (suite, local, key) in [
            (0, None, None),
            (1, Some([10, 0, 0, 1].into()), Some([3; 32])),
            (2, None, Some([0; 32])),
        ] {
            let parts = LinkParts {
                suite,
                keys: [5; 40],
                client_cid: vec![9; 3],
            };
            let m = Moving {
                cid: [4; LEN],
                link: Link::from_parts(&parts, [4; LEN]).unwrap(),
                next: (E1 + 9, u64::MAX),
                seen: E1 + 5,
                address: Route {
                    peer: "[2001:db8::1]:7".parse().unwrap(),
                    local,
                    via: None,
                },
                proven: true,
                identity: "door".into(),
                key,
            };
            let bytes = m.encode(&answers).unwrap();
            let (n, got) = Moving::decode(&bytes).unwrap();
            assert_eq!(n.encode(&got).unwrap(), bytes);
            assert_eq!((n.next, n.seen, n.address), (m.next, m.seen, m.address));
            assert_eq!((n.identity, n.key, n.proven), (m.identity, m.key, true));
            assert_eq!(got[0], answers[0]);
            assert_eq!((got[1].message_id, &got[1].reply), (8, &None), "no space");
            // A shorter message is refused, or has fewer answers.
            for len in 0..bytes.len() {
                if let Some((_, a)) = Moving::decode(&bytes[..len]) {
                    assert!(a.len() < 3);
                }
            }
        }
        assert!(Moving::decode(&[9; 300]).is_none());
    }
}
