//! The first message of a DTLS handshake. Not a part of the public interface: the DTLS server of
//! this crate and the gateway share it.
//!
//! A server must not remember a device before it returns its cookie (RFC 6347 section 4.2.1), else
//! a flood with false addresses stops all new devices. But the DTLS libraries count the messages. So
//! the server makes the first hello again from the second one, which has the same content and a
//! cookie.

use alloc::vec::Vec;
use core::ops::Range;

/// A ClientHello, or the first piece of one. The first record of a datagram has it.
/// shortcut: a piece without the whole cookie gets no answer, support it if a network has packets
/// below 100 bytes.
#[derive(Debug)]
pub struct Hello<'a> {
    datagram: &'a [u8],
    /// Number of the handshake message. Each question for a cookie makes it one higher.
    pub number: u16,
    pub random: &'a [u8],
    /// Of DTLS 1.2. In a hello of DTLS 1.3 it is empty: the cookie is in an extension.
    pub cookie: &'a [u8],
    /// This record has all of it.
    pub whole: bool,
}

/// Where the handshake message starts, and where its body starts.
const MESSAGE: usize = 13;
const BODY: usize = 25;

fn number(d: &[u8], at: Range<usize>) -> Option<usize> {
    let bytes = d.get(at)?.iter();
    Some(bytes.fold(0, |n, b| n << 8 | usize::from(*b)))
}

impl<'a> Hello<'a> {
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        let d = d.get(..MESSAGE + number(d, 11..13)?)?;
        let message = d.get(MESSAGE..BODY)?;
        let len = number(message, 1..4)?;
        let here = number(message, 9..12)?;
        let first = message[6..9] == [0; 3] && here <= len;
        let alone = here == d.len() - BODY;
        if d[0] != 22 || d[3..5] != [0, 0] || message[0] != 1 || !first || !alone {
            return None;
        }
        // Version (2), random (32), then the session ID and the cookie with their lengths.
        let at = BODY + 35 + number(d, BODY + 34..BODY + 35)?;
        let end = at + 1 + number(d, at..at + 1)?;
        let cookie = d.get(at + 1..end)?;
        Some(Self {
            datagram: d,
            number: u16::from_be_bytes([message[4], message[5]]),
            random: d.get(BODY + 2..BODY + 34)?,
            cookie,
            whole: here == len,
        })
    }

    /// HelloVerifyRequest of DTLS 1.2. It is shorter than each hello. `cookie` has at most 200 bytes.
    pub fn question(&self, cookie: &[u8]) -> Vec<u8> {
        let body = [&[0xfe, 0xff, cookie.len() as u8][..], cookie].concat();
        let len = body.len() as u8;
        let head = [&[22, 0xfe, 0xff][..], &self.datagram[3..11], &[0, 12 + len]].concat();
        let number = self.number.to_be_bytes();
        let message = [&[3, 0, 0, len][..], &number, &[0, 0, 0, 0, 0, len]].concat();
        [head, message, body].concat()
    }

    /// The hellos before this one, without a cookie. A server that did not remember them reads them
    /// first. There is one for each question, for example after a restart of the server.
    pub fn before(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        const MAX_QUESTIONS: u16 = 4;
        let count = self.number.min(MAX_QUESTIONS);
        let count = if self.cookie.is_empty() { 0 } else { count };
        (0..count).map(|number| self.without_cookie(number))
    }

    fn without_cookie(&self, number: u16) -> Vec<u8> {
        let mut d = self.datagram.to_vec();
        let cookie = BODY + 36 + usize::from(d[BODY + 34]);
        d.drain(cookie..cookie + self.cookie.len());
        d[cookie - 1] = 0;
        if !self.whole {
            // The ciphers of this piece, because a server with a certificate chooses by them if it
            // uses its shared keys. Then no compression. Nobody reads the rest without a cookie.
            let mut ciphers = d.split_off(cookie);
            let all = ciphers.first_chunk().map_or(0, |n| u16::from_be_bytes(*n));
            ciphers.drain(..ciphers.len().min(2));
            ciphers.truncate(usize::from(all) & !1);
            ciphers.truncate(ciphers.len() & !1);
            if ciphers.is_empty() {
                ciphers.extend([0xc0, 0xa8]);
            }
            d.extend((ciphers.len() as u16).to_be_bytes());
            d.extend(ciphers);
            d.extend([1, 0]);
        }
        let len = (d.len() - BODY) as u32;
        d[11..13].copy_from_slice(&(12 + len as u16).to_be_bytes());
        d[14..17].copy_from_slice(&len.to_be_bytes()[1..]);
        d[22..25].copy_from_slice(&len.to_be_bytes()[1..]);
        d[17..19].copy_from_slice(&number.to_be_bytes());
        // Each record number works one time, and the numbers after this hello belong to the device.
        let own = u64::from_be_bytes([0, 0, d[5], d[6], d[7], d[8], d[9], d[10]]);
        let free = own.checked_sub(u64::from(self.number - number));
        let free = free.unwrap_or(40 + u64::from(number));
        d[5..11].copy_from_slice(&free.to_be_bytes()[2..]);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(seq: u8, record: u8, cookie: &[u8]) -> Vec<u8> {
        let mut body = alloc::vec![0xfe, 0xfd];
        body.extend([5; 32]);
        body.extend([2, 1, 1, cookie.len() as u8]);
        body.extend(cookie);
        body.extend([0, 2, 0xc0, 0xa8, 1, 0]);
        let len = body.len() as u8;
        let head = [22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, record, 0, 12 + len];
        let message = [1, 0, 0, len, 0, seq, 0, 0, 0, 0, 0, len];
        [&head[..], &message, &body].concat()
    }

    #[test]
    fn the_first_hello_comes_back_from_the_second_one() {
        let second = hello(1, 1, &[9; 32]);
        let h = Hello::parse(&second).unwrap();
        assert_eq!(h.cookie, [9; 32]);
        assert!(h.before().eq([hello(0, 0, b"")]));
        let first = hello(0, 0, b"");
        assert!(Hello::parse(&first).unwrap().before().next().is_none());
        // Some devices start each datagram with number 0. Then the number must not repeat.
        let odd = hello(2, 0, &[9; 32]);
        let h = Hello::parse(&odd).unwrap();
        assert!(h.before().map(|d| d[10]).eq([40, 41]));
    }

    #[test]
    fn the_first_piece_is_enough_if_it_has_the_cookie() {
        let mut second = hello(1, 1, &[9; 32]);
        second[16] += 100;
        let h = Hello::parse(&second).unwrap();
        assert!(!h.whole && h.before().eq([hello(0, 0, b"")]));
        // The piece ends in the second cipher, or before the first one.
        let mut long = second.clone();
        let ciphers = long.len() - 6;
        long[ciphers + 1] = 8;
        let first = Hello::parse(&long).unwrap().before().next().unwrap();
        assert!(first.ends_with(&[0, 4, 0xc0, 0xa8, 1, 0, 1, 0]));
        for less in 1..=6 {
            let mut short = second[..second.len() - less].to_vec();
            short[12] -= less as u8;
            short[24] -= less as u8;
            let first = Hello::parse(&short).unwrap().before().next().unwrap();
            assert!(first.ends_with(&[0, 2, 0xc0, 0xa8, 1, 0]));
        }
        let mut first = hello(0, 0, b"");
        first[16] += 100;
        let h = Hello::parse(&first).unwrap();
        assert!(!h.whole && h.random == [5; 32] && h.before().next().is_none());
        // Other records of the same datagram do not matter.
        first.extend([22; 30]);
        assert_eq!(
            Hello::parse(&first).unwrap().datagram.len(),
            first.len() - 30
        );
    }

    #[test]
    fn damaged_hellos_do_no_harm() {
        let good = hello(3, 3, &[9; 32]);
        for at in 0..good.len() {
            assert!(Hello::parse(&good[..at]).is_none());
            for value in [0, 1, 2, 44, 0x7f, 0xff] {
                let mut bad = good.clone();
                bad[at] = value;
                if let Some(h) = Hello::parse(&bad) {
                    assert!(h.before().all(|d| d.len() < bad.len() + 6));
                    assert!(h.question(&[1; 32]).len() <= 60);
                }
            }
        }
    }
}
