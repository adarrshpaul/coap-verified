//! Requests that need no memory until their response comes (RFC 8974 section 3).
//!
//! The client writes what it must remember into the token, encrypted. The server sends the token
//! back with the response. So a gateway can have any number of open requests to slow devices.
//!
//! ```
//! use coap_verified::stateless::Tokens;
//!
//! // Use a random key, and a new one after each start.
//! let mut tokens = Tokens::new(&[7; 16], 60_000);
//! let token = tokens.seal(b"192.0.2.1:5683", b"user 12, lamp 3", 1_000).unwrap();
//! assert_eq!(tokens.open(b"192.0.2.1:5683", &token, 5_000).unwrap(), b"user 12, lamp 3");
//! // The same response again:
//! assert_eq!(tokens.open(b"192.0.2.1:5683", &token, 5_000), None);
//! ```
//!
//! The token has 17 bytes more than the state, so the server must support tokens above 8 bytes.
//! Ask it first with a normal request that has a long token (section 2.2): a server without
//! support sends a Reset. Send stateless requests as Non-confirmable, because a retransmission
//! needs memory, and do not send faster than the network permits.

use alloc::vec::Vec;

use crate::oscore::{Algorithm, Cipher, SoftwareAes};

/// A response is accepted for this number of newest requests.
pub const WINDOW: u64 = 1024;
const WORDS: usize = (WINDOW / 64) as usize;

/// Makes and checks the tokens of one client.
pub struct Tokens<C = SoftwareAes> {
    cipher: C,
    next: u64,
    max_age: u64,
    /// One bit for each of the newest requests: its response came.
    answered: [u64; WORDS],
}

impl Tokens {
    /// Refuses responses that come more than `max_age` milliseconds after the request.
    pub fn new(key: &[u8; 16], max_age: u64) -> Self {
        Self::from_cipher(SoftwareAes::ccm(key), max_age)
    }
}

impl<C: Cipher> Tokens<C> {
    /// `None`: the cipher does not have AES-CCM-16-64-128.
    pub fn with_cipher(key: &[u8; 16], max_age: u64) -> Option<Self> {
        C::new(Algorithm::default(), key).map(|cipher| Self::from_cipher(cipher, max_age))
    }

    fn from_cipher(cipher: C, max_age: u64) -> Self {
        Self {
            cipher,
            next: 0,
            max_age,
            answered: [0; WORDS],
        }
    }

    /// The token for a request to `server`, with any bytes that you need for the response.
    /// `None` after 2^40 requests: then use a new key.
    pub fn seal(&mut self, server: &[u8], state: &[u8], now: u64) -> Option<Vec<u8>> {
        let number = self.next;
        if number >= 1 << 40 {
            return None;
        }
        self.next += 1;
        let (word, bit) = place(number);
        self.answered[word] &= !bit;
        let mut text = (now as u32).to_be_bytes().to_vec();
        text.extend_from_slice(state);
        let mut token = number.to_be_bytes()[3..].to_vec();
        token.extend(self.cipher.encrypt(&nonce(number), server, &text)?);
        Some(token)
    }

    /// The state for the token of a response. `None`: it is false, too old, from another server,
    /// or its response came before. Then ignore the response, or send a Reset.
    pub fn open(&mut self, server: &[u8], token: &[u8], now: u64) -> Option<Vec<u8>> {
        let (number, data) = token.split_first_chunk::<5>()?;
        let number = number.iter().fold(0, |n, b| n << 8 | u64::from(*b));
        let (word, bit) = place(number);
        let is_open =
            number < self.next && self.next - number <= WINDOW && self.answered[word] & bit == 0;
        if !is_open {
            return None;
        }
        let text = self.cipher.decrypt(&nonce(number), server, data)?;
        let (sent, state) = text.split_first_chunk::<4>()?;
        // 32 bits start again after 49 days. The window is much shorter in practice.
        let age = (now as u32).wrapping_sub(u32::from_be_bytes(*sent));
        if u64::from(age) > self.max_age {
            return None;
        }
        self.answered[word] |= bit;
        Some(state.to_vec())
    }
}

fn place(number: u64) -> (usize, u64) {
    let at = number % WINDOW;
    ((at / 64) as usize, 1 << (at % 64))
}

fn nonce(number: u64) -> [u8; 13] {
    let mut nonce = [0; 13];
    nonce[5..].copy_from_slice(&number.to_be_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use proptest::prelude::*;

    fn tokens() -> Tokens {
        Tokens::new(&[1; 16], 1_000)
    }

    #[test]
    fn only_correct_responses() {
        let mut t = tokens();
        let token = t.seal(b"a", b"state", 0).unwrap();
        assert_eq!(token.len(), 17 + 5);
        assert_eq!(t.open(b"b", &token, 0), None, "another server");
        assert_eq!(t.open(b"a", &token, 1_001), None, "too late");
        for i in 0..token.len() {
            let mut wrong = token.clone();
            wrong[i] ^= 1;
            assert_eq!(t.open(b"a", &wrong, 0), None);
            assert_eq!(t.open(b"a", &token[..i], 0), None);
        }
        assert_eq!(t.open(b"a", &token, 1_000).unwrap(), b"state");
        assert_eq!(t.open(b"a", &token, 1_000), None, "two times");
        assert_eq!(Tokens::new(&[2; 16], 1_000).open(b"a", &token, 0), None);
    }

    #[test]
    fn edge_of_the_window_and_the_clock() {
        let mut t = tokens();
        let late = u64::from(u32::MAX);
        let first: Vec<_> = (0..2).map(|_| t.seal(b"", b"", late).unwrap()).collect();
        for _ in 2..=WINDOW {
            t.seal(b"", b"", late);
        }
        assert_eq!(t.open(b"", &first[0], late), None);
        assert_eq!(t.open(b"", &first[1], late + 1), Some(vec![]));
        t.next = (1 << 40) - 1;
        let last = t.seal(b"", b"x", 0).unwrap();
        assert_eq!(t.open(b"", &last, 0).unwrap(), b"x");
        assert_eq!(t.seal(b"", b"", 0), None);
    }

    proptest! {
        /// In any order, each response counts one time.
        #[test]
        fn each_response_one_time(steps in proptest::collection::vec((any::<bool>(), any::<prop::sample::Index>()), 1..300)) {
            let (mut t, mut sent) = (tokens(), Vec::new());
            for (send, pick) in steps {
                if send || sent.is_empty() {
                    let state = sent.len().to_be_bytes();
                    sent.push((t.seal(b"s", &state, 0).unwrap(), false));
                } else {
                    let i = pick.index(sent.len());
                    let (token, done) = &mut sent[i];
                    let state = (!*done).then(|| i.to_be_bytes().to_vec());
                    prop_assert_eq!(t.open(b"s", token, 0), state);
                    *done = true;
                }
            }
        }
    }
}
