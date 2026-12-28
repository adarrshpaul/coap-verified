//! Small hash functions that need no memory.

use core::hash::{Hash, Hasher};

/// SipHash-2-4 of the peer and the period, with a secret key.
pub(crate) fn echo_value<P: Hash + ?Sized>(secret: &[u8; 16], peer: &P, period: u64) -> [u8; 8] {
    let word = |i: usize| {
        let mut w = [0; 8];
        w.copy_from_slice(&secret[i..i + 8]);
        u64::from_le_bytes(w)
    };
    // The replacement in `std` has no keys, and this crate has no dependencies.
    #[expect(deprecated, reason = "the only SipHash in `core`")]
    let mut h = core::hash::SipHasher::new_with_keys(word(0), word(8));
    peer.hash(&mut h);
    period.hash(&mut h);
    h.finish().to_be_bytes()
}

/// A message that is repeated has the same bytes, and so the same value. A client that restarts can
/// use a message ID again for a new message.
pub(crate) fn fingerprint(secret: &[u8; 16], message: &[u8]) -> [u8; 8] {
    // No period of `echo_value` has this number.
    echo_value(secret, message, u64::MAX)
}

/// Compares two secrets. The time does not show where they differ.
pub(crate) fn same_secret(a: &[u8], b: &[u8]) -> bool {
    let difference = a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y));
    a.len() == b.len() && core::hint::black_box(difference) == 0
}

/// An ETag for a body that has none.
pub(crate) fn etag_of(payload: &[u8]) -> [u8; 8] {
    fnv1a(payload).to_be_bytes()
}

/// 64-bit FNV-1a. A change detector, not a security function.
fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}
