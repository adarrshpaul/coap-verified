//! Connection IDs for DTLS 1.2 (RFC 9146). A device keeps its session when its address
//! changes, for example after a NAT router forgets it.
//!
//! OpenSSL does not have this extension. It does the handshake and all checks as before. This
//! module changes only the form of a record: it decrypts one form and encrypts the other one
//! with the same session keys. The form without a connection ID never leaves this process when
//! the other side expects one, so no nonce protects two different messages on the network.

use openssl::cipher::{Cipher, CipherRef};
use openssl::cipher_ctx::CipherCtx;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::ssl::SslRef;

/// TLS extension number.
pub const EXTENSION: u16 = 54;
/// Content type of a record with a connection ID.
pub const TLS12_CID: u8 = 25;
/// All IDs that this server gives have this length, so a record shows where its ID ends.
pub const LEN: usize = 8;

pub type Cid = [u8; LEN];

const HEADER: usize = 13;
const NONCE: usize = 8;

/// Splits a datagram into records. Stops at the first one that is not complete.
pub fn records(mut datagram: &[u8], cid_len: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let Some(&kind) = datagram.first() {
        let extra = if kind == TLS12_CID { cid_len } else { 0 };
        let end = HEADER + extra;
        let Some(len) = datagram.get(end - 2..end) else {
            break;
        };
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        let Some((record, rest)) = datagram.split_at_checked(end + len) else {
            break;
        };
        out.push(record);
        datagram = rest;
    }
    out
}

/// The ID in a record from a device.
pub fn of(record: &[u8]) -> Option<Cid> {
    let id = record.get(11..11 + LEN)?;
    (record[0] == TLS12_CID).then(|| id.try_into().ok())?
}

/// Epoch and sequence number.
pub fn number(record: &[u8]) -> u64 {
    record
        .get(3..11)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_be_bytes)
}

/// Number and nonce of the last encrypted record that OpenSSL wrote.
pub fn last_written(datagrams: &[Vec<u8>]) -> Option<(u64, u64)> {
    let encrypted = |r: &&[u8]| r[3..5] == [0, 1];
    let all = datagrams.iter().flat_map(|d| records(d, 0));
    let last = all.filter(encrypted).reduce(|_, r| r)?;
    let nonce = last.get(HEADER..HEADER + NONCE)?.try_into().ok()?;
    Some((number(last), u64::from_be_bytes(nonce)))
}

/// What a [`Link`] is made of, except the ID of the session.
pub struct LinkParts {
    pub suite: u8,
    pub keys: [u8; 40],
    pub client_cid: Vec<u8>,
}

struct Direction {
    key: [u8; 16],
    iv: [u8; 4],
}

/// Session keys, and the connection ID of each side.
pub struct Link {
    cipher: &'static CipherRef,
    tag: usize,
    is_ccm: bool,
    from_client: Direction,
    from_server: Direction,
    server_cid: Cid,
    /// Empty if the device does not want an ID in the records that it receives.
    client_cid: Vec<u8>,
}

fn hmac(secret: &PKey<openssl::pkey::Private>, parts: &[&[u8]]) -> Result<Vec<u8>, ErrorStack> {
    let mut s = Signer::new(MessageDigest::sha256(), secret)?;
    for p in parts {
        s.update(p)?;
    }
    s.sign_to_vec()
}

/// The key block (RFC 5246 sections 5 and 6.3). All permitted suites use SHA-256, and need
/// two 16-byte keys and two 4-byte IVs.
fn key_block(master: &[u8], client: &[u8], server: &[u8]) -> Result<[u8; 40], ErrorStack> {
    let secret = PKey::hmac(master)?;
    let seed = [&b"key expansion"[..], server, client].concat();
    let a1 = hmac(&secret, &[&seed])?;
    let a2 = hmac(&secret, &[&a1])?;
    let bytes = [hmac(&secret, &[&a1, &seed])?, hmac(&secret, &[&a2, &seed])?].concat();
    let mut block = [0; 40];
    block.copy_from_slice(&bytes[..40]);
    Ok(block)
}

fn seal(
    link: &Link,
    d: &Direction,
    nonce: &[u8],
    aad: &[u8],
    text: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    let iv = [&d.iv[..], nonce].concat();
    let mut tag = vec![0; link.tag];
    let mut data = vec![0; text.len()];
    let mut c = CipherCtx::new()?;
    // For CCM, the length of the tag counts only if it comes before the key.
    c.encrypt_init(Some(link.cipher), None, None)?;
    c.set_iv_length(iv.len())?;
    if link.is_ccm {
        c.set_tag_length(link.tag)?;
    }
    c.encrypt_init(None, Some(&d.key), Some(&iv))?;
    if link.is_ccm {
        c.set_data_len(text.len())?;
    }
    c.cipher_update(aad, None)?;
    c.cipher_update(text, Some(&mut data))?;
    c.cipher_final(&mut [])?;
    c.tag(&mut tag)?;
    Ok([nonce, &data, &tag].concat())
}

/// `None` for a record that is too short, was changed, or has a different key.
fn open<'a>(
    link: &Link,
    d: &Direction,
    fragment: &'a [u8],
    aad: impl Fn(u16) -> Vec<u8>,
) -> Option<(&'a [u8], Vec<u8>)> {
    let (nonce, data) = fragment.split_at_checked(NONCE)?;
    let (data, tag) = data.split_at_checked(data.len().checked_sub(link.tag)?)?;
    let iv = [&d.iv[..], nonce].concat();
    let aad = aad(data.len() as u16);
    let decrypt = || -> Result<Vec<u8>, ErrorStack> {
        let mut text = vec![0; data.len()];
        let mut c = CipherCtx::new()?;
        c.decrypt_init(Some(link.cipher), None, None)?;
        c.set_iv_length(iv.len())?;
        c.set_tag(tag)?;
        c.decrypt_init(None, Some(&d.key), Some(&iv))?;
        if link.is_ccm {
            c.set_data_len(data.len())?;
        }
        c.cipher_update(&aad, None)?;
        c.cipher_update(data, Some(&mut text))?;
        // CCM checks the tag in the update, GCM here.
        if !link.is_ccm {
            c.cipher_final(&mut [])?;
        }
        Ok(text)
    };
    // Nothing sends a record without content, and OpenSSL cannot check one with CCM.
    if data.is_empty() {
        return None;
    }
    Some((nonce, decrypt().ok()?))
}

/// RFC 6347: number, type, version, length. `head` is the start of the record.
fn plain_aad(head: &[u8], kind: u8, len: u16) -> Vec<u8> {
    let mut aad = head[3..11].to_vec();
    aad.push(kind);
    aad.extend(&head[1..3]);
    aad.extend(len.to_be_bytes());
    aad
}

/// RFC 9146 section 5.3.
fn cid_aad(head: &[u8], cid: &[u8], len: u16) -> Vec<u8> {
    let mut aad = vec![0xff; 8];
    aad.extend([TLS12_CID, cid.len() as u8, TLS12_CID]);
    aad.extend(&head[1..11]);
    aad.extend(cid);
    aad.extend(len.to_be_bytes());
    aad
}

fn record(kind: u8, head: &[u8], cid: &[u8], fragment: &[u8]) -> Vec<u8> {
    let len = (fragment.len() as u16).to_be_bytes();
    [&[kind], &head[1..11], cid, &len, fragment].concat()
}

impl Link {
    /// `None` until the handshake has a master secret.
    pub fn new(ssl: &SslRef, server_cid: Cid, client_cid: &[u8]) -> Option<Self> {
        let name = ssl.current_cipher()?.name();
        let suite = match name {
            n if n.ends_with("AES128-GCM-SHA256") => 0,
            n if n.ends_with("AES128-CCM8") => 1,
            n if n.ends_with("AES128-CCM") => 2,
            _ => return None,
        };
        let (mut master, mut client, mut server) = ([0; 48], [0; 32], [0; 32]);
        if ssl.session()?.master_key(&mut master) != 48 {
            return None;
        }
        ssl.client_random(&mut client);
        ssl.server_random(&mut server);
        let parts = LinkParts {
            suite,
            keys: key_block(&master, &client, &server).ok()?,
            client_cid: client_cid.to_vec(),
        };
        Self::from_parts(&parts, server_cid)
    }

    pub fn from_parts(parts: &LinkParts, server_cid: Cid) -> Option<Self> {
        let (cipher, tag, is_ccm) = match parts.suite {
            0 => (Cipher::aes_128_gcm(), 16, false),
            1 => (Cipher::aes_128_ccm(), 8, true),
            2 => (Cipher::aes_128_ccm(), 16, true),
            _ => return None,
        };
        let block = &parts.keys;
        let direction = |key: usize, iv: usize| {
            Some(Direction {
                key: block[key..key + 16].try_into().ok()?,
                iv: block[iv..iv + 4].try_into().ok()?,
            })
        };
        Some(Self {
            cipher,
            tag,
            is_ccm,
            from_client: direction(0, 32)?,
            from_server: direction(16, 36)?,
            server_cid,
            client_cid: parts.client_cid.clone(),
        })
    }

    pub fn parts(&self) -> LinkParts {
        let mut keys = [0; 40];
        let (c, s) = (&self.from_client, &self.from_server);
        let all = c.key.iter().chain(&s.key).chain(&c.iv).chain(&s.iv);
        keys.iter_mut().zip(all).for_each(|(to, from)| *to = *from);
        LinkParts {
            suite: match (self.is_ccm, self.tag) {
                (false, _) => 0,
                (true, 8) => 1,
                (true, _) => 2,
            },
            keys,
            client_cid: self.client_cid.clone(),
        }
    }

    /// Changes a record from the device into the form that OpenSSL reads.
    pub fn incoming(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let (kind, nonce, text) = self.read(bytes)?;
        let aad = plain_aad(bytes, kind, text.len() as u16);
        let fragment = seal(self, &self.from_client, nonce, &aad, &text).ok()?;
        Some(record(kind, bytes, &[], &fragment))
    }

    /// Encrypts one record in the form that the device expects. The caller never uses a nonce or a
    /// number again.
    pub fn write(&self, kind: u8, number: u64, nonce: u64, text: &[u8]) -> Option<Vec<u8>> {
        let head = [&[kind, 0xfe, 0xfd][..], &number.to_be_bytes()].concat();
        let nonce = nonce.to_be_bytes();
        if self.client_cid.is_empty() {
            let aad = plain_aad(&head, kind, text.len() as u16);
            let fragment = seal(self, &self.from_server, &nonce, &aad, text).ok()?;
            return Some(record(kind, &head, &[], &fragment));
        }
        let text = [text, &[kind]].concat();
        let aad = cid_aad(&head, &self.client_cid, text.len() as u16);
        let fragment = seal(self, &self.from_server, &nonce, &aad, &text).ok()?;
        Some(record(TLS12_CID, &head, &self.client_cid, &fragment))
    }

    /// Decrypts a record from the device: type, nonce, content.
    pub fn read<'a>(&self, bytes: &'a [u8]) -> Option<(u8, &'a [u8], Vec<u8>)> {
        if of(bytes)? != self.server_cid {
            return None;
        }
        let fragment = bytes.get(HEADER + LEN..)?;
        let aad = |len| cid_aad(bytes, &self.server_cid, len);
        let (nonce, mut text) = open(self, &self.from_client, fragment, aad)?;
        // The real type is the last byte that is not zero. The zeros hide the length.
        while text.last() == Some(&0) {
            text.pop();
        }
        let kind = text.pop().filter(|k| (20..=23).contains(k))?;
        (!text.is_empty()).then_some((kind, nonce, text))
    }

    /// Changes the encrypted records of one datagram from OpenSSL into the form that the
    /// device expects.
    pub fn outgoing(&self, datagram: Vec<u8>) -> Vec<u8> {
        if self.client_cid.is_empty() {
            return datagram;
        }
        let mut out = Vec::with_capacity(datagram.len() + 32);
        for r in records(&datagram, 0) {
            if r[3..5] == [0, 0] {
                out.extend(r);
                continue;
            }
            let aad = |len| plain_aad(r, r[0], len);
            let Some((nonce, mut text)) = open(self, &self.from_server, &r[HEADER..], aad) else {
                continue;
            };
            text.push(r[0]);
            let aad = cid_aad(r, &self.client_cid, text.len() as u16);
            if let Ok(fragment) = seal(self, &self.from_server, nonce, &aad, &text) {
                out.extend(record(TLS12_CID, r, &self.client_cid, &fragment));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(cipher: &'static CipherRef, tag: usize, client_cid: &[u8]) -> Link {
        let d = |n| Direction {
            key: [n; 16],
            iv: [n; 4],
        };
        Link {
            cipher,
            tag,
            is_ccm: std::ptr::eq(cipher, Cipher::aes_128_ccm()),
            from_client: d(1),
            from_server: d(2),
            server_cid: [7; LEN],
            client_cid: client_cid.to_vec(),
        }
    }

    fn links() -> Vec<Link> {
        [
            (Cipher::aes_128_ccm(), 8),
            (Cipher::aes_128_ccm(), 16),
            (Cipher::aes_128_gcm(), 16),
        ]
        .into_iter()
        .map(|(c, t)| link(c, t, &[9; 3]))
        .collect()
    }

    /// Version 1.2, epoch 1, sequence number 5.
    const HEAD: [u8; 11] = [0, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 5];

    fn from_device(l: &Link, inner: &[u8]) -> Vec<u8> {
        let aad = cid_aad(&HEAD, &l.server_cid, inner.len() as u16);
        let fragment = seal(l, &l.from_client, &HEAD[3..], &aad, inner).unwrap();
        record(TLS12_CID, &HEAD, &l.server_cid, &fragment)
    }

    #[test]
    fn incoming_records_change_form_and_nothing_else() {
        for l in links() {
            // Text, real type, padding.
            let r = l.incoming(&from_device(&l, b"hello\x17\0\0\0")).unwrap();
            assert_eq!((r[0], &r[1..11]), (23, &HEAD[1..]));
            let (_, text) =
                open(&l, &l.from_client, &r[HEADER..], |n| plain_aad(&r, 23, n)).unwrap();
            assert_eq!(text, b"hello");
        }
    }

    #[test]
    fn each_changed_bit_is_refused() {
        for l in links() {
            let good = from_device(&l, b"hello\x17");
            for bit in 0..good.len() * 8 {
                let mut bad = good.clone();
                bad[bit / 8] ^= 1 << (bit % 8);
                // The two length bytes are not in the check: `records` uses them.
                if !(19..21).contains(&(bit / 8)) {
                    assert_eq!(l.incoming(&bad), None, "bit {bit}");
                }
            }
            for len in 0..good.len() {
                assert_eq!(l.incoming(&good[..len]), None);
            }
        }
    }

    #[test]
    fn inner_types_that_do_not_exist_are_refused() {
        let l = &links()[0];
        for inner in [&b"\x17"[..], b"\0\0", b"a\x19", b"a\x18", b"a\x01"] {
            assert_eq!(l.incoming(&from_device(l, inner)), None, "{inner:?}");
        }
    }

    #[test]
    fn outgoing_records_get_the_id_of_the_device() {
        for l in links() {
            let aad = plain_aad(&HEAD, 23, 2);
            let fragment = seal(&l, &l.from_server, &HEAD[3..], &aad, b"hi").unwrap();
            let plain = record(23, &HEAD, &[], &fragment);
            let hello = [&[22, 0xfe, 0xfd][..], &[0; 9], &[1, 5]].concat();
            let out = l.outgoing([hello.clone(), plain.clone()].concat());
            assert!(out.starts_with(&hello), "records before encryption stay");
            let r = &out[hello.len()..];
            assert_eq!((r[0], &r[11..14]), (TLS12_CID, &[9; 3][..]));
            let aad = |n| cid_aad(r, &l.client_cid, n);
            let (_, text) = open(&l, &l.from_server, &r[16..], aad).unwrap();
            assert_eq!(text, b"hi\x17");

            let none = Link {
                client_cid: vec![],
                ..l
            };
            assert_eq!(none.outgoing(plain.clone()), plain);
        }
    }

    #[test]
    fn records_of_any_datagram() {
        let r = [&[23, 0xfe, 0xfd][..], &[0; 8], &[0, 2, 1, 2]].concat();
        assert_eq!(records(&[&r[..], &r, &r[..5]].concat(), LEN), [&r[..], &r]);
        for kind in 0..=255 {
            for len in 0..60 {
                let mut junk = vec![3; len];
                if let Some(k) = junk.first_mut() {
                    *k = kind;
                }
                let total: usize = records(&junk, LEN).iter().map(|r| r.len()).sum();
                assert!(total <= len);
                let _ = links()[0].incoming(&junk);
            }
        }
    }
}
