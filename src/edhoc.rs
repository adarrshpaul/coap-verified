//! Key exchange for OSCORE: EDHOC (RFC 9528) over CoAP, with the two-round-trip form of
//! RFC 9668.
//!
//! Two devices that know each other's public keys make fresh OSCORE keys. An attacker who
//! later steals a private key cannot decrypt earlier messages.
//!
//! Supported: method 3 (static Diffie-Hellman keys) and cipher suite 2 (P-256, SHA-256,
//! AES-CCM-16-64-128), with credentials in a CWT Claims Set. Each side must know the credential
//! of the other one before the exchange. Not included: signatures, X.509 certificates, other
//! suites, roles in the reverse order, and external authorization data. An unknown critical item
//! of such data ends the exchange.
//!
//! **Every `random` argument must be 32 new bytes from a secure random number generator.** If
//! you use the same bytes two times, the keys are the same two times, and the encryption breaks.
//!
//! No independent expert has reviewed this module.
//!
//! ```
//! # fn random() -> [u8; 32] { use std::sync::atomic::*; static N: AtomicU8 = AtomicU8::new(1);
//! #   [N.fetch_add(1, Ordering::Relaxed); 32] }
//! use coap_verified::edhoc::{Identity, Initiator, Responder};
//!
//! let lock = Identity::new(&[5; 32], b"lock", "door 1").unwrap();
//! let phone = Identity::new(&[6; 32], b"phone", "Anna").unwrap();
//! let mut server = Responder::new(lock.clone(), vec![phone.credential().clone()], 16);
//!
//! // Send `message_1` with POST to /.well-known/edhoc.
//! let (client, message_1) = Initiator::new(phone, b"\x01", random()).unwrap();
//! let (message_2, _) = server.receive(&message_1, true, random(), 0);
//! let known = [lock.credential().clone()];
//! let session = client.receive(&known, &message_2.payload).unwrap();
//! let (message_4, established) = server.receive(&session.message_3(), true, random(), 0);
//! session.check_message_4(&message_4.payload).unwrap();
//! let server_context = established.unwrap().context; // and session.context
//! ```

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use aes::Aes128;
use ccm::aead::{Aead, KeyInit, Payload};
use ccm::consts::{U13, U8};
use ccm::Ccm;
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, Sec1Point, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::message::Code;
use crate::option::OptionNumber as N;
use crate::oscore::{head, kid_of, secret, Context, Secret};
use crate::owned::Message;
use crate::server::{Request, Response};

/// Content-Format of an EDHOC message.
pub const EDHOC_FORMAT: u16 = 64;
/// Content-Format of an EDHOC message after a connection identifier.
pub const CID_EDHOC_FORMAT: u16 = 65;

const METHOD: u8 = 3;
const SUITE: u8 = 2;
/// Larger messages are refused. Real ones are below 300 bytes.
const MAX_MESSAGE: usize = 1024;
/// An exchange must finish in this time.
const SESSION_LIFETIME_MS: u64 = 60_000;

type Hash = [u8; 32]; // Public. Keys are `Secret`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EdhocError {
    /// A private key or the `random` argument is not usable. Try again with new random bytes.
    InvalidPrivateKey,
    /// A credential is not a CWT Claims Set with a P-256 key.
    InvalidCredential,
    /// An identifier is longer than 7 bytes, or both sides use the same one.
    InvalidId,
    /// The message has a wrong format.
    InvalidMessage,
    /// The public key in the message is not a point on the curve.
    InvalidPublicKey,
    UnsupportedMethod,
    UnsupportedSuite,
    /// The message has critical authorization data, which this module does not know.
    CriticalData,
    /// No known credential fits, or the peer does not have its private key.
    NotAuthenticated,
    /// No exchange waits for this message.
    UnknownSession,
    /// The peer sent an error message with this code.
    Peer(u32),
}

impl core::fmt::Display for EdhocError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidPrivateKey => "private key or random bytes are not usable",
            Self::InvalidCredential => "invalid credential",
            Self::InvalidId => "invalid connection identifier",
            Self::InvalidMessage => "invalid EDHOC message",
            Self::InvalidPublicKey => "invalid ephemeral key",
            Self::UnsupportedMethod => "method not supported",
            Self::UnsupportedSuite => "cipher suite not supported",
            Self::CriticalData => "critical EAD item not supported",
            Self::NotAuthenticated => "authentication failed",
            Self::UnknownSession => "no such EDHOC session",
            Self::Peer(code) => return write!(f, "the peer sent EDHOC error {code}"),
        })
    }
}

impl core::error::Error for EdhocError {}

type Result<T> = core::result::Result<T, EdhocError>;

// ---- CBOR ----

fn bstr(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 3);
    head(&mut out, 2, value.len());
    out.extend(value);
    out
}

/// True for the CBOR encoding of an integer from -24 to 23.
fn is_small_int(id: &[u8]) -> bool {
    matches!(id, [0..=0x17 | 0x20..=0x37])
}

/// A byte string identifier (section 3.3.2).
fn identifier(id: &[u8]) -> Vec<u8> {
    if is_small_int(id) {
        id.to_vec()
    } else {
        bstr(id)
    }
}

/// Reads CBOR in its shortest form.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    /// Major type and argument. No indefinite lengths.
    fn head(&mut self) -> Option<(u8, usize)> {
        let first = self.take(1)?[0];
        let n = match first & 31 {
            n @ 0..=23 => usize::from(n),
            24 => usize::from(self.take(1)?[0]),
            25 => usize::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            _ => return None,
        };
        let short = match first & 31 {
            24 => n > 23,
            25 => n > 255,
            _ => true,
        };
        short.then_some((first >> 5, n))
    }

    fn expect(&mut self, major: u8) -> Option<usize> {
        self.head().filter(|h| h.0 == major).map(|h| h.1)
    }

    fn string(&mut self, major: u8) -> Option<&'a [u8]> {
        let n = self.expect(major)?;
        self.take(n)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        self.string(2)
    }

    fn identifier(&mut self) -> Option<&'a [u8]> {
        if self.0.get(..1).is_some_and(is_small_int) {
            return self.take(1);
        }
        // The long form of a small integer is not valid.
        self.bytes().filter(|id| !is_small_int(id))
    }

    /// The end of the message, or authorization data that is not critical.
    fn no_critical_data(&mut self) -> Result<()> {
        while !self.0.is_empty() {
            match self.head() {
                Some((0, _)) => {}
                Some((1, _)) => return Err(EdhocError::CriticalData),
                _ => return Err(EdhocError::InvalidMessage),
            }
            if self.0.first().is_some_and(|b| b >> 5 == 2) {
                self.bytes().ok_or(EdhocError::InvalidMessage)?;
            }
        }
        Ok(())
    }
}

// ---- Credentials ----

/// `kid`, the key, and if its y is known.
type Key = (Option<Vec<u8>>, PublicKey, bool);

/// A public key with a name: a CWT Claims Set with a P-256 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    ccs: Vec<u8>,
    kid: Option<Vec<u8>>,
    pub(crate) key: PublicKey,
    /// The sign of y is known, so the key can check signatures.
    pub(crate) full: bool,
}

impl Credential {
    /// `ccs` is the encoding `{2: subject, 8: {1: COSE_Key}}`. Both sides must have the same
    /// bytes.
    pub fn from_ccs(ccs: &[u8]) -> Result<Self> {
        let (kid, key, full) = Self::parse(ccs).ok_or(EdhocError::InvalidCredential)?;
        Ok(Self {
            ccs: ccs.to_vec(),
            kid,
            key,
            full,
        })
    }

    pub fn ccs(&self) -> &[u8] {
        &self.ccs
    }

    fn parse(ccs: &[u8]) -> Option<Key> {
        if ccs.len() > MAX_MESSAGE / 2 {
            return None;
        }
        let mut r = Reader(ccs);
        let (mut found, mut subject) = (None, None);
        for _ in 0..r.expect(5)? {
            match r.head()? {
                // A name that comes two times is not valid (RFC 8949 section 5.6).
                (0, 2) if subject.is_none() => subject = Some(r.string(3)?),
                (0, 8) if found.is_none() => {
                    let only_key = r.expect(5)? == 1 && r.head()? == (0, 1);
                    found = Some(Self::parse_key(&mut r).filter(|_| only_key)?);
                }
                _ => return None,
            }
        }
        found.filter(|_| r.0.is_empty())
    }

    fn parse_key(r: &mut Reader) -> Option<Key> {
        let (mut kid, mut x, mut kty, mut crv, mut alg) = (None, None, None, None, None);
        // 2 or 3: compressed form with the sign of y.
        let (mut tag, mut y) = (None, None);
        for _ in 0..r.expect(5)? {
            match r.head()? {
                (0, 1) if kty.is_none() => kty = Some(r.expect(0)?),
                (0, 2) if kid.is_none() => kid = Some(r.bytes()?.to_vec()),
                // ES256, the only algorithm for this kind of key here.
                (0, 3) if alg.is_none() => alg = Some(r.head()?),
                (1, 0) if crv.is_none() => crv = Some(r.expect(0)?),
                (1, 1) if x.is_none() => x = Some(r.bytes()?),
                // The y coordinate, or only its sign.
                (1, 2) if tag.is_none() => match r.head()? {
                    (2, n) => {
                        let bytes: &[u8; 32] = r.take(n)?.try_into().ok()?;
                        y = Some(bytes);
                        tag = Some(2 | bytes[31] & 1);
                    }
                    (7, sign @ (20 | 21)) => tag = Some(sign as u8 - 18),
                    _ => return None,
                },
                _ => return None,
            }
        }
        let key = point(tag.unwrap_or(2), x?)
            .filter(|_| (kty, crv) == (Some(2), Some(1)) && matches!(alg, None | Some((1, 6))))?;
        if let Some(y) = y {
            // The full point must be on the curve.
            let point = key.to_sec1_point(false);
            point.y().filter(|v| v[..] == y[..])?;
        }
        Some((kid, key, tag.is_some()))
    }

    /// `ID_CRED`: `{4: kid}`, or the full credential if it has no `kid`.
    fn id(&self) -> Vec<u8> {
        match &self.kid {
            Some(kid) => [&[0xa1, 4][..], &bstr(kid)].concat(),
            None => [&[0xa1, 14][..], &self.ccs].concat(),
        }
    }

    /// `ID_CRED` in a message (section 3.5.3.2).
    fn compact_id(&self) -> Vec<u8> {
        match &self.kid {
            Some(kid) => identifier(kid),
            None => self.id(),
        }
    }
}

/// The point with this x coordinate. `tag` is 2 for an even y and 3 for an odd one, which does
/// not matter for Diffie-Hellman.
fn point(tag: u8, x: &[u8]) -> Option<PublicKey> {
    let x: [u8; 32] = x.try_into().ok()?;
    let mut sec1 = [tag; 33];
    sec1[1..].copy_from_slice(&x);
    let point = Sec1Point::from_bytes(sec1).ok()?;
    PublicKey::try_from(point).ok()
}

fn x_of(key: &PublicKey) -> [u8; 32] {
    let mut x = [0; 32];
    if let Some(v) = key.to_sec1_point(false).x() {
        x.copy_from_slice(v);
    }
    x
}

pub(crate) fn shared(private: &SecretKey, public: &PublicKey) -> Secret<32> {
    let mut out = secret();
    let shared = diffie_hellman(private.to_nonzero_scalar(), public.as_affine());
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

fn private_key(bytes: &[u8; 32]) -> Result<SecretKey> {
    SecretKey::from_slice(bytes).map_err(|_| EdhocError::InvalidPrivateKey)
}

/// The long-term private key of this device with its credential.
#[derive(Clone)]
pub struct Identity {
    pub(crate) key: SecretKey,
    credential: Credential,
}

/// Does not print the key.
impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Makes the credential for a private key. `kid` is a short name that the messages contain.
    /// It does not have to be unique.
    pub fn new(private: &[u8; 32], kid: &[u8], subject: &str) -> Result<Self> {
        // The credential has no algorithm: the key is for Diffie-Hellman.
        Self::build(private, subject, &[&[2][..], &bstr(kid)].concat())
    }

    /// The same for a member of a [`Group`](crate::group::Group): the key also makes signatures.
    #[cfg(feature = "group")]
    pub fn for_group(private: &[u8; 32], subject: &str) -> Result<Self> {
        Self::build(private, subject, &[3, 0x26])
    }

    fn build(private: &[u8; 32], subject: &str, extra: &[u8]) -> Result<Self> {
        let key = private_key(private)?;
        let public = key.public_key().to_sec1_point(false);
        let (Some(x), Some(y)) = (public.x(), public.y()) else {
            return Err(EdhocError::InvalidPrivateKey);
        };
        let mut ccs = vec![0xa2, 2];
        head(&mut ccs, 3, subject.len().min(MAX_MESSAGE));
        ccs.extend(subject.as_bytes());
        ccs.extend([8, 0xa1, 1, 0xa5, 1, 2]);
        ccs.extend(extra);
        ccs.extend([0x20, 1, 0x21]);
        ccs.extend(bstr(x));
        ccs.push(0x22);
        ccs.extend(bstr(y));
        Self::from_ccs(private, &ccs)
    }

    /// Fails if the credential does not belong to the private key.
    pub fn from_ccs(private: &[u8; 32], ccs: &[u8]) -> Result<Self> {
        let key = private_key(private)?;
        let credential = Credential::from_ccs(ccs)?;
        if x_of(&credential.key) != x_of(&key.public_key()) {
            return Err(EdhocError::InvalidCredential);
        }
        Ok(Self { key, credential })
    }

    /// Give this to the other side, in a way that nobody can change.
    pub fn credential(&self) -> &Credential {
        &self.credential
    }
}

// ---- Key schedule (section 4) ----

fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn extract(salt: &[u8], input: &Secret<32>) -> Secret<32> {
    let mut out = secret();
    out.copy_from_slice(&Hkdf::<Sha256>::extract(Some(salt), &**input).0);
    out
}

fn kdf(prk: &Secret<32>, label: u8, context: &[u8], out: &mut [u8]) {
    let mut info = vec![label];
    info.extend(bstr(context));
    head(&mut info, 0, out.len());
    // It fails only for more than 8160 bytes. A message has at most MAX_MESSAGE.
    let done = Hkdf::<Sha256>::from_prk(&**prk).map(|k| k.expand(&info, out));
    debug_assert!(matches!(done, Ok(Ok(()))));
}

fn derive<const L: usize>(prk: &Secret<32>, label: u8, context: &[u8]) -> Secret<L> {
    let mut out = secret();
    kdf(prk, label, context, &mut *out);
    out
}

fn xor_keystream(prk_2e: &Secret<32>, th_2: &Hash, data: &mut [u8]) {
    let mut stream = Zeroizing::new(vec![0; data.len()]);
    kdf(prk_2e, 0, th_2, &mut stream);
    for (a, b) in data.iter_mut().zip(stream.iter()) {
        *a ^= b;
    }
}

/// Encrypts or decrypts message 3 (`label` 3) or 4 (`label` 8).
fn aead(prk: &Secret<32>, label: u8, th: &Hash, text: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    let key = Ccm::<Aes128, U8, U13>::new((&*derive::<16>(prk, label, th)).into());
    let nonce = (*derive::<13>(prk, label + 1, th)).into();
    let aad = [&b"\x83\x68Encrypt0\x40"[..], &bstr(th)].concat();
    let payload = Payload {
        msg: text,
        aad: &aad,
    };
    if encrypt {
        key.encrypt(&nonce, payload).ok()
    } else {
        key.decrypt(&nonce, payload).ok()
    }
}

fn equal(a: &[u8], b: &[u8; 8]) -> bool {
    // Takes the same time for each wrong value.
    a.len() == 8 && a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// The state after `message_2`.
#[derive(Clone)]
struct Two {
    prk_3e2m: Secret<32>,
    mac: [u8; 8],
}

fn two(
    th_2: &Hash,
    prk_2e: &Secret<32>,
    g_rx: &Secret<32>,
    c_r: &[u8],
    r: &Credential,
    ead: &[u8],
) -> Two {
    let prk_3e2m = extract(&*derive::<32>(prk_2e, 1, th_2), g_rx);
    let context = [&identifier(c_r)[..], &r.id(), &bstr(th_2), &r.ccs, ead].concat();
    let mac = *derive(&prk_3e2m, 2, &context);
    Two { prk_3e2m, mac }
}

/// The state after `message_3`.
struct Three {
    prk_4e3m: Secret<32>,
    mac: [u8; 8],
}

fn three(
    prk_3e2m: &Secret<32>,
    th_3: &Hash,
    g_iy: &Secret<32>,
    i: &Credential,
    ead: &[u8],
) -> Three {
    let prk_4e3m = extract(&*derive::<32>(prk_3e2m, 5, th_3), g_iy);
    let context = [&i.id()[..], &bstr(th_3), &i.ccs, ead].concat();
    let mac = *derive(&prk_4e3m, 6, &context);
    Three { prk_4e3m, mac }
}

/// The OSCORE Master Secret and Master Salt (Appendix A.1).
fn oscore_keys(prk_4e3m: &Secret<32>, th_4: &Hash) -> (Secret<16>, Secret<8>) {
    let prk_out: Secret<32> = derive(prk_4e3m, 7, th_4);
    let exporter: Secret<32> = derive(&prk_out, 10, &[]);
    (derive(&exporter, 0, &[]), derive(&exporter, 1, &[]))
}

fn context(prk_4e3m: &Secret<32>, th_4: &Hash, sender: &[u8], recipient: &[u8]) -> Result<Context> {
    let (secret, salt) = oscore_keys(prk_4e3m, th_4);
    Context::new(&*secret, &*salt, sender, recipient, None).map_err(|_| EdhocError::InvalidId)
}

/// `ID_CRED, MAC, ? EAD` from a plaintext.
struct Proof<'a> {
    id: &'a [u8],
    mac: &'a [u8],
    ead: &'a [u8],
}

fn proof<'a>(r: &mut Reader<'a>) -> Result<Proof<'a>> {
    let start = r.0;
    // By value: {14: claims}. It must be equal to a known credential, so only its length
    // matters here.
    let id = if start.starts_with(&[0xa1, 14]) {
        r.0 = &start[2..];
        let len = claims_len(r.0).ok_or(EdhocError::InvalidMessage)?;
        r.take(len).ok_or(EdhocError::InvalidMessage)?;
        &start[..2 + len]
    } else {
        r.identifier().ok_or(EdhocError::InvalidMessage)?;
        &start[..start.len() - r.0.len()]
    };
    let mac = r.bytes().filter(|m| m.len() == 8);
    let mac = mac.ok_or(EdhocError::InvalidMessage)?;
    let ead = r.0;
    r.no_critical_data()?;
    Ok(Proof { id, mac, ead })
}

/// The length of the CBOR item at the start of `bytes`.
fn claims_len(bytes: &[u8]) -> Option<usize> {
    let mut r = Reader(bytes);
    let mut items = 1usize;
    while items > 0 {
        items -= 1;
        match r.head()? {
            (0 | 1 | 7, _) => {}
            (2 | 3, n) => {
                r.take(n)?;
            }
            (4, n) => items = items.checked_add(n)?,
            (5, n) => items = items.checked_add(n.checked_mul(2)?)?,
            _ => return None,
        }
    }
    Some(bytes.len() - r.0.len())
}

// ---- Initiator ----

/// The client side, which starts the exchange.
#[derive(Clone, Debug)]
pub struct Initiator {
    me: Identity,
    x: SecretKey,
    c_i: Vec<u8>,
    message_1: Hash,
}

/// The client side after it authenticated the server.
pub struct Session {
    /// The new keys. The server is not sure about the client before it has `message_3`.
    pub context: Context,
    /// Index of the credential of the server.
    pub peer: usize,
    c_r: Vec<u8>,
    message_3: Vec<u8>,
    prk_4e3m: Secret<32>,
    th_4: Hash,
}

/// Does not print the keys.
impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("context", &self.context)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Initiator {
    /// Returns the payload of the first request too. `c_i` is the OSCORE ID that the server will
    /// use for this client: up to 7 bytes, different for each of your open sessions.
    pub fn new(me: Identity, c_i: &[u8], random: [u8; 32]) -> Result<(Self, Vec<u8>)> {
        Self::with_suites(me, c_i, random, &[SUITE])
    }

    fn with_suites(
        me: Identity,
        c_i: &[u8],
        random: [u8; 32],
        suites: &[u8],
    ) -> Result<(Self, Vec<u8>)> {
        if c_i.len() > 7 {
            return Err(EdhocError::InvalidId);
        }
        let x = private_key(&random)?;
        let mut message_1 = vec![METHOD];
        message_1.extend(suites);
        message_1.extend(bstr(&x_of(&x.public_key())));
        message_1.extend(identifier(c_i));
        let initiator = Self {
            me,
            x,
            c_i: c_i.to_vec(),
            message_1: hash(&[&message_1]),
        };
        // `true` marks a new session (Appendix A.2).
        message_1.insert(0, 0xf5);
        Ok((initiator, message_1))
    }

    /// Reads the payload of the response. The server must have one of the credentials in `known`.
    pub fn receive(&self, known: &[Credential], message_2: &[u8]) -> Result<Session> {
        let mut r = Reader(message_2);
        if let Some(code) = Reader(message_2).expect(0) {
            return Err(EdhocError::Peer(code as u32));
        }
        let data = r
            .bytes()
            .filter(|d| d.len() <= MAX_MESSAGE && r.0.is_empty());
        let (g_y, text) = data
            .and_then(|d| d.split_at_checked(32))
            .ok_or(EdhocError::InvalidMessage)?;
        let peer_key = point(2, g_y).ok_or(EdhocError::InvalidPublicKey)?;
        let th_2 = hash(&[&bstr(g_y), &bstr(&self.message_1)]);
        let prk_2e = extract(&th_2, &shared(&self.x, &peer_key));
        let mut plain = text.to_vec();
        xor_keystream(&prk_2e, &th_2, &mut plain);

        let mut r = Reader(&plain);
        let c_r = r.identifier().ok_or(EdhocError::InvalidMessage)?.to_vec();
        let proof = proof(&mut r)?;
        if c_r == self.c_i || c_r.len() > 7 {
            return Err(EdhocError::InvalidId);
        }
        // More than one key can have the same short name.
        let state = known.iter().enumerate().find_map(|(n, cred)| {
            if cred.compact_id() != proof.id {
                return None;
            }
            let g_rx = shared(&self.x, &cred.key);
            let state = two(&th_2, &prk_2e, &g_rx, &c_r, cred, proof.ead);
            equal(proof.mac, &state.mac).then_some((n, cred, state))
        });
        let (peer, cred, state) = state.ok_or(EdhocError::NotAuthenticated)?;

        let th_3 = hash(&[&bstr(&th_2), &plain, &cred.ccs]);
        let me = &self.me.credential;
        let g_iy = shared(&self.me.key, &peer_key);
        let Three { prk_4e3m, mac } = three(&state.prk_3e2m, &th_3, &g_iy, me, &[]);
        let plain = [me.compact_id(), bstr(&mac)].concat();
        let sealed = aead(&state.prk_3e2m, 3, &th_3, &plain, true);
        let message_3 = bstr(&sealed.ok_or(EdhocError::InvalidMessage)?);
        let th_4 = hash(&[&bstr(&th_3), &plain, &me.ccs]);
        Ok(Session {
            context: context(&prk_4e3m, &th_4, &c_r, &self.c_i)?,
            peer,
            c_r,
            message_3,
            prk_4e3m,
            th_4,
        })
    }
}

impl Session {
    /// The payload of a second POST to `/.well-known/edhoc`. Its response has `message_4`.
    pub fn message_3(&self) -> Vec<u8> {
        [&identifier(&self.c_r)[..], &self.message_3].concat()
    }

    /// Without this check, the first OSCORE response is the proof that the server has the keys.
    pub fn check_message_4(&self, payload: &[u8]) -> Result<()> {
        let mut r = Reader(payload);
        if let Some(code) = Reader(payload).expect(0) {
            return Err(EdhocError::Peer(code as u32));
        }
        let data = r.bytes().filter(|_| r.0.is_empty());
        let data = data.ok_or(EdhocError::InvalidMessage)?;
        let plain = aead(&self.prk_4e3m, 8, &self.th_4, data, false);
        Reader(&plain.ok_or(EdhocError::NotAuthenticated)?).no_critical_data()
    }

    /// Puts `message_3` into the first request that [`Session::context`] protected, which saves
    /// one round trip (RFC 9668). `None` if the request is too large: then send
    /// [`Session::message_3`] first.
    pub fn combine(&self, protected: &Message) -> Option<Message> {
        let payload = [&self.message_3[..], &protected.payload].concat();
        if payload.len() > MAX_MESSAGE || protected.options.iter().all(|(n, _)| *n != N::OSCORE) {
            return None;
        }
        let mut m = protected.clone().option(N::EDHOC, &[]);
        m.payload = payload;
        Some(m)
    }
}

// ---- Responder ----

#[derive(Clone)]
struct Pending {
    c_r: [u8; 5],
    c_i: Vec<u8>,
    y: SecretKey,
    prk_3e2m: Secret<32>,
    th_3: Hash,
    expires: u64,
    /// The client proved its address.
    proven: bool,
}

/// The server side.
///
/// Give each POST to `/.well-known/edhoc` to [`Responder::receive`], and each request with an
/// EDHOC option to [`Responder::separate`]. Put the options 9 (OSCORE) and 21 (EDHOC) into
/// [`Policy::recognize`](crate::server::Policy).
#[derive(Clone)]
pub struct Responder {
    me: Identity,
    known: Vec<Credential>,
    max_pending: usize,
    pending: Vec<Pending>,
}

/// The server authenticated the client.
#[derive(Debug)]
pub struct Established {
    pub context: Context,
    /// Index of the credential of the client.
    pub peer: usize,
}

impl Responder {
    /// Accepts clients with one of the credentials in `known`, and holds at most `max_pending`
    /// unfinished exchanges, each for one minute.
    pub fn new(me: Identity, known: Vec<Credential>, max_pending: usize) -> Self {
        Self {
            me,
            known,
            max_pending,
            pending: Vec::new(),
        }
    }

    /// Processes the payload of a POST to `/.well-known/edhoc`.
    ///
    /// `proven` says that the client proved its address: see
    /// [`Endpoint::is_trusted`](crate::endpoint::Endpoint::is_trusted). Clients without a proof
    /// can use only half of the places. If the places are full, the oldest exchange ends.
    /// `random` is necessary for each call.
    pub fn receive(
        &mut self,
        payload: &[u8],
        proven: bool,
        random: [u8; 32],
        now: u64,
    ) -> (Response, Option<Established>) {
        if let Some(message_1) = payload.strip_prefix(&[0xf5]) {
            self.pending.retain(|p| p.expires > now);
            // An honest client needs its place for one round trip only. So a new exchange takes
            // the place of the oldest one. Else a few messages each minute could keep all
            // others out.
            let unproven = self.pending.iter().filter(|p| !p.proven).count();
            let full = self.pending.len() >= self.max_pending;
            if !proven && unproven >= self.max_pending / 2 || full {
                let oldest = self.pending.iter().position(|p| !p.proven);
                match oldest.or((proven && full).then_some(0)) {
                    Some(i) if self.max_pending > 0 => drop(self.pending.remove(i)),
                    _ => return (Response::new(Code::SERVICE_UNAVAILABLE), None),
                }
            }
            return match self.first(message_1, random, now) {
                Ok(message_2) => {
                    if let Some(p) = self.pending.last_mut() {
                        p.proven = proven;
                    }
                    (message(&message_2), None)
                }
                Err(e) => (error(e), None),
            };
        }
        let mut r = Reader(payload);
        let Some(c_r) = r.identifier() else {
            return (error(EdhocError::InvalidMessage), None);
        };
        match self.third(c_r, r.0, now) {
            Ok((established, message_4)) => (message(&message_4), Some(established)),
            Err(e) => (error(e), None),
        }
    }

    /// Takes `message_3` out of a combined request (RFC 9668 section 3.3). Then give the
    /// request to [`Context::open`] of the new context. On an error, send the response in `Err`.
    pub fn separate(
        &mut self,
        request: &mut Request,
        now: u64,
    ) -> core::result::Result<Established, Response> {
        let bad = || Response::new(Code::BAD_REQUEST);
        let kid = request.option(N::OSCORE).and_then(kid_of).ok_or_else(bad)?;
        let mut r = Reader(&request.payload);
        r.bytes().ok_or_else(bad)?;
        let rest = r.0.to_vec();
        let message_3 = &request.payload[..request.payload.len() - rest.len()];
        if rest.is_empty() {
            return Err(bad());
        }
        let (established, _) = self.third(&kid, message_3, now).map_err(error)?;
        request.payload = rest;
        request.options.retain(|(n, _)| *n != N::EDHOC);
        Ok(established)
    }

    fn first(&mut self, message_1: &[u8], random: [u8; 32], now: u64) -> Result<Vec<u8>> {
        use EdhocError::InvalidMessage;
        if message_1.len() > MAX_MESSAGE {
            return Err(InvalidMessage);
        }
        let mut r = Reader(message_1);
        if r.expect(0).ok_or(InvalidMessage)? != usize::from(METHOD) {
            return Err(EdhocError::UnsupportedMethod);
        }
        let suite_ok = match r.head().ok_or(InvalidMessage)? {
            (0, n) => n == usize::from(SUITE),
            // An array has two or more. The last one is the selection, and no earlier one can
            // be a suite that we support: somebody could have removed it.
            (4, n @ 2..) => {
                let mut ok = true;
                for i in 0..n {
                    let (major, value) = r.head().ok_or(InvalidMessage)?;
                    if major > 1 {
                        return Err(InvalidMessage);
                    }
                    ok &= ((major, value) == (0, usize::from(SUITE))) == (i + 1 == n);
                }
                ok
            }
            _ => return Err(InvalidMessage),
        };
        if !suite_ok {
            return Err(EdhocError::UnsupportedSuite);
        }
        let g_x = r.bytes().filter(|b| b.len() == 32).ok_or(InvalidMessage)?;
        let peer_key = point(2, g_x).ok_or(EdhocError::InvalidPublicKey)?;
        let c_i = r.identifier().ok_or(InvalidMessage)?.to_vec();
        r.no_critical_data()?;

        // Random, so that others cannot guess it and end this exchange.
        let [a, b, c, d, e, ..] = hash(&[b"C_R", &random]);
        let c_r = [a, b, c, d, e];
        if c_i.len() > 7 || c_i == c_r || self.pending.iter().any(|p| p.c_r == c_r) {
            return Err(EdhocError::InvalidId);
        }
        let y = private_key(&random)?;
        let (message_2, prk_3e2m, th_3) = self.second(&y, &peer_key, &hash(&[message_1]), &c_r);
        self.pending.push(Pending {
            c_r,
            c_i,
            y,
            prk_3e2m,
            th_3,
            expires: now + SESSION_LIFETIME_MS,
            proven: false,
        });
        Ok(message_2)
    }

    fn second(
        &self,
        y: &SecretKey,
        peer_key: &PublicKey,
        message_1: &Hash,
        c_r: &[u8],
    ) -> (Vec<u8>, Secret<32>, Hash) {
        let me = &self.me.credential;
        let g_y = x_of(&y.public_key());
        let th_2 = hash(&[&bstr(&g_y), &bstr(message_1)]);
        let prk_2e = extract(&th_2, &shared(y, peer_key));
        let g_rx = shared(&self.me.key, peer_key);
        let state = two(&th_2, &prk_2e, &g_rx, c_r, me, &[]);
        let mut text = [identifier(c_r), me.compact_id(), bstr(&state.mac)].concat();
        let th_3 = hash(&[&bstr(&th_2), &text, &me.ccs]);
        xor_keystream(&prk_2e, &th_2, &mut text);
        let message_2 = bstr(&[&g_y[..], &text].concat());
        (message_2, state.prk_3e2m, th_3)
    }

    /// Returns `message_4` too. The exchange ends, also on an error (section 5.4.3).
    fn third(&mut self, c_r: &[u8], message_3: &[u8], now: u64) -> Result<(Established, Vec<u8>)> {
        let found = self
            .pending
            .iter()
            .position(|p| p.c_r == c_r && p.expires > now);
        let p = self
            .pending
            .remove(found.ok_or(EdhocError::UnknownSession)?);
        self.verify(&p, message_3)
    }

    fn verify(&self, p: &Pending, message_3: &[u8]) -> Result<(Established, Vec<u8>)> {
        let mut r = Reader(message_3);
        let data = r
            .bytes()
            .filter(|d| d.len() <= MAX_MESSAGE && r.0.is_empty());
        let data = data.ok_or(EdhocError::InvalidMessage)?;
        let plain =
            aead(&p.prk_3e2m, 3, &p.th_3, data, false).ok_or(EdhocError::NotAuthenticated)?;
        let proof = proof(&mut Reader(&plain))?;
        let state = self.known.iter().enumerate().find_map(|(n, cred)| {
            if cred.compact_id() != proof.id {
                return None;
            }
            let g_iy = shared(&p.y, &cred.key);
            let state = three(&p.prk_3e2m, &p.th_3, &g_iy, cred, proof.ead);
            equal(proof.mac, &state.mac).then_some((n, cred, state))
        });
        let (peer, cred, state) = state.ok_or(EdhocError::NotAuthenticated)?;
        let th_4 = hash(&[&bstr(&p.th_3), &plain, &cred.ccs]);
        let context = context(&state.prk_4e3m, &th_4, &p.c_i, &p.c_r)?;
        let message_4 = aead(&state.prk_4e3m, 8, &th_4, &[], true);
        let message_4 = bstr(&message_4.ok_or(EdhocError::InvalidMessage)?);
        Ok((Established { context, peer }, message_4))
    }
}

fn message(payload: &[u8]) -> Response {
    Response::new(Code::CHANGED)
        .option_uint(N::CONTENT_FORMAT, u32::from(EDHOC_FORMAT))
        .payload(payload)
}

/// An EDHOC error message (section 6).
fn error(e: EdhocError) -> Response {
    let payload = match e {
        EdhocError::UnsupportedSuite => vec![2, SUITE],
        _ => {
            let text = e.to_string();
            let mut out = vec![1];
            head(&mut out, 3, text.len());
            out.extend(text.as_bytes());
            out
        }
    };
    Response {
        code: Code::BAD_REQUEST,
        ..message(&payload)
    }
}

#[cfg(test)]
#[path = "edhoc_vectors.rs"]
mod vectors;

#[cfg(test)]
#[path = "edhoc_audit.rs"]
mod audit;
