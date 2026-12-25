//! Object Security for Constrained RESTful Environments (RFC 8613).
//!
//! Encrypts a request or response from end to end, also through proxies and gateways.
//! Algorithms: AES-CCM-16-64-128 and HKDF SHA-256, the mandatory ones.
//!
//! A server works on top of [`crate::endpoint`]. Put option 9 in
//! [`Policy::recognize`](crate::server::Policy), give each request with an OSCORE option to
//! [`Context::open`], run the handler on the inner request, and give its response to
//! [`Context::seal`]. The endpoint then deduplicates and retransmits the encrypted messages.
//!
//! An endpoint with `verify_addresses` answers a new address in small blocks and without an
//! observation. [`Client`](crate::client::Client) keeps the proof for its next request, so make
//! one request before you observe.
//!
//! **Nonce rule:** a sender sequence number must never be used twice with the same keys, or
//! the encryption breaks. Before you send, save the result of [`Context::reserve`] in permanent
//! memory. After a restart, also after a crash, give it to [`Context::restore`] (Appendix B.1).
//!
//! Block1 inside OSCORE: see [`Context::accept_blocks`]. Not included: `Proxy-Uri`. A
//! device that cannot save uses [`renew`](crate::renew). No independent expert has reviewed this
//! module.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use aes::Aes128;
use ccm::aead::{Aead, KeyInit, Payload};
use ccm::consts::{U13, U8};
use ccm::Ccm;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::Value;
use crate::codec::{body_len, split_body, Writer};
use crate::hash::same_secret;
use crate::message::Code;
use crate::option::{encode_uint, OptionNumber as N, OptionsIter};
use crate::owned::{collect, sorted, understands, Message, OwnedOption};
use crate::server::{
    check_request, without_state, Checked, Policy, ReplyContext, Request, Response,
};

/// A derived key. It is overwritten when it goes out of scope.
pub(crate) type Secret<const L: usize> = Zeroizing<[u8; L]>;

pub(crate) fn secret<const L: usize>() -> Secret<L> {
    Zeroizing::new([0; L])
}

pub(crate) type Aead128 = Ccm<Aes128, U8, U13>;

/// AES-CCM-16-64-128 (AES-128 in CCM mode, 13-byte nonce, 8-byte tag). Implement it to use the
/// AES hardware of your chip, or a certified library, with [`Context::with_cipher`].
pub trait Cipher: Sized {
    fn new(key: &[u8; 16]) -> Self;
    /// Returns the encrypted text with the tag at the end. `None` if the hardware fails.
    fn encrypt(&self, nonce: &[u8; 13], aad: &[u8], text: &[u8]) -> Option<Vec<u8>>;
    /// Must return `None` if the tag is wrong. Compare the tag in constant time.
    fn decrypt(&self, nonce: &[u8; 13], aad: &[u8], data: &[u8]) -> Option<Vec<u8>>;
}

/// The default: the `aes` and `ccm` crates.
pub struct SoftwareAes(Aead128);

impl Cipher for SoftwareAes {
    fn new(key: &[u8; 16]) -> Self {
        Self(Aead128::new(key.into()))
    }

    fn encrypt(&self, nonce: &[u8; 13], aad: &[u8], text: &[u8]) -> Option<Vec<u8>> {
        let payload = Payload { msg: text, aad };
        self.0.encrypt(nonce.into(), payload).ok()
    }

    fn decrypt(&self, nonce: &[u8; 13], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let payload = Payload { msg: data, aad };
        self.0.decrypt(nonce.into(), payload).ok()
    }
}

pub(crate) const MAX_SEQUENCE: u64 = (1 << 40) - 1;
/// Inner blocks. With the encryption overhead, a block still fits in one datagram.
const INNER_SZX: u8 = 5;

/// Why a message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OscoreError {
    /// An ID is longer than 7 bytes, or both IDs are equal.
    InvalidId,
    /// The OSCORE option is missing or malformed.
    InvalidOption,
    /// The message belongs to a different security context.
    UnknownContext,
    /// The sequence number was received before, or it is too old.
    Replay,
    /// Wrong key or changed message.
    DecryptionFailed,
    /// The decrypted content is not valid CoAP.
    InvalidContent,
    /// All 2^40 sequence numbers are used. Make new keys.
    SequenceExhausted,
    /// All reserved numbers are used. Call [`Context::reserve`] and save its result.
    NotReserved,
    /// `Proxy-Uri` must first be split into other options.
    ProxyUri,
}

impl core::fmt::Display for OscoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidId => "OSCORE IDs must be different and at most 7 bytes",
            Self::InvalidOption => "OSCORE option is missing or malformed",
            Self::UnknownContext => "security context not found",
            Self::Replay => "replay detected",
            Self::DecryptionFailed => "decryption failed",
            Self::InvalidContent => "decrypted content is not valid CoAP",
            Self::SequenceExhausted => "sequence numbers are used up",
            Self::NotReserved => "reserve more sequence numbers",
            Self::ProxyUri => "Proxy-Uri is not supported",
        })
    }
}

impl core::error::Error for OscoreError {}

/// The part of a context that changes. Save it in permanent memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct State {
    /// The next sequence number that this side sends.
    pub sender_sequence: u64,
    /// The highest sequence number received, plus one. Zero if there is none.
    pub received: u64,
    /// Bit `i` set: sequence number `received - 1 - i` was received.
    pub window: u32,
}

/// Bytes in a saved [`State`].
pub const STATE_LEN: usize = 28;

impl State {
    /// For permanent memory. If the power fails while your program writes, a part of the bytes
    /// can be old. [`State::from_bytes`] notices that.
    ///
    /// Keep two copies in two places that you can erase separately, and always write over the
    /// older one. After a restart, use [`State::newest`]. Send only after the write is complete:
    /// then a damaged copy is always one that no message has used yet.
    pub fn to_bytes(&self) -> [u8; STATE_LEN] {
        let mut out = [0; STATE_LEN];
        out[..8].copy_from_slice(&self.sender_sequence.to_be_bytes());
        out[8..16].copy_from_slice(&self.received.to_be_bytes());
        out[16..20].copy_from_slice(&self.window.to_be_bytes());
        let check = Self::check(&out[..20]);
        out[20..].copy_from_slice(&check);
        out
    }

    /// `None` if the bytes are damaged, or if the memory was never written.
    pub fn from_bytes(bytes: &[u8; STATE_LEN]) -> Option<Self> {
        if Self::check(&bytes[..20]) != bytes[20..] {
            return None;
        }
        let word = |i: usize| {
            let mut w = [0; 8];
            w.copy_from_slice(&bytes[i..i + 8]);
            u64::from_be_bytes(w)
        };
        Some(Self {
            sender_sequence: word(0),
            received: word(8),
            window: u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        })
    }

    /// The newer one of two copies. `None` if both are damaged: then never use these keys again.
    pub fn newest(a: &[u8; STATE_LEN], b: &[u8; STATE_LEN]) -> Option<Self> {
        let copies = [Self::from_bytes(a), Self::from_bytes(b)];
        copies
            .into_iter()
            .flatten()
            .max_by_key(|s| (s.sender_sequence, s.received))
    }

    /// Finds accidents, not attacks: who can write to this memory can also read the keys.
    fn check(data: &[u8]) -> [u8; 8] {
        let hash = Sha256::digest([b"coap-verified state 1", data].concat());
        let mut out = [0; 8];
        out.copy_from_slice(&hash[..8]);
        out
    }

    /// The number was accepted before, or it is too old to know (RFC 8613 section 7.4).
    pub(crate) fn is_replay(&self, sequence: u64) -> bool {
        sequence < self.received && {
            let age = self.received - 1 - sequence;
            age >= 32 || self.window >> age & 1 == 1
        }
    }

    /// Accepts a number for which `is_replay` is false.
    pub(crate) fn record(&mut self, sequence: u64) {
        if sequence >= self.received {
            let shift = sequence + 1 - self.received;
            self.window = if shift >= 32 { 0 } else { self.window << shift };
            self.received = sequence + 1;
        }
        self.window |= 1 << (self.received - 1 - sequence);
    }
}

/// Encrypts data that servers keep in a shared store, with a key that only they and the device
/// have. It is not part of RFC 8613, and its key is different from the keys for messages.
pub struct StoreCipher<C = SoftwareAes>(C);

impl StoreCipher {
    /// Give it the secret, the salt and the ID of the device, as for [`Context::new`].
    pub fn new(master_secret: &[u8], master_salt: &[u8], device_id: &[u8]) -> Self {
        Self::with_cipher(master_secret, master_salt, device_id)
    }
}

impl<C: Cipher> StoreCipher<C> {
    pub fn with_cipher(master_secret: &[u8], master_salt: &[u8], device_id: &[u8]) -> Self {
        let kdf = Hkdf::<Sha256>::new(Some(master_salt), master_secret);
        let mut key = secret();
        derive(&kdf, device_id, None, "coap-verified store", &mut *key);
        Self(C::new(&key))
    }

    /// `nonce` must be random and new for each call. `place` says where the data belongs: the
    /// data cannot be opened at a different place.
    pub fn seal(&self, nonce: &[u8; 13], place: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut out = nonce.to_vec();
        out.extend(self.0.encrypt(nonce, place, data)?);
        Some(out)
    }

    pub fn open(&self, place: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (nonce, data) = sealed.split_first_chunk::<13>()?;
        self.0.decrypt(nonce, place, data)
    }
}

/// The secret for a pair of devices, as RFC 9203 section 3.2.1 sends it.
///
/// Only the mandatory algorithms are possible.
#[derive(Clone, PartialEq, Eq)]
pub struct Material {
    /// A name for this secret, not an OSCORE ID.
    pub id: Vec<u8>,
    pub secret: Zeroizing<Vec<u8>>,
    pub salt: Vec<u8>,
    pub id_context: Option<Vec<u8>>,
}

impl core::fmt::Debug for Material {
    /// Does not show the secret.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Material")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Material {
    /// `secret` must be random, new, and 16 bytes or more.
    pub fn new(id: &[u8], secret: &[u8]) -> Self {
        Self {
            id: id.into(),
            secret: Zeroizing::new(secret.into()),
            salt: Vec::new(),
            id_context: None,
        }
    }

    pub fn to_value(&self) -> Value {
        let mut map = vec![
            (0.into(), self.id[..].into()),
            (2.into(), self.secret[..].into()),
        ];
        if !self.salt.is_empty() {
            map.push((5.into(), self.salt[..].into()));
        }
        map.extend(self.id_context.as_deref().map(|c| (6.into(), c.into())));
        Value::Map(map)
    }

    /// `None` for a different algorithm or version, an unknown field, or a secret below 16 bytes.
    pub fn from_value(value: &Value) -> Option<Self> {
        let mut material = Self::new(value.get(0)?.as_bytes()?, value.get(2)?.as_bytes()?);
        for (key, value) in value.as_map()? {
            match (key.as_int()?, value) {
                (0 | 2, _) | (1, Value::Int(1)) | (3, Value::Int(5)) | (4, Value::Int(10)) => {}
                (5, Value::Bytes(salt)) => material.salt.clone_from(salt),
                (6, Value::Bytes(c)) => material.id_context = Some(c.clone()),
                _ => return None,
            }
        }
        (material.secret.len() >= 16).then_some(material)
    }

    /// The keys after both sides sent a random number: first the client, then the server
    /// (RFC 9203 section 4.3). With new numbers, all keys are new.
    pub fn context(
        &self,
        client_nonce: &[u8],
        server_nonce: &[u8],
        sender_id: &[u8],
        recipient_id: &[u8],
    ) -> Result<Context, OscoreError> {
        let mut salt = Vec::new();
        for part in [&self.salt, client_nonce, server_nonce] {
            bytes(&mut salt, part);
        }
        let id_context = self.id_context.as_deref();
        Context::new(&self.secret, &salt, sender_id, recipient_id, id_context)
    }
}

/// Connects a response to its request. Keep it until the last response or notification.
#[derive(Debug, PartialEq, Eq)]
pub struct Binding {
    kid: Vec<u8>,
    piv: Vec<u8>,
    /// Server: the nonce of the request is used up.
    nonce_used: bool,
    /// Server: the numbers that belong to this request only, see [`Context::open_shared`].
    own: Option<Range<u64>>,
    /// Client: sequence number of the newest notification.
    newest: Option<u64>,
    /// Server: the Accept and Block2 options of the inner request.
    reply: Option<ReplyContext>,
}

impl Binding {
    /// The number of the request. Keep it with an observation, see
    /// [`Context::claim_notification`].
    pub fn piv(&self) -> &[u8] {
        &self.piv
    }

    /// Server: for a response to the request with this option, with its own number.
    pub(crate) fn of_request(option: &[u8]) -> Option<Self> {
        let header = Header::parse(option)?;
        Some(Self {
            kid: header.kid?.to_vec(),
            piv: header.piv.to_vec(),
            nonce_used: true,
            own: None,
            newest: None,
            reply: None,
        })
    }
}

/// The result of [`Context::open_shared`].
#[derive(Debug)]
#[must_use]
pub struct Claim {
    /// Save this before you use `result`, and only if the stored state is still the one that you
    /// gave. If it is not, drop the claim, load the new state and open the request again.
    /// `None`: the request is not authentic or it is a repetition. There is nothing to save.
    pub save: Option<State>,
    /// As for [`Context::open`].
    pub result: Result<(Request, Binding), Response>,
}

/// Keys and counters for one pair of devices.
pub struct Context<C = SoftwareAes> {
    sender_id: Vec<u8>,
    recipient_id: Vec<u8>,
    id_context: Option<Vec<u8>>,
    sender: C,
    recipient: C,
    common_iv: [u8; 13],
    state: State,
    /// The first number that is not in permanent memory yet.
    reserved: Option<u64>,
    /// The replay window is lost. The next request must have this Echo value.
    recovering: Option<[u8; 8]>,
    /// The caller joins the blocks of an upload.
    uploads: bool,
}

impl<C> core::fmt::Debug for Context<C> {
    /// Does not show the keys.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Context")
            .field("sender_id", &self.sender_id)
            .field("recipient_id", &self.recipient_id)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The first bytes of a CBOR item.
pub(crate) fn head(out: &mut Vec<u8>, major: u8, n: usize) {
    match n {
        0..=23 => out.push(major << 5 | n as u8),
        24..=0xff => out.extend([major << 5 | 24, n as u8]),
        0x100..=0xffff => {
            out.push(major << 5 | 25);
            out.extend((n as u16).to_be_bytes());
        }
        _ => {
            out.push(major << 5 | 26);
            out.extend((n as u32).to_be_bytes());
        }
    }
}

pub(crate) fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    head(out, 2, value.len());
    out.extend(value);
}

pub(crate) fn derive(
    kdf: &Hkdf<Sha256>,
    id: &[u8],
    id_context: Option<&[u8]>,
    kind: &str,
    out: &mut [u8],
) {
    // info = [id, id_context, alg_aead, type, L], section 3.2.1.
    let mut info = vec![0x85];
    bytes(&mut info, id);
    match id_context {
        Some(c) => bytes(&mut info, c),
        None => info.push(0xf6),
    }
    info.push(10);
    head(&mut info, 3, kind.len());
    info.extend(kind.as_bytes());
    info.push(out.len() as u8);
    // 13 and 16 bytes are always below the HKDF limit of 8160.
    let done = kdf.expand(&info, out);
    debug_assert!(done.is_ok());
}

/// The fields of an OSCORE option value (section 6.1).
pub(crate) struct Header<'a> {
    pub piv: &'a [u8],
    pub kid: Option<&'a [u8]>,
    pub kid_context: Option<&'a [u8]>,
    /// The message has a signature for a group (RFC 10021 section 4.1).
    pub group: bool,
}

impl<'a> Header<'a> {
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        Self::parse_any(value).filter(|h| !h.group)
    }

    pub fn parse_any(value: &'a [u8]) -> Option<Self> {
        let mut h = Header {
            piv: &[],
            kid: None,
            kid_context: None,
            group: false,
        };
        let Some((&flags, rest)) = value.split_first() else {
            return Some(h);
        };
        let n = usize::from(flags & 7);
        if flags == 0 || flags & 0xc0 != 0 || n > 5 {
            return None;
        }
        let (piv, mut rest) = rest.split_at_checked(n)?;
        // The shortest form only: no leading zeros.
        if piv.len() > 1 && piv[0] == 0 {
            return None;
        }
        h.piv = piv;
        h.group = flags & 0x20 != 0;
        if flags & 0x10 != 0 {
            let (&s, tail) = rest.split_first()?;
            let (context, tail) = tail.split_at_checked(usize::from(s))?;
            h.kid_context = Some(context);
            rest = tail;
        }
        if flags & 8 != 0 {
            h.kid = Some(rest);
        } else if !rest.is_empty() {
            return None;
        }
        Some(h)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.piv.len() as u8 | u8::from(self.group) << 5];
        out.extend(self.piv);
        if let Some(c) = self.kid_context {
            out[0] |= 0x10;
            out.push(c.len() as u8);
            out.extend(c);
        }
        if let Some(kid) = self.kid {
            out[0] |= 8;
            out.extend(kid);
        }
        if out == [0] {
            out.clear();
        }
        out
    }
}

/// The sender ID in an OSCORE option.
#[cfg(feature = "edhoc")]
pub(crate) fn kid_of(option: &[u8]) -> Option<Vec<u8>> {
    Header::parse(option)?.kid.map(<[u8]>::to_vec)
}

pub(crate) fn piv_bytes(sequence: u64) -> Vec<u8> {
    let b = sequence.to_be_bytes();
    let skip = (sequence.leading_zeros() as usize / 8).min(7);
    b[skip..].to_vec()
}

pub(crate) fn piv_value(piv: &[u8]) -> u64 {
    piv.iter().fold(0, |n, &b| n << 8 | u64::from(b))
}

/// Options that a proxy needs. They stay outside (class U, section 4.1).
fn is_outer(number: u16) -> bool {
    matches!(
        number,
        N::URI_HOST | N::URI_PORT | N::PROXY_SCHEME | N::HOP_LIMIT | N::OSCORE
    )
}

fn plaintext(code: Code, options: &[OwnedOption], payload: &[u8]) -> Option<Vec<u8>> {
    let options = sorted(options);
    let mut out = vec![0; 1 + body_len(&options, payload)];
    out[0] = code.to_u8();
    Writer::new(&mut out[1..]).body(&options, payload).ok()?;
    Some(out)
}

fn observe_of(options: &[OwnedOption]) -> Option<&Vec<u8>> {
    options
        .iter()
        .find(|(n, _)| *n == N::OBSERVE)
        .map(|(_, v)| v)
}

pub(crate) fn nonce(common_iv: &[u8; 13], id: &[u8], piv: &[u8]) -> [u8; 13] {
    let mut n = [0; 13];
    n[0] = id.len() as u8;
    n[8 - id.len()..8].copy_from_slice(id);
    n[13 - piv.len()..].copy_from_slice(piv);
    for (a, b) in n.iter_mut().zip(common_iv) {
        *a ^= b;
    }
    n
}

/// The data that the encryption protects but does not hide.
pub(crate) fn encrypt0(external_aad: &[u8]) -> Vec<u8> {
    let mut aad = vec![0x83];
    head(&mut aad, 3, 8);
    aad.extend(b"Encrypt0");
    aad.push(0x40);
    bytes(&mut aad, external_aad);
    aad
}

/// A request in two parts: options for a proxy, and the text to encrypt.
pub(crate) struct Split {
    outer: Vec<OwnedOption>,
    pub text: Vec<u8>,
    observe: Option<Vec<u8>>,
}

impl Split {
    pub fn new(request: &Message) -> Result<Self, OscoreError> {
        if request.options.iter().any(|(n, _)| *n == N::PROXY_URI) {
            return Err(OscoreError::ProxyUri);
        }
        let (outer, inner): (Vec<_>, Vec<_>) = request
            .options
            .iter()
            .filter(|(n, _)| *n != N::OSCORE)
            .cloned()
            .partition(|(n, _)| is_outer(*n));
        Ok(Self {
            text: plaintext(request.code, &inner, &request.payload)
                .ok_or(OscoreError::InvalidContent)?,
            observe: observe_of(&inner).cloned(),
            outer,
        })
    }

    pub fn message(self, request: &Message, option: Vec<u8>, payload: Vec<u8>) -> Message {
        let mut options = self.outer;
        options.push((N::OSCORE, option));
        // A proxy must see an observation (section 4.1.3.5).
        let code = if self.observe.is_some() {
            Code::FETCH
        } else {
            Code::POST
        };
        options.extend(self.observe.map(|v| (N::OBSERVE, v)));
        Message {
            code,
            options,
            payload,
            ..request.clone()
        }
    }
}

/// Decrypted code, options and payload.
pub(crate) type Opened = (Code, Vec<OwnedOption>, Vec<u8>);

pub(crate) fn read_text(text: &[u8]) -> Result<Opened, OscoreError> {
    let (&code, body) = text.split_first().ok_or(OscoreError::InvalidContent)?;
    let (options, payload) = split_body(body).map_err(|_| OscoreError::InvalidContent)?;
    let options = collect(OptionsIter::new(options));
    Ok((Code::from_u8(code), options, payload.to_vec()))
}

/// The inner request with the options for proxies.
pub(crate) fn join_request(
    request: &Request,
    opened: Opened,
    policy: &Policy,
    uploads: bool,
) -> Checked {
    let (method, inner, payload) = opened;
    let outer_observe = request.option(N::OBSERVE).is_some();
    let mut options: Vec<OwnedOption> = request
        .options
        .iter()
        .filter(|(n, _)| is_outer(*n) && *n != N::OSCORE)
        .cloned()
        .collect();
    options.extend(
        inner
            .into_iter()
            .filter(|(n, _)| !is_outer(*n) && (*n != N::OBSERVE || outer_observe)),
    );
    options.sort_by_key(|(n, _)| *n);
    check_request(method, options, &payload, request.context.inner(), policy).and_then(|r| {
        if uploads {
            Ok(r)
        } else {
            without_state(r)
        }
    })
}

/// The inner response. The second value is the sequence number of a notification.
pub(crate) fn join_response(
    response: &Message,
    opened: Opened,
    piv: &[u8],
) -> Result<(Message, Option<u64>), OscoreError> {
    let (code, mut options, payload) = opened;
    let known = |n| matches!(n, N::BLOCK1 | N::BLOCK2);
    if !code.is_response() || !understands(&options, known) {
        return Err(OscoreError::InvalidContent);
    }
    options.retain(|(n, _)| !is_outer(*n));
    let outer_observe = observe_of(&response.options).is_some();
    let notification = observe_of(&options).is_some() && outer_observe;
    options.retain(|(n, _)| *n != N::OBSERVE);
    let mut sequence = None;
    if notification {
        // The sequence number replaces the value that a proxy could change.
        if piv.is_empty() {
            return Err(OscoreError::InvalidOption);
        }
        let n = piv_value(piv);
        sequence = Some(n);
        let value = encode_uint((n & 0x00ff_ffff) as u32, &mut [0; 4]).to_vec();
        options.push((N::OBSERVE, value));
    }
    let message = Message {
        code,
        options,
        payload,
        ..response.clone()
    };
    Ok((message, sequence))
}

/// The response as it goes into the encryption. `true` for a notification.
pub(crate) fn split_response(
    reply: Option<&ReplyContext>,
    response: &Response,
) -> Result<(Vec<u8>, bool), OscoreError> {
    let policy = Policy {
        recognize: Vec::new(),
        block_szx: Some(INNER_SZX),
        ..Policy::default()
    };
    let mut inner = match reply {
        Some(context) => context.shape(response, &policy),
        None => response.clone(),
    };
    let notification = inner.code.class == 2 && observe_of(&inner.options).is_some();
    inner
        .options
        .retain(|(n, _)| !is_outer(*n) && *n != N::OBSERVE);
    if notification {
        inner = inner.option(N::OBSERVE, &[]);
    }
    let text = plaintext(inner.code, &inner.options, &inner.payload);
    Ok((text.ok_or(OscoreError::InvalidContent)?, notification))
}

pub(crate) fn outer_response(notification: bool, option: &[u8], payload: &[u8]) -> Response {
    let code = if notification {
        Code::CONTENT
    } else {
        Code::CHANGED
    };
    let out = Response::new(code)
        .option(N::OSCORE, option)
        .payload(payload);
    if notification {
        out.option(N::OBSERVE, &[])
    } else {
        out
    }
}

/// The answer to a request that cannot be decrypted (section 8.2).
pub(crate) fn refusal(e: OscoreError) -> Response {
    let code = match e {
        OscoreError::UnknownContext | OscoreError::Replay => Code::UNAUTHORIZED,
        OscoreError::InvalidOption => Code::BAD_OPTION,
        _ => Code::BAD_REQUEST,
    };
    // A cache must not keep these.
    let text = alloc::string::ToString::to_string(&e);
    Response::error(code, &text).option_uint(N::MAX_AGE, 0)
}

impl Context {
    /// Derives the keys. Both sides use the same secret, salt and ID context, and each has
    /// the IDs in opposite order.
    ///
    /// Use a random master secret of 16 bytes or more, not a password. Start with
    /// [`State::default`] only for a secret that was never used.
    pub fn new(
        master_secret: &[u8],
        master_salt: &[u8],
        sender_id: &[u8],
        recipient_id: &[u8],
        id_context: Option<&[u8]>,
    ) -> Result<Self, OscoreError> {
        Self::with_cipher(
            master_secret,
            master_salt,
            sender_id,
            recipient_id,
            id_context,
        )
    }
}

impl<C: Cipher> Context<C> {
    /// Like [`Context::new`], with your own AES: `Context::<MyAes>::with_cipher(...)`.
    pub fn with_cipher(
        master_secret: &[u8],
        master_salt: &[u8],
        sender_id: &[u8],
        recipient_id: &[u8],
        id_context: Option<&[u8]>,
    ) -> Result<Self, OscoreError> {
        let id_context = id_context.map(<[u8]>::to_vec);
        let long = |id: &[u8]| id.len() > 7;
        if long(sender_id)
            || long(recipient_id)
            || sender_id == recipient_id
            || id_context.as_ref().is_some_and(|c| c.len() > 200)
        {
            return Err(OscoreError::InvalidId);
        }
        let kdf = Hkdf::<Sha256>::new(Some(master_salt), master_secret);
        let key = |id: &[u8]| {
            let mut key = secret();
            derive(&kdf, id, id_context.as_deref(), "Key", &mut *key);
            C::new(&key)
        };
        let mut common_iv = [0; 13];
        derive(&kdf, &[], id_context.as_deref(), "IV", &mut common_iv);
        Ok(Self {
            sender: key(sender_id),
            recipient: key(recipient_id),
            sender_id: sender_id.to_vec(),
            recipient_id: recipient_id.to_vec(),
            id_context,
            common_iv,
            state: State::default(),
            reserved: None,
            recovering: None,
            uploads: false,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// For a response that has the nonce of a request from `earlier` keys (Appendix B.2).
    pub(crate) fn use_nonces_of(&mut self, earlier: &Self) {
        self.common_iv = earlier.common_iv;
    }

    /// Reserves the next `count` sender sequence numbers. Save the result in permanent memory
    /// before you send more. When they are used, sending fails with
    /// [`OscoreError::NotReserved`] until you reserve again. One write is enough for `count`
    /// messages, and a crash can never cause a number to be used two times.
    pub fn reserve(&mut self, count: u32) -> State {
        // Damaged storage can give any number. A small one must never follow a large one.
        let limit = self.state.sender_sequence.saturating_add(u64::from(count));
        self.reserved = Some(limit);
        State {
            sender_sequence: limit,
            ..self.state
        }
    }

    /// Continues with a saved state after a restart (Appendix B.1).
    ///
    /// The saved replay window can be old. So [`Context::open`] refuses the first request with
    /// an encrypted 4.01 and `echo`, and accepts the client when it sends that value back.
    /// `echo` must be a new random value after each restart. Without it, an attacker could
    /// play a recorded request again.
    ///
    /// Call [`Context::reserve`] before you send.
    pub fn restore(&mut self, state: State, echo: [u8; 8]) {
        self.state = state;
        self.reserved = Some(state.sender_sequence);
        self.recovering = Some(echo);
    }

    /// True if the request names this context. Use it to select one of many contexts.
    pub fn matches(&self, oscore_option: &[u8]) -> bool {
        Header::parse(oscore_option).is_some_and(|h| {
            h.kid == Some(&self.recipient_id[..])
                && h.kid_context
                    .is_none_or(|c| self.id_context.as_deref() == Some(c))
        })
    }

    fn nonce(&self, id: &[u8], piv: &[u8]) -> [u8; 13] {
        nonce(&self.common_iv, id, piv)
    }

    /// Section 5.4. Both IDs are at most 7 bytes, so all lengths fit in one byte.
    fn aad(kid: &[u8], piv: &[u8]) -> Vec<u8> {
        let mut array = vec![0x85, 1, 0x81, 10];
        bytes(&mut array, kid);
        bytes(&mut array, piv);
        bytes(&mut array, &[]);
        encrypt0(&array)
    }

    fn next_piv(&mut self) -> Result<Vec<u8>, OscoreError> {
        let sequence = self.state.sender_sequence;
        if sequence > MAX_SEQUENCE {
            return Err(OscoreError::SequenceExhausted);
        }
        if self.reserved.is_some_and(|limit| sequence >= limit) {
            return Err(OscoreError::NotReserved);
        }
        self.state.sender_sequence += 1;
        Ok(piv_bytes(sequence))
    }

    fn encrypt(&self, nonce: [u8; 13], aad: &[u8], text: &[u8]) -> Result<Vec<u8>, OscoreError> {
        self.sender
            .encrypt(&nonce, aad, text)
            .ok_or(OscoreError::InvalidContent)
    }

    fn decrypt(&self, nonce: [u8; 13], aad: &[u8], data: &[u8]) -> Result<Opened, OscoreError> {
        let text = self
            .recipient
            .decrypt(&nonce, aad, data)
            .ok_or(OscoreError::DecryptionFailed)?;
        read_text(&text)
    }

    /// Client: encrypts a request. Keep the binding for [`Context::unprotect_response`].
    pub fn protect_request(
        &mut self,
        request: &Message,
    ) -> Result<(Message, Binding), OscoreError> {
        let split = Split::new(request)?;
        let piv = self.next_piv()?;
        let nonce = self.nonce(&self.sender_id, &piv);
        let payload = self.encrypt(nonce, &Self::aad(&self.sender_id, &piv), &split.text)?;
        let option = Header {
            piv: &piv,
            kid: Some(&self.sender_id),
            kid_context: self.id_context.as_deref(),
            group: false,
        };
        let message = split.message(request, option.encode(), payload);
        let binding = Binding {
            kid: self.sender_id.clone(),
            piv,
            nonce_used: false,
            own: None,
            newest: None,
            reply: None,
        };
        Ok((message, binding))
    }

    /// Client: decrypts a response or a notification.
    pub fn unprotect_response(
        &mut self,
        binding: &mut Binding,
        response: &Message,
    ) -> Result<Message, OscoreError> {
        let option = response.options.iter().find(|(n, _)| *n == N::OSCORE);
        let header = option
            .and_then(|(_, v)| Header::parse(v))
            .ok_or(OscoreError::InvalidOption)?;
        if header.kid.is_some_and(|kid| kid != self.recipient_id) {
            return Err(OscoreError::UnknownContext);
        }
        let nonce = if header.piv.is_empty() {
            self.nonce(&binding.kid, &binding.piv)
        } else {
            self.nonce(&self.recipient_id, header.piv)
        };
        let aad = Self::aad(&binding.kid, &binding.piv);
        let opened = self.decrypt(nonce, &aad, &response.payload)?;
        let (message, sequence) = join_response(response, opened, header.piv)?;
        if sequence.is_some() {
            if sequence <= binding.newest {
                return Err(OscoreError::Replay);
            }
            binding.newest = sequence;
        }
        Ok(message)
    }

    /// Server: decrypts a request that an endpoint accepted.
    ///
    /// Returns the inner request. On an error, send the response in `Err` as it is.
    pub fn open(
        &mut self,
        request: &Request,
        policy: &Policy,
    ) -> Result<(Request, Binding), Response> {
        self.open_with(request, policy, None)
    }

    /// Server: like [`Context::open`], if more than one server can get the requests of this
    /// client: a cluster, serverless functions, or a server that can move.
    ///
    /// The servers share only the [`State`], in a store with a conditional write: a Durable Object,
    /// DynamoDB, Firestore, Redis or SQL. For each request:
    ///
    /// 1. Load the state. Use [`State::default`] for new keys.
    /// 2. Call this function. `responses` is the number of responses that you will seal, usually 1.
    /// 3. Replace the state by [`Claim::save`], on the condition that it did not change.
    /// 4. Only then run the handler, or send the refusal.
    ///
    /// So one request runs at most one time in the full cluster, and a server that was stopped and
    /// continues late can do no harm: its numbers belong to its request, and it can claim no new
    /// one with an old state. A lease or a timeout is not necessary. The state never goes back,
    /// so its bytes are a good version for the condition.
    ///
    /// Each response has its own number here. Else, two servers that open the same request would
    /// encrypt two responses with the nonce of the request.
    ///
    /// If a server stops between step 3 and its response, the client gets no answer, and a
    /// repetition is refused. The client cannot know if the command ran. Save the sealed response
    /// too if you want to repeat it.
    pub fn open_shared(
        &mut self,
        stored: State,
        request: &Request,
        policy: &Policy,
        responses: u32,
    ) -> Claim {
        let first = stored.sender_sequence;
        let end = first.saturating_add(u64::from(responses.max(1)));
        self.state = stored;
        self.recovering = None;
        let result = self.open_with(request, policy, Some(first..end));
        let is_new = self.state != stored;
        if is_new {
            self.state.sender_sequence = end;
        }
        // Without a claim, this context can send nothing.
        self.reserved = Some(self.state.sender_sequence);
        Claim {
            save: is_new.then_some(self.state),
            result,
        }
    }

    fn open_with(
        &mut self,
        request: &Request,
        policy: &Policy,
        own: Option<Range<u64>>,
    ) -> Result<(Request, Binding), Response> {
        let fail = refusal;
        let header = request
            .option(N::OSCORE)
            .and_then(Header::parse)
            .filter(|h| h.kid.is_some() && !h.piv.is_empty() && !request.payload.is_empty())
            .ok_or_else(|| fail(OscoreError::InvalidOption))?;
        if !self.matches(request.option(N::OSCORE).unwrap_or_default()) {
            return Err(fail(OscoreError::UnknownContext));
        }
        let sequence = piv_value(header.piv);
        if self.recovering.is_none() && self.state.is_replay(sequence) {
            return Err(fail(OscoreError::Replay));
        }
        let nonce = self.nonce(&self.recipient_id, header.piv);
        let aad = Self::aad(&self.recipient_id, header.piv);
        let opened = self.decrypt(nonce, &aad, &request.payload).map_err(fail)?;
        if let Some(echo) = self.recovering {
            let given = opened.1.iter().find(|(n, _)| *n == N::ECHO);
            if given.is_none_or(|(_, v)| !same_secret(v, &echo)) {
                let mut binding = Binding {
                    kid: self.recipient_id.clone(),
                    piv: header.piv.to_vec(),
                    // The request can be a replay, so its nonce can be used up.
                    nonce_used: true,
                    own: None,
                    newest: None,
                    reply: None,
                };
                let r = Response::new(Code::UNAUTHORIZED).option(N::ECHO, &echo);
                return Err(self.seal(&mut binding, &r));
            }
            // This request is new. Refuse all numbers before it.
            self.recovering = None;
            self.state.received = sequence;
            self.state.window = u32::MAX;
        }
        // Only an authentic message can move the window.
        self.state.record(sequence);
        if !opened.0.is_request() {
            return Err(fail(OscoreError::InvalidContent));
        }
        let mut binding = Binding {
            kid: self.recipient_id.clone(),
            piv: header.piv.to_vec(),
            nonce_used: false,
            own,
            newest: None,
            reply: None,
        };
        match join_request(request, opened, policy, self.uploads) {
            Ok(inner) => {
                binding.reply = Some(inner.context.clone());
                Ok((inner, binding))
            }
            Err((context, response)) => {
                binding.reply = Some(context);
                Err(self.seal(&mut binding, &response))
            }
        }
    }

    /// Server: from now on, [`Context::open_shared`] also gives you single blocks of an upload.
    ///
    /// You must join them: look at [`Request::block1`], keep the payload, and answer 2.31
    /// (Continue) until the last block. Without this call, such a request gets 4.02.
    pub fn accept_blocks(&mut self) {
        self.uploads = true;
    }

    /// Server: reserves the number of one notification, if several servers share the [`State`].
    ///
    /// `piv` is [`Binding::piv`] of the request that started the observation, and `request` is
    /// that request, decrypted. Save the returned state on the condition that the stored one did
    /// not change. Only then read the resource and call [`Context::seal`]: so a higher number
    /// never has an older value. `None`: the numbers are used up, or `piv` is not valid.
    pub fn claim_notification(
        &mut self,
        stored: State,
        piv: &[u8],
        request: &Request,
    ) -> Option<(State, Binding)> {
        let number = stored.sender_sequence;
        if number > MAX_SEQUENCE || piv.is_empty() || piv.len() > 5 {
            return None;
        }
        self.state = stored;
        self.recovering = None;
        self.state.sender_sequence = number + 1;
        self.reserved = Some(self.state.sender_sequence);
        let binding = Binding {
            kid: self.recipient_id.clone(),
            piv: piv.to_vec(),
            nonce_used: true,
            own: Some(number..number + 1),
            newest: None,
            reply: Some(request.context.clone()),
        };
        Some((self.state, binding))
    }

    /// Server: encrypts a response or a notification for [`Endpoint::complete`] or
    /// [`Endpoint::notify`]. An Observe option in `response` marks a notification.
    ///
    /// [`Endpoint::complete`]: crate::endpoint::Endpoint::complete
    /// [`Endpoint::notify`]: crate::endpoint::Endpoint::notify
    pub fn seal(&mut self, binding: &mut Binding, response: &Response) -> Response {
        self.try_seal(binding, response)
            .unwrap_or_else(|_| Response::new(Code::INTERNAL_SERVER_ERROR))
    }

    fn try_seal(
        &mut self,
        binding: &mut Binding,
        response: &Response,
    ) -> Result<Response, OscoreError> {
        let (text, notification) = split_response(binding.reply.as_ref(), response)?;
        // The nonce of the request is good for one response only.
        let own = match &mut binding.own {
            Some(numbers) => numbers
                .next()
                .filter(|n| *n <= MAX_SEQUENCE)
                .map(piv_bytes)
                .ok_or(OscoreError::NotReserved)?,
            None if notification || binding.nonce_used => self.next_piv()?,
            None => Vec::new(),
        };
        let nonce = if own.is_empty() {
            binding.nonce_used = true;
            self.nonce(&binding.kid, &binding.piv)
        } else {
            self.nonce(&self.sender_id, &own)
        };
        let payload = self.encrypt(nonce, &Self::aad(&binding.kid, &binding.piv), &text)?;
        let header = Header {
            piv: &own,
            kid: None,
            kid_context: None,
            group: false,
        };
        Ok(outer_response(notification, &header.encode(), &payload))
    }
}

#[cfg(test)]
#[path = "oscore_audit.rs"]
mod audit;
