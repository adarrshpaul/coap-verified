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
//! **Nonce rule:** a sender sequence number must never be used twice with the same keys, or
//! the encryption breaks. Save [`Context::state`] in permanent memory and use
//! [`Context::restore`] after a restart, or make new keys.
//!
//! Not included: Block1 inside OSCORE, the Echo and key update procedures of Appendix B, and
//! `Proxy-Uri`. No independent expert has reviewed this module.

use alloc::vec;
use alloc::vec::Vec;

use aes::Aes128;
use ccm::aead::{Aead, KeyInit, Payload};
use ccm::consts::{U13, U8};
use ccm::Ccm;
use hkdf::Hkdf;
use sha2::Sha256;

use crate::codec::{body_len, split_body, Writer};
use crate::message::Code;
use crate::option::{encode_uint, OptionNumber as N, OptionsIter};
use crate::owned::{collect, sorted, Message, OwnedOption};
use crate::server::{check_request, without_state, Policy, ReplyContext, Request, Response};

type Aead128 = Ccm<Aes128, U8, U13>;

const MAX_SEQUENCE: u64 = (1 << 40) - 1;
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

/// Connects a response to its request. Keep it until the last response or notification.
#[derive(Debug, PartialEq, Eq)]
pub struct Binding {
    kid: Vec<u8>,
    piv: Vec<u8>,
    /// Server: the nonce of the request is used up.
    nonce_used: bool,
    /// Client: sequence number of the newest notification.
    newest: Option<u64>,
    /// Server: the Accept and Block2 options of the inner request.
    reply: Option<ReplyContext>,
}

/// Keys and counters for one pair of devices.
pub struct Context {
    sender_id: Vec<u8>,
    recipient_id: Vec<u8>,
    id_context: Option<Vec<u8>>,
    sender: Aead128,
    recipient: Aead128,
    common_iv: [u8; 13],
    state: State,
}

impl core::fmt::Debug for Context {
    /// Does not show the keys.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Context")
            .field("sender_id", &self.sender_id)
            .field("recipient_id", &self.recipient_id)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// CBOR head for a byte string, text string or array.
fn head(out: &mut Vec<u8>, major: u8, len: usize) {
    match len {
        0..=23 => out.push(major << 5 | len as u8),
        24..=255 => out.extend([major << 5 | 24, len as u8]),
        _ => {
            out.push(major << 5 | 25);
            out.extend((len as u16).to_be_bytes());
        }
    }
}

fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    head(out, 2, value.len());
    out.extend(value);
}

fn derive(kdf: &Hkdf<Sha256>, id: &[u8], id_context: Option<&[u8]>, kind: &str, out: &mut [u8]) {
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
struct Header<'a> {
    piv: &'a [u8],
    kid: Option<&'a [u8]>,
    kid_context: Option<&'a [u8]>,
}

impl<'a> Header<'a> {
    fn parse(value: &'a [u8]) -> Option<Self> {
        let mut h = Header {
            piv: &[],
            kid: None,
            kid_context: None,
        };
        let Some((&flags, rest)) = value.split_first() else {
            return Some(h);
        };
        let n = usize::from(flags & 7);
        if flags == 0 || flags & 0xe0 != 0 || n > 5 {
            return None;
        }
        let (piv, mut rest) = rest.split_at_checked(n)?;
        // The shortest form only: no leading zeros.
        if piv.len() > 1 && piv[0] == 0 {
            return None;
        }
        h.piv = piv;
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

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.piv.len() as u8];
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

fn piv_bytes(sequence: u64) -> Vec<u8> {
    let b = sequence.to_be_bytes();
    let skip = (sequence.leading_zeros() as usize / 8).min(7);
    b[skip..].to_vec()
}

fn piv_value(piv: &[u8]) -> u64 {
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
            let mut key = [0; 16];
            derive(&kdf, id, id_context.as_deref(), "Key", &mut key);
            Aead128::new(&key.into())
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
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Continues with saved counters. If you do not save after each message, add a margin
    /// to `sender_sequence` that is larger than the number of unsaved messages.
    pub fn restore(&mut self, state: State) {
        self.state = state;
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
        let mut n = [0; 13];
        n[0] = id.len() as u8;
        n[8 - id.len()..8].copy_from_slice(id);
        n[13 - piv.len()..].copy_from_slice(piv);
        for (a, b) in n.iter_mut().zip(self.common_iv) {
            *a ^= b;
        }
        n
    }

    /// Section 5.4. Both IDs are at most 7 bytes, so all lengths fit in one byte.
    fn aad(kid: &[u8], piv: &[u8]) -> Vec<u8> {
        let mut array = vec![0x85, 1, 0x81, 10];
        bytes(&mut array, kid);
        bytes(&mut array, piv);
        bytes(&mut array, &[]);
        let mut aad = vec![0x83];
        head(&mut aad, 3, 8);
        aad.extend(b"Encrypt0");
        aad.push(0x40);
        bytes(&mut aad, &array);
        aad
    }

    fn next_piv(&mut self) -> Result<Vec<u8>, OscoreError> {
        let sequence = self.state.sender_sequence;
        if sequence > MAX_SEQUENCE {
            return Err(OscoreError::SequenceExhausted);
        }
        self.state.sender_sequence += 1;
        Ok(piv_bytes(sequence))
    }

    fn encrypt(&self, nonce: [u8; 13], aad: &[u8], text: &[u8]) -> Result<Vec<u8>, OscoreError> {
        self.sender
            .encrypt(&nonce.into(), Payload { msg: text, aad })
            .map_err(|_| OscoreError::InvalidContent)
    }

    /// Returns the inner code, options and payload.
    fn decrypt(
        &self,
        nonce: [u8; 13],
        aad: &[u8],
        data: &[u8],
    ) -> Result<(Code, Vec<OwnedOption>, Vec<u8>), OscoreError> {
        let text = self
            .recipient
            .decrypt(&nonce.into(), Payload { msg: data, aad })
            .map_err(|_| OscoreError::DecryptionFailed)?;
        let (&code, body) = text.split_first().ok_or(OscoreError::InvalidContent)?;
        let (options, payload) = split_body(body).map_err(|_| OscoreError::InvalidContent)?;
        let options = collect(OptionsIter::new(options));
        Ok((Code::from_u8(code), options, payload.to_vec()))
    }

    fn is_replay(&self, sequence: u64) -> bool {
        let received = self.state.received;
        sequence < received && {
            let age = received - 1 - sequence;
            age >= 32 || self.state.window >> age & 1 == 1
        }
    }

    fn mark(&mut self, sequence: u64) {
        let s = &mut self.state;
        if sequence >= s.received {
            let shift = sequence + 1 - s.received;
            s.window = if shift >= 32 { 0 } else { s.window << shift };
            s.received = sequence + 1;
        }
        s.window |= 1 << (s.received - 1 - sequence);
    }

    /// Client: encrypts a request. Keep the binding for [`Context::unprotect_response`].
    pub fn protect_request(
        &mut self,
        request: &Message,
    ) -> Result<(Message, Binding), OscoreError> {
        if request.options.iter().any(|(n, _)| *n == N::PROXY_URI) {
            return Err(OscoreError::ProxyUri);
        }
        let (mut outer, inner): (Vec<_>, Vec<_>) = request
            .options
            .iter()
            .filter(|(n, _)| *n != N::OSCORE)
            .cloned()
            .partition(|(n, _)| is_outer(*n));
        let text =
            plaintext(request.code, &inner, &request.payload).ok_or(OscoreError::InvalidContent)?;
        let piv = self.next_piv()?;
        let nonce = self.nonce(&self.sender_id, &piv);
        let payload = self.encrypt(nonce, &Self::aad(&self.sender_id, &piv), &text)?;
        let option = Header {
            piv: &piv,
            kid: Some(&self.sender_id),
            kid_context: self.id_context.as_deref(),
        };
        outer.push((N::OSCORE, option.encode()));
        let observe = observe_of(&inner);
        // A proxy must see an observation (section 4.1.3.5).
        let code = if let Some(value) = observe {
            outer.push((N::OBSERVE, value.clone()));
            Code::FETCH
        } else {
            Code::POST
        };
        let binding = Binding {
            kid: self.sender_id.clone(),
            piv,
            nonce_used: false,
            newest: None,
            reply: None,
        };
        let message = Message {
            code,
            options: outer,
            payload,
            ..request.clone()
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
        let (code, mut options, payload) = self.decrypt(nonce, &aad, &response.payload)?;
        if !code.is_response() {
            return Err(OscoreError::InvalidContent);
        }
        options.retain(|(n, _)| !is_outer(*n));
        let outer_observe = observe_of(&response.options).is_some();
        let notification = observe_of(&options).is_some() && outer_observe;
        options.retain(|(n, _)| *n != N::OBSERVE);
        if notification {
            // The sequence number replaces the value that a proxy could change.
            if header.piv.is_empty() {
                return Err(OscoreError::InvalidOption);
            }
            let sequence = piv_value(header.piv);
            if binding.newest.is_some_and(|newest| sequence <= newest) {
                return Err(OscoreError::Replay);
            }
            binding.newest = Some(sequence);
            let value = encode_uint((sequence & 0x00ff_ffff) as u32, &mut [0; 4]).to_vec();
            options.push((N::OBSERVE, value));
        }
        Ok(Message {
            code,
            options,
            payload,
            ..response.clone()
        })
    }

    /// Server: decrypts a request that an endpoint accepted.
    ///
    /// Returns the inner request. On an error, send the response in `Err` as it is.
    pub fn open(
        &mut self,
        request: &Request,
        policy: &Policy,
    ) -> Result<(Request, Binding), Response> {
        let fail = |e: OscoreError| {
            let code = match e {
                OscoreError::UnknownContext | OscoreError::Replay => Code::UNAUTHORIZED,
                OscoreError::InvalidOption => Code::BAD_OPTION,
                _ => Code::BAD_REQUEST,
            };
            // Section 8.2: a cache must not keep these.
            let text = alloc::string::ToString::to_string(&e);
            Response::error(code, &text).option_uint(N::MAX_AGE, 0)
        };
        let header = request
            .option(N::OSCORE)
            .and_then(Header::parse)
            .filter(|h| h.kid.is_some() && !h.piv.is_empty() && !request.payload.is_empty())
            .ok_or_else(|| fail(OscoreError::InvalidOption))?;
        if !self.matches(request.option(N::OSCORE).unwrap_or_default()) {
            return Err(fail(OscoreError::UnknownContext));
        }
        let sequence = piv_value(header.piv);
        if self.is_replay(sequence) {
            return Err(fail(OscoreError::Replay));
        }
        let nonce = self.nonce(&self.recipient_id, header.piv);
        let aad = Self::aad(&self.recipient_id, header.piv);
        let (method, inner, payload) = self.decrypt(nonce, &aad, &request.payload).map_err(fail)?;
        // Only an authentic message can move the window.
        self.mark(sequence);
        if !method.is_request() {
            return Err(fail(OscoreError::InvalidContent));
        }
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
        let mut binding = Binding {
            kid: self.recipient_id.clone(),
            piv: header.piv.to_vec(),
            nonce_used: false,
            newest: None,
            reply: None,
        };
        let context = request.context.inner();
        match check_request(method, options, &payload, context, policy).and_then(without_state) {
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
        let policy = Policy {
            recognize: Vec::new(),
            block_szx: Some(INNER_SZX),
        };
        let mut inner = match &binding.reply {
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
        let text = plaintext(inner.code, &inner.options, &inner.payload)
            .ok_or(OscoreError::InvalidContent)?;
        // The nonce of the request is good for one response only.
        let own = if notification || binding.nonce_used {
            self.next_piv()?
        } else {
            Vec::new()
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
        };
        let code = if notification {
            Code::CONTENT
        } else {
            Code::CHANGED
        };
        let mut out = Response::new(code)
            .option(N::OSCORE, &header.encode())
            .payload(&payload);
        if notification {
            out = out.option(N::OBSERVE, &[]);
        }
        Ok(out)
    }
}
