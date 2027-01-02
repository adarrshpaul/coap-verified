//! A complete CoAP server without a heap.
//!
//! All memory is inside [`FixedServer`], and its size is known when you compile. A flood of
//! packets cannot make it larger. The size parameters are:
//!
//! - `SLOTS`: answers that the server remembers, so that a repeated packet does not run a
//!   request again;
//! - `PACKET`: largest datagram that the server sends;
//! - `UPLOADS`: Block1 uploads at the same time;
//! - `BODY`: largest body, in both directions;
//! - `OBSERVERS`: clients that observe a resource (RFC 7641).
//!
//! The handler runs inside [`FixedServer::receive`] and must be fast: there are no separate
//! responses. GET and FETCH use no slot, except for a FETCH in blocks: a repeated packet runs them
//! again, so they must not change anything (RFC 7252 section 4.5). Every other request needs a
//! slot. If none is free, it gets 5.03 and does not run, because the server could not notice a
//! repetition. When half of the slots are in use, new peers must first prove their address
//! (RFC 9175), so packets with a false address cannot use all of them.
//!
//! A client gets a large answer in blocks. For GET, and FETCH if the client repeats its payload,
//! each block runs the handler again. For all others the server keeps the newest answer only: if
//! another request comes between the blocks, the client gets 4.08.
//!
//! ```
//! use coap_verified::fixed::{FixedServer, Reply, Request};
//! use coap_verified::Code;
//!
//! fn handle(request: &Request, reply: &mut Reply) {
//!     match (request.method(), request.path_is(&["temperature"])) {
//!         (Code::GET, true) => reply.content(0, b"22.3 C"),
//!         _ => reply.code = Code::NOT_FOUND,
//!     }
//! }
//!
//! // About 5 KB of memory. The secret must come from a hardware random number generator.
//! let mut server = FixedServer::<u32, 8, 256, 1, 1024, 2>::new(0x1234);
//! let mut out = [0; 256];
//! // GET /temperature from the peer 7 at the time 0 ms.
//! let packet = b"\x40\x01\x00\x01\xbbtemperature";
//! let len = server.receive(7, packet, 0, handle, &mut out);
//! assert!(out[..len].ends_with(b"22.3 C"));
//! ```

use core::hash::Hash;

use crate::block::BlockValue;
use crate::codec::{CoapEncoder, CoapPacket};
use crate::error::CoapError;
use crate::hash::{echo_value, etag_of, fingerprint, same_secret};
use crate::message::{Code, MessageId, Type};
use crate::option::{decode_uint, encode_uint, CoapOption, OptionNumber as N};

/// The largest token. RFC 8974 permits longer ones, but they need memory.
const TOKEN: usize = 8;
const EXCHANGE_LIFETIME_MS: u64 = 247_000;
const NON_LIFETIME_MS: u64 = 145_000;
const ACK_TIMEOUT_MS: u64 = 2_000;
const MAX_RETRANSMIT: u8 = 4;
/// Largest answer to an address without proof (RFC 9175 section 2.4), and its block size.
const UNVERIFIED_LIMIT: usize = 136;
const UNVERIFIED_SZX: u8 = 2;

/// A request with its full body.
pub struct Request<'a> {
    packet: &'a CoapPacket<'a>,
    payload: &'a [u8],
}

impl<'a> Request<'a> {
    pub fn method(&self) -> Code {
        self.packet.code
    }

    /// Compares all Uri-Path segments.
    pub fn path_is(&self, path: &[&str]) -> bool {
        let segments = self.packet.option_values(N::URI_PATH);
        segments.eq(path.iter().map(|s| s.as_bytes()))
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// For the other options.
    pub fn packet(&self) -> &CoapPacket<'a> {
        self.packet
    }
}

/// The handler writes its answer here. It starts as an empty 2.05 (Content).
pub struct Reply<'a> {
    pub code: Code,
    pub content_format: Option<u16>,
    /// Set this to a number of your choice to accept an observation. Later call
    /// [`FixedServer::changed`] with the same number.
    pub observe: Option<u16>,
    body: &'a mut [u8],
    len: usize,
}

impl Reply<'_> {
    /// Adds bytes to the body. `false`: the body is full, and the client gets 5.00.
    pub fn write(&mut self, bytes: &[u8]) -> bool {
        let end = self.len.saturating_add(bytes.len());
        let Some(space) = self.body.get_mut(self.len..end) else {
            // Longer than the buffer: `receive` sees that.
            self.len = usize::MAX;
            return false;
        };
        space.copy_from_slice(bytes);
        self.len = end;
        true
    }

    /// 2.05 (Content) with this format and body.
    pub fn content(&mut self, format: u16, body: &[u8]) {
        self.code = Code::CONTENT;
        self.content_format = Some(format);
        self.len = 0;
        self.write(body);
    }
}

#[derive(Clone, Copy)]
struct Slot<P, const PACKET: usize> {
    peer: P,
    mid: u16,
    /// Of the request, see [`fingerprint`].
    same: [u8; 8],
    expires: u64,
    len: usize,
    bytes: [u8; PACKET],
}

#[derive(Clone, Copy)]
struct Upload<P, const BODY: usize> {
    peer: P,
    /// Method and options that identify the upload.
    key: [u8; 8],
    expires: u64,
    len: usize,
    body: [u8; BODY],
}

#[derive(Clone, Copy)]
struct Observer<P> {
    peer: P,
    token: [u8; TOKEN],
    token_len: usize,
    resource: u16,
    /// The block size of the notifications.
    szx: u8,
    changed: bool,
    /// Message ID, time of the next attempt, and attempts of the notification on its way.
    sent: Option<(u16, u64, u8)>,
}

#[derive(Clone, Copy)]
struct Kept<P> {
    peer: P,
    key: [u8; 8],
    answer: Answer,
}

/// An answer with its body in [`FixedServer::body`].
#[derive(Clone, Copy)]
struct Answer {
    code: Code,
    format: Option<u16>,
    len: usize,
}

/// See the [module documentation](self) for the parameters.
pub struct FixedServer<
    P,
    const SLOTS: usize,
    const PACKET: usize,
    const UPLOADS: usize,
    const BODY: usize,
    const OBSERVERS: usize,
> {
    slots: [Option<Slot<P, PACKET>>; SLOTS],
    uploads: [Option<Upload<P, BODY>>; UPLOADS],
    observers: [Option<Observer<P>>; OBSERVERS],
    /// The newest answer, and to which change request it belongs.
    body: [u8; BODY],
    kept: Option<Kept<P>>,
    secret: [u8; 16],
    sequence: u32,
    next_mid: u16,
}

/// What to put into the answer apart from the body.
#[derive(Default)]
struct Extra {
    block1: Option<BlockValue>,
    block2: Option<BlockValue>,
    observe: Option<u32>,
    echo: Option<[u8; 8]>,
    /// The largest body that the server accepts.
    size1: Option<u32>,
}

/// Head of the message to write.
struct Head<'a> {
    msg_type: Type,
    mid: u16,
    token: &'a [u8],
}

impl<
        P: Copy + Eq + Hash,
        const SLOTS: usize,
        const PACKET: usize,
        const UPLOADS: usize,
        const BODY: usize,
        const OBSERVERS: usize,
    > FixedServer<P, SLOTS, PACKET, UPLOADS, BODY, OBSERVERS>
{
    /// Largest block that fits in `PACKET` with a token and the options of this server.
    const SZX: u8 = {
        assert!(PACKET >= 136, "PACKET must be 136 bytes or more");
        let mut szx = 6;
        while (16 << szx) + 72 > PACKET {
            szx -= 1;
        }
        szx
    };

    /// `secret` must be a random number from the hardware. See
    /// `coap_verified::endpoint::Endpoint::new`.
    pub fn new(secret: u128) -> Self {
        let secret = secret.to_be_bytes();
        let [.., a, b] = echo_value(&secret, "ids", 0);
        Self {
            slots: [None; SLOTS],
            uploads: [None; UPLOADS],
            observers: [None; OBSERVERS],
            body: [0; BODY],
            kept: None,
            secret,
            sequence: 0,
            next_mid: u16::from_be_bytes([a, b]),
        }
    }

    /// Processes one datagram. Send the first bytes of `out`, up to the returned length, to the
    /// peer. Zero means: send nothing. `out` needs `PACKET` bytes.
    pub fn receive(
        &mut self,
        peer: P,
        bytes: &[u8],
        now: u64,
        handler: impl FnOnce(&Request, &mut Reply),
        out: &mut [u8],
    ) -> usize {
        let limit = out.len().min(PACKET);
        let out = &mut out[..limit];
        let mut p = match CoapPacket::parse(bytes) {
            Ok(p) => p,
            Err(CoapError::InvalidVersion(_)) => return 0,
            Err(_) => {
                return match bytes {
                    [first, _, hi, lo, ..] if first >> 4 & 3 == Type::Confirmable as u8 => {
                        empty(Type::Reset, u16::from_be_bytes([*hi, *lo]), out)
                    }
                    _ => 0,
                }
            }
        };
        // Before the blocks of an upload are joined, like the server with a heap.
        if !p.code.has_payload() {
            p.payload = &[];
        }
        let mid = p.message_id.0;
        if matches!(p.msg_type, Type::Acknowledgement | Type::Reset) {
            self.answered(peer, mid, p.msg_type == Type::Reset);
            return 0;
        }
        if !p.code.is_request() {
            return match p.msg_type {
                Type::Confirmable => empty(Type::Reset, mid, out),
                _ => 0,
            };
        }
        let same = fingerprint(&self.secret, bytes);
        for slot in self.slots.iter().flatten() {
            let id = slot.peer == peer && slot.mid == mid;
            if id && slot.same == same && slot.expires > now {
                let Some(out) = out.get_mut(..slot.len) else {
                    return 0;
                };
                out.copy_from_slice(&slot.bytes[..slot.len]);
                return slot.len;
            }
        }
        let confirmable = p.msg_type == Type::Confirmable;
        let mut slot = None;
        let len = self.request(peer, &p, now, handler, &mut slot, out);
        let answer = if confirmable { len } else { 0 };
        let life = if confirmable {
            EXCHANGE_LIFETIME_MS
        } else {
            NON_LIFETIME_MS
        };
        if let Some(slot) = slot {
            let mut bytes = [0; PACKET];
            bytes[..answer].copy_from_slice(&out[..answer]);
            self.slots[slot] = Some(Slot {
                peer,
                mid,
                same,
                expires: now + life,
                len: answer,
                bytes,
            });
        }
        len
    }

    /// A slot for a request that changes something. Without a proof of its address, a peer can
    /// use the first half of the slots. One peer can use half of them.
    fn free_slot(&self, peer: P, verified: bool, now: u64) -> Result<usize, Code> {
        let live = |s: &&Slot<P, PACKET>| s.expires > now;
        let used = || self.slots.iter().flatten().filter(live);
        let half = SLOTS.div_ceil(2);
        if !verified && used().count() >= half {
            return Err(Code::UNAUTHORIZED);
        }
        if used().filter(|s| s.peer == peer).count() >= half {
            return Err(Code::SERVICE_UNAVAILABLE);
        }
        let free = |s: &Option<Slot<P, PACKET>>| s.as_ref().filter(live).is_none();
        let free = self.slots.iter().position(free);
        free.ok_or(Code::SERVICE_UNAVAILABLE)
    }

    fn request(
        &mut self,
        peer: P,
        p: &CoapPacket,
        now: u64,
        handler: impl FnOnce(&Request, &mut Reply),
        slot: &mut Option<usize>,
        out: &mut [u8],
    ) -> usize {
        let confirmable = p.msg_type == Type::Confirmable;
        let head = Head {
            msg_type: if confirmable {
                Type::Acknowledgement
            } else {
                Type::NonConfirmable
            },
            mid: if confirmable {
                p.message_id.0
            } else {
                self.message_id()
            },
            token: p.token,
        };
        let unwanted = p.option(N::NO_RESPONSE).filter(|v| v.len() < 2);
        let unwanted = unwanted.and_then(decode_uint).unwrap_or(0);
        let error = |code: Code, extra: Extra, out: &mut [u8]| {
            // 2.31 is a part of an upload, not a final response.
            if code != Code::CONTINUE && unwanted & 1 << (code.class - 1) != 0 {
                return match confirmable {
                    true => empty(Type::Acknowledgement, head.mid, out),
                    false => 0,
                };
            }
            write(&head, code, None, &[], &extra, 0, out)
        };
        if p.token.len() > TOKEN {
            // RFC 8974 section 2.2.2: a server without support sends a Reset.
            return match confirmable {
                true => empty(Type::Reset, head.mid, out),
                false => 0,
            };
        }
        let (block1, block2) = match check(p) {
            Ok(blocks) => blocks,
            // Like the server with a heap: a bad Non-confirmable request is ignored.
            Err(_) if !confirmable => return 0,
            Err(code) => return error(code, Extra::default(), out),
        };
        let safe = matches!(p.code, Code::GET | Code::FETCH);
        let period = now >> 16;
        let given = p.option(N::ECHO);
        let valid =
            |t: u64| given.is_some_and(|v| same_secret(v, &echo_value(&self.secret, &peer, t)));
        let verified = valid(period) || period > 0 && valid(period - 1);
        let echo = Some(echo_value(&self.secret, &peer, period));

        if block2.is_some_and(|b| b.num() > 0)
            && block1.is_none_or(|b| b.num() == 0)
            && !p.code.can_run_again(p.payload)
        {
            // The rest of an answer. The request does not run again.
            let key = self.upload_key(p);
            return match self.kept.filter(|k| k.peer == peer && k.key == key) {
                Some(k) => {
                    let extra = Extra::default();
                    self.send(&head, k.answer, block2, extra, echo, verified, out)
                }
                None => error(Code::REQUEST_ENTITY_INCOMPLETE, Extra::default(), out),
            };
        }
        // A repetition of the last block finds the upload gone, so also a FETCH cannot run again.
        let ends_upload = p.code == Code::FETCH && block1.is_some_and(|b| b.num() > 0);
        // Only the last block of an upload runs the request.
        if (!safe || ends_upload) && block1.is_none_or(|b| !b.more()) {
            match self.free_slot(peer, verified, now) {
                Ok(free) => *slot = Some(free),
                Err(code) => {
                    let extra = Extra {
                        echo: echo.filter(|_| code == Code::UNAUTHORIZED),
                        ..Extra::default()
                    };
                    return error(code, extra, out);
                }
            }
        }

        let mut extra = Extra {
            block1,
            ..Extra::default()
        };
        let mut upload = None;
        if let Some(block) = block1.filter(|b| b.more() || b.num() > 0) {
            match self.join(peer, p, block, verified, now) {
                Ok(Some(index)) => upload = Some(index),
                Ok(None) => return error(Code::CONTINUE, extra, out),
                Err(code) => {
                    if code == Code::UNAUTHORIZED {
                        extra.echo = echo;
                    }
                    if code == Code::REQUEST_ENTITY_TOO_LARGE {
                        extra.size1 = Some(BODY as u32); // RFC 7252 section 5.9.2.9
                    }
                    return error(code, extra, out);
                }
            }
        }
        let payload = match upload.and_then(|i| self.uploads[i].as_ref()) {
            Some(u) => &u.body[..u.len],
            None => p.payload,
        };
        let mut reply = Reply {
            code: Code::CONTENT,
            content_format: None,
            observe: None,
            body: &mut self.body,
            len: 0,
        };
        self.kept = None;
        handler(&Request { packet: p, payload }, &mut reply);
        let Reply {
            mut code,
            content_format: format,
            observe,
            mut len,
            ..
        } = reply;
        if let Some(i) = upload {
            self.uploads[i] = None;
        }
        if len > BODY || !code.is_response() || Code::new(code.class, code.detail).is_none() {
            (code, len) = (Code::INTERNAL_SERVER_ERROR, 0);
        }
        let accept = p.option_uint(N::ACCEPT);
        let other_format = accept.is_some() && format.is_some() && accept != format.map(u32::from);
        if code == Code::CONTENT && other_format {
            (code, len) = (Code::NOT_ACCEPTABLE, 0);
        }
        // Observe, only for peers with a proof: a notification goes to this address later.
        let wants = p.option(N::OBSERVE).filter(|v| v.len() < 4);
        let wants = wants.and_then(decode_uint);
        if safe && wants.is_some() {
            self.remove_observer(peer, p.token);
        }
        if safe && wants == Some(0) && code.class == 2 {
            if let Some(resource) = observe {
                if !verified {
                    extra.echo = echo;
                } else if self.add_observer(peer, p.token, resource, block2) {
                    self.sequence = (self.sequence + 1) & 0x00ff_ffff;
                    extra.observe = Some(self.sequence);
                }
            }
        }
        // No-Response (RFC 7967).
        if unwanted & 1 << (code.class - 1) != 0 {
            return match confirmable {
                true => empty(Type::Acknowledgement, head.mid, out),
                false => 0,
            };
        }
        let answer = Answer { code, format, len };
        if p.code != Code::GET {
            let key = self.upload_key(p);
            self.kept = Some(Kept { peer, key, answer });
        }
        self.send(&head, answer, block2, extra, echo, verified, out)
    }

    /// Writes the part of the answer that `block2` asks for.
    #[expect(clippy::too_many_arguments, reason = "each one is a separate input")]
    fn send(
        &self,
        head: &Head,
        answer: Answer,
        block2: Option<BlockValue>,
        mut extra: Extra,
        echo: Option<[u8; 8]>,
        verified: bool,
        out: &mut [u8],
    ) -> usize {
        let Answer { code, format, len } = answer;
        let mut szx = Self::SZX;
        if !verified && len + 40 > UNVERIFIED_LIMIT {
            szx = UNVERIFIED_SZX;
            extra.echo = echo;
        }
        let (num, szx) = match block2 {
            // The offset counts in blocks of the client.
            Some(b) => (b.offset() >> (4 + szx.min(b.szx())), szx.min(b.szx())),
            None => (0, szx),
        };
        let start = num << (4 + szx);
        if code.class == 2 && (block2.is_some() || len > 16 << szx) {
            if start >= len && start > 0 {
                return write(
                    head,
                    Code::BAD_REQUEST,
                    None,
                    &[],
                    &Extra {
                        block1: extra.block1,
                        ..Extra::default()
                    },
                    0,
                    out,
                );
            }
            let more = len > start + (16 << szx);
            extra.block2 = BlockValue::new(num as u32, more, szx).ok();
            return write(head, code, format, &self.body[..len], &extra, start, out);
        }
        // An error text can be shorter.
        let len = len.min(16 << szx);
        write(head, code, format, &self.body[..len], &extra, 0, out)
    }

    /// Adds a block to an upload. `Ok(Some(i))`: the body in place `i` is complete.
    fn join(
        &mut self,
        peer: P,
        p: &CoapPacket,
        block: BlockValue,
        verified: bool,
        now: u64,
    ) -> Result<Option<usize>, Code> {
        let size_ok = if block.more() {
            p.payload.len() == block.size()
        } else {
            p.payload.len() <= block.size()
        };
        let key = self.upload_key(p);
        let same = |u: &Upload<P, BODY>| u.peer == peer && u.key == key && u.expires > now;
        let mut index = self
            .uploads
            .iter()
            .position(|u| u.as_ref().is_some_and(same));
        if !size_ok && (block.num() == 0 || index.is_some()) {
            return Err(Code::BAD_REQUEST);
        }
        if block.num() == 0 {
            let live = |u: &&Upload<P, BODY>| u.expires > now;
            let free = |u: &Option<Upload<P, BODY>>| u.as_ref().filter(live).is_none();
            // A false address must not take the last place.
            let places = self.uploads.iter().filter(|u| free(u)).count();
            if !verified && places < 2 {
                return Err(Code::UNAUTHORIZED);
            }
            index = index.or_else(|| self.uploads.iter().position(free));
            let index = index.ok_or(Code::SERVICE_UNAVAILABLE)?;
            self.uploads[index] = Some(Upload {
                peer,
                key,
                expires: 0,
                len: 0,
                body: [0; BODY],
            });
        }
        let i = index.ok_or(Code::REQUEST_ENTITY_INCOMPLETE)?;
        let u = self.uploads[i]
            .as_mut()
            .ok_or(Code::REQUEST_ENTITY_INCOMPLETE)?;
        // A repetition of the newest block: its answer was lost.
        if block.more() && block.num() > 0 && u.len == block.offset() + block.size() {
            return match u.body[block.offset()..u.len] == *p.payload {
                true => Ok(None),
                false => Err(Code::REQUEST_ENTITY_INCOMPLETE),
            };
        }
        if u.len != block.offset() {
            return Err(Code::REQUEST_ENTITY_INCOMPLETE);
        }
        let end = u.len + p.payload.len();
        let error = match u.body.get_mut(u.len..end) {
            None => Code::REQUEST_ENTITY_TOO_LARGE,
            Some(space) => {
                space.copy_from_slice(p.payload);
                u.len = end;
                u.expires = now + EXCHANGE_LIFETIME_MS;
                return Ok((!block.more()).then_some(i));
            }
        };
        self.uploads[i] = None;
        Err(error)
    }

    /// A keyed hash of the method and of all options that select the upload. The secret stops
    /// an attacker who wants two uploads with the same value.
    fn upload_key(&self, p: &CoapPacket) -> [u8; 8] {
        struct Key<'a>(&'a CoapPacket<'a>);
        impl Hash for Key<'_> {
            fn hash<H: core::hash::Hasher>(&self, h: &mut H) {
                self.0.code.to_u8().hash(h);
                for o in self.0.options().flatten() {
                    let skip = matches!(
                        o.number,
                        N::BLOCK1 | N::BLOCK2 | N::OBSERVE | N::ECHO | N::NO_RESPONSE
                    );
                    if !skip && !N::is_no_cache_key(o.number) {
                        (o.number, o.value).hash(h);
                    }
                }
            }
        }
        echo_value(&self.secret, &Key(p), u64::MAX)
    }

    fn message_id(&mut self) -> u16 {
        self.next_mid = self.next_mid.wrapping_add(1);
        self.next_mid
    }

    fn remove_observer(&mut self, peer: P, token: &[u8]) {
        for o in &mut self.observers {
            if o.is_some_and(|o| o.peer == peer && o.token[..o.token_len] == *token) {
                *o = None;
            }
        }
    }

    fn add_observer(
        &mut self,
        peer: P,
        token: &[u8],
        resource: u16,
        block2: Option<BlockValue>,
    ) -> bool {
        let of_peer = self.observers.iter().flatten().filter(|o| o.peer == peer);
        if of_peer.count() >= OBSERVERS.div_ceil(2) {
            return false;
        }
        let Some(free) = self.observers.iter_mut().find(|o| o.is_none()) else {
            return false;
        };
        let mut o = Observer {
            peer,
            token: [0; TOKEN],
            token_len: token.len(),
            resource,
            szx: block2.map_or(Self::SZX, |b| b.szx().min(Self::SZX)),
            changed: false,
            sent: None,
        };
        o.token[..token.len()].copy_from_slice(token);
        *free = Some(o);
        true
    }

    /// An Acknowledgement or Reset for a notification.
    fn answered(&mut self, peer: P, mid: u16, reset: bool) {
        for place in &mut self.observers {
            let Some(o) = place else { continue };
            if o.peer == peer && o.sent.is_some_and(|s| s.0 == mid) {
                o.sent = None;
                if reset {
                    *place = None;
                }
            }
        }
    }

    /// The state of an observed resource changed. Then call [`FixedServer::poll`].
    pub fn changed(&mut self, resource: u16) {
        for o in self.observers.iter_mut().flatten() {
            o.changed |= o.resource == resource;
        }
    }

    /// The time at which [`FixedServer::poll`] has work.
    pub fn next_deadline(&self) -> Option<u64> {
        let due = |o: &Observer<P>| match o.sent {
            Some((_, at, _)) => Some(at),
            None => o.changed.then_some(0),
        };
        self.observers.iter().flatten().filter_map(due).min()
    }

    /// Writes the next notification to `out`. Call it until it returns `None`.
    ///
    /// `state` writes the newest state of the resource with the given number. The server repeats
    /// a notification until the client acknowledges it, always with the newest state. After
    /// about a minute without an answer the observation ends (RFC 7641 section 4.5). A state
    /// that is not 2.xx also ends it. A large state is cut: the client gets the rest with GET.
    pub fn poll(
        &mut self,
        now: u64,
        mut state: impl FnMut(u16, &mut Reply),
        out: &mut [u8],
    ) -> Option<(P, usize)> {
        let limit = out.len().min(PACKET);
        let out = &mut out[..limit];
        for i in 0..OBSERVERS {
            let Some(mut o) = self.observers[i] else {
                continue;
            };
            let attempts = match o.sent {
                Some((_, at, _)) if at > now => continue,
                Some((_, _, MAX_RETRANSMIT)) => {
                    self.observers[i] = None;
                    continue;
                }
                Some((_, _, n)) => n + 1,
                None if o.changed => 0,
                None => continue,
            };
            let mid = self.message_id();
            self.kept = None;
            let mut reply = Reply {
                code: Code::CONTENT,
                content_format: None,
                observe: None,
                body: &mut self.body,
                len: 0,
            };
            state(o.resource, &mut reply);
            let (mut code, format, mut len) = (reply.code, reply.content_format, reply.len);
            if len > BODY || !code.is_response() || Code::new(code.class, code.detail).is_none() {
                (code, len) = (Code::INTERNAL_SERVER_ERROR, 0);
            }
            let mut extra = Extra::default();
            let last = code.class != 2;
            if last {
                len = len.min(16 << o.szx);
            } else {
                self.sequence = (self.sequence + 1) & 0x00ff_ffff;
                extra.observe = Some(self.sequence);
                if len > 16 << o.szx {
                    extra.block2 = BlockValue::new(0, true, o.szx).ok();
                }
            }
            let head = Head {
                msg_type: Type::Confirmable,
                mid,
                token: &o.token[..o.token_len],
            };
            let written = write(&head, code, format, &self.body[..len], &extra, 0, out);
            o.changed = false;
            o.sent = Some((mid, now + (ACK_TIMEOUT_MS << attempts), attempts));
            self.observers[i] = (!last).then_some(o);
            return Some((o.peer, written));
        }
        None
    }
}

type Blocks = (Option<BlockValue>, Option<BlockValue>);

/// The rules of `coap_verified::server` for one request, without a copy of its options.
fn check(p: &CoapPacket) -> Result<Blocks, Code> {
    if p.option(N::PROXY_URI)
        .or(p.option(N::PROXY_SCHEME))
        .is_some()
    {
        return Err(Code::PROXYING_NOT_SUPPORTED);
    }
    if p.option(N::HOP_LIMIT)
        .is_some_and(|v| v.len() != 1 || v[0] == 0)
    {
        return Err(Code::BAD_REQUEST);
    }
    let mut last = None;
    let mut text_ok = true;
    for o in p.options().flatten() {
        let range = N::length_range(o.number);
        let size_ok = range.is_none_or(|(min, max)| (min..=max).contains(&o.value.len()));
        let extra = !N::is_repeatable(o.number) && last == Some(o.number);
        last = Some(o.number);
        let known = matches!(
            o.number,
            N::URI_HOST
                | N::URI_PORT
                | N::URI_PATH
                | N::URI_QUERY
                | N::ACCEPT
                | N::BLOCK1
                | N::BLOCK2
        );
        if N::is_critical(o.number) && !(known && size_ok && !extra) {
            return Err(Code::BAD_OPTION);
        }
        if matches!(o.number, N::URI_HOST | N::URI_PATH | N::URI_QUERY) {
            text_ok &= core::str::from_utf8(o.value).is_ok();
        }
        // Section 5.10.1 forbids them.
        text_ok &= !(o.number == N::URI_PATH && matches!(o.value, b"." | b".."));
    }
    if !text_ok {
        return Err(Code::BAD_REQUEST);
    }
    if p.code.detail > Code::IPATCH.detail {
        return Err(Code::METHOD_NOT_ALLOWED);
    }
    let block = |n| p.option(n).map(BlockValue::decode).transpose();
    match (block(N::BLOCK1), block(N::BLOCK2)) {
        (Ok(a), Ok(b)) => Ok((a, b)),
        _ => Err(Code::BAD_REQUEST),
    }
}

fn empty(msg_type: Type, mid: u16, out: &mut [u8]) -> usize {
    CoapEncoder::encode(msg_type, Code::EMPTY, MessageId(mid), &[], &[], &[], out).unwrap_or(0)
}

/// Writes one message with the part of `body` from `start` on that `extra.block2` names.
fn write(
    head: &Head,
    code: Code,
    format: Option<u16>,
    body: &[u8],
    extra: &Extra,
    start: usize,
    out: &mut [u8],
) -> usize {
    let end = extra.block2.map_or(body.len(), |b| start + b.size());
    let part = &body[start.min(body.len())..end.min(body.len())];
    let cut = part.len() < body.len();
    let mut buf = [[0; 4]; 6];
    let [b0, b1, b2, b3, b4, b5] = &mut buf;
    let etag = etag_of(body);
    let option = |number, value| Some(CoapOption { number, value });
    // In ascending order.
    let all = [
        cut.then_some(()).and_then(|()| option(N::ETAG, &etag)),
        extra
            .observe
            .and_then(|v| option(N::OBSERVE, encode_uint(v, b0))),
        format.and_then(|f| option(N::CONTENT_FORMAT, encode_uint(f.into(), b1))),
        extra.block2.and_then(|b| option(N::BLOCK2, b.encode(b2))),
        extra.block1.and_then(|b| option(N::BLOCK1, b.encode(b3))),
        (cut && start == 0)
            .then_some(())
            .and_then(|()| option(N::SIZE2, encode_uint(body.len() as u32, b4))),
        extra
            .size1
            .and_then(|n| option(N::SIZE1, encode_uint(n, b5))),
        extra.echo.as_ref().and_then(|e| option(N::ECHO, e)),
    ];
    let mut options = [CoapOption {
        number: 0,
        value: &[],
    }; 8];
    let mut count = 0;
    for o in all.into_iter().flatten() {
        options[count] = o;
        count += 1;
    }
    let mid = MessageId(head.mid);
    let options = &options[..count];
    CoapEncoder::encode(head.msg_type, code, mid, head.token, options, part, out).unwrap_or(0)
}
