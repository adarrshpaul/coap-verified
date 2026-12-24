//! Client rules without a socket or a clock.
//!
//! Give a request to [`Client::send`]. Then repeat: send everything from
//! [`Client::transmit`], give received datagrams to [`Client::receive`], call
//! [`Client::poll`] at [`Client::next_deadline`], and read [`Client::event`].
//!
//! The client retransmits, joins Block2 responses, splits long payloads into Block1, answers
//! an Echo challenge (RFC 9175) and keeps observations (RFC 7641). One client talks to one
//! server. The caller must check that datagrams come from that server.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::block::BlockValue;
use crate::endpoint::{ACK_TIMEOUT_MS, MAX_RETRANSMIT};
use crate::message::{Code, MessageId, Type};
use crate::option::{decode_uint, encode_uint, OptionNumber as N};
use crate::owned::Message;
use crate::server::{empty, Response};

/// Time to wait for the response after an acknowledgement or a Non-confirmable request.
pub const RESPONSE_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

/// Result of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// The complete response. For an observation, more can follow.
    Response(RequestId, Response),
    /// The server sent a Reset: it does not know this request.
    Rejected(RequestId),
    /// No answer after all retransmissions.
    TimedOut(RequestId),
    /// The body changed between two blocks, or it is above the limit.
    Failed(RequestId),
}

struct Pending {
    /// The request as the caller gave it, with the full payload.
    request: Message,
    mid: u16,
    bytes: Vec<u8>,
    at: u64,
    timeout: u64,
    sent: u8,
    acked: bool,
    /// Start and size exponent of the Block1 block on its way.
    upload: Option<(usize, u8)>,
    body: Vec<u8>,
    etag: Option<Vec<u8>>,
    /// Sequence and time of the newest notification.
    observed: Option<(u32, u64)>,
    waiting: bool,
    echoed: bool,
}

/// See the [module documentation](self).
pub struct Client {
    pending: BTreeMap<u64, Pending>,
    out: VecDeque<Vec<u8>>,
    events: VecDeque<ClientEvent>,
    /// Message IDs of received Confirmable responses, to answer duplicates the same way.
    seen: VecDeque<(u16, Type)>,
    max_body: usize,
    next: u64,
    next_mid: u16,
    random: u64,
}

impl Client {
    /// `seed` must be a random number: tokens come from it.
    pub fn new(seed: u64, max_body: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            out: VecDeque::new(),
            events: VecDeque::new(),
            seen: VecDeque::new(),
            max_body,
            next: seed >> 8,
            next_mid: seed as u16,
            random: seed | 1,
        }
    }

    /// The next datagram to send.
    pub fn transmit(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front()
    }

    pub fn event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    /// Starts a request. The client sets the message ID and the token. To observe, add an
    /// Observe option with value 0.
    pub fn send(&mut self, request: Message, now: u64) -> RequestId {
        self.next = self.next.wrapping_add(1);
        let id = self.next;
        let upload = (request.payload.len() > 1024).then_some((0, 6));
        let pending = Pending {
            request,
            mid: 0,
            bytes: Vec::new(),
            at: 0,
            timeout: 0,
            sent: 0,
            acked: false,
            upload,
            body: Vec::new(),
            etag: None,
            observed: None,
            waiting: true,
            echoed: false,
        };
        self.pending.insert(id, pending);
        self.issue(id, None, now);
        RequestId(id)
    }

    /// Stops a request. Tells the server if it is an observation.
    pub fn cancel(&mut self, id: RequestId, now: u64) {
        let Some(p) = self.pending.remove(&id.0) else {
            return;
        };
        if p.observed.is_some() {
            let mut request = p.request;
            request.options.retain(|(n, _)| *n != N::OBSERVE);
            request.msg_type = Type::NonConfirmable;
            request.message_id = MessageId(self.message_id());
            request.token = id.0.to_be_bytes().to_vec();
            let request = request.option(N::OBSERVE, &[1]);
            self.out.extend(request.to_vec().ok());
        }
        let _ = now;
    }

    fn message_id(&mut self) -> u16 {
        self.next_mid = self.next_mid.wrapping_add(1);
        self.next_mid
    }

    fn jitter(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % (ACK_TIMEOUT_MS / 2 + 1)
    }

    /// Sends the request, its current Block1 block, or a request for one Block2 block.
    fn issue(&mut self, id: u64, block2: Option<BlockValue>, now: u64) {
        let mid = self.message_id();
        let jitter = self.jitter();
        let Some(p) = self.pending.get_mut(&id) else {
            return;
        };
        let mut m = p.request.clone();
        m.message_id = MessageId(mid);
        m.token = id.to_be_bytes().to_vec();
        if let Some(block) = block2 {
            m.options
                .retain(|(n, _)| !matches!(*n, N::BLOCK2 | N::OBSERVE | N::SIZE2));
            m = m.option(N::BLOCK2, block.encode(&mut [0; 4]));
        }
        if let Some((start, szx)) = p.upload {
            let size = 16usize << szx;
            let end = m.payload.len().min(start + size);
            let block = BlockValue::new((start / size) as u32, end < m.payload.len(), szx);
            if let Ok(block) = block {
                if start == 0 {
                    m = m.option_uint(N::SIZE1, p.request.payload.len() as u32);
                }
                m.payload = p.request.payload[start..end].to_vec();
                m = m.option(N::BLOCK1, block.encode(&mut [0; 4]));
            }
        }
        let Ok(bytes) = m.to_vec() else {
            self.pending.remove(&id);
            self.events.push_back(ClientEvent::Failed(RequestId(id)));
            return;
        };
        p.mid = mid;
        p.acked = p.request.msg_type != Type::Confirmable;
        p.sent = 0;
        p.waiting = true;
        p.timeout = if p.acked {
            RESPONSE_TIMEOUT_MS
        } else {
            ACK_TIMEOUT_MS + jitter
        };
        p.at = now + p.timeout;
        p.bytes.clone_from(&bytes);
        self.out.push_back(bytes);
    }

    pub fn next_deadline(&self) -> Option<u64> {
        let waiting = self.pending.values().filter(|p| p.waiting);
        waiting.map(|p| p.at).min()
    }

    /// Retransmits and finds requests that got no answer.
    pub fn poll(&mut self, now: u64) {
        let mut lost = Vec::new();
        for (&id, p) in &mut self.pending {
            if !p.waiting || p.at > now {
                continue;
            }
            if p.acked || p.sent == MAX_RETRANSMIT {
                lost.push(id);
                continue;
            }
            p.sent += 1;
            p.timeout *= 2;
            p.at = now + p.timeout;
            self.out.push_back(p.bytes.clone());
        }
        for id in lost {
            self.pending.remove(&id);
            self.events.push_back(ClientEvent::TimedOut(RequestId(id)));
        }
    }

    /// Processes one datagram from the server.
    pub fn receive(&mut self, bytes: &[u8], now: u64) {
        let Ok(m) = Message::parse(bytes) else {
            return;
        };
        let mid = m.message_id.0;
        if matches!(m.msg_type, Type::Acknowledgement | Type::Reset) {
            let found = self
                .pending
                .iter_mut()
                .find(|(_, p)| p.waiting && p.mid == mid);
            let Some((&id, p)) = found else {
                return;
            };
            if m.msg_type == Type::Reset {
                self.pending.remove(&id);
                self.events.push_back(ClientEvent::Rejected(RequestId(id)));
                return;
            }
            if m.code.is_empty() {
                if !p.acked {
                    p.acked = true;
                    p.at = now + RESPONSE_TIMEOUT_MS;
                }
                return;
            }
            // A piggybacked response must also have the correct token.
            if m.token != id.to_be_bytes() {
                return;
            }
        }
        if m.msg_type == Type::Confirmable {
            if let Some(&(_, reply)) = self.seen.iter().find(|(seen, _)| *seen == mid) {
                self.out.push_back(empty(reply, mid));
                return;
            }
        }
        let id = <[u8; 8]>::try_from(&m.token[..]).map(u64::from_be_bytes);
        let id = id.ok().filter(|id| self.pending.contains_key(id));
        let id = id.filter(|_| m.code.is_response());
        if m.msg_type == Type::Confirmable {
            // A Reset also ends an observation that we do not know (RFC 7641 section 3.6).
            let reply = if id.is_some() {
                Type::Acknowledgement
            } else {
                Type::Reset
            };
            self.out.push_back(empty(reply, mid));
            self.seen.push_back((mid, reply));
            if self.seen.len() > 64 {
                self.seen.pop_front();
            }
        }
        if let Some(id) = id {
            self.response(id, m, now);
        }
    }

    fn response(&mut self, id: u64, m: Message, now: u64) {
        let Some(p) = self.pending.get_mut(&id) else {
            return;
        };
        let value = |number| {
            let found = m.options.iter().find(|(n, _)| *n == number);
            found.map(|(_, v)| v.as_slice())
        };
        // Prove our address and send again.
        if let (Code::UNAUTHORIZED, Some(echo), false) = (m.code, value(N::ECHO), p.echoed) {
            p.echoed = true;
            p.request.options.retain(|(n, _)| *n != N::ECHO);
            p.request.options.push((N::ECHO, echo.to_vec()));
            return self.issue(id, None, now);
        }
        // Next part of an upload. The server can ask for smaller blocks.
        if let Some((start, szx)) = p.upload {
            let block = value(N::BLOCK1).and_then(|v| BlockValue::decode(v).ok());
            if m.code == Code::CONTINUE {
                let sent = 16usize << szx;
                let szx = block.map_or(szx, |b| b.szx().min(szx));
                if start + sent < p.request.payload.len() {
                    p.upload = Some((start + sent, szx));
                    return self.issue(id, None, now);
                }
                return;
            }
            p.upload = None;
            // The first Block2 follow-up must not send the payload again.
            p.request.payload.clear();
        }
        if let Some(sequence) = value(N::OBSERVE).and_then(decode_uint) {
            // An older notification can arrive late (RFC 7641 section 3.4).
            if let Some((last, at)) = p.observed {
                let newer = (last < sequence && sequence - last < 1 << 23)
                    || (last > sequence && last - sequence > 1 << 23)
                    || now > at + 128_000;
                if !newer {
                    return;
                }
            }
            p.observed = Some((sequence, now));
            p.body.clear();
        }
        let etag = value(N::ETAG).map(<[u8]>::to_vec);
        let block = value(N::BLOCK2).and_then(|v| BlockValue::decode(v).ok());
        if let Some(block) = block.filter(|_| m.code.class == 2) {
            if block.offset() != p.body.len() {
                // A repeated block, or a body that we did not ask for.
                return;
            }
            let changed = block.num() > 0 && p.etag != etag;
            if changed || p.body.len() + m.payload.len() > self.max_body {
                return self.finish(id, ClientEvent::Failed(RequestId(id)));
            }
            p.etag = etag;
            p.body.extend_from_slice(&m.payload);
            if block.more() {
                let next = BlockValue::new(block.num() + 1, false, block.szx());
                return match next {
                    Ok(next) => self.issue(id, Some(next), now),
                    Err(_) => self.finish(id, ClientEvent::Failed(RequestId(id))),
                };
            }
        } else {
            p.body = m.payload;
        }
        let mut response = Response::new(m.code).payload(&core::mem::take(&mut p.body));
        response.options = m.options;
        response
            .options
            .retain(|(n, _)| !matches!(*n, N::BLOCK1 | N::BLOCK2 | N::OBSERVE));
        // Give the observe number also if the last block did not have it.
        let observing = p.observed.filter(|_| m.code.class == 2);
        if let Some((sequence, _)) = observing {
            let value = encode_uint(sequence, &mut [0; 4]).to_vec();
            response.options.push((N::OBSERVE, value));
        }
        let event = ClientEvent::Response(RequestId(id), response);
        if observing.is_some() {
            p.waiting = false;
            self.events.push_back(event);
        } else {
            self.finish(id, event);
        }
    }

    fn finish(&mut self, id: u64, event: ClientEvent) {
        self.pending.remove(&id);
        self.events.push_back(event);
    }
}
