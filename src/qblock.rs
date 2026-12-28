//! Fast block-wise transfers for networks that lose packets (Q-Block1 and Q-Block2, RFC 9177).
//!
//! Normal block-wise transfers wait for an answer to each block. Here the sender sends 10 blocks
//! at a time, and the receiver asks only for the blocks that it did not get.
//!
//! - [`QServer`] is a layer on top of an [`Endpoint`].
//! - [`QRequest`] is one Non-confirmable request of a client.
//!
//! RFC 9177 does not recommend these options without encryption. Thus a [`QServer`] accepts them
//! only from peers that proved their address, for example after [`Endpoint::trust`]. For all
//! others the options are unknown, and a Confirmable request gets 4.02 (Bad Option). A client
//! uses such a request to find out if the server supports them.
//!
//! Not included: Observe together with Q-Block2. The server answers such a request one time.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::hash::Hash;

use crate::block::BlockValue;
use crate::endpoint::{transfer_key, Config, Endpoint, Event, ExchangeId, TransferKey};
use crate::hash::etag_of;
use crate::message::{Code, MessageId, Type};
use crate::option::{decode_uint, OptionNumber as N};
use crate::owned::{understands, Message, OwnedOption};
use crate::server::{empty, Response};

/// Blocks that are sent without a wait. Both sides must use the same number (section 7.2).
pub const MAX_PAYLOADS: u32 = 10;
/// Wait between two sets. A random time of 0 to 1 second comes on top.
pub const NON_TIMEOUT_MS: u64 = 2_000;
/// First wait before the receiver asks for missing blocks. It doubles each time.
pub const NON_RECEIVE_TIMEOUT_MS: u64 = 4_000;
pub const NON_MAX_RETRANSMIT: u8 = 4;
/// How long a part of a body stays in memory.
pub const NON_PARTIAL_TIMEOUT_MS: u64 = 247_000;
/// application/missing-blocks+cbor-seq
pub const MISSING_BLOCKS: u16 = 272;

/// What a receiver must do.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Wait,
    /// All blocks before this one arrived. The sender can continue.
    Continue(u32),
    /// Ask for these blocks.
    Missing(Vec<u32>),
    Complete,
    GiveUp,
}

/// Puts blocks together in any order.
struct Receiver {
    body: Vec<u8>,
    have: Vec<bool>,
    left: usize,
    szx: u8,
    highest: u32,
    /// Sets for which `Continue` or `Missing` was sent.
    told: u32,
    tries: u8,
    at: u64,
}

impl Receiver {
    fn new(size: usize, szx: u8, now: u64) -> Option<Self> {
        let count = size.div_ceil(16 << szx);
        (count > 0 && count <= BlockValue::MAX_NUM as usize + 1).then(|| Self {
            body: alloc::vec![0; size],
            have: alloc::vec![false; count],
            left: count,
            szx,
            highest: 0,
            told: 0,
            tries: 0,
            at: now + NON_RECEIVE_TIMEOUT_MS,
        })
    }

    /// `None`: the block does not belong to this body.
    fn insert(&mut self, block: BlockValue, payload: &[u8], now: u64) -> Option<Step> {
        let num = block.num() as usize;
        let start = block.offset();
        let end = self.body.len().min(start.checked_add(block.size())?);
        let last = num + 1 == self.have.len();
        if block.szx() != self.szx
            || num >= self.have.len()
            || payload.len() != end - start
            || block.more() == last
        {
            return None;
        }
        if self.have[num] {
            return Some(if self.left == 0 {
                Step::Complete
            } else {
                Step::Wait
            });
        }
        self.body[start..end].copy_from_slice(payload);
        self.have[num] = true;
        self.left -= 1;
        self.highest = self.highest.max(block.num());
        self.tries = 0;
        self.at = now + NON_RECEIVE_TIMEOUT_MS;
        if self.left == 0 {
            return Some(Step::Complete);
        }
        let set = self.highest / MAX_PAYLOADS;
        let next = (set + 1) * MAX_PAYLOADS;
        if self.missing(0, next).is_empty() && self.told <= set {
            self.told = set + 1;
            return Some(Step::Continue(next));
        }
        // The sender is already in a later set, so earlier blocks are lost.
        let lost = self.missing(0, set * MAX_PAYLOADS);
        if !lost.is_empty() && self.told < set {
            self.told = set;
            return Some(Step::Missing(lost));
        }
        Some(Step::Wait)
    }

    fn missing(&self, from: u32, to: u32) -> Vec<u32> {
        let to = to.min(self.have.len() as u32);
        let all = (from..to).filter(|n| !self.have[*n as usize]);
        all.take(MAX_PAYLOADS as usize).collect()
    }

    fn poll(&mut self, now: u64) -> Step {
        if now < self.at || self.left == 0 {
            return Step::Wait;
        }
        if self.tries == NON_MAX_RETRANSMIT {
            return Step::GiveUp;
        }
        self.tries += 1;
        self.at = now + (NON_RECEIVE_TIMEOUT_MS << self.tries);
        let next = (self.highest / MAX_PAYLOADS + 1) * MAX_PAYLOADS;
        let mut lost = self.missing(0, next);
        if lost.is_empty() {
            // All later blocks are missing. `missing` returns one set at most.
            lost = self.missing(next, u32::MAX);
        }
        Step::Missing(lost)
    }
}

/// Decides when a sender can send which block.
struct Sender {
    count: u32,
    next: u32,
    again: VecDeque<u32>,
    /// Blocks that can be sent before the next wait.
    credit: u32,
    at: u64,
    pause: u64,
}

impl Sender {
    fn new(count: u32, next: u32, random: u64, now: u64) -> Self {
        Self {
            count,
            next,
            again: VecDeque::new(),
            credit: MAX_PAYLOADS - next % MAX_PAYLOADS,
            at: now,
            pause: NON_TIMEOUT_MS + random % (NON_TIMEOUT_MS / 2 + 1),
        }
    }

    fn take(&mut self, now: u64) -> Option<u32> {
        if let Some(num) = self.again.pop_front() {
            return Some(num);
        }
        if self.next >= self.count || now < self.at {
            return None;
        }
        let num = self.next;
        self.next += 1;
        self.credit -= 1;
        if self.credit == 0 {
            self.credit = MAX_PAYLOADS;
            self.at = now + self.pause;
        }
        Some(num)
    }

    /// The peer has all blocks before `num`.
    fn resume(&mut self, num: u32, now: u64) {
        if num == self.next {
            self.at = now;
        }
    }

    /// Sends some blocks again, before all others. At most one set can wait.
    fn repeat(&mut self, nums: impl Iterator<Item = u32>, now: u64) {
        for num in nums {
            // A block that was not sent yet comes at its own time.
            let space = self.again.len() < MAX_PAYLOADS as usize;
            if num < self.next && space && !self.again.contains(&num) {
                self.again.push_back(num);
            }
        }
        if self.at > now {
            self.at = now + self.pause;
        }
    }

    fn deadline(&self) -> Option<u64> {
        if !self.again.is_empty() {
            return Some(0);
        }
        (self.next < self.count).then_some(self.at)
    }
}

fn part(body: &[u8], num: u32, szx: u8) -> (BlockValue, &[u8]) {
    let size = 16usize << szx;
    let start = body.len().min(num as usize * size);
    let end = body.len().min(start + size);
    // The number is valid, because the caller counted the blocks.
    let block = BlockValue::new(num, end < body.len(), szx).unwrap_or(BlockValue::LAST);
    (block, &body[start..end])
}

/// Block numbers as a CBOR sequence of unsigned integers (section 5).
fn encode_missing(nums: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    for &n in nums {
        let [_, b, c, d] = n.to_be_bytes();
        match n {
            0..=23 => out.push(d),
            24..=255 => out.extend([24, d]),
            256..=65535 => out.extend([25, c, d]),
            _ => out.extend([26, 0, b, c, d]),
        }
    }
    out
}

/// `None` if the list is not valid or not in ascending order.
fn decode_missing(mut bytes: &[u8]) -> Option<Vec<u32>> {
    let mut out: Vec<u32> = Vec::new();
    while let Some((&first, rest)) = bytes.split_first() {
        let len = match first {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            _ => return None,
        };
        if rest.len() < len {
            return None;
        }
        let (value, rest) = rest.split_at(len);
        let n = if len == 0 {
            u32::from(first)
        } else {
            decode_uint(value)?
        };
        if out.last().is_some_and(|last| *last >= n) {
            return None;
        }
        out.push(n);
        bytes = rest;
    }
    Some(out)
}

fn first(options: &[OwnedOption], number: u16) -> Option<&[u8]> {
    let found = options.iter().find(|(n, _)| *n == number);
    found.map(|(_, v)| v.as_slice())
}

fn blocks(options: &[OwnedOption], number: u16) -> Option<Vec<BlockValue>> {
    let all = options.iter().filter(|(n, _)| *n == number);
    all.map(|(_, v)| BlockValue::decode(v).ok()).collect()
}

struct Upload {
    receiver: Receiver,
    /// The newest block, without its payload.
    last: Message,
    confirmable: bool,
    size: usize,
    expires: u64,
    /// The body is complete. Repeated blocks get this answer.
    done: bool,
    /// The program has the request, and did not answer yet.
    running: bool,
    reply: Vec<u8>,
}

struct Download {
    /// All options of the response, with ETag and Size2.
    response: Response,
    sender: Sender,
    szx: u8,
    token: Vec<u8>,
    /// Token of the newest request for missing blocks.
    again_token: Vec<u8>,
    confirmable: bool,
    size: usize,
    expires: u64,
}

struct Wanted<P> {
    key: TransferKey<P>,
    upload: Option<TransferKey<P>>,
    /// Block size, and the blocks. An empty list means the full body.
    blocks: Option<(u8, Vec<u32>)>,
    token: Vec<u8>,
    confirmable: bool,
}

/// An [`Endpoint`] that also understands Q-Block1 and Q-Block2.
///
/// Call [`QServer::poll`] after each call of [`QServer::receive`] and [`QServer::complete`], and
/// when [`QServer::next_deadline`] passes.
///
/// The limits of [`Config`] for transfers apply again to the transfers of this layer.
pub struct QServer<P> {
    endpoint: Endpoint<P>,
    config: Config,
    uploads: BTreeMap<TransferKey<P>, Upload>,
    downloads: BTreeMap<TransferKey<P>, Download>,
    wanted: BTreeMap<ExchangeId, Wanted<P>>,
    out: VecDeque<(P, Vec<u8>)>,
}

impl<P: Ord + Clone + Hash> QServer<P> {
    /// See [`Endpoint::new`] for `secret`.
    pub fn new(config: Config, secret: u128) -> Self {
        Self {
            endpoint: Endpoint::new(config.clone(), secret),
            config,
            uploads: BTreeMap::new(),
            downloads: BTreeMap::new(),
            wanted: BTreeMap::new(),
            out: VecDeque::new(),
        }
    }

    /// The layer below, for example for [`Endpoint::trust`]. Give all datagrams to the
    /// [`QServer`], not to the endpoint.
    pub fn endpoint(&mut self) -> &mut Endpoint<P> {
        &mut self.endpoint
    }

    pub fn receive(&mut self, peer: P, bytes: &[u8], now: u64) -> Event {
        let used = |m: &Message| {
            let q = |(n, _): &OwnedOption| matches!(*n, N::Q_BLOCK1 | N::Q_BLOCK2);
            m.code.is_request() && m.options.iter().any(q)
        };
        let message = Message::parse(bytes).ok().filter(used);
        match message {
            Some(m) if self.endpoint.is_trusted(&peer, now) => self.request(peer, m, now),
            _ => self.endpoint.receive(peer, bytes, now),
        }
    }

    fn request(&mut self, peer: P, mut m: Message, now: u64) -> Event {
        let mixed = m
            .options
            .iter()
            .any(|(n, _)| matches!(*n, N::BLOCK1 | N::BLOCK2));
        let (Some(q1), Some(q2)) = (
            blocks(&m.options, N::Q_BLOCK1),
            blocks(&m.options, N::Q_BLOCK2),
        ) else {
            return self.refuse(&peer, &m, Code::BAD_REQUEST);
        };
        if mixed || q1.len() > 1 {
            return self.refuse(&peer, &m, Code::BAD_OPTION);
        }
        let ascending = q2.windows(2).all(|w| w[0].num() < w[1].num());
        let same_size = q2.windows(2).all(|w| w[0].szx() == w[1].szx());
        if !ascending || !same_size || q2.len() > MAX_PAYLOADS as usize {
            return self.refuse(&peer, &m, Code::BAD_REQUEST);
        }
        m.options.retain(|(n, _)| *n != N::Q_BLOCK2);
        let mut upload = None;
        if let Some(block) = q1.first() {
            let key = message_key(&peer, &m, &[N::SIZE1, N::Q_BLOCK1]);
            match self.block(&peer, &key, *block, &m, now) {
                Ok(body) => m.payload = body,
                Err(event) => return event,
            }
            upload = Some(key);
        }
        m.options
            .retain(|(n, _)| !matches!(*n, N::Q_BLOCK1 | N::SIZE1 | N::REQUEST_TAG));
        let key = message_key(&peer, &m, &[]);
        if upload.is_none() && self.more_of(&key, &q2, &m, now) {
            return match m.msg_type {
                Type::Confirmable => Event::Send(empty(Type::Acknowledgement, m.message_id.0)),
                _ => Event::None,
            };
        }
        let list = |q: &[BlockValue]| {
            // Number zero with M is a request for the full body.
            let all = q.iter().any(|b| b.num() == 0 && b.more());
            let one_set = |b: &BlockValue| {
                let n = b.num();
                let end = (n / MAX_PAYLOADS + 1) * MAX_PAYLOADS;
                n..if b.more() { end } else { n + 1 }
            };
            let mut nums: Vec<u32> = q.iter().flat_map(one_set).collect();
            nums.dedup();
            if all {
                nums.clear();
            }
            nums
        };
        let blocks = q2.first().map(|b| (b.szx(), list(&q2)));
        let later = blocks.as_ref().is_some_and(|b| !b.1.is_empty());
        if later && !matches!(m.code, Code::GET | Code::FETCH) {
            // The request must not run again only to make its response again.
            return self.refuse(&peer, &m, Code::REQUEST_ENTITY_INCOMPLETE);
        }
        if !q2.is_empty() {
            m.options.retain(|(n, _)| *n != N::OBSERVE);
        }
        let Ok(bytes) = m.to_vec() else {
            return Event::None;
        };
        let event = self.endpoint.receive(peer, &bytes, now);
        match &event {
            Event::Request(id, _) => {
                if let Some(u) = upload.as_ref().and_then(|k| self.uploads.get_mut(k)) {
                    u.running = true;
                }
                let wanted = Wanted {
                    key,
                    upload,
                    blocks,
                    confirmable: m.msg_type == Type::Confirmable,
                    token: m.token,
                };
                self.wanted.insert(*id, wanted);
            }
            Event::Send(reply) => {
                if let Some(u) = upload.and_then(|k| self.uploads.get_mut(&k)) {
                    u.reply.clone_from(reply);
                }
            }
            Event::None => {}
        }
        event
    }

    /// Adds one Q-Block1 block. `Ok` has the complete body.
    // On a 32-bit processor it is small enough.
    #[cfg_attr(
        target_pointer_width = "64",
        expect(clippy::result_large_err, reason = "it is the result of `receive`")
    )]
    fn block(
        &mut self,
        peer: &P,
        key: &TransferKey<P>,
        block: BlockValue,
        m: &Message,
        now: u64,
    ) -> Result<Vec<u8>, Event> {
        let size = first(&m.options, N::SIZE1).and_then(decode_uint);
        let (Some(size), Some(_)) = (size, first(&m.options, N::REQUEST_TAG)) else {
            return Err(self.refuse(peer, m, Code::BAD_REQUEST));
        };
        let size = size as usize;
        let confirmable = m.msg_type == Type::Confirmable;
        if !self.uploads.contains_key(key) {
            if size > self.config.max_body {
                return Err(self.refuse(peer, m, Code::REQUEST_ENTITY_TOO_LARGE));
            }
            // The list of blocks also needs memory.
            let cost = size + size.div_ceil(block.size()) + message_size(m);
            let look = |u: &Upload| (u.size, u.expires, u.done && !u.running);
            if !make_room(&mut self.uploads, peer, cost, &self.config, look) {
                return Err(self.refuse(peer, m, Code::SERVICE_UNAVAILABLE));
            }
            let Some(receiver) = Receiver::new(size, block.szx(), now) else {
                return Err(self.refuse(peer, m, Code::BAD_REQUEST));
            };
            let upload = Upload {
                receiver,
                last: m.clone(),
                confirmable,
                size: cost,
                expires: now + NON_PARTIAL_TIMEOUT_MS,
                done: false,
                running: false,
                reply: Vec::new(),
            };
            self.uploads.insert(key.clone(), upload);
        }
        let ack = |reply: &[u8]| match (confirmable, reply.is_empty()) {
            (true, _) => Event::Send(empty(Type::Acknowledgement, m.message_id.0)),
            (false, false) => Event::Send(reply.to_vec()),
            (false, true) => Event::None,
        };
        let Some(u) = self.uploads.get_mut(key) else {
            return Err(Event::None);
        };
        if u.done {
            // The network repeated the last block, or its answer was lost.
            if confirmable && u.last.message_id == m.message_id && !u.reply.is_empty() {
                return Err(Event::Send(u.reply.clone()));
            }
            return Err(ack(&u.reply));
        }
        let fits = size == u.receiver.body.len();
        let step = u.receiver.insert(block, &m.payload, now).filter(|_| fits);
        let Some(step) = step else {
            self.uploads.remove(key);
            return Err(self.refuse(peer, m, Code::BAD_REQUEST));
        };
        u.last = m.clone();
        u.last.payload.clear();
        u.confirmable = confirmable;
        u.expires = now + NON_PARTIAL_TIMEOUT_MS;
        let response = match step {
            Step::Complete => {
                u.done = true;
                u.size -= u.receiver.body.len() + u.receiver.have.len();
                u.receiver.have = Vec::new();
                return Ok(core::mem::take(&mut u.receiver.body));
            }
            // A Confirmable sender sees by itself what is lost (sections 4.3 and 5).
            _ if confirmable => return Err(ack(&[])),
            // The option names the last block of the set that arrived.
            Step::Continue(next) => match BlockValue::new(next - 1, true, block.szx()) {
                Ok(b) => Response::new(Code::CONTINUE).option(N::Q_BLOCK1, b.encode(&mut [0; 4])),
                Err(_) => return Err(Event::None),
            },
            Step::Missing(nums) => incomplete(&nums),
            Step::Wait | Step::GiveUp => return Err(Event::None),
        };
        let token = m.token.clone();
        Err(Event::Send(self.non(peer, &token, &response)))
    }

    /// Continues a stored response. False if there is none.
    fn more_of(&mut self, key: &TransferKey<P>, q2: &[BlockValue], m: &Message, now: u64) -> bool {
        let (Some(block), Some(d)) = (q2.first(), self.downloads.get_mut(key)) else {
            return false;
        };
        let new_body = q2.iter().any(|b| b.num() == 0 && b.more());
        if new_body || d.expires <= now || d.szx != block.szx() {
            return false;
        }
        d.expires = now + NON_PARTIAL_TIMEOUT_MS;
        if q2.len() == 1 && block.more() && block.num() % MAX_PAYLOADS == 0 {
            if block.num() < d.sender.next {
                // The client did not see the set that followed.
                d.sender
                    .repeat(block.num()..block.num() + MAX_PAYLOADS, now);
            }
            d.sender.resume(block.num(), now);
            return true;
        }
        d.again_token.clone_from(&m.token);
        for b in q2 {
            let end = (b.num() / MAX_PAYLOADS + 1) * MAX_PAYLOADS;
            let end = if b.more() { end } else { b.num() + 1 };
            d.sender.repeat(b.num()..end, now);
        }
        true
    }

    /// Gives the response of a handler. Get the datagrams with [`QServer::poll`].
    pub fn complete(&mut self, id: ExchangeId, response: &Response, now: u64) {
        let Some(w) = self.wanted.remove(&id) else {
            self.out.extend(self.endpoint.complete(id, response, now));
            return;
        };
        let mut rest = None;
        let mut response = response.clone();
        if let Some((szx, nums)) = &w.blocks {
            let limit = self.config.policy.block_szx.unwrap_or(6).min(6);
            let szx = (*szx).min(limit);
            // Also for a body that fits in one block: the option shows that the server knows it.
            if response.code.class == 2 && !response.payload.is_empty() {
                let full = with_sizes(response);
                let start = nums.first().copied().unwrap_or(0);
                let count = full.payload.len().div_ceil(16 << szx) as u32;
                response = if start < count {
                    piece(&full, start, szx)
                } else {
                    Response::error(Code::BAD_REQUEST, "block out of range")
                };
                rest = (start < count && count > 1).then_some((full, szx, nums, count));
            }
        }
        let sent = self.endpoint.complete(id, &response, now);
        if let Some(u) = w.upload.and_then(|k| self.uploads.get_mut(&k)) {
            u.running = false;
            if let Some((_, bytes)) = &sent {
                u.reply.clone_from(bytes);
                u.size += bytes.len();
            }
        }
        self.out.extend(sent);
        let Some((full, szx, nums, count)) = rest else {
            return;
        };
        let size = full.payload.len() + message_size(&Message::from_response(&full));
        self.downloads.retain(|k, d| *k != w.key && d.expires > now);
        let look = |d: &Download| (d.size, d.expires, d.sender.deadline().is_none());
        if !make_room(&mut self.downloads, &w.key.0, size, &self.config, look) {
            // The client will ask again for the missing blocks.
            return;
        }
        let next = if nums.is_empty() { 1 } else { count };
        let mut sender = Sender::new(count, next, self.endpoint.random(), now);
        sender.repeat(nums.iter().skip(1).copied().filter(|n| *n < count), now);
        let download = Download {
            response: full,
            sender,
            szx,
            again_token: w.token.clone(),
            token: w.token,
            confirmable: w.confirmable,
            size,
            expires: now + NON_PARTIAL_TIMEOUT_MS,
        };
        self.downloads.insert(w.key, download);
    }

    /// The time at which [`QServer::poll`] has work.
    pub fn next_deadline(&self) -> Option<u64> {
        let uploads = self.uploads.values().map(|u| {
            if u.done || u.confirmable {
                u.expires
            } else {
                u.expires.min(u.receiver.at)
            }
        });
        let downloads = self
            .downloads
            .values()
            .map(|d| d.sender.deadline().unwrap_or(d.expires));
        let all = uploads
            .chain(downloads)
            .chain(self.endpoint.next_deadline());
        if self.out.is_empty() {
            all.min()
        } else {
            Some(0)
        }
    }

    /// Runs expired timers and returns the datagrams to send.
    pub fn poll(&mut self, now: u64) -> Vec<(P, Vec<u8>)> {
        let mut out: Vec<_> = self.out.drain(..).collect();
        out.extend(self.endpoint.poll(now));
        self.uploads.retain(|_, u| u.expires > now);
        self.downloads.retain(|_, d| d.expires > now);
        // The program never answered these requests.
        while let Some(oldest) = self.wanted.first_entry() {
            if self.endpoint.remembers(*oldest.key()) {
                break;
            }
            oldest.remove();
        }
        let mut answers = Vec::new();
        self.uploads.retain(|key, u| {
            if u.done || u.confirmable {
                return true;
            }
            match u.receiver.poll(now) {
                Step::GiveUp => return false,
                Step::Missing(nums) => {
                    answers.push((
                        key.0.clone(),
                        u.last.token.clone(),
                        incomplete(&nums),
                        false,
                    ));
                }
                _ => {}
            }
            true
        });
        for (key, d) in &mut self.downloads {
            loop {
                let again = !d.sender.again.is_empty();
                let Some(num) = d.sender.take(now) else {
                    break;
                };
                let token = if again { &d.again_token } else { &d.token };
                let r = piece(&d.response, num, d.szx);
                answers.push((key.0.clone(), token.clone(), r, d.confirmable));
            }
        }
        for (peer, token, r, confirmable) in answers {
            let bytes = if confirmable {
                self.endpoint.push_reliably(&peer, &token, &r, now)
            } else {
                self.non(&peer, &token, &r)
            };
            out.push((peer, bytes));
        }
        out
    }

    fn non(&mut self, peer: &P, token: &[u8], r: &Response) -> Vec<u8> {
        let mid = self.endpoint.message_id(peer);
        response_bytes(Type::NonConfirmable, mid, token, r)
    }

    fn refuse(&mut self, peer: &P, m: &Message, code: Code) -> Event {
        let r = Response::new(code);
        Event::Send(match m.msg_type {
            Type::Confirmable => {
                response_bytes(Type::Acknowledgement, m.message_id.0, &m.token, &r)
            }
            _ => self.non(peer, &m.token, &r),
        })
    }
}

pub(crate) fn response_bytes(t: Type, mid: u16, token: &[u8], r: &Response) -> Vec<u8> {
    let mut m = Message::from_response(r);
    m.msg_type = t;
    m.message_id = MessageId(mid);
    m.token = token.to_vec();
    m.to_vec().unwrap_or_default()
}

fn incomplete(nums: &[u32]) -> Response {
    Response::new(Code::REQUEST_ENTITY_INCOMPLETE)
        .option_uint(N::CONTENT_FORMAT, u32::from(MISSING_BLOCKS))
        .payload(&encode_missing(nums))
}

/// Each block needs the same ETag and Size2 (sections 4.4 and 4.6).
fn with_sizes(mut r: Response) -> Response {
    r.options.retain(|(n, _)| {
        !matches!(
            *n,
            N::BLOCK2 | N::Q_BLOCK2 | N::BLOCK1 | N::Q_BLOCK1 | N::SIZE2 | N::OBSERVE
        )
    });
    if first(&r.options, N::ETAG).is_none() {
        let tag = etag_of(&r.payload);
        r = r.option(N::ETAG, &tag);
    }
    let size = r.payload.len() as u32;
    r.option_uint(N::SIZE2, size)
}

fn piece(full: &Response, num: u32, szx: u8) -> Response {
    let (block, payload) = part(&full.payload, num, szx);
    let mut r = Response::new(full.code).payload(payload);
    r.options.clone_from(&full.options);
    r.option(N::Q_BLOCK2, block.encode(&mut [0; 4]))
}

fn message_key<P: Clone>(peer: &P, m: &Message, without: &[u16]) -> TransferKey<P> {
    let mut options = m.options.clone();
    options.retain(|(n, _)| !without.contains(n));
    transfer_key(peer, m.code, &options)
}

fn message_size(m: &Message) -> usize {
    let each = core::mem::size_of::<OwnedOption>();
    // The options are in the key and in the message.
    m.token.len() + 2 * m.options.iter().map(|(_, v)| each + v.len()).sum::<usize>()
}

/// Drops the oldest finished transfers until there is space for one more: they stay only for a client
/// that asks again. If the peer has too many, it loses its own ones. `look` gives the size, when it
/// expires, and if it is finished.
fn make_room<P: Ord + Clone, T>(
    all: &mut BTreeMap<TransferKey<P>, T>,
    peer: &P,
    size: usize,
    config: &Config,
    look: impl Fn(&T) -> (usize, u64, bool),
) -> bool {
    if size > config.max_transfer_bytes {
        return false;
    }
    loop {
        let (mut own, mut own_bytes, mut bytes) = (0, size, size);
        for (k, t) in &*all {
            let (size, ..) = look(t);
            if k.0 == *peer {
                own += 1;
                own_bytes += size;
            }
            bytes += size;
        }
        let own_is_full = own >= config.max_per_peer
            // One peer can use half of the bytes, or one transfer.
            || own > 0 && own_bytes > config.max_transfer_bytes / 2;
        if !own_is_full && all.len() < config.max_transfers && bytes <= config.max_transfer_bytes {
            return true;
        }
        let finished = all
            .iter()
            .filter(|(k, t)| look(t).2 && (!own_is_full || k.0 == *peer));
        let Some((old, _)) = finished.min_by_key(|(_, t)| look(t).1) else {
            return false;
        };
        let old = old.clone();
        all.remove(&old);
    }
}

/// Result of a [`QRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QEvent {
    Response(Response),
    /// The server sent a Reset. It does not understand the request.
    Rejected,
    TimedOut,
    /// The response is not valid, or too large.
    Failed,
}

/// One Non-confirmable request with Q-Block1 and Q-Block2.
///
/// First find out with a small Confirmable request that has a Q-Block2 option if the server
/// supports the options (section 4.1). Send at most one [`QRequest`] at a time to a server, to
/// stay below the rate of RFC 7252 section 4.7.
pub struct QRequest {
    request: Message,
    body: Vec<u8>,
    szx: u8,
    sender: Sender,
    /// All tokens of this request have the same last 4 bytes.
    body_id: u32,
    counter: u32,
    mid: u16,
    receiver: Option<(Vec<u8>, Response, Receiver)>,
    /// Requests for blocks of the response.
    ask: VecDeque<Vec<BlockValue>>,
    tries: u8,
    at: u64,
    max_body: usize,
    event: Option<QEvent>,
    done: bool,
    /// How often we asked for the body from the start.
    restarts: u8,
}

impl QRequest {
    /// `random` must be a new random number for each request. `max_body` limits the response.
    pub fn new(mut request: Message, random: u128, max_body: usize, now: u64) -> Self {
        let r = random.to_be_bytes();
        let u32_at = |i: usize| u32::from_be_bytes([r[i], r[i + 1], r[i + 2], r[i + 3]]);
        request.msg_type = Type::NonConfirmable;
        request.options.retain(|(n, _)| {
            !matches!(
                *n,
                N::Q_BLOCK1 | N::Q_BLOCK2 | N::BLOCK1 | N::BLOCK2 | N::SIZE1 | N::OBSERVE
            )
        });
        let body = core::mem::take(&mut request.payload);
        let szx = 6;
        let count = body.len().div_ceil(16 << szx).max(1) as u32;
        if count > 1 {
            request.options.retain(|(n, _)| *n != N::REQUEST_TAG);
            request.options.push((N::REQUEST_TAG, r[8..16].to_vec()));
        }
        Self {
            request,
            body,
            szx,
            sender: Sender::new(count, 0, u64::from(u32_at(4)), now),
            body_id: u32_at(0),
            counter: 0,
            mid: u32_at(4) as u16,
            receiver: None,
            restarts: 0,
            ask: VecDeque::new(),
            tries: 0,
            at: now + NON_RECEIVE_TIMEOUT_MS,
            max_body,
            event: None,
            done: false,
        }
    }

    /// The result, one time.
    pub fn event(&mut self) -> Option<QEvent> {
        self.event.take()
    }

    fn finish(&mut self, event: QEvent) {
        if !self.done {
            self.done = true;
            self.event = Some(event);
        }
    }

    fn message(&mut self) -> Message {
        self.counter = self.counter.wrapping_add(1);
        self.mid = self.mid.wrapping_add(1);
        let mut m = self.request.clone();
        m.message_id = MessageId(self.mid);
        m.token = [self.counter.to_be_bytes(), self.body_id.to_be_bytes()].concat();
        m
    }

    /// The next datagram to send. Call it until it returns `None`.
    pub fn transmit(&mut self, now: u64) -> Option<Vec<u8>> {
        if self.done {
            return None;
        }
        if let Some(list) = self.ask.pop_front() {
            let mut m = self.message();
            m.options.retain(|(n, _)| *n != N::REQUEST_TAG);
            for block in list {
                m = m.option(N::Q_BLOCK2, block.encode(&mut [0; 4]));
            }
            return m.to_vec().ok();
        }
        let num = self.sender.take(now)?;
        self.at = now + (NON_RECEIVE_TIMEOUT_MS << self.tries);
        let mut m = self.message();
        if self.sender.count > 1 {
            let (block, payload) = part(&self.body, num, self.szx);
            m = m
                .option(N::Q_BLOCK1, block.encode(&mut [0; 4]))
                .option_uint(N::SIZE1, self.body.len() as u32)
                .payload(payload);
        } else {
            m.payload.clone_from(&self.body);
        }
        // The full response, please.
        let all = BlockValue::new(0, true, self.szx).ok()?;
        m = m.option(N::Q_BLOCK2, all.encode(&mut [0; 4]));
        m.to_vec().ok()
    }

    pub fn receive(&mut self, bytes: &[u8], now: u64) {
        let Ok(mut m) = Message::parse(bytes) else {
            return;
        };
        if self.done {
            return;
        }
        if !m.code.has_payload() {
            m.payload.clear();
        }
        if m.msg_type == Type::Reset {
            let age = self.mid.wrapping_sub(m.message_id.0);
            if u32::from(age) < self.counter {
                self.finish(QEvent::Rejected);
            }
            return;
        }
        let ours = <[u8; 8]>::try_from(&m.token[..]).is_ok_and(|t| {
            let t = u64::from_be_bytes(t);
            let counter = (t >> 32) as u32;
            t as u32 == self.body_id && counter >= 1 && counter <= self.counter
        });
        if !ours || !m.code.is_response() {
            return;
        }
        if !understands(&m.options, |n| matches!(n, N::Q_BLOCK1 | N::Q_BLOCK2)) {
            return self.finish(QEvent::Failed);
        }
        let format = first(&m.options, N::CONTENT_FORMAT).and_then(decode_uint);
        if m.code == Code::CONTINUE {
            self.tries = 0;
            // An old message must not start a new set.
            let block = first(&m.options, N::Q_BLOCK1).map(BlockValue::decode);
            if let Some(Ok(block)) = block {
                self.sender.resume(block.num() + 1, now);
            }
            return;
        }
        if m.code == Code::REQUEST_ENTITY_INCOMPLETE && format == Some(MISSING_BLOCKS.into()) {
            if let Some(nums) = decode_missing(&m.payload) {
                self.tries = 0;
                let count = self.sender.count;
                self.sender
                    .repeat(nums.into_iter().filter(|n| *n < count), now);
                self.at = now + NON_RECEIVE_TIMEOUT_MS;
            }
            return;
        }
        // Nobody can ask for it here, see [`QRequest::new`].
        m.options.retain(|(n, _)| *n != N::OBSERVE);
        // Any other response ends the upload.
        self.sender.next = self.sender.count;
        self.sender.again.clear();
        let Some(value) = first(&m.options, N::Q_BLOCK2) else {
            return self.finish(QEvent::Response(m.into()));
        };
        let block = BlockValue::decode(value).ok();
        let size = first(&m.options, N::SIZE2).and_then(decode_uint);
        let etag = first(&m.options, N::ETAG).map(<[u8]>::to_vec);
        let (Some(block), Some(size), Some(etag)) = (block, size, etag) else {
            // Without an ETag, the block could belong to a different body. But one bad message
            // must not end the transfer. libcoap 4.3.5b forgets the ETag if we ask for block 0
            // alone, but not if we ask for the full body.
            if self.receiver.is_none() {
                return self.finish(QEvent::Failed);
            }
            if block.is_some_and(|b| b.num() == 0) && self.restarts < NON_MAX_RETRANSMIT {
                self.restarts += 1;
                self.step(Step::Continue(0));
            }
            return;
        };
        let size = size as usize;
        if size > self.max_body {
            return self.finish(QEvent::Failed);
        }
        let changed = |(old, _, r): &(Vec<u8>, Response, Receiver)| {
            *old != etag || r.body.len() != size || r.szx != block.szx()
        };
        if self.receiver.as_ref().is_none_or(changed) {
            // A new body replaces a part of an old one (section 4.4).
            let Some(receiver) = Receiver::new(size, block.szx(), now) else {
                return self.finish(QEvent::Failed);
            };
            let mut r = Response::new(m.code);
            r.options.clone_from(&m.options);
            r.options.retain(|(n, _)| *n != N::Q_BLOCK2);
            self.receiver = Some((etag, r, receiver));
        }
        let Some((_, _, receiver)) = &mut self.receiver else {
            return;
        };
        match receiver.insert(block, &m.payload, now) {
            None => self.finish(QEvent::Failed),
            Some(step) => self.step(step),
        }
    }

    fn step(&mut self, step: Step) {
        let szx = self.receiver.as_ref().map_or(self.szx, |r| r.2.szx);
        let block = |num, more| BlockValue::new(num, more, szx).ok();
        match step {
            Step::Wait => {}
            Step::Continue(num) => self.ask.extend(block(num, true).map(|b| [b].to_vec())),
            Step::Missing(nums) => {
                let list = nums.into_iter().filter_map(|n| block(n, false)).collect();
                self.ask.push_back(list);
            }
            Step::Complete => {
                if let Some((_, r, receiver)) = self.receiver.take() {
                    self.finish(QEvent::Response(r.payload(&receiver.body)));
                }
            }
            Step::GiveUp => self.finish(QEvent::TimedOut),
        }
    }

    pub fn next_deadline(&self) -> Option<u64> {
        if self.done {
            return None;
        }
        if !self.ask.is_empty() {
            return Some(0);
        }
        let receive = self.receiver.as_ref().map_or(self.at, |r| r.2.at);
        Some(self.sender.deadline().unwrap_or(receive))
    }

    /// Runs expired timers. Then call [`QRequest::transmit`].
    pub fn poll(&mut self, now: u64) {
        if self.done {
            return;
        }
        if let Some((_, _, receiver)) = &mut self.receiver {
            let step = receiver.poll(now);
            return self.step(step);
        }
        if self.sender.deadline().is_none() && now >= self.at {
            // No answer at all. The last block makes the server answer again.
            if self.tries == NON_MAX_RETRANSMIT {
                return self.finish(QEvent::TimedOut);
            }
            self.tries += 1;
            self.at = now + (NON_RECEIVE_TIMEOUT_MS << self.tries);
            let last = self.sender.count - 1;
            self.sender.repeat([last].into_iter(), now);
        }
    }
}

#[cfg(test)]
#[path = "qblock_audit.rs"]
mod audit;
