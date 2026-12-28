//! Stateful UDP server rules, still without a socket or a clock.
//!
//! On top of [`crate::server`], an [`Endpoint`]:
//!
//! - runs a request one time, also if the network repeats it (RFC 7252 section 4.5);
//! - acknowledges a slow request before the client gives up, then sends a separate
//!   response and retransmits it with exponential back-off (sections 4.2 and 5.2.2);
//! - joins Block1 uploads into one body (RFC 7959);
//! - keeps a large response to POST, PUT, PATCH or DELETE so that later blocks do not run
//!   the request again;
//! - keeps observers and sends them notifications (RFC 7641): see [`Endpoint::notify`];
//! - asks a new peer to prove its address before it sends a large response or keeps state for
//!   the peer (RFC 9175).
//!
//! All memory has a limit. Call [`Endpoint::poll`] when [`Endpoint::next_deadline`] passes.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::hash::Hash;

use crate::block::BlockValue;
use crate::codec::CoapPacket;
use crate::hash::{echo_value, fingerprint, same_secret};
use crate::message::{Code, Type};
use crate::option::OptionNumber as N;
use crate::owned::OwnedOption;
use crate::server::{classify, empty, Incoming, Policy, ReplyContext, Request, Response};

/// Transmission parameters from RFC 7252 section 4.8, in milliseconds.
pub const ACK_TIMEOUT_MS: u64 = 2_000;
pub const MAX_RETRANSMIT: u8 = 4;
/// How long a message ID of a Confirmable request stays reserved.
pub const EXCHANGE_LIFETIME_MS: u64 = 247_000;
/// The same for a Non-confirmable request.
pub const NON_LIFETIME_MS: u64 = 145_000;

/// Largest response to a peer that did not prove its address (RFC 9175 section 2.4).
pub const UNVERIFIED_LIMIT: usize = 136;

/// Longest random wait before the answer to a multicast request (RFC 10020 section 3.6.1).
pub const DEFAULT_LEISURE_MS: u64 = 10_000;

/// Limits and timers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub policy: Policy,
    /// Remembered requests, for deduplication.
    pub max_exchanges: usize,
    /// Total bytes of tokens, options and replies in the remembered requests, and separately
    /// in the open observations. One datagram can have 64 KiB of them.
    pub max_exchange_bytes: usize,
    /// Largest joined Block1 body.
    pub max_body: usize,
    /// Requests in progress, uploads, stored large responses and observations of one peer, each
    /// counted separately.
    /// One peer cannot use all places.
    pub max_per_peer: usize,
    /// Uploads in progress, and separately stored large responses, and those to FETCH.
    pub max_transfers: usize,
    /// Total bytes in uploads in progress, and separately in stored large responses, and in those
    /// to FETCH.
    pub max_transfer_bytes: usize,
    /// Wait before an empty acknowledgement. Must be below the client's 2 s timeout.
    pub ack_delay_ms: u64,
    /// How long an idle block-wise transfer stays in memory.
    pub transfer_lifetime_ms: u64,
    /// Open observations (RFC 7641). The default is 0: set it only if your program calls
    /// [`Endpoint::notify`], or clients wait for changes that never come.
    pub max_observers: usize,
    /// Protects victims of false sender addresses. The default is `true`. Until a peer proves
    /// its address with an Echo option (RFC 9175 section 2.4), it gets at most
    /// about [`UNVERIFIED_LIMIT`] bytes for each request, in small blocks, and it cannot observe.
    /// Uploads need the proof only when the space for them is half full. Use `false` only below
    /// DTLS, or call [`Endpoint::trust`] for DTLS peers.
    pub verify_addresses: bool,
    /// For [`Endpoint::receive_multicast`]: the answer waits for a random time up to this
    /// value, so that not all members of the group answer at the same moment.
    pub leisure_ms: u64,
    /// Accept multicast requests without OSCORE. The default is `false`. RFC 10020 section 4
    /// does not recommend it, and forbids it on the public internet.
    pub insecure_multicast: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            max_exchanges: 10_000,
            max_exchange_bytes: 16 * 1024 * 1024,
            max_body: 1024 * 1024,
            max_per_peer: 64,
            max_transfers: 256,
            max_transfer_bytes: 32 * 1024 * 1024,
            ack_delay_ms: 1_000,
            transfer_lifetime_ms: EXCHANGE_LIFETIME_MS,
            max_observers: 0,
            verify_addresses: true,
            leisure_ms: DEFAULT_LEISURE_MS,
            insecure_multicast: false,
        }
    }
}

/// Identifies a request between [`Endpoint::receive`] and [`Endpoint::complete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeId(pub u64);

/// Identifies one observation (RFC 7641).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObserverId(pub u64);

/// A message ID that a peer used, see [`Endpoint::answered`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered {
    pub message_id: u16,
    /// The bytes that a repeated request gets again. `None`: a repeated request gets nothing.
    pub reply: Option<Vec<u8>>,
}

/// Result of [`Endpoint::receive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Nothing to do.
    None,
    /// Send these bytes to the peer.
    Send(Vec<u8>),
    /// Run the handler, then call [`Endpoint::complete`] with this ID.
    Request(ExchangeId, Request),
}

enum State {
    Processing {
        context: ReplyContext,
        acked: bool,
        /// Kept if the client wants to observe.
        observe: Option<Request>,
    },
    Done {
        reply: Option<Vec<u8>>,
    },
}

/// A GET or FETCH (`false`) changes nothing if it runs again, so it is forgotten before a command.
/// Then the order in which they finished.
type Place = (bool, u64);

/// The message ID of a request, and its [`fingerprint`].
type Mid = (u16, [u8; 8]);

/// The fingerprint of a request from a different server: [`Endpoint::restore`] does not know it.
const ANY: [u8; 8] = [0; 8];

struct Exchange<P> {
    peer: P,
    mid: Mid,
    ack_at: Option<u64>,
    expires: u64,
    /// Where to store a large response for later blocks.
    store_as: Option<TransferKey<P>>,
    state: State,
    /// The sender address can be false.
    unverified: bool,
    /// The peer asked for an observation without a proof of its address.
    wants_proof: bool,
    /// Bytes that the sender chose. Part of `exchange_bytes`.
    size: usize,
    /// The key in `finished` or `finished_unverified`.
    place: Option<Place>,
}

struct Outgoing<P> {
    peer: P,
    mid: u16,
    bytes: Vec<u8>,
    at: u64,
    timeout: u64,
    sent: u8,
}

struct Observer<P> {
    peer: P,
    request: Request,
    /// The newest state, if an earlier notification has no acknowledgement yet.
    next: Option<Response>,
    size: usize,
}

/// Peer, method and all options that select the resource (RFC 7959 section 2.4).
pub(crate) type TransferKey<P> = (P, Code, Vec<OwnedOption>);

struct Transfer<T> {
    value: T,
    size: usize,
    expires: u64,
    /// The peer did not prove its address.
    unverified: bool,
}

/// A map with a count limit, a byte limit and expiry.
struct Transfers<P, T> {
    map: BTreeMap<TransferKey<P>, Transfer<T>>,
    bytes: usize,
    /// See [`Endpoint::set_owner`].
    owner: fn(&P) -> P,
}

impl<P: Ord + Clone, T> Transfers<P, T> {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            bytes: 0,
            owner: P::clone,
        }
    }

    fn remove(&mut self, key: &TransferKey<P>) -> Option<T> {
        let t = self.map.remove(key)?;
        self.bytes -= t.size;
        Some(t.value)
    }

    fn expire(&mut self, now: u64) {
        let bytes = &mut self.bytes;
        self.map.retain(|_, t| {
            let keep = t.expires > now;
            if !keep {
                *bytes -= t.size;
            }
            keep
        });
    }

    /// Returns false if there is no space.
    fn insert(
        &mut self,
        key: TransferKey<P>,
        t: Transfer<T>,
        config: &Config,
        unverified: bool,
        now: u64,
    ) -> bool {
        self.remove(&key);
        let t = Transfer {
            size: t.size + options_size(&key.2),
            ..t
        };
        // False addresses cannot take the space of peers that proved their address.
        let share = if unverified { 2 } else { 1 };
        if self.is_full(&key.0, t.size, config, share) {
            self.expire(now);
        }
        if !unverified {
            self.share_out(&key.0, t.size, config);
        }
        if self.is_full(&key.0, t.size, config, share) {
            return false;
        }
        self.bytes += t.size;
        self.map.insert(key, t);
        true
    }

    /// The number and the bytes of the transfers of each owner.
    fn used(&self) -> BTreeMap<P, (usize, usize)> {
        let mut used = BTreeMap::new();
        for (k, t) in &self.map {
            let (count, bytes) = used.entry((self.owner)(&k.0)).or_insert((0, 0));
            *count += 1;
            *bytes += t.size;
        }
        used
    }

    /// While all places are taken, the owner that uses the most loses the one that waits longest,
    /// if `peer` uses less, also with the new one. So equal clients never end the uploads of each
    /// other, and nobody keeps all places for himself. The only upload of a client always stays, and
    /// large ones too if that client has not more than a quarter of the bytes.
    fn share_out(&mut self, peer: &P, size: usize, config: &Config) {
        while !self.own_is_full(peer, size, config) {
            let by_count = self.map.len() >= config.max_transfers;
            if !by_count && self.bytes + size <= config.max_transfer_bytes {
                return;
            }
            let amount = |u: &(usize, usize)| if by_count { u.0 } else { u.1 };
            let used = self.used();
            let own = used.get(&(self.owner)(peer)).map_or(0, amount);
            let own = own + if by_count { 1 } else { size };
            let most = used.iter().max_by_key(|(_, u)| amount(u));
            let ends = |u: &(usize, usize)| {
                amount(u) > own && u.0 > 1 && (by_count || u.1 > config.max_transfer_bytes / 4)
            };
            let Some((most, _)) = most.filter(|(_, u)| ends(u)) else {
                return;
            };
            let its = self.map.iter().filter(|(k, _)| (self.owner)(&k.0) == *most);
            let Some((old, _)) = its.min_by_key(|(_, t)| t.expires) else {
                return;
            };
            let old = old.clone();
            self.remove(&old);
        }
    }

    /// Drops the oldest ones until there is space: its own ones, if the peer has too many. For
    /// responses only: the request ran, so the newest client must get the rest of its answer. A peer
    /// without a proof ends only those of others without a proof.
    fn make_room(&mut self, key: &TransferKey<P>, size: usize, config: &Config, unverified: bool) {
        let share = if unverified { 2 } else { 1 };
        let size = size + options_size(&key.2);
        self.remove(key);
        if size > config.max_transfer_bytes / share {
            return;
        }
        while self.is_full(&key.0, size, config, share) {
            let own = self.own_is_full(&key.0, size, config);
            let used = self.used();
            // One owner can have a quarter. If it has more, it loses its own oldest one.
            let modest = |peer: &P| {
                used.get(&(self.owner)(peer)).is_none_or(|(count, bytes)| {
                    *count <= config.max_transfers / 4 && *bytes <= config.max_transfer_bytes / 4
                })
            };
            let old = self
                .map
                .iter()
                .filter(|(k, t)| (!own || k.0 == key.0) && (!unverified || t.unverified));
            let Some((old, _)) = old.min_by_key(|(k, t)| (modest(&k.0), t.expires)) else {
                return;
            };
            let old = old.clone();
            self.remove(&old);
        }
    }

    fn is_full(&self, peer: &P, size: usize, config: &Config, share: usize) -> bool {
        self.map.len() >= config.max_transfers / share
            || self.bytes + size > config.max_transfer_bytes / share
            || self.own_is_full(peer, size, config)
    }

    fn own_is_full(&self, peer: &P, size: usize, config: &Config) -> bool {
        let own = self.map.iter().filter(|(k, _)| k.0 == *peer);
        let (count, bytes) = own.fold((0, 0), |(n, sum), (_, t)| (n + 1, sum + t.size));
        count >= config.max_per_peer
            // One peer can use half of the bytes, or one transfer.
            || count > 0 && bytes + size > config.max_transfer_bytes / 2
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    Ack(u64),
    Expire(u64),
    Retransmit(u64),
    /// The answer to a multicast request.
    Leisure(u64),
}

/// A CoAP server for many peers. `P` is the peer address.
pub struct Endpoint<P> {
    config: Config,
    exchanges: BTreeMap<u64, Exchange<P>>,
    exchange_bytes: usize,
    observer_bytes: usize,
    by_mid: BTreeMap<(P, Mid), u64>,
    finished: BTreeMap<Place, u64>,
    /// The same requests by client: their places in `finished`, and their bytes.
    finished_of: BTreeMap<P, (BTreeSet<Place>, usize)>,
    /// The same for requests from addresses without proof. These are forgotten first.
    finished_unverified: BTreeMap<Place, u64>,
    /// Number and bytes of all exchanges of addresses without proof.
    unverified: (usize, usize),
    /// The requests in progress of each peer.
    busy: BTreeMap<P, BTreeSet<u64>>,
    busy_of: Used<P>,
    observers_of: Used<P>,
    outgoing: BTreeMap<u64, Outgoing<P>>,
    outgoing_by_mid: BTreeMap<(P, u16), u64>,
    /// Answers to multicast requests that wait for their random time.
    waiting: BTreeMap<u64, (P, Vec<u8>)>,
    timers: BTreeSet<(u64, Timer)>,
    uploads: Transfers<P, Vec<u8>>,
    responses: Transfers<P, Response>,
    /// Those to FETCH, which must not take the place of those to commands.
    fetched: Transfers<P, Response>,
    observers: BTreeMap<u64, Observer<P>>,
    observer_by_token: BTreeMap<(P, Vec<u8>), u64>,
    proofs: Proofs<P>,
    observe_seq: u32,
    next_id: u64,
    next_place: u64,
    next_mid: [u16; 256],
    random: u64,
    secret: [u8; 16],
}

/// Peers that proved their address. Each proof has a number, and a later one has a higher number.
struct Proofs<P> {
    of_peer: BTreeMap<P, u64>,
    /// The peer, and the end of its proof.
    all: BTreeMap<u64, (P, u64)>,
    of_owner: BTreeMap<P, BTreeSet<u64>>,
    /// The owners: the last one has the most proofs. Of two with the same count, it has the oldest.
    most: BTreeSet<(usize, Reverse<u64>, P)>,
    next: u64,
    /// See [`Endpoint::set_owner`].
    owner: fn(&P) -> P,
}

impl<P: Ord + Clone> Proofs<P> {
    fn new() -> Self {
        Self {
            of_peer: BTreeMap::new(),
            all: BTreeMap::new(),
            of_owner: BTreeMap::new(),
            most: BTreeSet::new(),
            next: 0,
            owner: P::clone,
        }
    }

    fn is_valid(&self, peer: &P, now: u64) -> bool {
        let proof = self.of_peer.get(peer).and_then(|n| self.all.get(n));
        proof.is_some_and(|(_, until)| *until > now)
    }

    /// The newest proof always gets a place. When there are more than `max`, the owner with the most
    /// loses its oldest one. So one computer with many addresses cannot end the proofs of others.
    fn insert(&mut self, peer: P, until: u64, max: usize, now: u64) {
        let n = self.next;
        self.next += 1;
        let old = self.of_peer.insert(peer.clone(), n);
        self.change(&peer, |its| {
            if let Some(old) = old {
                its.remove(&old);
            }
            its.insert(n);
        });
        if let Some(old) = old {
            self.all.remove(&old);
        }
        self.all.insert(n, (peer, until));
        while let Some((oldest, (_, until))) = self.all.first_key_value() {
            let n = match self.most.last() {
                _ if *until <= now => oldest,
                Some((_, Reverse(n), _)) if self.all.len() > max => n,
                _ => return,
            };
            let Some((peer, _)) = self.all.get(n) else {
                return;
            };
            let peer = peer.clone();
            self.remove(&peer);
        }
    }

    fn remove(&mut self, peer: &P) {
        if let Some(n) = self.of_peer.remove(peer) {
            self.all.remove(&n);
            self.change(peer, |its| {
                its.remove(&n);
            });
        }
    }

    /// Changes the list of the owner of `peer`, and the place of this owner in `most`.
    fn change(&mut self, peer: &P, change: impl FnOnce(&mut BTreeSet<u64>)) {
        let owner = (self.owner)(peer);
        let its = self.of_owner.entry(owner.clone()).or_default();
        let count = its.len();
        if let Some(n) = its.first() {
            self.most.remove(&(count, Reverse(*n), owner.clone()));
        }
        change(its);
        match its.first() {
            Some(n) => {
                self.most.insert((its.len(), Reverse(*n), owner));
            }
            None => {
                self.of_owner.remove(&owner);
            }
        }
    }
}

/// The number and the bytes of the things that each owner has, and of all together.
#[derive(Debug, PartialEq)]
struct Used<P> {
    of: BTreeMap<P, (usize, usize)>,
    all: (usize, usize),
}

impl<P: Ord> Used<P> {
    const fn new() -> Self {
        Self {
            of: BTreeMap::new(),
            all: (0, 0),
        }
    }

    fn take(&mut self, owner: P, size: usize) {
        let own = self.of.entry(owner).or_default();
        for (count, bytes) in [own, &mut self.all] {
            *count += 1;
            *bytes += size;
        }
    }

    fn smaller(&mut self, owner: &P, size: usize) {
        if let Some((_, bytes)) = self.of.get_mut(owner) {
            *bytes -= size;
            self.all.1 -= size;
        }
    }

    fn give_back(&mut self, owner: &P, size: usize) {
        self.smaller(owner, size);
        if let Some((count, _)) = self.of.get_mut(owner) {
            *count -= 1;
            self.all.0 -= 1;
            if *count == 0 {
                self.of.remove(owner);
            }
        }
    }

    /// The last quarter is for owners with less than a quarter, but each peer can have its own
    /// `few`. So one owner cannot take all, and many clients of one network can use most places.
    fn has_share(&self, owner: &P, size: usize, few: usize, places: usize, space: usize) -> bool {
        let fits = |used: (usize, usize), part: usize| {
            used.0 < places / 4 * part && used.1 + size <= space / 4 * part
        };
        let own = self.of.get(owner).copied().unwrap_or_default();
        own.0 < few || fits(own, 1) || fits(self.all, 3)
    }
}

impl<P: Ord + Clone + Hash> Endpoint<P> {
    /// Says which peers are the same client, for example all sessions of one device, or all ports of
    /// one [`network`](crate::uri::network): `owner` gives the same value for them. When memory is
    /// full, all of them together get the share of one client. They cannot take the last quarter of
    /// the places for requests in progress, and for observations. The client with the most proven
    /// addresses loses its oldest proof first. Call this before the first datagram.
    pub fn set_owner(&mut self, owner: fn(&P) -> P) {
        self.uploads.owner = owner;
        self.responses.owner = owner;
        self.fetched.owner = owner;
        self.proofs.owner = owner;
    }

    fn can_wait(&self, owner: &P, size: usize) -> bool {
        let c = &self.config;
        let (few, places, space) = (c.max_per_peer, c.max_exchanges, c.max_exchange_bytes);
        self.busy_of.has_share(owner, size, few, places, space)
    }

    fn owner(&self, peer: &P) -> P {
        (self.uploads.owner)(peer)
    }

    /// `secret` must be a random number from the operating system or the hardware. A peer that
    /// can guess it can use a false address.
    pub fn new(config: Config, secret: u128) -> Self {
        let secret = secret.to_be_bytes();
        // The message IDs are visible to all, so they must not show the secret.
        let seed = u64::from_be_bytes(echo_value(&secret, "timers", 0));
        Self {
            secret,
            config,
            exchanges: BTreeMap::new(),
            exchange_bytes: 0,
            observer_bytes: 0,
            by_mid: BTreeMap::new(),
            finished: BTreeMap::new(),
            finished_of: BTreeMap::new(),
            finished_unverified: BTreeMap::new(),
            unverified: (0, 0),
            busy: BTreeMap::new(),
            busy_of: Used::new(),
            observers_of: Used::new(),
            outgoing: BTreeMap::new(),
            outgoing_by_mid: BTreeMap::new(),
            waiting: BTreeMap::new(),
            timers: BTreeSet::new(),
            uploads: Transfers::new(),
            responses: Transfers::new(),
            fetched: Transfers::new(),
            observers: BTreeMap::new(),
            observer_by_token: BTreeMap::new(),
            proofs: Proofs::new(),
            observe_seq: 0,
            next_id: 0,
            next_place: 0,
            next_mid: [0; 256],
            random: seed | 1,
        }
    }

    /// The requests of `peer` that must not run again. Use it to move a client to a different
    /// server. A request that still runs is in the list without a reply.
    pub fn answered(&self, peer: &P, now: u64) -> Vec<Answered> {
        let of_peer = (peer.clone(), (0, ANY))..=(peer.clone(), (u16::MAX, [u8::MAX; 8]));
        let ids = self.by_mid.range(of_peer).map(|(_, id)| *id);
        // The newest first: `restore` keeps one for each message ID.
        let ids: BTreeSet<u64> = ids.collect();
        let known = ids.iter().rev().filter_map(|id| self.exchanges.get(id));
        known
            .filter(|e| e.expires > now)
            .map(|e| Answered {
                message_id: e.mid.0,
                reply: match &e.state {
                    State::Done { reply } => reply.clone(),
                    State::Processing { .. } => None,
                },
            })
            .collect()
    }

    /// Continues with the list from [`Endpoint::answered`] of a different server. `peer` must have
    /// proved its address there.
    pub fn restore(&mut self, peer: &P, answered: Vec<Answered>, now: u64) {
        for a in answered {
            let mid = (a.message_id, ANY);
            let of_id = (peer.clone(), mid)..=(peer.clone(), (mid.0, [u8::MAX; 8]));
            if self.by_mid.range(of_id).next().is_some() {
                continue;
            }
            let size = a.reply.as_ref().map_or(0, Vec::len);
            let state = State::Done { reply: a.reply };
            let peer = peer.clone();
            self.remember(peer, mid, true, None, None, state, size, false, now);
        }
    }

    /// Requests in memory, including finished requests kept for deduplication.
    pub fn len(&self) -> usize {
        self.exchanges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exchanges.is_empty()
    }

    /// Processes one datagram. `now` is a monotonic time in milliseconds.
    pub fn receive(&mut self, peer: P, bytes: &[u8], now: u64) -> Event {
        let header = CoapPacket::parse(bytes).ok();
        let mid = header.as_ref().map_or(0, |p| p.message_id.0);
        let mid = (mid, fingerprint(&self.secret, bytes));
        if let Some(p) = &header {
            if matches!(p.msg_type, Type::Acknowledgement | Type::Reset) {
                let Some(&id) = self.outgoing_by_mid.get(&(peer, mid.0)) else {
                    return Event::None;
                };
                self.drop_outgoing(id);
                if p.msg_type == Type::Reset {
                    self.cancel(ObserverId(id));
                }
                // Send the state that changed while the last notification was on its way.
                let next = self.observers.get_mut(&id).and_then(|o| o.next.take());
                return next
                    .and_then(|r| self.notify(ObserverId(id), &r, now))
                    .map_or(Event::None, |(_, bytes)| Event::Send(bytes));
            }
            if let Some(event) = self.duplicate(&peer, mid, now) {
                return event;
            }
        }
        match classify(bytes, &self.config.policy) {
            Incoming::Request(request) => self.admit(peer, mid, request, now),
            Incoming::Reply(bytes) => Event::Send(bytes),
            Incoming::Ignore | Incoming::Close => Event::None,
        }
    }

    /// Processes a datagram that came to a multicast address (RFC 10020). Do not use
    /// [`Endpoint::receive`] for it.
    ///
    /// Only a Non-confirmable request gets through, only with OSCORE (see
    /// [`Config::insecure_multicast`]), and never a part of an upload. Then continue as usual:
    /// [`Endpoint::complete`] returns `None`, and [`Endpoint::poll`] returns the answer after a
    /// random time. Errors get no answer.
    pub fn receive_multicast(&mut self, peer: P, bytes: &[u8], now: u64) -> Event {
        let Ok(p) = CoapPacket::parse(bytes) else {
            return Event::None;
        };
        let mid = (p.message_id.0, fingerprint(&self.secret, bytes));
        if p.msg_type != Type::NonConfirmable || self.duplicate(&peer, mid, now).is_some() {
            return Event::None;
        }
        let Incoming::Request(mut request) = classify(bytes, &self.config.policy) else {
            return Event::None;
        };
        let secure = request.option(N::OSCORE).is_some();
        if !secure && !self.config.insecure_multicast || request.context.block1.is_some() {
            return Event::None;
        }
        request.context.multicast = true;
        match self.admit(peer.clone(), mid, request, now) {
            // A later block of a stored response.
            Event::Send(bytes) => {
                let Some(&id) = self.by_mid.get(&(peer.clone(), mid)) else {
                    return Event::None;
                };
                self.wait(id, peer, bytes, now);
                Event::None
            }
            event => event,
        }
    }

    fn wait(&mut self, id: u64, peer: P, bytes: Vec<u8>, now: u64) {
        self.jitter();
        let at = now + self.random % (self.config.leisure_ms + 1);
        self.timers.insert((at, Timer::Leisure(id)));
        self.waiting.insert(id, (peer, bytes));
    }

    fn duplicate(&mut self, peer: &P, mid: Mid, now: u64) -> Option<Event> {
        let mut key = (peer.clone(), mid);
        let same = self.by_mid.get(&key).copied();
        let id = same.or_else(|| {
            key.1 .1 = ANY;
            self.by_mid.get(&key).copied()
        })?;
        let exchange = self.exchanges.get_mut(&id)?;
        if exchange.expires <= now {
            self.forget(id);
            return None;
        }
        Some(match &mut exchange.state {
            State::Done { reply: Some(reply) } => Event::Send(reply.clone()),
            State::Done { reply: None } => Event::None,
            State::Processing { context, acked, .. } => {
                if !context.is_confirmable() {
                    return Some(Event::None);
                }
                // The client is already repeating: acknowledge now.
                *acked = true;
                if let Some(at) = exchange.ack_at.take() {
                    self.timers.remove(&(at, Timer::Ack(id)));
                }
                Event::Send(empty(Type::Acknowledgement, mid.0))
            }
        })
    }

    fn admit(&mut self, peer: P, mid: Mid, mut request: Request, now: u64) -> Event {
        let unverified = !self.is_verified(&peer, &request, now);
        if self.config.policy.forward {
            // RFC 9175 section 2.3: a proxy removes its own value and forwards that of the server.
            request
                .options
                .retain(|(n, v)| *n != N::ECHO || !self.is_own_echo(&peer, v, now));
        }
        // The response has an Echo option, so the client can register again with the proof.
        let wants_proof = unverified && request.context.observe == Some(0);
        if wants_proof {
            request.context.observe = None;
        }
        // Cancel, or replace an observation with the same token (RFC 7641 section 4.1).
        if request.context.observe.is_some() {
            let key = (peer.clone(), request.context.token().to_vec());
            if let Some(&id) = self.observer_by_token.get(&key) {
                self.cancel(ObserverId(id));
            }
            if request.context.observe != Some(0) {
                self.cancel_waiting(&key.0, Some(&key.1));
            }
        }
        let block1 = request.context.block1;
        let block2 = request.context.block2;
        let key = transfer_key(&peer, request.method, &request.options);

        // A later block of a response that is already made.
        if block2.is_some_and(|b| b.num() > 0)
            && block1.is_none_or(|b| b.num() == 0)
            && !request.method.can_run_again(&request.payload)
        {
            let stored = match key.1 {
                Code::FETCH => &mut self.fetched,
                _ => &mut self.responses,
            };
            if let Some(t) = stored.map.get_mut(&key) {
                if t.expires > now {
                    t.expires = now + self.config.transfer_lifetime_ms;
                    let response = t.value.clone();
                    return self.answer(peer, mid, request.context, &response, unverified, now);
                }
            }
            let r = Response::error(
                Code::REQUEST_ENTITY_INCOMPLETE,
                "response is no longer stored",
            );
            request.context.block2 = None;
            return self.answer(peer, mid, request.context, &r, unverified, now);
        }

        // Before the last block ends the upload, because the client will try again.
        let busy = self.busy.get(&peer).map_or(0, BTreeSet::len) >= self.config.max_per_peer;
        let busy = busy || !self.can_wait(&self.owner(&peer), 0);
        if busy && !block1.is_some_and(BlockValue::more) {
            return Event::None;
        }

        if let Some(block) = block1.filter(|b| b.more() || b.num() > 0) {
            match self.join(&key, block, &request.payload, unverified, now) {
                Ok(Some(body)) => request.payload = body,
                Ok(None) => {
                    let r = Response::new(Code::CONTINUE);
                    return self.answer(peer, mid, request.context, &r, unverified, now);
                }
                Err(r) => return self.answer(peer, mid, request.context, &r, false, now),
            }
        }

        let confirmable = request.context.is_confirmable();
        let ack_at = confirmable.then_some(now + self.config.ack_delay_ms);
        let observe = (request.context.observe == Some(0)
            && matches!(request.method, Code::GET | Code::FETCH))
        .then(|| request.clone());
        let size = request.context.token().len()
            + options_size(&key.2)
            + observe.as_ref().map_or(0, request_size);
        let state = State::Processing {
            context: request.context.clone(),
            acked: false,
            observe,
        };
        let store_as = Some(key);
        match self.remember(
            peer,
            mid,
            confirmable,
            ack_at,
            store_as,
            state,
            size,
            unverified,
            now,
        ) {
            Some(id) => {
                if let Some(e) = self.exchanges.get_mut(&id) {
                    e.wants_proof = wants_proof;
                }
                Event::Request(ExchangeId(id), request)
            }
            // Every slot holds a request in progress. The client will try again.
            None => Event::None,
        }
    }

    /// The client cancels, or is gone, before the first answer. Else the observation would start
    /// after that. Without a token, this is for all requests of the peer.
    fn cancel_waiting(&mut self, peer: &P, token: Option<&[u8]>) {
        let owner = self.owner(peer);
        for id in self.busy.get(peer).into_iter().flatten() {
            let Some(e) = self.exchanges.get_mut(id) else {
                continue;
            };
            let State::Processing {
                context, observe, ..
            } = &mut e.state
            else {
                continue;
            };
            if token.is_none_or(|t| t == context.token()) {
                let size = observe.take().as_ref().map_or(0, request_size);
                e.size -= size;
                self.exchange_bytes -= size;
                self.busy_of.smaller(&owner, size);
                if e.unverified {
                    self.unverified.1 -= size;
                }
            }
        }
    }

    /// Adds a Block1 block. `Ok(Some(body))` means that the body is complete.
    fn join(
        &mut self,
        key: &TransferKey<P>,
        block: BlockValue,
        payload: &[u8],
        unverified: bool,
        now: u64,
    ) -> Result<Option<Vec<u8>>, Response> {
        let size_ok = if block.more() {
            payload.len() == block.size()
        } else {
            payload.len() <= block.size()
        };
        let wrong_size = || Err(Response::error(Code::BAD_REQUEST, "wrong block length"));
        let mut body = if block.num() == 0 {
            if !size_ok {
                return wrong_size();
            }
            Vec::new()
        } else {
            let stored = self.uploads.map.get(key).filter(|t| t.expires > now);
            let stored = stored.map_or(&[][..], |t| &t.value);
            // The client did not get the answer to its newest block and sends it again, with a
            // new message ID.
            let repeated = stored.get(block.offset()..) == Some(payload);
            if block.more() && size_ok && repeated {
                return Ok(None);
            }
            if stored.len() != block.offset() {
                return Err(Response::error(
                    Code::REQUEST_ENTITY_INCOMPLETE,
                    "missing block",
                ));
            }
            // One bad block does not end the upload.
            if !size_ok {
                return wrong_size();
            }
            self.uploads.remove(key).unwrap_or_default()
        };
        if body.len() + payload.len() > self.config.max_body {
            return Err(Response::new(Code::REQUEST_ENTITY_TOO_LARGE)
                .option_uint(N::SIZE1, self.config.max_body as u32));
        }
        body.extend_from_slice(payload);
        if !block.more() {
            return Ok(Some(body));
        }
        let transfer = Transfer {
            size: body.len(),
            value: body,
            expires: now + self.config.transfer_lifetime_ms,
            unverified,
        };
        if self
            .uploads
            .insert(key.clone(), transfer, &self.config, unverified, now)
        {
            Ok(None)
        } else if unverified {
            Err(self.challenge(&key.0, now))
        } else {
            Err(Response::error(
                Code::SERVICE_UNAVAILABLE,
                "too many uploads",
            ))
        }
    }

    /// Replies without a handler and remembers the reply for duplicates.
    fn answer(
        &mut self,
        peer: P,
        mid: Mid,
        context: ReplyContext,
        response: &Response,
        unverified: bool,
        now: u64,
    ) -> Event {
        let confirmable = context.is_confirmable();
        // An acknowledgement has the ID of the request.
        let fresh = if confirmable {
            0
        } else {
            self.message_id(&peer)
        };
        let mut bytes = context.reply(response, &self.config.policy, fresh);
        if unverified && bytes.len() > UNVERIFIED_LIMIT {
            bytes = context.reply(response, &small(&self.config.policy), fresh);
        }
        let state = State::Done {
            reply: (confirmable && !bytes.is_empty()).then(|| bytes.clone()),
        };
        let size = if confirmable { bytes.len() } else { 0 };
        self.remember(
            peer,
            mid,
            confirmable,
            None,
            None,
            state,
            size,
            unverified,
            now,
        );
        if bytes.is_empty() {
            return Event::None;
        }
        Event::Send(bytes)
    }

    #[expect(clippy::too_many_arguments, reason = "each one is a separate input")]
    fn remember(
        &mut self,
        peer: P,
        mid: Mid,
        confirmable: bool,
        ack_at: Option<u64>,
        store_as: Option<TransferKey<P>>,
        state: State,
        size: usize,
        unverified: bool,
        now: u64,
    ) -> Option<u64> {
        let (max, max_bytes) = (self.config.max_exchanges, self.config.max_exchange_bytes);
        if size > max_bytes {
            return None;
        }
        let owner = self.owner(&peer);
        let busy = matches!(state, State::Processing { .. });
        if busy && !self.can_wait(&owner, size) {
            return None;
        }
        // False addresses can use half of the table. So they cannot make this server forget
        // the newest requests of real clients, which would then run again if they are repeated.
        while unverified
            && (self.unverified.0 >= max.div_ceil(2)
                || self.unverified.0 > 0 && self.unverified.1 + size > max_bytes / 2)
        {
            let (_, oldest) = self.finished_unverified.pop_first()?;
            self.forget(oldest);
        }
        while self.exchanges.len() >= max || self.exchange_bytes + size > max_bytes {
            let first = |of: &BTreeMap<Place, u64>| of.first_key_value().map(|(p, id)| (*p, *id));
            let (unproven, proven) = (first(&self.finished_unverified), first(&self.finished));
            // The reads of all clients, then the commands of addresses without proof.
            let read = [unproven, proven].into_iter().flatten().find(|(p, _)| !p.0);
            let oldest = read.or(unproven).map(|(_, id)| id);
            let oldest = oldest.or_else(|| self.oldest_finished(&peer))?;
            self.forget(oldest);
        }
        let id = self.next_id;
        self.next_id += 1;
        let lifetime = if confirmable {
            EXCHANGE_LIFETIME_MS
        } else {
            NON_LIFETIME_MS
        };
        let expires = now + lifetime;
        self.timers.insert((expires, Timer::Expire(id)));
        if let Some(at) = ack_at {
            self.timers.insert((at, Timer::Ack(id)));
        }
        let mut finished = false;
        if matches!(state, State::Done { .. }) {
            finished = true;
        } else {
            self.busy.entry(peer.clone()).or_default().insert(id);
            self.busy_of.take(owner, size);
        }
        self.by_mid.insert((peer.clone(), mid), id);
        self.exchange_bytes += size;
        if unverified {
            self.unverified.0 += 1;
            self.unverified.1 += size;
        }
        self.exchanges.insert(
            id,
            Exchange {
                peer,
                mid,
                ack_at,
                expires,
                store_as,
                state,
                unverified,
                wants_proof: false,
                size,
                place: None,
            },
        );
        if finished {
            self.finish(id, true);
        }
        Some(id)
    }

    /// The request to forget when a client with an address proof needs a place. A client that
    /// uses a quarter of the table, or of the bytes, loses its own oldest request. Then it cannot
    /// make this server forget the requests of others.
    fn oldest_finished(&self, peer: &P) -> Option<u64> {
        let own = self
            .finished_of
            .get(&self.owner(peer))
            .filter(|(places, bytes)| {
                places.len() >= self.config.max_exchanges.div_ceil(4)
                    || *bytes >= self.config.max_exchange_bytes / 4
            });
        let place = own.and_then(|(places, _)| places.first());
        match place {
            Some(place) => self.finished.get(place).copied(),
            None => self.finished.values().next().copied(),
        }
    }

    fn finish(&mut self, id: u64, command: bool) {
        let Some(e) = self.exchanges.get_mut(&id) else {
            return;
        };
        let place = (command, self.next_place);
        self.next_place += 1;
        e.place = Some(place);
        if e.unverified {
            self.finished_unverified.insert(place, id);
            return;
        }
        self.finished.insert(place, id);
        let owner = (self.uploads.owner)(&e.peer);
        let (places, bytes) = self.finished_of.entry(owner).or_default();
        places.insert(place);
        *bytes += e.size;
    }

    /// One request of this peer is no longer in progress.
    fn idle(&mut self, peer: &P, id: u64, size: usize) {
        let owner = self.owner(peer);
        self.busy_of.give_back(&owner, size);
        if let Some(ids) = self.busy.get_mut(peer) {
            ids.remove(&id);
            if ids.is_empty() {
                self.busy.remove(peer);
            }
        }
    }

    fn forget(&mut self, id: u64) {
        let Some(e) = self.exchanges.remove(&id) else {
            return;
        };
        if matches!(e.state, State::Processing { .. }) {
            self.idle(&e.peer, id, e.size);
        }
        self.exchange_bytes -= e.size;
        if e.unverified {
            self.unverified.0 -= 1;
            self.unverified.1 -= e.size;
        }
        if let Some(place) = e.place {
            self.finished_unverified.remove(&place);
            let own = self.finished.remove(&place).is_some();
            let owner = self.owner(&e.peer);
            if let Some((places, bytes)) = self.finished_of.get_mut(&owner).filter(|_| own) {
                places.remove(&place);
                *bytes -= e.size;
                if places.is_empty() {
                    self.finished_of.remove(&owner);
                }
            }
        }
        self.timers.remove(&(e.expires, Timer::Expire(id)));
        if let Some(at) = e.ack_at {
            self.timers.remove(&(at, Timer::Ack(id)));
        }
        let key = (e.peer, e.mid);
        if self.by_mid.get(&key) == Some(&id) {
            self.by_mid.remove(&key);
        }
        self.waiting.remove(&id);
        self.drop_outgoing(id);
    }

    /// Finishes a request. Returns the peer and the bytes to send.
    ///
    /// Returns `None` if the request is unknown, already finished or expired, or if the client
    /// does not want this response (RFC 7967).
    ///
    /// To accept an observation, put an Observe option with any value in a 2.xx response. The
    /// endpoint writes the correct value. Then use [`Endpoint::observers`] and
    /// [`Endpoint::notify`].
    pub fn complete(
        &mut self,
        id: ExchangeId,
        response: &Response,
        now: u64,
    ) -> Option<(P, Vec<u8>)> {
        let peer = self.exchanges.get(&id.0)?.peer.clone();
        let challenge = self.challenge(&peer, now);
        let first = (peer.clone(), Vec::new());
        let observing = self.observer_by_token.range(first..);
        let observing = observing.take_while(|(k, _)| k.0 == peer).count();
        // Another registration with the same token can have finished in the meantime.
        let (token, has_id) = match &self.exchanges.get(&id.0)?.state {
            State::Processing { context, acked, .. } => {
                (context.token().to_vec(), context.is_confirmable() && !acked)
            }
            State::Done { .. } => return None,
        };
        let fresh = if has_id { 0 } else { self.message_id(&peer) };
        let same_token = self.observer_by_token.get(&(peer.clone(), token)).copied();
        let owner = self.owner(&peer);
        let size = match &self.exchanges.get(&id.0)?.state {
            State::Processing { observe, .. } => observe.as_ref().map_or(0, request_size),
            State::Done { .. } => 0,
        };
        let c = &self.config;
        let (few, places, space) = (c.max_per_peer, c.max_observers, c.max_exchange_bytes);
        let has_share = self
            .observers_of
            .has_share(&owner, size, few, places, space);
        let mut replaced = None;
        let mut outgoing = id.0;
        let exchange = self.exchanges.get_mut(&id.0)?;
        let State::Processing {
            context,
            acked,
            observe,
        } = &mut exchange.state
        else {
            return None;
        };
        let accepted = response.code.class == 2
            && response.options.iter().any(|(n, _)| *n == N::OBSERVE)
            && self.observers.len() < self.config.max_observers
            && observing < self.config.max_per_peer
            && has_share
            && self.observer_bytes + size <= self.config.max_exchange_bytes;
        let observe = observe.take().filter(|_| accepted);
        let mut response = response.clone();
        response.options.retain(|(n, _)| *n != N::OBSERVE);
        if let Some(request) = observe {
            self.observe_seq = (self.observe_seq + 1) & 0x00ff_ffff;
            response = response.option_uint(N::OBSERVE, self.observe_seq);
            let observer = Observer {
                peer: exchange.peer.clone(),
                next: None,
                request,
                size,
            };
            self.observer_bytes += size;
            self.observers_of.take(owner, size);
            let key = (exchange.peer.clone(), context.token().to_vec());
            replaced = same_token;
            // A Reset or no answer to a separate response also ends the observation.
            outgoing = self.next_id;
            self.observer_by_token.insert(key, self.next_id);
            self.observers.insert(self.next_id, observer);
            self.next_id += 1;
        }
        let separate = *acked;
        let multicast = context.is_multicast();
        let mut policy = self.config.policy.clone();
        if exchange.unverified {
            // With this value the client can continue without the limits.
            let mut proof = response.clone();
            // A response through a proxy can have the question of the server.
            if !proof.options.iter().any(|(n, _)| *n == N::ECHO) {
                proof.options.extend(challenge.options);
            }
            let large = context.reply(&response, &policy, fresh).len() > UNVERIFIED_LIMIT;
            if large || exchange.wants_proof {
                response = proof;
            }
            if context.reply(&response, &policy, fresh).len() > UNVERIFIED_LIMIT {
                policy = small(&policy);
            }
        }
        let (response, policy) = (&response, &policy);
        let cut = context.is_cut(response, policy);
        let (bytes, reply) = if separate {
            let bytes = context.reply_as(response, policy, Type::Confirmable, fresh);
            (bytes, Some(empty(Type::Acknowledgement, exchange.mid.0)))
        } else {
            let bytes = context.reply(response, policy, fresh);
            let reply = (context.is_confirmable() && !bytes.is_empty()).then(|| bytes.clone());
            (bytes, reply)
        };
        if let Some(at) = exchange.ack_at.take() {
            self.timers.remove(&(at, Timer::Ack(id.0)));
        }
        let before = exchange.size;
        exchange.size = reply.as_ref().map_or(0, Vec::len);
        self.exchange_bytes = self.exchange_bytes - before + exchange.size;
        let unverified = exchange.unverified;
        if unverified {
            self.unverified.1 = self.unverified.1 - before + exchange.size;
        }
        exchange.state = State::Done { reply };
        // Only a GET can always run again for each block.
        let key = exchange.store_as.take();
        let safe = |k: &TransferKey<P>| matches!(k.1, Code::GET | Code::FETCH);
        let command = !key.as_ref().is_some_and(safe);
        if let Some(key) = key.filter(|k| cut && k.1 != Code::GET) {
            self.keep(key, response, unverified, now);
        }
        self.finish(id.0, command);
        self.idle(&peer, id.0, before);
        if let Some(old) = replaced {
            self.cancel(ObserverId(old));
        }
        if bytes.is_empty() {
            return None;
        }
        if multicast {
            self.wait(id.0, peer, bytes, now);
            return None;
        }
        if separate {
            self.send_reliably(outgoing, peer.clone(), fresh, bytes.clone(), now);
        }
        Some((peer, bytes))
    }

    /// The client asks for the other parts of this answer later.
    fn keep(&mut self, key: TransferKey<P>, response: &Response, unverified: bool, now: u64) {
        let transfer = Transfer {
            size: response.payload.len(),
            value: response.clone(),
            expires: now + self.config.transfer_lifetime_ms,
            unverified,
        };
        let stored = match key.1 {
            Code::FETCH => &mut self.fetched,
            _ => &mut self.responses,
        };
        stored.make_room(&key, transfer.size, &self.config, unverified);
        stored.insert(key, transfer, &self.config, unverified, now);
    }

    fn send_reliably(&mut self, id: u64, peer: P, mid: u16, bytes: Vec<u8>, now: u64) {
        let timeout = ACK_TIMEOUT_MS + self.jitter();
        let at = now + timeout;
        self.timers.insert((at, Timer::Retransmit(id)));
        self.outgoing_by_mid.insert((peer.clone(), mid), id);
        let outgoing = Outgoing {
            peer,
            mid,
            bytes,
            at,
            timeout,
            sent: 0,
        };
        self.outgoing.insert(id, outgoing);
    }

    /// Open observations with the request that started each one.
    pub fn observers(&self) -> impl Iterator<Item = (ObserverId, &P, &Request)> {
        self.observers
            .iter()
            .map(|(id, o)| (ObserverId(*id), &o.peer, &o.request))
    }

    pub(crate) fn observer_count(&self) -> usize {
        self.observers.len()
    }

    pub(crate) fn newest_observer(&self) -> Option<u64> {
        self.observers.last_key_value().map(|(id, _)| *id)
    }

    pub(crate) fn observes(&self, id: ObserverId) -> bool {
        self.observers.contains_key(&id.0)
    }

    /// Ends an observation without a message to the client.
    pub fn cancel(&mut self, id: ObserverId) {
        if let Some(o) = self.observers.remove(&id.0) {
            let owner = self.owner(&o.peer);
            self.observers_of.give_back(&owner, o.size);
            let key = (o.peer, o.request.context.token().to_vec());
            if self.observer_by_token.get(&key) == Some(&id.0) {
                self.observer_by_token.remove(&key);
            }
            self.observer_bytes -= o.size;
            self.drop_outgoing(id.0);
        }
    }

    /// Sends a new state to one observer. Returns the peer and the bytes to send.
    ///
    /// Each notification is Confirmable, so a client that has gone is found. Only one is on
    /// its way at a time (RFC 7641 section 4.5.1). If the state changes before the
    /// acknowledgement, this returns `None`, and the newest state follows by itself. A
    /// response that is not 2.xx ends the observation.
    pub fn notify(
        &mut self,
        id: ObserverId,
        response: &Response,
        now: u64,
    ) -> Option<(P, Vec<u8>)> {
        let observer = self.observers.get_mut(&id.0)?;
        if self.outgoing.contains_key(&id.0) {
            observer.next = Some(response.clone());
            return None;
        }
        let mut response = response.clone();
        response.options.retain(|(n, _)| *n != N::OBSERVE);
        let last = response.code.class != 2;
        if !last {
            self.observe_seq = (self.observe_seq + 1) & 0x00ff_ffff;
            response = response.option_uint(N::OBSERVE, self.observe_seq);
        }
        let peer = observer.peer.clone();
        let context = observer.request.context.clone();
        if observer.request.method == Code::FETCH && context.is_cut(&response, &self.config.policy)
        {
            let key = transfer_key(&peer, Code::FETCH, &observer.request.options);
            self.keep(key, &response, false, now);
        }
        let mid = self.message_id(&peer);
        let bytes = context.reply_as(&response, &self.config.policy, Type::Confirmable, mid);
        if last {
            self.cancel(id);
        }
        if bytes.is_empty() {
            return None;
        }
        self.send_reliably(id.0, peer.clone(), mid, bytes.clone(), now);
        Some((peer, bytes))
    }

    /// The peer proved its address in a different way, for example with a DTLS handshake. Call
    /// this before [`Endpoint::receive`] for each datagram of the peer.
    pub fn trust(&mut self, peer: P, now: u64) {
        const VERIFIED_MS: u64 = 300_000;
        let max = self.config.max_exchanges;
        // A client that lost its place must only repeat the proof.
        self.proofs.insert(peer, now + VERIFIED_MS, max, now);
    }

    /// Ends the effect of [`Endpoint::trust`], for example when the address of a DTLS session
    /// changed.
    pub fn distrust(&mut self, peer: &P) {
        self.proofs.remove(peer);
    }

    /// Who sent this request. `None`: it is too old.
    pub fn peer(&self, id: ExchangeId) -> Option<&P> {
        self.exchanges.get(&id.0).map(|e| &e.peer)
    }

    /// Ends the observations of a peer that is gone, for example because its DTLS session closed.
    pub fn end_peer(&mut self, peer: &P) {
        self.distrust(peer);
        let its = self.observers().filter(|(_, p, _)| *p == peer);
        let its: Vec<_> = its.map(|(id, _, _)| id).collect();
        for id in its {
            self.cancel(id);
        }
        self.cancel_waiting(peer, None);
    }

    /// The peer proved its address earlier, or no proof is necessary.
    pub fn is_trusted(&self, peer: &P, now: u64) -> bool {
        !self.config.verify_addresses || self.proofs.is_valid(peer, now)
    }

    pub(crate) fn remembers(&self, id: ExchangeId) -> bool {
        self.exchanges.contains_key(&id.0)
    }

    /// The sender address of this request can be false.
    pub(crate) fn is_unproven(&self, id: ExchangeId) -> bool {
        self.exchanges.get(&id.0).is_some_and(|e| e.unverified)
    }

    pub(crate) fn random(&mut self) -> u64 {
        self.jitter()
    }

    /// One more Confirmable response to an old request, with retransmission.
    pub(crate) fn push_reliably(
        &mut self,
        peer: &P,
        token: &[u8],
        response: &Response,
        now: u64,
    ) -> Vec<u8> {
        let mid = self.message_id(peer);
        let bytes = crate::qblock::response_bytes(Type::Confirmable, mid, token, response);
        self.next_id += 1;
        self.send_reliably(self.next_id - 1, peer.clone(), mid, bytes.clone(), now);
        bytes
    }

    fn is_verified(&mut self, peer: &P, request: &Request, now: u64) -> bool {
        if self.is_trusted(peer, now) {
            return true;
        }
        let given = request.option(N::ECHO);
        let proof = given.is_some_and(|v| self.is_own_echo(peer, v, now));
        if proof {
            self.trust(peer.clone(), now);
        }
        proof
    }

    fn is_own_echo(&self, peer: &P, value: &[u8], now: u64) -> bool {
        // The value changes each 65 seconds. The value before it is also valid.
        let period = now >> 16;
        let valid = |period| same_secret(value, &echo_value(&self.secret, peer, period));
        valid(period) || period > 0 && valid(period - 1)
    }

    /// 4.01 with a value that only the owner of the address can repeat.
    pub(crate) fn challenge(&self, peer: &P, now: u64) -> Response {
        let value = echo_value(&self.secret, peer, now >> 16);
        Response::new(Code::UNAUTHORIZED).option(N::ECHO, &value)
    }

    /// The time at which [`Endpoint::poll`] has work.
    pub fn next_deadline(&self) -> Option<u64> {
        self.timers.first().map(|(at, _)| *at)
    }

    /// Runs expired timers and returns the datagrams to send.
    pub fn poll(&mut self, now: u64) -> Vec<(P, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(&(at, timer)) = self.timers.first() {
            if at > now {
                break;
            }
            self.timers.pop_first();
            match timer {
                Timer::Expire(id) => self.forget(id),
                Timer::Ack(id) => {
                    if let Some(e) = self.exchanges.get_mut(&id) {
                        e.ack_at = None;
                        if let State::Processing { acked, .. } = &mut e.state {
                            *acked = true;
                            out.push((e.peer.clone(), empty(Type::Acknowledgement, e.mid.0)));
                        }
                    }
                }
                Timer::Leisure(id) => out.extend(self.waiting.remove(&id)),
                Timer::Retransmit(id) => {
                    let Some(o) = self.outgoing.get_mut(&id) else {
                        continue;
                    };
                    if o.sent == MAX_RETRANSMIT {
                        self.drop_outgoing(id);
                        self.cancel(ObserverId(id));
                        continue;
                    }
                    o.sent += 1;
                    o.timeout *= 2;
                    o.at = now + o.timeout;
                    self.timers.insert((o.at, Timer::Retransmit(id)));
                    out.push((o.peer.clone(), o.bytes.clone()));
                }
            }
        }
        self.uploads.expire(now);
        self.responses.expire(now);
        self.fetched.expire(now);
        out
    }

    fn drop_outgoing(&mut self, id: u64) {
        if let Some(o) = self.outgoing.remove(&id) {
            self.timers.remove(&(o.at, Timer::Retransmit(id)));
            let key = (o.peer, o.mid);
            if self.outgoing_by_mid.get(&key) == Some(&id) {
                self.outgoing_by_mid.remove(&key);
            }
        }
    }

    /// A client must not get the same ID two times in 247 seconds (RFC 7252 section 4.4). With one
    /// counter for all clients, that is 265 messages per second. So each of the 256 counters is for
    /// some of them. The start is secret, or a client could guess the IDs of the others.
    pub(crate) fn message_id(&mut self, peer: &P) -> u16 {
        let [counter, high, low, ..] = echo_value(&self.secret, peer, u64::MAX);
        let next = &mut self.next_mid[usize::from(counter)];
        *next = next.wrapping_add(1);
        next.wrapping_add(u16::from_be_bytes([high, low]))
    }

    /// 0 to 1000 ms: ACK_RANDOM_FACTOR is 1.5. The generator is xorshift64.
    fn jitter(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % (ACK_TIMEOUT_MS / 2 + 1)
    }
}

/// Blocks of 64 bytes, which fit in [`UNVERIFIED_LIMIT`].
fn small(policy: &Policy) -> Policy {
    Policy {
        block_szx: Some(2),
        ..policy.clone()
    }
}

pub(crate) fn transfer_key<P: Clone>(
    peer: &P,
    method: Code,
    options: &[OwnedOption],
) -> TransferKey<P> {
    let options = options
        .iter()
        .filter(|(n, _)| {
            !matches!(
                *n,
                N::BLOCK1 | N::BLOCK2 | N::OBSERVE | N::ECHO | N::NO_RESPONSE
            ) && !N::is_no_cache_key(*n)
        })
        .cloned()
        .collect();
    (peer.clone(), method, options)
}

fn options_size(options: &[OwnedOption]) -> usize {
    let each = core::mem::size_of::<OwnedOption>();
    options.iter().map(|(_, v)| each + v.len()).sum()
}

fn request_size(r: &Request) -> usize {
    r.context.token().len() + options_size(&r.options) + r.payload.len()
}

#[cfg(test)]
#[path = "endpoint_audit.rs"]
mod audit;
