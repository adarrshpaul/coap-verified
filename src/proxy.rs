//! A proxy for CoAP requests (RFC 7252 section 5.7), without sockets.
//!
//! It answers from a cache, asks a server only once for the same content, shares one observation
//! between many clients (RFC 7641 section 5), and stops endless loops (Hop-Limit, RFC 8768).
//! Encrypted requests (OSCORE) pass through it, and it cannot read them.
//!
//! For each [`Action::Request`], your program decides where the request goes, and if this client
//! may go there. `examples/proxy.rs` is a complete program.
//!
//! ```
//! use coap_verified::proxy::{Action, Proxy, Settings};
//! use coap_verified::uri::Uri;
//! use coap_verified::{Code, Message, Type};
//!
//! // Take the secret from the random numbers of the operating system.
//! let mut proxy = Proxy::<&str, &str>::new(Settings::default(), 1);
//! let mut get = Message::new(Type::Confirmable, Code::GET, 1);
//! get.options = Uri::parse("coap://sensor.example/temp").unwrap().proxy_options();
//! proxy.receive_client("client", &get.to_vec().unwrap(), 0);
//!
//! let Some(Action::Request(id, request, Some(uri))) = proxy.action() else { panic!() };
//! assert_eq!(uri.host, "sensor.example");
//! // Look up the name, check the address, then:
//! proxy.forward(id, &request, "server", 0);
//! assert!(matches!(proxy.action(), Some(Action::ToServer("server", _))));
//! ```

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::cache::{etag, max_age, Cache, Key};
use crate::client::{Client, ClientEvent, RequestId};
use crate::endpoint::{Config, Endpoint, Event, ExchangeId, ObserverId};
use crate::hash::echo_value;
use crate::message::{Code, Type};
use crate::option::OptionNumber as N;
use crate::owned::{Message, OwnedOption};
use crate::server::{is_known_critical, Request, Response};
use crate::uri::{host_from_option, Uri};

/// Section 3 requires this value if nobody configures another one.
pub const DEFAULT_HOP_LIMIT: u8 = 16;

/// Counts one hop in the options of a request.
///
/// A request without the option gets `initial`. If the count is over, do not forward the request:
/// send the returned 5.08 to the client. `name` identifies this proxy and must not contain a
/// space.
pub fn count_hop(options: &mut Vec<OwnedOption>, initial: u8, name: &str) -> Result<(), Response> {
    let Some((_, value)) = options.iter_mut().find(|(n, _)| *n == N::HOP_LIMIT) else {
        options.push((N::HOP_LIMIT, [initial.max(1)].to_vec()));
        return Ok(());
    };
    let left = match value[..] {
        [n] if n > 0 => n - 1,
        _ => return Err(Response::error(Code::BAD_REQUEST, "invalid Hop-Limit")),
    };
    if left == 0 {
        return Err(Response::error(Code::HOP_LIMIT_REACHED, name));
    }
    *value = [left].to_vec();
    Ok(())
}

/// Adds `name` to a 5.08 response that passes this proxy (section 4).
///
/// `None`: the name is already there, so the response is in a loop. Do not forward it.
/// `max_payload` is the space for the diagnostic text.
pub fn return_hop(mut response: Response, name: &str, max_payload: usize) -> Option<Response> {
    if response.code != Code::HOP_LIMIT_REACHED {
        return Some(response);
    }
    let mut names = response.payload.split(|b| *b == b' ');
    if names.any(|n| n == name.as_bytes()) {
        return None;
    }
    if name.len() + 1 + response.payload.len() <= max_payload {
        let text = [name.as_bytes(), b" ", &response.payload].concat();
        response.payload = text;
    }
    Some(response)
}

/// Limits and names of a [`Proxy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// For the side of the clients.
    pub endpoint: Config,
    /// For the text of a 5.08 response. It must not contain a space.
    pub name: String,
    /// The names and addresses of this proxy, in lower case. A request to one of them is for the
    /// proxy itself.
    pub hosts: Vec<String>,
    /// The Hop-Limit for a request that has none.
    pub hop_limit: u8,
    pub max_cache_entries: usize,
    pub max_cache_bytes: usize,
    /// The client gets a 5.04 after this time. Many clients stop after 60 seconds, so use less.
    pub timeout_ms: u64,
    /// Servers at the same time.
    pub max_servers: usize,
    /// You also call [`Proxy::forward`] for requests that do not ask for a proxy. Then unknown
    /// critical options do not cause a 4.02 here, if they are safe to forward.
    pub reverse: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            endpoint: Config {
                max_observers: 1_000,
                ..Config::default()
            },
            name: "proxy".into(),
            hosts: Vec::new(),
            hop_limit: DEFAULT_HOP_LIMIT,
            max_cache_entries: 1_000,
            max_cache_bytes: 8 * 1024 * 1024,
            timeout_ms: 50_000,
            max_servers: 1_000,
            reverse: false,
        }
    }
}

/// Names from clients without an address proof that your program looks up at the same time. Then the
/// next ones must prove their address, because false addresses avoid a limit for each client.
const UNPROVEN_NAMES: usize = 2;

/// What your program must do next. `P` is the address of a client, and `T` of a server.
#[derive(Debug, Clone, PartialEq, Eq)]
// With 32-bit pointers, the variants are small enough, and an unused `expect` is an error.
#[cfg_attr(
    target_pointer_width = "64",
    expect(
        clippy::large_enum_variant,
        reason = "an action lives only for a moment"
    )
)]
pub enum Action<P, T> {
    /// Send this datagram to a client.
    ToClient(P, Vec<u8>),
    /// Send this datagram to a server.
    ToServer(T, Vec<u8>),
    /// Call [`Proxy::forward`], or [`Proxy::complete`] with your own response.
    ///
    /// With a [`Uri`], the client asks the proxy to send the request there. Look up the name and
    /// check the address that you found, see [`is_internal`](crate::uri::is_internal). Without
    /// one, the request is for the proxy itself.
    ///
    /// A client chooses the name, and its DNS server can be slow on purpose. So limit the lookups
    /// for each [`network`](crate::uri::network) of [`Endpoint::peer`].
    Request(ExchangeId, Request, Option<Uri>),
}

/// A client that waits for a response.
struct Waiter {
    id: ExchangeId,
    /// Tags of the responses that the client has.
    etags: Vec<Vec<u8>>,
    observe: bool,
}

/// One request to a server, for one or more clients.
struct Upstream<T> {
    key: Key<T>,
    /// The options that go to the server.
    options: Vec<OwnedOption>,
    waiters: Vec<Waiter>,
    /// The clients that get each new state.
    observers: BTreeSet<u64>,
    /// The request asks to observe.
    observe: bool,
    /// The server accepted that.
    live: bool,
    /// No notification came in the Max-Age of the last one: the server can have lost the observation.
    stale: bool,
    /// Others can use the response.
    shared: bool,
    /// The request had the tag of the stored response.
    tagged: bool,
    /// The resource changed after the request, so the response can show the state before that.
    old: bool,
    /// The Hop-Limit of the request from the client.
    hops: u8,
    /// When the clients get a 5.04.
    late: u64,
}

fn too_late() -> Response {
    Response::error(Code::GATEWAY_TIMEOUT, "no answer from the server")
}

/// See the [module documentation](self).
pub struct Proxy<P, T> {
    settings: Settings,
    endpoint: Endpoint<P>,
    servers: BTreeMap<T, Client>,
    cache: Cache<T>,
    upstream: BTreeMap<(T, u64), Upstream<T>>,
    /// Requests that others can join.
    open: BTreeMap<Key<T>, u64>,
    /// Observations that a server accepted.
    live: BTreeMap<Key<T>, u64>,
    actions: VecDeque<Action<P, T>>,
    /// See [`UNPROVEN_NAMES`].
    unproven: BTreeSet<ExchangeId>,
    secret: u128,
    seeds: u64,
}

impl<P: Ord + Clone + core::hash::Hash, T: Ord + Clone> Proxy<P, T> {
    /// `secret` must be a random number from the operating system or the hardware.
    pub fn new(mut settings: Settings, secret: u128) -> Self {
        settings.endpoint.policy.forward = true;
        settings.name.retain(|c| c.is_ascii_graphic());
        Self {
            endpoint: Endpoint::new(settings.endpoint.clone(), secret),
            servers: BTreeMap::new(),
            cache: Cache::new(settings.max_cache_entries, settings.max_cache_bytes),
            upstream: BTreeMap::new(),
            open: BTreeMap::new(),
            live: BTreeMap::new(),
            actions: VecDeque::new(),
            unproven: BTreeSet::new(),
            settings,
            secret,
            seeds: 0,
        }
    }

    /// The next thing to do. Call it until it returns `None`.
    pub fn action(&mut self) -> Option<Action<P, T>> {
        self.actions.pop_front()
    }

    /// The side of the clients, for example to [trust](Endpoint::trust) a DTLS peer.
    pub fn endpoint(&mut self) -> &mut Endpoint<P> {
        &mut self.endpoint
    }

    /// Processes one datagram from a client. `now` is a monotonic time in milliseconds.
    pub fn receive_client(&mut self, peer: P, bytes: &[u8], now: u64) {
        let observers = self.endpoint.observer_count();
        let event = self.endpoint.receive(peer.clone(), bytes, now);
        if self.endpoint.observer_count() < observers {
            self.drop_observers(now);
        }
        match event {
            Event::None => {}
            Event::Send(bytes) => self.actions.push_back(Action::ToClient(peer, bytes)),
            Event::Request(id, mut request) => match self.destination(&mut request) {
                Ok(uri) => {
                    let ip = |u: &Uri| u.host.parse::<core::net::IpAddr>().is_ok();
                    if uri.as_ref().is_some_and(|u| !ip(u)) && self.endpoint.is_unproven(id) {
                        // Your program can drop a request. Its lookup must not count for ever.
                        let endpoint = &self.endpoint;
                        self.unproven.retain(|id| endpoint.remembers(*id));
                        if self.unproven.len() >= UNPROVEN_NAMES {
                            let question = self.endpoint.challenge(&peer, now);
                            return self.complete(id, &question, now);
                        }
                        self.unproven.insert(id);
                    }
                    self.actions.push_back(Action::Request(id, request, uri));
                }
                Err(response) => self.complete(id, &response, now),
            },
        }
    }

    /// Processes one datagram from a server. The proxy ignores a server that it did not ask.
    pub fn receive_server(&mut self, server: T, bytes: &[u8], now: u64) {
        if let Some(client) = self.servers.get_mut(&server) {
            client.receive(bytes, now);
            self.drain(&server, now);
        }
    }

    /// Answers a request without a server.
    pub fn complete(&mut self, id: ExchangeId, response: &Response, now: u64) {
        self.unproven.remove(&id);
        let sent = self.endpoint.complete(id, response, now);
        let sent = sent.map(|(peer, bytes)| Action::ToClient(peer, bytes));
        self.actions.extend(sent);
    }

    pub fn next_deadline(&self) -> Option<u64> {
        let servers = self.servers.values().filter_map(Client::next_deadline);
        // ponytail: looks at each server and request. Add a timer list if there are many thousands.
        let late = self.upstream.values().filter(|up| !up.live);
        let late = late.map(|up| up.late);
        servers
            .chain(late)
            .chain(self.endpoint.next_deadline())
            .min()
    }

    /// Sends lost datagrams again and ends requests without an answer.
    pub fn poll(&mut self, now: u64) {
        let observers = self.endpoint.observer_count();
        for (peer, bytes) in self.endpoint.poll(now) {
            self.actions.push_back(Action::ToClient(peer, bytes));
        }
        if self.endpoint.observer_count() < observers {
            self.drop_observers(now);
        }
        let due = |(_, c): &(&T, &Client)| c.next_deadline().is_some_and(|at| at <= now);
        let due: Vec<T> = self
            .servers
            .iter()
            .filter(due)
            .map(|(t, _)| t.clone())
            .collect();
        for server in due {
            if let Some(client) = self.servers.get_mut(&server) {
                client.poll(now);
            }
            self.drain(&server, now);
        }
        let late = self.upstream.iter();
        let late = late.filter(|(_, up)| !up.live && up.late <= now);
        let late: Vec<_> = late.map(|(place, _)| place.clone()).collect();
        for (server, number) in late {
            let id = RequestId(number);
            if let Some(client) = self.servers.get_mut(&server) {
                client.cancel(id, now);
            }
            self.fail(&server, id, &too_late(), now);
            self.drain(&server, now);
        }
    }

    /// Finds where the request must go, and changes its options into those for that server.
    fn destination(&self, request: &mut Request) -> Result<Option<Uri>, Response> {
        let bad = |code, text: &str| Err(Response::error(code, text));
        let text = |v: &[u8]| core::str::from_utf8(v).ok().map(String::from);
        let uri = if let Some(value) = request.option(N::PROXY_URI) {
            let uri = text(value).and_then(|v| Uri::parse(&v).ok());
            let Some(uri) = uri else {
                return bad(Code::BAD_REQUEST, "invalid Proxy-Uri");
            };
            // It has priority over the other options (section 5.10.2).
            request.options.retain(|(n, _)| {
                !matches!(*n, N::URI_HOST | N::URI_PORT | N::URI_PATH | N::URI_QUERY)
            });
            request.options.extend(uri.options());
            uri
        } else if let Some(scheme) = request.option(N::PROXY_SCHEME) {
            let scheme = text(scheme).map(|s| s.to_ascii_lowercase());
            let Some(host) = request.option(N::URI_HOST) else {
                // The address of the request is our own address.
                request.options.retain(|(n, _)| *n != N::PROXY_SCHEME);
                return self.for_us(request);
            };
            let host = text(host).and_then(|h| host_from_option(&h));
            let (Some(scheme), Some(host)) = (scheme, host) else {
                return bad(Code::BAD_REQUEST, "invalid Uri-Host");
            };
            let port = request.option_uint(N::URI_PORT);
            let uri = Uri {
                scheme,
                host,
                port: port.and_then(|p| u16::try_from(p).ok()),
                path: request.path(),
                query: request.query(),
            };
            request.options.retain(|(n, _)| {
                !matches!(*n, N::URI_HOST | N::URI_PORT | N::URI_PATH | N::URI_QUERY)
            });
            request.options.extend(uri.options());
            uri
        } else {
            return self.for_us(request);
        };
        request
            .options
            .retain(|(n, _)| !matches!(*n, N::PROXY_URI | N::PROXY_SCHEME));
        request.options.sort_by_key(|(n, _)| *n);
        if self.settings.hosts.contains(&uri.host) {
            return self.for_us(request);
        }
        if uri.scheme != "coap" {
            return bad(Code::PROXYING_NOT_SUPPORTED, "only coap:// here");
        }
        Ok(Some(uri))
    }

    fn for_us(&self, request: &Request) -> Result<Option<Uri>, Response> {
        let policy = &self.settings.endpoint.policy;
        let unknown = |(n, _): &OwnedOption| N::is_critical(*n) && !is_known_critical(*n, policy);
        if !self.settings.reverse && request.options.iter().any(unknown) {
            let text = "critical option not accepted";
            return Err(Response::error(Code::BAD_OPTION, text));
        }
        Ok(None)
    }

    /// Sends the request to `server`, or answers it from the cache.
    ///
    /// Check first that this client may reach this server: the cache has the same content for all
    /// clients.
    pub fn forward(&mut self, id: ExchangeId, request: &Request, server: T, now: u64) {
        self.unproven.remove(&id);
        let hops = request
            .option(N::HOP_LIMIT)
            .and_then(|v| v.first().copied());
        let hops = hops.unwrap_or(self.settings.hop_limit.max(1));
        let mut options = request.options.clone();
        options.sort_by_key(|(n, _)| *n);
        if let Err(r) = count_hop(&mut options, self.settings.hop_limit, &self.settings.name) {
            return self.complete(id, &r, now);
        }
        let safe = matches!(request.method, Code::GET | Code::FETCH);
        // An encrypted request is different each time.
        let shared = safe && request.option(N::OSCORE).is_none();
        let etags = options.iter().filter(|(n, _)| shared && *n == N::ETAG);
        let waiter = Waiter {
            id,
            etags: etags.map(|(_, v)| v.clone()).collect(),
            observe: safe && request.context.observe == Some(0),
        };
        // These are only between two neighbours. The client for the server adds its own.
        options.retain(|(n, _)| {
            let own = [N::OBSERVE, N::BLOCK1, N::BLOCK2, N::SIZE1, N::SIZE2];
            let own = own.contains(n) || matches!(*n, N::REQUEST_TAG | N::NO_RESPONSE);
            !own && !(shared && *n == N::ETAG)
        });
        let key = Key::new(server, request.method, &options, &request.payload);
        let live = self.live(&key).is_some();
        if shared && (live || !waiter.observe) {
            if let Some(response) = self.cache.fresh(&key, now) {
                return self.answer(&key, waiter, &response, now);
            }
        }
        // A request that comes back in a loop has a smaller Hop-Limit. It must not wait for itself.
        let open = self.open.get(&key).copied().filter(|_| shared);
        let open = open.and_then(|n| self.upstream.get_mut(&(key.target.clone(), n)));
        if let Some(up) =
            open.filter(|up| hops >= up.hops && (up.observe || live || !waiter.observe))
        {
            up.waiters.push(waiter);
            return;
        }
        let up = Upstream {
            observe: waiter.observe && !live,
            key,
            options,
            waiters: vec![waiter],
            observers: BTreeSet::new(),
            live: false,
            stale: false,
            shared,
            tagged: false,
            old: false,
            hops,
            late: 0,
        };
        let msg_type = if request.context.is_confirmable() {
            Type::Confirmable
        } else {
            Type::NonConfirmable
        };
        self.ask(up, msg_type, now);
    }

    fn ask(&mut self, mut up: Upstream<T>, msg_type: Type, now: u64) {
        let server = up.key.target.clone();
        if !self.servers.contains_key(&server) {
            if self.servers.len() >= self.settings.max_servers {
                self.servers.retain(|_, client| !client.is_idle());
            }
            if self.servers.len() >= self.settings.max_servers {
                let busy = Response::error(Code::SERVICE_UNAVAILABLE, "too many servers");
                return self.finish(up, &busy, now);
            }
            // One server must not be able to guess the tokens for a different server.
            self.seeds += 1;
            let secret = self.secret.to_be_bytes();
            let seed = u64::from_be_bytes(echo_value(&secret, "server", self.seeds));
            let client = Client::new(seed, self.settings.endpoint.max_body).relay();
            self.servers.insert(server.clone(), client);
        }
        let Some(client) = self.servers.get_mut(&server) else {
            return;
        };
        // Also for an observation that starts again: until the answer, it has a time limit.
        up.live = false;
        up.late = now + self.settings.timeout_ms;
        let method = Code::from_u8(up.key.method);
        let mut message = Message::new(msg_type, method, 0).payload(&up.key.payload);
        message.options.clone_from(&up.options);
        if up.observe {
            message = message.option(N::OBSERVE, &[]);
        }
        let tag = self.cache.etag(&up.key).filter(|_| up.shared);
        up.tagged = tag.is_some();
        if let Some(tag) = tag {
            message = message.option(N::ETAG, tag);
        }
        let RequestId(number) = client.send(message, now);
        if up.shared {
            self.open.insert(up.key.clone(), number);
        }
        self.upstream.insert((server.clone(), number), up);
        self.drain(&server, now);
    }

    fn drain(&mut self, server: &T, now: u64) {
        while let Some(client) = self.servers.get_mut(server) {
            if let Some(bytes) = client.transmit() {
                self.actions
                    .push_back(Action::ToServer(server.clone(), bytes));
                continue;
            }
            let Some(event) = client.event() else {
                break;
            };
            let bad = |text| Response::error(Code::BAD_GATEWAY, text);
            match event {
                ClientEvent::Response(id, r) => self.response(server, id.0, r, now),
                ClientEvent::Rejected(id) => self.fail(server, id, &bad("server rejected it"), now),
                ClientEvent::Failed(id) => self.fail(server, id, &bad("bad response"), now),
                ClientEvent::TimedOut(id) => {
                    self.fail(server, id, &too_late(), now);
                }
                // Each client finds this with the Max-Age of the last notification, and asks again.
                ClientEvent::Stale(id) => {
                    if let Some(up) = self.upstream.get_mut(&(server.clone(), id.0)) {
                        up.stale = true;
                    }
                }
            }
        }
    }

    /// The observation at the server that a new client can share.
    fn live(&self, key: &Key<T>) -> Option<u64> {
        let number = *self.live.get(key)?;
        let up = self.upstream.get(&(key.target.clone(), number))?;
        (!up.stale).then_some(number)
    }

    fn take(&mut self, server: &T, number: u64) -> Option<Upstream<T>> {
        let up = self.upstream.remove(&(server.clone(), number))?;
        for list in [&mut self.open, &mut self.live] {
            if list.get(&up.key) == Some(&number) {
                list.remove(&up.key);
            }
        }
        Some(up)
    }

    fn fail(&mut self, server: &T, id: RequestId, error: &Response, now: u64) {
        if let Some(up) = self.take(server, id.0) {
            self.finish(up, error, now);
        }
    }

    /// The last response for these clients. An error also ends their observations.
    fn finish(&mut self, up: Upstream<T>, response: &Response, now: u64) {
        for waiter in up.waiters {
            self.answer(&up.key, waiter, response, now);
        }
        for id in up.observers {
            self.notify(id, response, now);
        }
    }

    fn notify(&mut self, id: u64, response: &Response, now: u64) {
        let sent = self.endpoint.notify(ObserverId(id), response, now);
        let sent = sent.map(|(peer, bytes)| Action::ToClient(peer, bytes));
        self.actions.extend(sent);
    }

    fn response(&mut self, server: &T, number: u64, mut response: Response, now: u64) {
        let Some(mut up) = self.take(server, number) else {
            return;
        };
        let accepted = up.observe && response.options.iter().any(|(n, _)| *n == N::OBSERVE);
        response.options.retain(|(n, _)| {
            let own = [N::OBSERVE, N::BLOCK1, N::BLOCK2, N::SIZE1, N::SIZE2];
            !own.contains(n)
        });
        let response = return_hop(response, &self.settings.name, 1024)
            .unwrap_or_else(|| Response::error(Code::BAD_GATEWAY, "loop in the error path"));
        let response = if up.shared && response.code == Code::VALID {
            match self.cache.renew(&up.key, &response, now) {
                Some(stored) => stored,
                // The stored response is gone. The next request has no tag, so this ends.
                None if up.tagged => {
                    if let Some(client) = self.servers.get_mut(server) {
                        client.cancel(RequestId(number), now);
                    }
                    return self.ask(up, Type::Confirmable, now);
                }
                None => Response::error(Code::BAD_GATEWAY, "unknown ETag"),
            }
        } else {
            if up.shared {
                self.cache.store(up.key.clone(), &response, now);
            }
            self.changed(&up, &response);
            response
        };
        if core::mem::take(&mut up.old) {
            self.cache.invalidate(&up.key.target, &up.options);
        }
        let was_live = up.live;
        let waiters = core::mem::take(&mut up.waiters);
        if accepted && response.code.class == 2 {
            up.live = true;
            up.stale = false;
            let key = up.key.clone();
            // Two requests can observe the same resource, if a change came between them. One is
            // enough, and nobody would end the other.
            let other = self.live.get(&key).copied();
            if let Some(old) = other.and_then(|n| self.take(server, n)) {
                up.observers.extend(old.observers);
                if let Some((client, n)) = self.servers.get_mut(server).zip(other) {
                    client.cancel(RequestId(n), now);
                }
            }
            for id in up.observers.clone() {
                self.notify(id, &response, now);
            }
            self.live.insert(key.clone(), number);
            self.upstream.insert((server.clone(), number), up);
            for waiter in waiters {
                self.answer(&key, waiter, &response, now);
            }
            return self.drop_observers(now);
        }
        for waiter in waiters {
            self.answer(&up.key, waiter, &response, now);
        }
        if up.observers.is_empty() {
            return;
        }
        for id in up.observers.clone() {
            self.notify(id, &response, now);
        }
        if response.code.class != 2 {
            return;
        }
        if was_live {
            // The server ended the observation, but our clients still observe.
            self.ask(up, Type::Confirmable, now);
        } else {
            let end = Response::error(Code::SERVICE_UNAVAILABLE, "the server ended it");
            self.finish(up, &end, now);
        }
    }

    /// A successful change makes stored responses old (section 5.9.1).
    fn changed(&mut self, up: &Upstream<T>, response: &Response) {
        if !matches!(response.code, Code::CREATED | Code::DELETED | Code::CHANGED) {
            return;
        }
        self.outdate(&up.key.target, &up.options);
        let host = up
            .options
            .iter()
            .filter(|(n, _)| matches!(*n, N::URI_HOST | N::URI_PORT));
        let part = |from, to| {
            let found = response.options.iter().filter(move |(n, _)| *n == from);
            found.map(move |(_, v)| (to, v.clone()))
        };
        let place = part(N::LOCATION_PATH, N::URI_PATH);
        let place: Vec<_> = place.chain(part(N::LOCATION_QUERY, N::URI_QUERY)).collect();
        if !place.is_empty() {
            let address: Vec<_> = host.cloned().chain(place).collect();
            self.outdate(&up.key.target, &address);
        }
    }

    /// Also the responses that did not arrive yet: nobody else can wait for them.
    fn outdate(&mut self, target: &T, address: &[OwnedOption]) {
        self.cache.invalidate(target, address);
        let waiting = self.upstream.values_mut().filter(|up| !up.live);
        for up in waiting.filter(|up| up.key.is_at(target, address)) {
            up.old = true;
            self.open.remove(&up.key);
        }
    }

    fn answer(&mut self, key: &Key<T>, waiter: Waiter, response: &Response, now: u64) {
        let tag = etag(response).filter(|_| response.code == Code::CONTENT);
        let tag = tag.filter(|t| waiter.etags.iter().any(|e| e == t));
        let mut response = match tag {
            Some(tag) => Response::new(Code::VALID)
                .option(N::ETAG, tag)
                .option_uint(N::MAX_AGE, max_age(response) as u32),
            None => response.clone(),
        };
        let live = self.live(key).filter(|_| waiter.observe);
        if live.is_some() {
            response = response.option(N::OBSERVE, &[]);
        }
        let before = self.endpoint.newest_observer();
        let count = self.endpoint.observer_count();
        self.complete(waiter.id, &response, now);
        let new = self
            .endpoint
            .newest_observer()
            .filter(|n| Some(*n) != before);
        let up = live.and_then(|n| self.upstream.get_mut(&(key.target.clone(), n)));
        if let Some((up, new)) = up.zip(new) {
            up.observers.insert(new);
            // The client used the token of its older observation, so that one is over.
            if self.endpoint.observer_count() == count {
                self.drop_observers(now);
            }
        }
    }

    /// Ends the observations at the servers that no client needs.
    fn drop_observers(&mut self, now: u64) {
        let mut unused = Vec::new();
        for (key, number) in &self.live {
            let place = (key.target.clone(), *number);
            let Some(up) = self.upstream.get_mut(&place) else {
                continue;
            };
            up.observers
                .retain(|id| self.endpoint.observes(ObserverId(*id)));
            if up.observers.is_empty() && up.waiters.is_empty() {
                unused.push(place);
            }
        }
        for (server, number) in unused {
            self.take(&server, number);
            if let Some(client) = self.servers.get_mut(&server) {
                client.cancel(RequestId(number), now);
            }
            self.drain(&server, now);
        }
    }
}

#[cfg(test)]
#[path = "proxy_audit.rs"]
mod audit;
