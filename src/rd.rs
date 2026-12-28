//! A directory of devices and their resources (CoRE Resource Directory, RFC 9176), without sockets.
//!
//! Devices that sleep, or that multicast cannot reach, tell the [`Directory`] what they have. Others
//! then ask the directory. [`Registrant`] is the side of the device. `examples/directory.rs` is a
//! complete program.
//!
//! ```
//! use coap_verified::rd::{Answer, Directory, Registrant, Sender, Settings};
//! use coap_verified::server::{accept, Incoming, Response};
//! use coap_verified::{Code, Message, OptionNumber, Type};
//!
//! let mut directory = Directory::new(Settings::default(), 1);
//! let sender = Sender { owner: b"key 7", base: "coap://[2001:db8::1]", link: None };
//! let mut ask = |m: Message| {
//!     let Incoming::Request(request) = accept(&m.to_vec().unwrap(), &Default::default()) else {
//!         panic!();
//!     };
//!     match directory.handle(&request, &sender, 0) {
//!         Answer::Response(response) => response,
//!         other => panic!("{other:?}"),
//!     }
//! };
//! let mut device = Registrant::new("node1", 3600, "</temp>;rt=heat");
//! // The device asks for the address of the directory. Your `/.well-known/core` has it.
//! device.request(0).unwrap();
//! device.response(&Response::content(40, Directory::LINKS.as_bytes()), 0);
//! let created = ask(device.request(0).unwrap());
//! assert_eq!(created.code, Code::CREATED);
//! device.response(&created, 0);
//! assert_eq!(device.next_deadline(), 2_700_000); // It registers again before the end.
//!
//! let mut lookup = Message::new(Type::Confirmable, Code::GET, 1);
//! for part in ["rd-lookup", "res"] {
//!     lookup = lookup.option(OptionNumber::URI_PATH, part.as_bytes());
//! }
//! lookup = lookup.option(OptionNumber::URI_QUERY, b"rt=heat");
//! assert_eq!(ask(lookup).payload, br#"<coap://[2001:db8::1]/temp>;rt="heat""#);
//! ```

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use core::net::IpAddr;

use crate::hash::etag_of;
use crate::link::{links, write_link, Filter, Link};
use crate::message::{Code, Type};
use crate::option::OptionNumber as N;
use crate::owned::Message;
use crate::server::{Request, Response};
use crate::uri::{without_dots, Uri};

/// application/link-format
const LINK_FORMAT: u16 = 40;
/// 25 hours (section 5).
pub const DEFAULT_LIFETIME: u32 = 90_000;
/// The start of an Echo value of a directory. The rest is a counter.
const ECHO_PREFIX: &[u8] = b"rd";

/// Limits and rules of a [`Directory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub max_registrations: usize,
    /// One owner can have at most this many. A tool that registers many devices needs more.
    pub max_per_owner: usize,
    /// For all registrations together.
    pub max_bytes: usize,
    /// A device can still renew its registration for this time after the end.
    pub keep_ms: u64,
    /// Changes need an Echo value that is newer than the last change (section 5.3.4). Without it,
    /// an attacker who holds back an old request can use it later. Use `false` only if the
    /// security layer keeps the order of the requests, or if there is no security layer.
    pub fresh: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_registrations: 10_000,
            max_per_owner: 100,
            max_bytes: 16 * 1024 * 1024,
            keep_ms: 24 * 3600 * 1000,
            fresh: true,
        }
    }
}

/// Who sent a request. Only your program knows this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sender<'a> {
    /// The proven identity: the name in a certificate, a public key, or the OSCORE context. Only
    /// this owner can change its registrations, until they end ("First Come First Remembered",
    /// section 7.5). Without security, use the IP address: this protects against accidents only.
    pub owner: &'a [u8],
    /// The address as `coap://192.0.2.1` or `coap://[2001:db8::1]:61616`, without a zone.
    pub base: &'a str,
    /// The number of the network interface. Devices with a link-local address are visible only to
    /// others on the same link, and not at all with `None`.
    pub link: Option<u32>,
}

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It is not for the directory.
    NotHere,
    Response(Response),
    /// Send a GET for `/.well-known/core` to the sender, then call [`Directory::finish`].
    ///
    /// First make sure that the address of the sender is not false: a request with a false address
    /// would register a victim. [`Endpoint`](crate::endpoint::Endpoint) can do this.
    Fetch(Simple),
}

/// A registration without its links (simple registration, section 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Simple(Entry);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    owner: Vec<u8>,
    name: String,
    sector: String,
    lifetime: u32,
    base: String,
    /// The device gave the base address.
    explicit: bool,
    /// Only for a link-local address.
    link: Option<u32>,
    attributes: Vec<(String, Option<String>)>,
    /// As the device sent them.
    payload: String,
}

struct Registration {
    entry: Entry,
    /// The link to the registration, then the links to the resources, for the lookups.
    endpoint: String,
    resources: Vec<String>,
    expires: u64,
    /// The value of the counter after the last change.
    changed: u64,
    size: usize,
}

/// See the [module documentation](self).
pub struct Directory {
    settings: Settings,
    registrations: BTreeMap<u64, Registration>,
    names: BTreeMap<(String, String), u64>,
    bytes: usize,
    next: u64,
    /// Grows with each request that changes or renews a registration.
    counter: u64,
    /// Grows if the lookups change.
    version: u64,
}

type Refused = Response;

fn bad(text: &str) -> Refused {
    Response::error(Code::BAD_REQUEST, text)
}

fn full() -> Refused {
    Response::error(Code::SERVICE_UNAVAILABLE, "the directory is full")
}

/// `scheme://authority`, and `true` for a link-local address.
fn origin(base: &str) -> Result<(&str, bool), Refused> {
    let uri = Uri::parse(base).map_err(|_| bad("invalid base"))?;
    if base.contains('?') {
        return Err(bad("base with a query"));
    }
    let local = match uri.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_link_local(),
        Ok(IpAddr::V6(ip)) => {
            ip.segments()[0] & 0xffc0 == 0xfe80
                || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_link_local())
        }
        Err(_) => false,
    };
    let start = base.find("://").map_or(0, |i| i + 3);
    let end = base[start..].find('/').map_or(base.len(), |i| start + i);
    Ok((&base[..end], local))
}

/// Section 6.1. The reference must be a full address or start with one `/` (appendix C).
fn resolve(origin: &str, reference: &str) -> Result<String, Refused> {
    let refused = || bad("a link must start with a scheme or with one /");
    if reference.starts_with('/') {
        if reference.starts_with("//") {
            return Err(refused());
        }
        let end = reference.find(['?', '#']).unwrap_or(reference.len());
        let (path, rest) = reference.split_at(end);
        return Ok(format!("{origin}/{}{rest}", without_dots(path).join("/")));
    }
    let scheme = reference.split_once(':').map(|(s, _)| s);
    let valid = scheme.is_some_and(|s| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    valid.then(|| reference.into()).ok_or_else(refused)
}

/// The text of a link without its target.
fn rewrite(link: &Link, origin: &str) -> Result<String, Refused> {
    let mut attributes = Vec::new();
    for (name, value) in link.attributes() {
        let value = value.map(|v| v.to_string());
        let value = match (name, value) {
            ("anchor", Some(anchor)) => Some(resolve(origin, &anchor)?),
            (_, value) => value,
        };
        attributes.push((name, value));
    }
    let attributes: Vec<_> = attributes.iter().map(|(n, v)| (*n, v.as_deref())).collect();
    let mut out = String::new();
    write_link(&mut out, &resolve(origin, link.target)?, &attributes)
        .map_err(|_| bad("invalid link"))?;
    Ok(out)
}

/// The changes that the query of a registration or an update asks for.
#[derive(Default)]
struct Query {
    name: Option<String>,
    sector: Option<String>,
    lifetime: Option<u32>,
    base: Option<String>,
    attributes: Vec<(String, Option<String>)>,
}

impl Query {
    fn parse(request: &Request) -> Result<Self, Refused> {
        let mut query = Self::default();
        for part in request.query() {
            let (key, value) = match part.split_once('=') {
                Some((key, value)) => (key, Some(value.to_string())),
                None => (part.as_str(), None),
            };
            let once = |old: &mut Option<String>| {
                let value = value
                    .clone()
                    .ok_or_else(|| bad("parameter without a value"))?;
                match old.replace(value) {
                    None => Ok(()),
                    Some(_) => Err(bad("a parameter two times")),
                }
            };
            match key {
                "ep" => once(&mut query.name)?,
                "d" => once(&mut query.sector)?,
                "base" => once(&mut query.base)?,
                "lt" => {
                    let lifetime = value.and_then(|v| v.parse().ok()).filter(|lt| *lt > 0);
                    let lifetime = lifetime.ok_or_else(|| bad("invalid lt"))?;
                    if query.lifetime.replace(lifetime).is_some() {
                        return Err(bad("a parameter two times"));
                    }
                }
                // These have a different meaning in a lookup.
                "rt" | "href" | "anchor" | "rel" | "page" | "count" => {
                    return Err(bad("this name is not for an attribute"));
                }
                _ => query.attributes.push((key.into(), value)),
            }
        }
        for name in [&query.name, &query.sector].into_iter().flatten() {
            // `is_control` is exactly 0-31 and 127-159.
            if name.is_empty() || name.len() > 63 || name.chars().any(char::is_control) {
                return Err(bad("invalid name"));
            }
        }
        Ok(query)
    }
}

impl Entry {
    fn new(query: Query, sender: &Sender) -> Result<Self, Refused> {
        Ok(Self {
            owner: sender.owner.to_vec(),
            name: query.name.ok_or_else(|| bad("ep is necessary"))?,
            sector: query.sector.unwrap_or_default(),
            lifetime: query.lifetime.unwrap_or(DEFAULT_LIFETIME),
            explicit: query.base.is_some(),
            base: query.base.unwrap_or_else(|| sender.base.into()),
            link: None,
            attributes: query.attributes,
            payload: String::new(),
        })
    }

    /// Makes the texts for the lookups. An error means that this entry is not possible.
    fn build(
        mut self,
        id: u64,
        sender: &Sender,
        now: u64,
        max_bytes: usize,
    ) -> Result<Registration, Refused> {
        let (origin, local) = origin(&self.base)?;
        self.link = None;
        if local {
            let link = sender.link.ok_or_else(|| bad("link-local base"))?;
            self.link = Some(link);
        }
        let (mut resources, mut texts) = (Vec::new(), 0);
        for link in links(&self.payload) {
            let link = link.map_err(|_| bad("invalid links"))?;
            let text = rewrite(&link, origin)?;
            // A short link can make a long text.
            texts += text.len() + 32;
            if texts > max_bytes {
                return Err(full());
            }
            resources.push(text);
        }
        let mut attributes = Vec::from([
            ("base", Some(self.base.as_str())),
            ("ep", Some(self.name.as_str())),
        ]);
        if !self.sector.is_empty() {
            attributes.push(("d", Some(self.sector.as_str())));
        }
        let more = self.attributes.iter();
        attributes.extend(more.map(|(n, v)| (n.as_str(), v.as_deref())));
        attributes.push(("rt", Some("core.rd-ep")));
        let mut endpoint = String::new();
        write_link(&mut endpoint, &format!("/rd/{id:x}"), &attributes)
            .map_err(|_| bad("invalid parameter"))?;
        let own = self.owner.len() + self.payload.len() + 3 * endpoint.len();
        Ok(Registration {
            size: 512 + own + texts,
            expires: now + u64::from(self.lifetime) * 1000,
            changed: 0,
            entry: self,
            endpoint,
            resources,
        })
    }
}

fn matches(filter: &Filter, text: &str) -> bool {
    links(text).flatten().any(|link| filter.matches(&link))
}

impl Registration {
    fn visible(&self, sender: &Sender, now: u64) -> bool {
        self.expires > now && (self.entry.link.is_none() || self.entry.link == sender.link)
    }
}

impl Directory {
    /// `seed` is a random number. After a restart, an old location then does not mean a different
    /// device.
    pub fn new(settings: Settings, seed: u64) -> Self {
        Self {
            settings,
            registrations: BTreeMap::new(),
            names: BTreeMap::new(),
            bytes: 0,
            next: seed >> 1,
            counter: seed >> 1,
            version: 0,
        }
    }

    /// The links for your `/.well-known/core`, so that devices find the directory (section 4.3).
    pub const LINKS: &'static str = concat!(
        "</rd>;rt=core.rd;ct=40,",
        "</rd-lookup/res>;rt=core.rd-lookup-res;ct=40,",
        "</rd-lookup/ep>;rt=core.rd-lookup-ep;ct=40"
    );

    /// If it is different, send the new lookups to the observers. A renewal does not change it.
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn len(&self) -> usize {
        self.registrations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty()
    }

    /// Processes one request. `now` is a monotonic time in milliseconds.
    ///
    /// The answer to a lookup can be large, and each device can see all devices. Check first who
    /// may ask (section 7.3).
    pub fn handle(&mut self, request: &Request, sender: &Sender, now: u64) -> Answer {
        let path = request.path();
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        let result = match (path.as_slice(), request.method) {
            (["rd"], Code::POST) => self.register(request, sender, now),
            (["rd", id], Code::POST) => self.update(id, request, sender, now),
            (["rd", id], Code::DELETE) => self.delete(id, request, sender),
            (["rd-lookup", kind @ ("res" | "ep")], Code::GET) => {
                self.lookup(*kind == "ep", request, sender, now)
            }
            ([".well-known", "rd"], Code::POST) => match self.simple(request, sender) {
                Ok(simple) => return Answer::Fetch(simple),
                Err(refused) => Err(refused),
            },
            (["rd" | "rd-lookup", ..] | [".well-known", "rd"], _) if path.len() < 3 => {
                Err(Response::new(Code::METHOD_NOT_ALLOWED))
            }
            _ => return Answer::NotHere,
        };
        Answer::Response(result.unwrap_or_else(|refused| refused))
    }

    /// The end of a simple registration, with the links from the device.
    pub fn finish(&mut self, simple: Simple, links: &[u8], sender: &Sender, now: u64) -> Response {
        let Simple(mut entry) = simple;
        let Ok(text) = core::str::from_utf8(links) else {
            return bad("invalid links");
        };
        entry.payload = text.into();
        let result = self.insert(entry, sender, None, now);
        result.map_or_else(|refused| refused, |_| Response::new(Code::CHANGED))
    }

    fn simple(&self, request: &Request, sender: &Sender) -> Result<Simple, Refused> {
        let query = Query::parse(request)?;
        if query.base.is_some() || !request.payload.is_empty() {
            return Err(bad("no base and no payload here"));
        }
        Entry::new(query, sender).map(Simple)
    }

    fn register(
        &mut self,
        request: &Request,
        sender: &Sender,
        now: u64,
    ) -> Result<Response, Refused> {
        if request
            .option_uint(N::CONTENT_FORMAT)
            .is_some_and(|f| f != LINK_FORMAT.into())
        {
            return Err(Response::new(Code::UNSUPPORTED_CONTENT_FORMAT));
        }
        let mut entry = Entry::new(Query::parse(request)?, sender)?;
        let payload = core::str::from_utf8(&request.payload);
        entry.payload = payload.map_err(|_| bad("invalid links"))?.into();
        let id = self.insert(entry, sender, Some(request), now)?;
        let response = Response::new(Code::CREATED)
            .option(N::LOCATION_PATH, b"rd")
            .option(N::LOCATION_PATH, format!("{id:x}").as_bytes());
        Ok(self.with_echo(response))
    }

    /// `request` is there if the sender can prove that it is new.
    fn insert(
        &mut self,
        entry: Entry,
        sender: &Sender,
        request: Option<&Request>,
        now: u64,
    ) -> Result<u64, Refused> {
        let name = (entry.name.clone(), entry.sector.clone());
        let mut id = self.next;
        if let Some(old) = self.names.get(&name).copied() {
            let known = self.registrations.get(&old);
            let same = known.is_some_and(|r| r.entry.owner == entry.owner);
            if same {
                if let Some(request) = request {
                    self.check_fresh(old, request)?;
                }
                id = old;
            } else if known.is_some_and(|r| r.expires > now) {
                let text = "this name belongs to a different device";
                return Err(Response::error(Code::FORBIDDEN, text));
            }
        }
        let new = entry.build(id, sender, now, self.settings.max_bytes)?;
        self.put(id, new, now)?;
        if id == self.next {
            self.next += 1;
        }
        Ok(id)
    }

    /// Replaces `id`, and the registration with the same name.
    fn put(&mut self, id: u64, mut new: Registration, now: u64) -> Result<(), Refused> {
        let name = (new.entry.name.clone(), new.entry.sector.clone());
        let replaced = [Some(id), self.names.get(&name).copied()];
        let replaced = |other: &u64| replaced.contains(&Some(*other));
        let old = self.registrations.iter().filter(|(i, _)| replaced(i));
        let (count, bytes) = old.fold((0, 0), |(c, b), (_, r)| (c + 1, b + r.size));
        // ponytail: looks at all registrations. Count them by owner if there are 100,000.
        let others = self
            .registrations
            .iter()
            .filter(|(i, r)| !replaced(i) && r.expires > now && r.entry.owner == new.entry.owner);
        if others.count() >= self.settings.max_per_owner {
            return Err(full());
        }
        let fits = |d: &Self| {
            d.registrations.len() - count < d.settings.max_registrations
                && d.bytes - bytes + new.size <= d.settings.max_bytes
        };
        while !fits(self) {
            // Only old registrations make space.
            let ended = self.registrations.iter();
            let ended = ended.filter(|(i, r)| r.expires <= now && !replaced(i));
            let Some(oldest) = ended.min_by_key(|(_, r)| r.expires).map(|(i, _)| *i) else {
                return Err(full());
            };
            self.remove(oldest);
        }
        let renewed = self.registrations.get(&id).is_some_and(|old| {
            old.expires > now
                && old.entry.link == new.entry.link
                && old.endpoint == new.endpoint
                && old.resources == new.resources
        });
        self.version += u64::from(!renewed);
        if let Some(other) = self.names.get(&name).copied() {
            self.remove(other);
        }
        self.remove(id);
        self.counter += 1;
        new.changed = self.counter;
        self.bytes += new.size;
        self.names.insert(name, id);
        self.registrations.insert(id, new);
        Ok(())
    }

    fn remove(&mut self, id: u64) {
        if let Some(old) = self.registrations.remove(&id) {
            self.bytes -= old.size;
            self.names.remove(&(old.entry.name, old.entry.sector));
        }
    }

    fn with_echo(&self, response: Response) -> Response {
        if !self.settings.fresh {
            return response;
        }
        let value = [ECHO_PREFIX, &self.counter.to_be_bytes()].concat();
        response.option(N::ECHO, &value)
    }

    /// Section 5.3.4.1: the request must know the last change.
    fn check_fresh(&self, id: u64, request: &Request) -> Result<(), Refused> {
        let changed = self.registrations.get(&id).map_or(0, |r| r.changed);
        let value = request
            .option(N::ECHO)
            .and_then(|v| v.strip_prefix(ECHO_PREFIX));
        let value = value
            .and_then(|v| v.try_into().ok())
            .map(u64::from_be_bytes);
        if !self.settings.fresh || value.is_some_and(|v| v >= changed && v <= self.counter) {
            return Ok(());
        }
        Err(self.with_echo(Response::new(Code::UNAUTHORIZED)))
    }

    /// Finds a registration that this sender can change.
    fn own(&self, id: &str, request: &Request, sender: &Sender) -> Result<(u64, &Entry), Refused> {
        let missing = || Response::error(Code::NOT_FOUND, "no such registration");
        let number = u64::from_str_radix(id, 16).map_err(|_| missing())?;
        let found = self.registrations.get(&number).ok_or_else(missing)?;
        // Only one spelling is the location.
        if format!("{number:x}") != id {
            return Err(missing());
        }
        if found.entry.owner != sender.owner {
            return Err(Response::error(Code::FORBIDDEN, "not your registration"));
        }
        self.check_fresh(number, request)?;
        Ok((number, &found.entry))
    }

    fn update(
        &mut self,
        id: &str,
        request: &Request,
        sender: &Sender,
        now: u64,
    ) -> Result<Response, Refused> {
        let query = Query::parse(request)?;
        let (id, entry) = self.own(id, request, sender)?;
        if !request.payload.is_empty() || query.name.is_some() || query.sector.is_some() {
            return Err(bad("an update has no payload and no name"));
        }
        let mut entry = entry.clone();
        entry.lifetime = query.lifetime.unwrap_or(entry.lifetime);
        match query.base {
            Some(base) => (entry.base, entry.explicit) = (base, true),
            None if !entry.explicit => entry.base = sender.base.into(),
            None => {}
        }
        let new = |name: &String| query.attributes.iter().any(|(n, _)| n == name);
        entry.attributes.retain(|(n, _)| !new(n));
        entry.attributes.extend(query.attributes.iter().cloned());
        let new = entry.build(id, sender, now, self.settings.max_bytes)?;
        self.put(id, new, now)?;
        Ok(self.with_echo(Response::new(Code::CHANGED)))
    }

    fn delete(
        &mut self,
        id: &str,
        request: &Request,
        sender: &Sender,
    ) -> Result<Response, Refused> {
        let (id, _) = self.own(id, request, sender)?;
        self.remove(id);
        self.counter += 1;
        self.version += 1;
        Ok(self.with_echo(Response::new(Code::DELETED)))
    }

    /// Section 6. A filter can name an attribute of the resource or of its device.
    fn lookup(
        &self,
        endpoints: bool,
        request: &Request,
        sender: &Sender,
        now: u64,
    ) -> Result<Response, Refused> {
        if request
            .option_uint(N::ACCEPT)
            .is_some_and(|a| a != LINK_FORMAT.into())
        {
            return Err(Response::new(Code::NOT_ACCEPTABLE));
        }
        let query = request.query();
        let (mut page, mut count, mut filters) = (None, None, Vec::new());
        for part in &query {
            let number = |text: &str| text.parse::<usize>().map_err(|_| bad("invalid page"));
            match part.split_once('=') {
                Some(("page", n)) => page = Some(number(n)?),
                Some(("count", n)) => count = Some(number(n)?),
                _ => filters.push(Filter::parse(part).ok_or_else(|| bad("invalid filter"))?),
            }
        }
        if page.is_some() && count.is_none() {
            return Err(bad("page needs count"));
        }
        let first = page.unwrap_or(0).saturating_mul(count.unwrap_or(0));
        let visible = self
            .registrations
            .values()
            .filter(|r| r.visible(sender, now));
        let found = visible.flat_map(|r| {
            // Filters that the device itself does not fulfil.
            let open: Vec<_> = filters
                .iter()
                .filter(|f| !matches(f, &r.endpoint))
                .collect();
            let fits = |link: &&String| open.iter().all(|f| matches(f, link));
            let whole = open
                .iter()
                .all(|f| r.resources.iter().any(|l| matches(f, l)));
            let endpoint = (endpoints && whole).then_some(&r.endpoint);
            let resources = r.resources.iter().filter(fits).filter(|_| !endpoints);
            endpoint.into_iter().chain(resources.collect::<Vec<_>>())
        });
        let mut payload = String::new();
        for link in found.skip(first).take(count.unwrap_or(usize::MAX)) {
            let comma = if payload.is_empty() { "" } else { "," };
            // Writing into a String cannot fail.
            let _ = write!(payload, "{comma}{link}");
        }
        let tag = etag_of(payload.as_bytes());
        let known = |(n, v): &(u16, Vec<u8>)| *n == N::ETAG && v[..] == tag;
        let response = if request.options.iter().any(known) {
            Response::new(Code::VALID)
        } else {
            Response::content(LINK_FORMAT, payload.as_bytes())
        };
        Ok(response.option(N::ETAG, &tag))
    }

    /// When to call [`Self::poll`]: a registration ends, or it is time to forget an old one.
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        let keep = self.settings.keep_ms;
        let all = self.registrations.values().map(|r| {
            let end = Some(r.expires).filter(|at| *at > now);
            end.unwrap_or(r.expires.saturating_add(keep))
        });
        all.min()
    }

    /// Forgets old registrations. `true` if one ended since `last`, the time of the call before:
    /// then the lookups changed.
    pub fn poll(&mut self, last: u64, now: u64) -> bool {
        let keep = self.settings.keep_ms;
        let old = self.registrations.iter();
        let old = old.filter(|(_, r)| r.expires.saturating_add(keep) <= now);
        for id in old.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.remove(id);
        }
        let mut all = self.registrations.values();
        all.any(|r| r.expires > last && r.expires <= now)
    }
}

/// Keeps one device in a directory. Give its requests to a [`Client`](crate::client::Client).
///
/// It asks the directory for the address of the registration (section 4.3), registers, and renews
/// the registration when 3/4 of the lifetime is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registrant {
    query: Vec<String>,
    lifetime: u32,
    links: String,
    step: Step,
    due: u64,
    failures: u32,
}

/// The next request, with the path where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Discover,
    Register(Vec<Vec<u8>>),
    Update(Vec<Vec<u8>>),
}

impl Registrant {
    /// `links` are the resources of the device in the link format, see [`link`](crate::link).
    pub fn new(name: &str, lifetime: u32, links: &str) -> Self {
        Self {
            query: Vec::from([format!("ep={name}"), format!("lt={lifetime}")]),
            lifetime,
            links: links.into(),
            step: Step::Discover,
            due: 0,
            failures: 0,
        }
    }

    /// Adds a parameter, for example `d=floor-3`, or `base=coap://sensor.example` if others cannot
    /// reach the address that sends the request.
    pub fn parameter(mut self, parameter: &str) -> Self {
        self.query.push(parameter.into());
        self
    }

    /// The device has new resources.
    pub fn set_links(&mut self, links: &str) {
        self.links = links.into();
        self.step = Step::Discover;
        self.due = 0;
    }

    /// The device is in the directory.
    pub fn is_registered(&self) -> bool {
        matches!(self.step, Step::Update(_))
    }

    /// The time of the next request.
    pub fn next_deadline(&self) -> u64 {
        self.due
    }

    /// The request to send now, if it is time. Then give its result to [`Self::response`] or
    /// [`Self::failed`].
    pub fn request(&mut self, now: u64) -> Option<Message> {
        if now < self.due {
            return None;
        }
        // No second request before the result of the first one.
        self.due = u64::MAX;
        let message = |code, path: &[Vec<u8>]| {
            let m = Message::new(Type::Confirmable, code, 0);
            path.iter().fold(m, |m, part| m.option(N::URI_PATH, part))
        };
        Some(match &self.step {
            Step::Discover => {
                let path = [b".well-known".to_vec(), b"core".to_vec()];
                message(Code::GET, &path).option(N::URI_QUERY, b"rt=core.rd")
            }
            Step::Update(path) => message(Code::POST, path),
            Step::Register(path) => {
                let m = message(Code::POST, path);
                let m = m.option_uint(N::CONTENT_FORMAT, LINK_FORMAT.into());
                let query = self.query.iter();
                query
                    .fold(m, |m, part| m.option(N::URI_QUERY, part.as_bytes()))
                    .payload(self.links.as_bytes())
            }
        })
    }

    /// Processes the response to the last request.
    pub fn response(&mut self, response: &Response, now: u64) {
        match (&self.step, response.code) {
            (Step::Discover, Code::CONTENT) => {
                if let Some(path) = find_directory(&response.payload) {
                    self.step = Step::Register(path);
                    self.due = now;
                    return;
                }
            }
            (Step::Register(_), Code::CREATED) => {
                let path = response.options.iter();
                let path = path.filter(|(n, _)| *n == N::LOCATION_PATH);
                self.step = Step::Update(path.map(|(_, v)| v.clone()).collect());
                return self.registered(now);
            }
            (Step::Update(_), Code::CHANGED) => return self.registered(now),
            _ => {}
        }
        let wait = response
            .uint(N::MAX_AGE)
            .filter(|_| response.code.class == 5);
        self.failed(now);
        self.due = self.due.max(now + u64::from(wait.unwrap_or(0)) * 1000);
    }

    fn registered(&mut self, now: u64) {
        self.failures = 0;
        self.due = now + u64::from(self.lifetime) * 750;
    }

    /// There was no answer. The device starts again after 1 to 64 minutes, or at once if it was
    /// registered: perhaps only the directory started again.
    pub fn failed(&mut self, now: u64) {
        let was_registered = self.is_registered();
        self.step = Step::Discover;
        self.due = now;
        if !was_registered {
            self.due += 60_000 << self.failures.min(6);
            self.failures += 1;
        }
    }
}

/// The path of the first `rt=core.rd` in a list of links.
fn find_directory(list: &[u8]) -> Option<Vec<Vec<u8>>> {
    let filter = Filter::parse("rt=core.rd")?;
    let list = core::str::from_utf8(list).ok()?;
    let mut found = links(list).flatten().filter(|link| filter.matches(link));
    let target = found.find_map(|link| resolve("coap://directory", link.target).ok())?;
    let uri = Uri::parse(&target).ok()?;
    Some(uri.path.into_iter().map(String::into_bytes).collect())
}
