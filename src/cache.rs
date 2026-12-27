//! A store for responses (RFC 7252 section 5.6), used by the [`proxy`](crate::proxy).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::message::Code;
use crate::option::OptionNumber as N;
use crate::owned::OwnedOption;
use crate::server::Response;

/// Server, method, the options that select the response, and the body of a FETCH.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Key<T> {
    pub target: T,
    pub method: u8,
    pub options: Vec<OwnedOption>,
    pub payload: Vec<u8>,
}

fn is_address(number: u16) -> bool {
    matches!(
        number,
        N::URI_HOST | N::URI_PORT | N::URI_PATH | N::URI_QUERY
    )
}

struct Entry {
    response: Response,
    /// Not fresh from this time.
    expires: u64,
    used: u64,
    size: usize,
}

pub(crate) struct Cache<T> {
    entries: BTreeMap<Key<T>, Entry>,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    uses: u64,
}

/// Section 5.10.5: 60 seconds if the option is not there.
pub(crate) fn max_age(response: &Response) -> u64 {
    response.uint(N::MAX_AGE).unwrap_or(60).into()
}

pub(crate) fn etag(response: &Response) -> Option<&[u8]> {
    let found = response.options.iter().find(|(n, _)| *n == N::ETAG);
    found.map(|(_, v)| v.as_slice())
}

fn sizes(options: &[OwnedOption]) -> usize {
    options.iter().map(|(_, v)| v.len() + 32).sum()
}

/// With the seconds that are left. A part of a second counts as a full one, so the result is never
/// too long.
fn aged(entry: &Entry, now: u64) -> Response {
    let left = entry.expires.saturating_sub(now) / 1000;
    let mut response = entry.response.clone();
    response.options.retain(|(n, _)| *n != N::MAX_AGE);
    response.option_uint(N::MAX_AGE, u32::try_from(left).unwrap_or(u32::MAX))
}

impl<T: Ord + Clone> Cache<T> {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            bytes: 0,
            max_entries,
            max_bytes,
            uses: 0,
        }
    }

    /// A response that is still fresh.
    pub fn fresh(&mut self, key: &Key<T>, now: u64) -> Option<Response> {
        self.uses += 1;
        let entry = self.entries.get_mut(key).filter(|e| e.expires > now)?;
        entry.used = self.uses;
        Some(aged(entry, now))
    }

    /// The tag to ask the server if an old response is still correct.
    pub fn etag(&self, key: &Key<T>) -> Option<&[u8]> {
        etag(&self.entries.get(key)?.response)
    }

    /// 2.03: the stored response with this tag is still correct (section 5.9.1.3).
    pub fn renew(&mut self, key: &Key<T>, valid: &Response, now: u64) -> Option<Response> {
        let entry = self.entries.get_mut(key)?;
        if etag(&entry.response) != Some(etag(valid)?) {
            return None;
        }
        let new = |n: u16| valid.options.iter().any(|(other, _)| *other == n);
        entry.response.options.retain(|(n, _)| !new(*n));
        let options = valid.options.iter().cloned();
        entry.response.options.extend(options);
        entry.expires = now + max_age(valid) * 1000;
        self.bytes -= entry.size;
        entry.size = size(key, &entry.response);
        self.bytes += entry.size;
        let response = aged(entry, now);
        // The new options can make it larger.
        if self.bytes > self.max_bytes {
            self.remove(key);
        }
        Some(response)
    }

    pub fn store(&mut self, key: Key<T>, response: &Response, now: u64) {
        self.remove(&key);
        let class = response.code.class;
        // Section 5.6.1: unknown success codes must not be stored. A question for a proof
        // (Echo) is for one client only. For 5.08 see RFC 8768 section 3.
        let cacheable = response.code == Code::CONTENT || class == 4 || class == 5;
        let personal = response.options.iter().any(|(n, _)| *n == N::ECHO);
        let seconds = max_age(response);
        if !cacheable
            || class > 2 && (personal || seconds == 0)
            || response.code == Code::HOP_LIMIT_REACHED
            || seconds == 0 && etag(response).is_none()
        {
            return;
        }
        let mut response = response.clone();
        response.options.retain(|(n, _)| *n != N::ECHO);
        let size = size(&key, &response);
        if size > self.max_bytes || self.max_entries == 0 {
            return;
        }
        while self.entries.len() >= self.max_entries || self.bytes + size > self.max_bytes {
            // ponytail: looks at each entry. Add an index by use if the limit is above 10,000.
            let oldest = self.entries.iter().min_by_key(|(_, e)| e.used);
            let Some(oldest) = oldest.map(|(k, _)| k.clone()) else {
                break;
            };
            self.remove(&oldest);
        }
        self.uses += 1;
        self.bytes += size;
        let entry = Entry {
            response,
            expires: now + seconds * 1000,
            used: self.uses,
            size,
        };
        self.entries.insert(key, entry);
    }

    fn remove(&mut self, key: &Key<T>) {
        if let Some(old) = self.entries.remove(key) {
            self.bytes -= old.size;
        }
    }

    /// The resource changed, so its stored responses are not fresh (section 5.9.1).
    pub fn invalidate(&mut self, target: &T, address: &[OwnedOption]) {
        for (key, entry) in &mut self.entries {
            if key.is_at(target, address) {
                entry.expires = 0;
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> (usize, usize) {
        (self.entries.len(), self.bytes)
    }
}

fn size<T>(key: &Key<T>, response: &Response) -> usize {
    128 + sizes(&key.options)
        + key.payload.len()
        + sizes(&response.options)
        + response.payload.len()
}

impl<T: PartialEq> Key<T> {
    /// If this is a request for the resource at `address`, with any method.
    pub fn is_at(&self, target: &T, address: &[OwnedOption]) -> bool {
        let mine = self.options.iter().filter(|(n, _)| is_address(*n));
        self.target == *target && mine.eq(address.iter().filter(|(n, _)| is_address(*n)))
    }
}

impl<T> Key<T> {
    /// `options` must be in the order of their numbers.
    pub fn new(target: T, method: Code, options: &[OwnedOption], payload: &[u8]) -> Self {
        let selects = |n: u16| {
            // The proxy processes these itself, and they do not change the response.
            let own = [N::OBSERVE, N::ETAG, N::BLOCK1, N::BLOCK2, N::HOP_LIMIT];
            let own = own.contains(&n) || matches!(n, N::REQUEST_TAG | N::NO_RESPONSE);
            !own && !N::is_no_cache_key(n)
        };
        let options = options.iter().filter(|(n, _)| selects(*n));
        Self {
            target,
            method: method.to_u8(),
            options: options.cloned().collect(),
            payload: payload.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::option::decode_uint;

    fn key(path: &str) -> Key<u8> {
        let options = [(N::URI_PATH, path.as_bytes().to_vec())];
        Key::new(1, Code::GET, &options, &[])
    }

    fn content(text: &str, age: u32) -> Response {
        Response::content(0, text.as_bytes()).option_uint(N::MAX_AGE, age)
    }

    #[test]
    fn the_age_goes_down_and_never_up() {
        let mut cache = Cache::new(10, 10_000);
        cache.store(key("a"), &content("x", 60), 5_000);
        assert_eq!(max_age(&cache.fresh(&key("a"), 5_000).unwrap()), 60);
        assert_eq!(max_age(&cache.fresh(&key("a"), 5_001).unwrap()), 59);
        assert_eq!(max_age(&cache.fresh(&key("a"), 25_000).unwrap()), 40);
        assert!(cache.fresh(&key("a"), 65_000).is_none());
        assert!(cache.fresh(&key("b"), 5_000).is_none());
    }

    #[test]
    fn it_obeys_both_limits_and_forgets_the_least_used() {
        let mut cache = Cache::new(3, 100_000);
        for name in ["a", "b", "c"] {
            cache.store(key(name), &content("x", 60), 0);
        }
        cache.fresh(&key("a"), 1);
        cache.store(key("d"), &content("x", 60), 1);
        assert!(cache.fresh(&key("b"), 1).is_none());
        assert!(cache.fresh(&key("a"), 1).is_some());
        assert_eq!(cache.len().0, 3);

        let mut cache = Cache::new(100, 3_000);
        for i in 0..50 {
            cache.store(
                key(&alloc::format!("{i}")),
                &content(&"x".repeat(500), 60),
                0,
            );
            assert!(cache.len().1 <= 3_000);
        }
        cache.store(key("large"), &content(&"x".repeat(5_000), 60), 0);
        assert!(cache.fresh(&key("large"), 0).is_none());
        for i in 0..50 {
            cache.remove(&key(&alloc::format!("{i}")));
        }
        assert_eq!(cache.len(), (0, 0));
    }

    #[test]
    fn some_responses_are_not_for_others() {
        let mut cache = Cache::new(10, 10_000);
        let not = [
            content("x", 0),
            Response::new(Code::UNAUTHORIZED).option(N::ECHO, &[1]),
            Response::new(Code::HOP_LIMIT_REACHED),
            Response::new(Code::CHANGED),
            // 2.29 does not exist.
            Response::new(Code {
                class: 2,
                detail: 29,
            }),
        ];
        for response in not {
            cache.store(key("a"), &response, 0);
            assert_eq!(cache.len(), (0, 0), "{response:?}");
        }
        cache.store(key("a"), &Response::new(Code::NOT_FOUND), 0);
        assert!(cache.fresh(&key("a"), 59_000).is_some());
        let proof = content("x", 60).option(N::ECHO, &[1]);
        cache.store(key("a"), &proof, 0);
        let given = cache.fresh(&key("a"), 0).unwrap();
        assert!(!given.options.iter().any(|(n, _)| *n == N::ECHO));
    }

    #[test]
    fn a_tag_makes_an_old_response_fresh_again() {
        let mut cache = Cache::new(10, 10_000);
        cache.store(key("a"), &content("x", 1).option(N::ETAG, &[7]), 0);
        assert!(cache.fresh(&key("a"), 1_000).is_none());
        assert_eq!(cache.etag(&key("a")), Some(&[7][..]));
        let other = Response::new(Code::VALID).option(N::ETAG, &[8]);
        assert!(cache.renew(&key("a"), &other, 1_000).is_none());
        let valid = Response::new(Code::VALID).option(N::ETAG, &[7]);
        let new = cache.renew(&key("a"), &valid, 1_000).unwrap();
        assert_eq!((&new.payload[..], max_age(&new)), (&b"x"[..], 60));
        assert_eq!(new.options.iter().filter(|(n, _)| *n == N::ETAG).count(), 1);
    }

    #[test]
    fn a_change_affects_only_its_own_address() {
        let mut cache = Cache::new(10, 10_000);
        cache.store(key("a"), &content("x", 60), 0);
        cache.store(key("b"), &content("x", 60), 0);
        cache.invalidate(&2, &[(N::URI_PATH, b"a".to_vec())]);
        assert!(cache.fresh(&key("a"), 0).is_some());
        let options = [
            (N::URI_PATH, b"a".to_vec()),
            (N::CONTENT_FORMAT, Vec::new()),
        ];
        cache.invalidate(&1, &options);
        assert!(cache.fresh(&key("a"), 0).is_none());
        assert!(cache.fresh(&key("b"), 0).is_some());
    }

    #[test]
    fn a_number_reads_as_the_same_seconds() {
        let long = Response::new(Code::CONTENT).option_uint(N::MAX_AGE, u32::MAX);
        let mut cache = Cache::new(1, 1_000);
        cache.store(key("a"), &long, 0);
        let given = cache.fresh(&key("a"), 0).unwrap();
        let value = given.options.iter().find(|(n, _)| *n == N::MAX_AGE);
        assert_eq!(value.and_then(|(_, v)| decode_uint(v)), Some(u32::MAX));
    }

    #[test]
    fn a_renewed_response_obeys_the_limit() {
        let mut cache = Cache::new(3, 1_000);
        cache.store(key("a"), &content("x", 60).option(N::ETAG, b"1"), 0);
        for n in 0..100 {
            let valid = Response::new(Code::VALID).option(N::ETAG, b"1");
            let valid = valid.option(2048 + 4 * n, b"x");
            cache.renew(&key("a"), &valid, 0);
            assert!(cache.len().1 <= 1_000, "after {n}: {:?}", cache.len());
        }
    }
}
