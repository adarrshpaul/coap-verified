//! Calls the function that is responsible for a request.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use coap_verified::server::{Request, Response};
use coap_verified::{BlockValue, Code, Message, OptionNumber, Type};
use reqwest::{redirect, Client};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::Route;

/// Bytes of large answers in memory at the same moment, for downloads (GET) and again for all others.
/// shortcut: 64 different files of 1 MB at the same time, and the next device gets 5.03. Make it a setting
/// if each device has a large file of its own.
const LARGE_ANSWERS: usize = 64 * 1024 * 1024;
/// Smaller answers do not count, and the function makes them again for each block.
const SMALL_ANSWER: usize = 16 * 1024;

/// A response, and its part of [`LARGE_ANSWERS`] until nobody needs it.
pub struct Answer {
    pub response: Response,
    _memory: Option<OwnedSemaphorePermit>,
}

/// Who asks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Asker {
    /// The device, or the network of a device without a name.
    pub source: String,
    /// The device, or the address and port of one without a name. Two of them can be behind one address,
    /// and each one must get all blocks from the same answer.
    pub client: String,
}

/// Who asks, and a hash of the options of the GET. The function sees nothing else, so the same key means the
/// same answer. The options themselves can have 64 KB.
type Key = (Asker, [u8; 32]);

fn key(request: &Request, asker: &Asker) -> Option<Key> {
    if request.method != Code::GET || !request.payload.is_empty() {
        return None;
    }
    let mut message = Message::new(Type::Confirmable, Code::GET, 0);
    message.options = request.to_message().options;
    // A device can leave these out in its next request, and the content stays the same.
    let not = [OptionNumber::OBSERVE, OptionNumber::ETAG];
    let is_content = |n| !not.contains(&n) && !OptionNumber::is_no_cache_key(n);
    message.options.retain(|(n, _)| is_content(*n));
    let hash = openssl::sha::sha256(&message.to_vec().ok()?);
    Some((asker.clone(), hash))
}

/// Large answers to GET, for the next blocks. A function always returns the whole answer, so without this
/// each device needs 1,024 calls and 1 GB for a file of 1 MB.
#[derive(Default)]
struct Downloads(BTreeMap<Key, (Arc<Answer>, Instant)>);

impl Downloads {
    /// For each client, so one stolen key cannot use all the memory. The clients of one network share a
    /// quarter of the memory and of the list.
    const EACH: usize = 4;
    /// Without encryption, each false address is a new device. With a full list, the function runs again
    /// for each block.
    const ALL: usize = 10_000;
    /// The time that the endpoint keeps the answers of commands.
    const IDLE: Duration = Duration::from_secs(247);
    /// If others need the memory.
    const IDLE_IF_FULL: Duration = Duration::from_secs(10);

    fn end_idle(&mut self, limit: Duration, now: Instant) {
        self.0
            .retain(|_, (_, used)| now.duration_since(*used) < limit);
    }

    fn next(&mut self, key: &Key, block: BlockValue, now: Instant) -> Option<Arc<Answer>> {
        let (answer, used) = self.0.get_mut(key)?;
        *used = now;
        let answer = answer.clone();
        if block.offset() + block.size() >= answer.response.payload.len() {
            self.0.remove(key);
        }
        Some(answer)
    }

    fn keep(&mut self, key: Key, answer: Answer, now: Instant) -> Arc<Answer> {
        if self.0.len() >= Self::ALL {
            self.end_idle(Self::IDLE_IF_FULL, now);
        }
        self.0.remove(&key);
        // Many devices can download the same file. It is in memory one time.
        let mut all = self.0.values().map(|(other, _)| other);
        let same = all.find(|other| other.response == answer.response);
        let answer = same.cloned().unwrap_or_else(|| Arc::new(answer));
        self.make_room(&key.0, &answer);
        if self.0.len() < Self::ALL {
            self.0.insert(key, (answer.clone(), now));
        }
        answer
    }

    /// Ends the oldest downloads of this client, and of others in its network, if a new one is too much.
    fn make_room(&mut self, new: &Asker, answer: &Arc<Answer>) {
        let own = self.0.iter();
        let mut own: Vec<_> = own.filter(|((a, _), _)| a.source == new.source).collect();
        own.sort_by_key(|(_, (_, used))| Reverse(*used));
        // Many clients can have the same file, and it counts one time.
        let mut files = HashSet::from([Arc::as_ptr(answer)]);
        let mut bytes = answer.response.payload.len();
        let (mut of_client, mut of_network) = (1, 1);
        let mut too_much = Vec::new();
        for (key, (answer, _)) in own {
            let file = Arc::as_ptr(answer);
            let is_new = !files.contains(&file);
            let size = answer.response.payload.len() * usize::from(is_new);
            let is_client = key.0.client == new.client;
            let has_place = if is_client {
                of_client < Self::EACH
            } else {
                of_network < Self::ALL / 4 && bytes + size <= LARGE_ANSWERS / 4
            };
            if has_place {
                files.insert(file);
                bytes += size;
                of_client += usize::from(is_client);
                of_network += 1;
            } else {
                too_much.push(key.clone());
            }
        }
        for key in too_much {
            self.0.remove(&key);
        }
    }
}

/// Max-Age says when to try again (RFC 7252 section 5.9.3.4). The time is different for each
/// request, so devices that wake up together do not come back together.
pub fn busy() -> Response {
    let mut random = [0];
    let _ = openssl::rand::rand_bytes(&mut random);
    let seconds = 5 + u32::from(random[0] % 26);
    Response::new(Code::SERVICE_UNAVAILABLE).option_uint(OptionNumber::MAX_AGE, seconds)
}

pub struct Targets {
    client: Client,
    /// Longest path first.
    routes: Vec<Route>,
    timeout: Duration,
    max_body: usize,
    memory: Arc<Semaphore>,
    download_memory: Arc<Semaphore>,
    downloads: Mutex<Downloads>,
}

enum Failure {
    Timeout,
    /// The function did not run, because the platform has no free instance, or a GET can run again. Not for
    /// 503: Cloud Run also sends that if an instance stops in the middle of a request.
    Busy,
    Bad(String),
}

impl Failure {
    fn bad(error: impl std::fmt::Display) -> Self {
        Self::Bad(error.to_string())
    }
}

impl From<reqwest::Error> for Failure {
    fn from(e: reqwest::Error) -> Self {
        if e.is_timeout() {
            Self::Timeout
        } else if e.is_connect() {
            // It got nothing, so it did not run. The address or the certificate can also be wrong.
            eprintln!(
                "error: no connection to the function: {:?}",
                e.without_url()
            );
            Self::Busy
        } else {
            // The URL can contain a secret. Keep it out of the log.
            Self::bad(e.without_url())
        }
    }
}

impl Targets {
    pub fn new(routes: Vec<Route>, timeout: Duration, max_body: usize) -> reqwest::Result<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .redirect(redirect::Policy::none())
            // A server can end an idle connection just when a request is on its way, and then nobody
            // knows if the request ran. gunicorn does that after 2 s, Node and uvicorn after 5 s.
            .pool_idle_timeout(Duration::from_secs(1))
            .build()?;
        let memory = || Arc::new(Semaphore::new(LARGE_ANSWERS.max(max_body + 4096)));
        Ok(Self {
            client,
            routes,
            timeout,
            max_body,
            memory: memory(),
            download_memory: memory(),
            downloads: Mutex::default(),
        })
    }

    fn downloads(&self) -> MutexGuard<'_, Downloads> {
        self.downloads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the downloads that nobody continues. Call this each second.
    pub fn tick(&self, now: Instant) {
        self.downloads().end_idle(Downloads::IDLE, now);
    }

    /// The answer for a later block, if the gateway still has it.
    pub fn next_block(&self, request: &Request, asker: &Asker) -> Option<Arc<Answer>> {
        let block = BlockValue::decode(request.option(OptionNumber::BLOCK2)?).ok()?;
        let key = key(request, asker).filter(|_| block.num() > 0)?;
        self.downloads().next(&key, block, Instant::now())
    }

    pub async fn call(
        &self,
        request: &Request,
        identity: Option<&str>,
        asker: &Asker,
    ) -> Arc<Answer> {
        let answer = self.run(request, identity).await;
        let is_large = answer.response.payload.len() > SMALL_ANSWER;
        let is_file = is_large && answer.response.code == Code::CONTENT;
        match key(request, asker).filter(|_| is_file) {
            Some(key) => self.downloads().keep(key, answer, Instant::now()),
            None => Arc::new(answer),
        }
    }

    /// Maps each failure to the CoAP gateway codes of RFC 7252 section 5.9.3.
    async fn run(&self, request: &Request, identity: Option<&str>) -> Answer {
        let path = request.path();
        let Some(route) = self.routes.iter().find(|r| path.starts_with(&r.path)) else {
            return Response::error(Code::NOT_FOUND, "no route").into();
        };
        let failure = match self.exchange(route, request, identity).await {
            Ok(answer) => return answer,
            Err(Failure::Timeout) => Response::error(Code::GATEWAY_TIMEOUT, "function timeout"),
            Err(Failure::Busy) => busy(),
            Err(Failure::Bad(reason)) => {
                eprintln!("error: route /{}: {reason}", route.path.join("/"));
                Response::error(Code::BAD_GATEWAY, "function error")
            }
        };
        failure.into()
    }

    async fn exchange(
        &self,
        route: &Route,
        request: &Request,
        identity: Option<&str>,
    ) -> Result<Answer, Failure> {
        let body = request.to_message().to_vec().map_err(Failure::bad)?;
        let mut post = self
            .client
            .post(route.url.clone())
            .header("content-type", "application/octet-stream")
            .body(body);
        if let Some(token) = &route.token {
            post = post.bearer_auth(token);
        }
        if let Some(name) = identity {
            post = post.header("coap-identity", name);
        }
        let mut reply = post.send().await?;
        if reply.status() == 429 {
            return Err(Failure::Busy);
        }
        if reply.status() != 200 {
            return Err(Failure::Bad(format!("HTTP status {}", reply.status())));
        }
        // The message header and options add little to the body.
        let most = self.max_body + 4096;
        let size = reply.content_length().unwrap_or(u64::MAX).min(most as u64);
        let (mut bytes, mut memory) = (Vec::new(), None);
        while let Some(chunk) = reply.chunk().await? {
            if bytes.len() + chunk.len() > most {
                return Err(Failure::Bad("response is too large".into()));
            }
            if memory.is_none() && bytes.len() + chunk.len() > SMALL_ANSWER {
                memory = Some(self.take_memory(request.method, size).await?);
            }
            bytes.extend_from_slice(&chunk);
        }
        if let Some(m) = &mut memory {
            // An answer in chunks does not say its size before.
            drop(m.split(m.num_permits().saturating_sub(bytes.len())));
        }
        let mut response = Response::from(Message::parse(&bytes).map_err(Failure::bad)?);
        let is_tag = |(n, _): &(u16, Vec<u8>)| *n == OptionNumber::ETAG;
        if response.payload.len() > SMALL_ANSWER && !response.options.iter().any(is_tag) {
            // The endpoint would make one for each block, from the whole answer.
            let hash = openssl::sha::sha256(&response.payload);
            response = response.option(OptionNumber::ETAG, &hash[..8]);
        }
        Ok(Answer {
            response,
            _memory: memory,
        })
    }

    /// For a whole answer, because two half ones could wait for each other for ever.
    async fn take_memory(&self, method: Code, size: u64) -> Result<OwnedSemaphorePermit, Failure> {
        let size = u32::try_from(size).unwrap_or(u32::MAX);
        if method != Code::GET {
            // The command ran, so the device must get its answer.
            let memory = self.memory.clone().acquire_many_owned(size);
            let memory = tokio::time::timeout(self.timeout, memory).await;
            return memory.map_err(|_| Failure::Timeout)?.map_err(Failure::bad);
        }
        let take = || self.download_memory.clone().try_acquire_many_owned(size);
        let memory = take().or_else(|_| {
            self.downloads()
                .end_idle(Downloads::IDLE_IF_FULL, Instant::now());
            take()
        });
        memory.map_err(|_| Failure::Busy)
    }
}

impl From<Response> for Answer {
    fn from(response: Response) -> Self {
        Self {
            response,
            _memory: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use super::*;

    /// A function that sends `head` and one byte of the answer 2.05 every `pause`, `count` bytes in total.
    fn drip(head: &'static str, pause: Duration, count: usize) -> Targets {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(head.as_bytes());
            // An acknowledgement 2.05 with the payload "ok", then zeros.
            let answer = [0x60, 0x45, 0, 1, 0xff, b'o', b'k'];
            for byte in answer.into_iter().chain(std::iter::repeat(0)).take(count) {
                std::thread::sleep(pause);
                if stream.write_all(&[byte]).is_err() {
                    return;
                }
            }
        });
        let route = Route {
            path: Vec::new(),
            url: url.parse().unwrap(),
            token: None,
        };
        Targets::new(vec![route], Duration::from_millis(500), 65_536).unwrap()
    }

    /// A request for the block `num` of 1,024 bytes. Without it, the device has an old copy.
    fn request(method: Code, num: Option<u32>) -> Request {
        let mut m = Message::new(coap_verified::Type::Confirmable, method, 1);
        m = if let Some(num) = num {
            let block = BlockValue::new(num, false, 6).unwrap();
            m.option(OptionNumber::BLOCK2, block.encode(&mut [0; 4]))
        } else {
            m.option(OptionNumber::ETAG, b"old")
        };
        accept(&m)
    }

    fn accept(m: &Message) -> Request {
        let accepted = coap_verified::server::accept(&m.to_vec().unwrap(), &Default::default());
        let coap_verified::server::Incoming::Request(request) = accepted else {
            panic!("a correct request");
        };
        request
    }

    async fn ask(targets: &Targets) -> (Response, Duration) {
        let start = Instant::now();
        let request = request(Code::GET, None);
        let answer = targets.call(&request, None, &asker("a", "a")).await;
        (answer.response.clone(), start.elapsed())
    }

    #[tokio::test]
    async fn a_function_that_answers_byte_by_byte_cannot_hold_a_request() {
        const WHOLE: &str = "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\n";
        let ms = Duration::from_millis;

        let (response, _) = ask(&drip(WHOLE, ms(10), 7)).await;
        assert_eq!(
            (response.code, &response.payload[..]),
            (Code::CONTENT, &b"ok"[..])
        );

        // Each byte comes in time, but the answer does not. In the body, then in the headers.
        let long = "HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\n";
        for head in [long, "HTTP/1.1 200 OK\r\nx: "] {
            let (response, time) = ask(&drip(head, ms(50), 100)).await;
            assert_eq!(response.code, Code::GATEWAY_TIMEOUT);
            assert!(time < ms(2000), "{time:?}");
        }

        // Nobody listens. The device can send its data again.
        let mut nobody = drip(WHOLE, ms(1), 7);
        nobody.routes[0].url = "http://127.0.0.1:1/".parse().unwrap();
        assert_eq!(ask(&nobody).await.0.code, Code::SERVICE_UNAVAILABLE);

        // The function stops in the middle.
        let (response, _) = ask(&drip(WHOLE, ms(1), 4)).await;
        assert_eq!(response.code, Code::BAD_GATEWAY);
    }

    /// Such a server cannot tell if the request came too late, so the gateway must not send it.
    #[tokio::test]
    async fn an_old_connection_gets_no_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                std::thread::spawn(move || {
                    let _ = stream.read(&mut [0; 4096]);
                    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n";
                    let _ = stream.write_all(&[&head[..], &[0x60, 0x44, 0, 1]].concat());
                    // Ends the connection when the next request comes.
                    let _ = stream.read(&mut [0; 1]);
                });
            }
        });
        let route = Route {
            path: Vec::new(),
            url: url.parse().unwrap(),
            token: None,
        };
        let targets = Targets::new(vec![route], Duration::from_secs(5), 65_536).unwrap();
        for _ in 0..2 {
            assert_eq!(ask(&targets).await.0.code, Code::CHANGED);
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    }

    fn asker(source: &str, client: &str) -> Asker {
        let (source, client) = (source.into(), client.into());
        Asker { source, client }
    }

    fn block(num: u32) -> BlockValue {
        BlockValue::new(num, false, 6).unwrap()
    }

    #[test]
    fn a_download_stays_until_its_last_block() {
        let file = |n: u8| Answer::from(Response::content(42, &[n; 3000]));
        let key = |name: &str, path: u8| (asker(name, name), [path; 32]);
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut d = Downloads::default();

        let a = d.keep(key("a", 1), file(7), at(0));
        let b = d.keep(key("b", 1), file(7), at(0));
        assert!(Arc::ptr_eq(&a, &b), "one file in memory");
        assert!(d.next(&key("c", 1), block(1), at(0)).is_none());
        for num in [1, 2] {
            let next = d.next(&key("a", 1), block(num), at(0)).unwrap();
            assert_eq!(next.response.payload, [7; 3000]);
        }
        assert!(d.next(&key("a", 1), block(2), at(0)).is_none(), "it ended");
        assert!(d.next(&key("b", 1), block(1), at(8)).is_some());

        // One device with many downloads ends its own ones only.
        for path in 1..=5 {
            d.keep(key("a", path), file(path), at(9));
            d.next(&key("a", 1), block(1), at(10));
        }
        let mut has = |name, path, now| d.next(&key(name, path), block(1), at(now)).is_some();
        let own: Vec<_> = (1..=5).filter(|path| has("a", *path, 11)).collect();
        assert_eq!((own.len(), own[0], own[3]), (4, 1, 5));
        assert!(has("b", 1, 11));

        // Others need the memory.
        assert!(has("b", 1, 15));
        d.end_idle(Downloads::IDLE_IF_FULL, at(22));
        assert_eq!(d.0.len(), 1);

        // False addresses fill the list for a short time only.
        for i in 0..=Downloads::ALL {
            d.keep(key(&format!("false {i}"), 1), file(7), at(30));
        }
        assert_eq!(d.0.len(), Downloads::ALL);
        d.keep(key("late", 1), file(7), at(41));
        assert_eq!(d.0.len(), 1);
    }

    /// Two devices without encryption can have the same address, or addresses of the same network.
    #[test]
    fn clients_of_one_network_never_get_blocks_of_each_other() {
        let file = |n: u8, size| Answer::from(Response::content(42, &vec![n; size]));
        let key = |source: &str, port: usize| (asker(source, &format!("{source}:{port}")), [1; 32]);
        let now = Instant::now();
        let mut d = Downloads::default();
        d.keep(key("net", 1), file(1, 3000), now);
        d.keep(key("net", 2), file(2, 3000), now);
        let mut first = |port| {
            d.next(&key("net", port), block(1), now)
                .unwrap()
                .response
                .payload[0]
        };
        assert_eq!(
            (first(1), first(2)),
            (1, 2),
            "the file changed between them"
        );

        // Many devices of one network can download the same file.
        let mut d = Downloads::default();
        for port in 0..1000 {
            d.keep(key("net", port), file(1, 1 << 16), now);
        }
        // It counts one time, also for the next one with a different file.
        d.keep(key("net", 1000), file(2, 1 << 16), now);
        assert!((0..=1000).all(|port| d.next(&key("net", port), block(1), now).is_some()));

        // But one network cannot take the list, or the memory, from others.
        let at = |i: usize| now + Duration::from_millis(i as u64);
        d.keep(key("other", 1), file(1, 3000), now);
        for port in 0..Downloads::ALL / 4 + 100 {
            d.keep(key("net", port), file(1, 3000), at(port));
        }
        assert_eq!(d.0.len(), Downloads::ALL / 4 + 1);
        for port in 0..40 {
            d.keep(
                key("net", port),
                file(port as u8 + 9, 1 << 20),
                at(20_000 + port),
            );
        }
        let files: HashSet<_> = d.0.values().map(|(a, _)| Arc::as_ptr(a)).collect();
        assert_eq!(
            files.len(),
            16 + 1,
            "16 MB of one network, and the file of the other one"
        );
        let mut has = |source, port| d.next(&key(source, port), block(1), at(20_100)).is_some();
        assert!(has("other", 1) && has("net", 39) && has("net", 24) && !has("net", 23));

        // A file above the share of a network is still possible, and so are four of them for one client.
        for n in 1..=4 {
            let key = (asker("net", "net:50"), [n; 32]);
            d.keep(key, file(n, LARGE_ANSWERS / 4 + 1), at(20_200));
        }
        let mut has = |client, n| {
            let key = (asker("net", client), [n; 32]);
            d.next(&key, block(1), at(20_200)).is_some()
        };
        assert!((1..=4).all(|n| has("net:50", n)) && !has("net:39", 1));
        assert_eq!(d.0.len(), 4 + 1);
    }

    /// One datagram can have 64 KB of options that no function knows.
    #[test]
    fn the_key_of_a_download_is_small_and_exact() {
        let ask = |options: &[(u16, Vec<u8>)]| {
            let mut m = Message::new(Type::Confirmable, Code::GET, 7);
            m.options = options.to_vec();
            key(&accept(&m), &asker("a", "a")).unwrap()
        };
        let path = (OptionNumber::URI_PATH, b"file".to_vec());
        let plain = ask(std::slice::from_ref(&path));
        let block = (OptionNumber::BLOCK2, vec![0x16]);
        let echo = (OptionNumber::ECHO, vec![1; 8]);
        assert_eq!(ask(&[path.clone(), block, echo]), plain, "the next block");
        let query = |v: &[u8]| ask(&[path.clone(), (OptionNumber::URI_QUERY, v.to_vec())]);
        assert!(query(b"a=1") != plain && query(b"a=1") != query(b"a=2"));
        let two = [path.clone(), (OptionNumber::URI_PATH, b"file".to_vec())];
        assert_ne!(ask(&two), plain);
        let large = ask(&[path, (2004, vec![1; 60_000])]);
        assert!(large != plain && size_of_val(&large.1) == 32);

        let get = request(Code::GET, Some(1));
        let of = |port| key(&get, &asker("net", port)).unwrap();
        assert!(of("net:1") == of("net:1") && of("net:1") != of("net:2"));
    }

    /// Also if nobody asks for another file.
    #[tokio::test]
    async fn an_old_download_gives_its_memory_back() {
        let targets = Targets::new(Vec::new(), Duration::from_secs(5), 1 << 20).unwrap();
        let free = || targets.download_memory.available_permits();
        let (all, now, a) = (free(), Instant::now(), asker("a", "a"));
        let Ok(memory) = targets.take_memory(Code::GET, 1 << 20).await else {
            panic!("no memory");
        };
        let answer = Answer {
            response: Response::content(42, &vec![1; 1 << 20]),
            _memory: Some(memory),
        };
        let next = request(Code::GET, Some(1));
        targets
            .downloads()
            .keep(key(&next, &a).unwrap(), answer, now);
        // This counts as a request at a time shortly after `now`.
        assert!(targets.next_block(&next, &a).is_some());
        targets.tick(now + Downloads::IDLE);
        assert_eq!(free(), all - (1 << 20));
        targets.tick(now + Downloads::IDLE + Duration::from_secs(5));
        assert!(targets.next_block(&next, &a).is_none());
        assert_eq!(free(), all);
    }

    /// Each device has a file of its own with 1 MB, and "meter" has 800 bytes.
    #[tokio::test]
    async fn large_answers_use_limited_memory_and_one_call() {
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let counter = calls.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, counter) = (stream.unwrap(), counter.clone());
                std::thread::spawn(move || {
                    let mut head = [0; 4096];
                    let len = stream.read(&mut head).unwrap();
                    let head = String::from_utf8_lossy(&head[..len]);
                    let name = head.split("coap-identity: ").nth(1).unwrap();
                    let name = name.lines().next().unwrap();
                    counter.fetch_add(1, Relaxed);
                    let size = if name == "meter" { 800 } else { 1 << 20 };
                    let mut answer = vec![0x60, 0x45, 0, 1, 0xff];
                    answer.extend(name.bytes().cycle().take(size));
                    // The end of the connection is the end of the answer, so nobody knows its size before.
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n");
                    let _ = stream.write_all(&answer);
                });
            }
        });
        let route = Route {
            path: Vec::new(),
            url: url.parse().unwrap(),
            token: None,
        };
        let targets = Targets::new(vec![route], Duration::from_secs(20), 1 << 20).unwrap();
        let targets = Arc::new(targets);
        let ask = |method, name: &str, num| {
            let (targets, name) = (targets.clone(), name.to_string());
            async move {
                let request = request(method, num);
                let asker = asker(&name, &name);
                match targets.next_block(&request, &asker) {
                    Some(answer) => answer,
                    None => targets.call(&request, Some(&name), &asker).await,
                }
            }
        };
        let tag = |a: &Arc<Answer>| {
            let mut options = a.response.options.iter();
            options.find(|(n, _)| *n == OptionNumber::ETAG).cloned()
        };

        let first = ask(Code::GET, "a", None).await;
        assert_eq!(first.response.payload, vec![b'a'; 1 << 20]);
        for num in 1..1024 {
            assert!(Arc::ptr_eq(&first, &ask(Code::GET, "a", Some(num)).await));
        }
        assert_eq!(calls.load(Relaxed), 1);
        let other = ask(Code::GET, "b", Some(1)).await;
        assert_eq!(other.response.payload[0], b'b');
        // The download ended, so the function runs again. The device sees that it is the same file.
        assert_eq!(tag(&ask(Code::GET, "a", Some(1)).await), tag(&first));
        assert!(tag(&first).is_some() && tag(&first) != tag(&other));
        assert_eq!(calls.load(Relaxed), 3);
        ask(Code::GET, "a", Some(0)).await;
        assert_eq!(calls.load(Relaxed), 4, "a new download");
        // The endpoint makes this one, also if it chose smaller blocks than the device.
        assert_eq!(tag(&ask(Code::GET, "meter", None).await), None);

        // 100 devices ask at the same moment.
        let mut all = tokio::task::JoinSet::new();
        for i in 0..100 {
            all.spawn(ask(Code::GET, &format!("file {i}"), None));
        }
        let codes: Vec<_> = all.join_all().await;
        let good = codes.iter().filter(|a| a.response.code == Code::CONTENT);
        let good = good.count();
        assert!((1..64).contains(&good), "{good} MB in memory");
        let later = |a: &&Arc<Answer>| a.response.uint(OptionNumber::MAX_AGE).is_some();
        assert_eq!(codes.iter().filter(later).count(), 100 - good);
        let reading = ask(Code::GET, "meter", None).await;
        assert_eq!(reading.response.payload.len(), 800);
        // Devices that stopped in the middle give their place to others.
        drop(codes);
        for (_, used) in targets.downloads().0.values_mut() {
            *used -= Duration::from_secs(11);
        }
        let new = ask(Code::GET, "new", None).await;
        assert_eq!(new.response.payload.len(), 1 << 20);

        // Commands ran, so their answers wait for memory.
        let mut all = tokio::task::JoinSet::new();
        for i in 0..100 {
            all.spawn(ask(Code::POST, &format!("command {i}"), None));
        }
        let (mut here, ms) = (Vec::new(), Duration::from_millis);
        while let Ok(Some(answer)) = tokio::time::timeout(ms(500), all.join_next()).await {
            here.push(answer.unwrap());
        }
        assert!(here.len() < 64, "{} MB in memory", here.len());
        here.clear();
        while let Some(answer) = all.join_next().await {
            assert_eq!(answer.unwrap().response.payload.len(), 1 << 20);
        }
    }

    #[test]
    fn a_busy_platform_tells_devices_to_come_back_at_different_times() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let answer = busy();
            assert_eq!(answer.code, Code::SERVICE_UNAVAILABLE);
            let (_, value) = answer
                .options
                .iter()
                .find(|(n, _)| *n == OptionNumber::MAX_AGE)
                .unwrap();
            let seconds = value.iter().fold(0, |n, b| n << 8 | u32::from(*b));
            assert!((5..=30).contains(&seconds));
            seen.insert(seconds);
        }
        assert!(seen.len() > 10);
    }
}
