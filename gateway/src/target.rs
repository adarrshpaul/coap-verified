//! Calls the function that is responsible for a request.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use coap_verified::server::{Request, Response};
use coap_verified::{BlockValue, Code, Message, OptionNumber};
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

/// The device or its network, and the options of its GET. The function sees nothing else, so the same key
/// means the same answer.
type Key = (String, Vec<(u16, Vec<u8>)>);

fn key(request: &Request, source: &str) -> Option<Key> {
    (request.method == Code::GET && request.payload.is_empty()).then(|| {
        let mut options = request.to_message().options;
        // A device can leave these out in its next request, and the content stays the same.
        let not = [OptionNumber::OBSERVE, OptionNumber::ETAG];
        options.retain(|(n, _)| !not.contains(n) && !OptionNumber::is_no_cache_key(*n));
        (source.to_string(), options)
    })
}

/// Large answers to GET, for the next blocks. A function always returns the whole answer, so without this
/// each device needs 1,024 calls and 1 GB for a file of 1 MB.
#[derive(Default)]
struct Downloads(BTreeMap<Key, (Arc<Answer>, Instant)>);

impl Downloads {
    /// For each device, so one stolen key cannot use all the memory.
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
        let is_full = self.0.len() >= Self::ALL;
        let idle = if is_full {
            Self::IDLE_IF_FULL
        } else {
            Self::IDLE
        };
        self.end_idle(idle, now);
        self.0.remove(&key);
        let own = self.0.range((key.0.clone(), Vec::new())..);
        let own = own.take_while(|(other, _)| other.0 == key.0);
        let own: Vec<_> = own.map(|(k, (_, used))| (*used, k.clone())).collect();
        if own.len() >= Self::EACH {
            if let Some((_, oldest)) = own.into_iter().min() {
                self.0.remove(&oldest);
            }
        }
        // Many devices can download the same file. It is in memory one time.
        let mut all = self.0.values().map(|(other, _)| other);
        let same = all.find(|other| other.response == answer.response);
        let answer = same.cloned().unwrap_or_else(|| Arc::new(answer));
        if self.0.len() < Self::ALL {
            self.0.insert(key, (answer.clone(), now));
        }
        answer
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

    /// The answer for a later block, if the gateway still has it. `source` is the device, or the network of
    /// a device without a name.
    pub fn next_block(&self, request: &Request, source: &str) -> Option<Arc<Answer>> {
        let block = BlockValue::decode(request.option(OptionNumber::BLOCK2)?).ok()?;
        let key = key(request, source).filter(|_| block.num() > 0)?;
        self.downloads().next(&key, block, Instant::now())
    }

    pub async fn call(
        &self,
        request: &Request,
        identity: Option<&str>,
        source: &str,
    ) -> Arc<Answer> {
        let answer = self.run(request, identity).await;
        let is_large = answer.response.payload.len() > SMALL_ANSWER;
        let is_file = is_large && answer.response.code == Code::CONTENT;
        match key(request, source).filter(|_| is_file) {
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
        let accepted = coap_verified::server::accept(&m.to_vec().unwrap(), &Default::default());
        let coap_verified::server::Incoming::Request(request) = accepted else {
            panic!("a correct request");
        };
        request
    }

    async fn ask(targets: &Targets) -> (Response, Duration) {
        let start = Instant::now();
        let answer = targets.call(&request(Code::GET, None), None, "").await;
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

    #[test]
    fn a_download_stays_until_its_last_block() {
        let file = |n: u8| Answer::from(Response::content(42, &[n; 3000]));
        let key = |name: &str, path: u8| (name.to_string(), vec![(11, vec![path])]);
        let block = |num| BlockValue::new(num, false, 6).unwrap();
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
                match targets.next_block(&request, &name) {
                    Some(answer) => answer,
                    None => targets.call(&request, Some(&name), &name).await,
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
