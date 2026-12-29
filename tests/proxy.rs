//! The proxy between real clients and servers of this library, on a network in memory.
#![cfg(feature = "alloc")]

use std::collections::{BTreeMap, VecDeque};

use coap_verified::client::{Client, ClientEvent, RequestId};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::proxy::{Action, Proxy, Settings};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::uri::{is_internal, Uri};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use proptest::prelude::*;

type Handler = Box<dyn FnMut(&Request) -> Response>;

/// Client addresses are numbers, and server addresses are host names.
struct Net {
    now: u64,
    proxy: Proxy<u8, String>,
    clients: BTreeMap<u8, Client>,
    /// `None`: the server does not answer.
    servers: BTreeMap<String, (Endpoint<u8>, Option<Handler>)>,
    /// How often each server got a request.
    asked: BTreeMap<String, usize>,
    /// Requests that the proxy gave to the program, without a server.
    local: Vec<Request>,
    events: Vec<(u8, ClientEvent)>,
}

fn settings() -> Settings {
    let mut settings = Settings::default();
    settings.endpoint.verify_addresses = false;
    settings
}

impl Net {
    fn new(settings: Settings) -> Self {
        Self {
            now: 1000,
            proxy: Proxy::new(settings, 7),
            clients: BTreeMap::new(),
            servers: BTreeMap::new(),
            asked: BTreeMap::new(),
            local: Vec::new(),
            events: Vec::new(),
        }
    }

    fn server(&mut self, name: &str, handler: impl FnMut(&Request) -> Response + 'static) {
        let config = Config {
            verify_addresses: false,
            max_observers: 10,
            policy: Policy {
                recognize: vec![N::IF_MATCH, N::OSCORE, 2049],
                ..Policy::default()
            },
            ..Config::default()
        };
        let handler: Handler = Box::new(handler);
        let server = (Endpoint::new(config, 9), Some(handler));
        self.servers.insert(name.into(), server);
    }

    /// It checks addresses, as the servers in the packages do.
    fn careful_server(&mut self, name: &str, handler: impl FnMut(&Request) -> Response + 'static) {
        self.server(name, handler);
        let config = Config {
            max_observers: 10,
            ..Config::default()
        };
        self.servers.get_mut(name).unwrap().0 = Endpoint::new(config, 9);
    }

    fn send(&mut self, who: u8, message: Message) -> RequestId {
        let client = || Client::new(u64::from(who) << 32 | 5, 100_000);
        let id = self
            .clients
            .entry(who)
            .or_insert_with(client)
            .send(message, self.now);
        self.run();
        id
    }

    fn run(&mut self) {
        let mut wire: VecDeque<Action<u8, String>> = VecDeque::new();
        loop {
            let mut idle = true;
            for (who, client) in &mut self.clients {
                while let Some(bytes) = client.transmit() {
                    self.proxy.receive_client(*who, &bytes, self.now);
                    idle = false;
                }
                while let Some(event) = client.event() {
                    self.events.push((*who, event));
                }
            }
            while let Some(action) = self.proxy.action() {
                wire.push_back(action);
            }
            while let Some(action) = wire.pop_front() {
                idle = false;
                match action {
                    Action::ToClient(who, bytes) => {
                        if let Some(client) = self.clients.get_mut(&who) {
                            client.receive(&bytes, self.now);
                        }
                    }
                    Action::ToServer(name, bytes) => {
                        let Some((server, Some(handler))) = self.servers.get_mut(&name) else {
                            continue;
                        };
                        let answer = match server.receive(0, &bytes, self.now) {
                            Event::None => None,
                            Event::Send(bytes) => Some(bytes),
                            Event::Request(id, request) => {
                                *self.asked.entry(name.clone()).or_default() += 1;
                                let response = handler(&request);
                                server.complete(id, &response, self.now).map(|(_, b)| b)
                            }
                        };
                        if let Some(bytes) = answer {
                            self.proxy.receive_server(name, &bytes, self.now);
                        }
                    }
                    Action::Request(id, request, Some(uri)) => {
                        self.proxy.forward(id, &request, uri.host, self.now);
                    }
                    Action::Request(id, request, None) => {
                        self.local.push(request);
                        let r = Response::content(0, b"proxy itself");
                        self.proxy.complete(id, &r, self.now);
                    }
                }
            }
            if idle {
                return;
            }
        }
    }

    fn wait(&mut self, ms: u64) {
        let end = self.now + ms;
        loop {
            let clients = self.clients.values().filter_map(Client::next_deadline);
            let next = clients.chain(self.proxy.next_deadline()).min();
            let Some(at) = next.filter(|at| *at <= end) else {
                break;
            };
            self.now = self.now.max(at);
            self.proxy.poll(self.now);
            for client in self.clients.values_mut() {
                client.poll(self.now);
            }
            self.run();
        }
        self.now = end;
    }

    fn change(&mut self, name: &str, response: &Response) {
        let (server, _) = self.servers.get_mut(name).unwrap();
        let ids: Vec<_> = server.observers().map(|(id, ..)| id).collect();
        for id in ids {
            if let Some((_, bytes)) = server.notify(id, response, self.now) {
                self.proxy.receive_server(name.into(), &bytes, self.now);
            }
        }
        self.run();
    }

    /// The response of the newest event for this request.
    fn result(&self, id: RequestId) -> Option<&Response> {
        self.events.iter().rev().find_map(|(_, e)| match e {
            ClientEvent::Response(i, r) if *i == id => Some(r),
            _ => None,
        })
    }

    fn ask(&mut self, who: u8, message: Message) -> Response {
        let id = self.send(who, message);
        self.result(id).expect("an answer").clone()
    }
}

fn get(uri: &str) -> Message {
    request(Code::GET, uri)
}

fn request(code: Code, uri: &str) -> Message {
    let mut m = Message::new(Type::Confirmable, code, 0);
    m.options = Uri::parse(uri).unwrap().proxy_options();
    m
}

fn text(s: &str) -> Response {
    Response::content(0, s.as_bytes())
}

fn uint(r: &Response, number: u16) -> Option<u32> {
    let found = r.options.iter().find(|(n, _)| *n == number);
    found.map(|(_, v)| coap_verified::decode_uint(v).unwrap())
}

#[test]
fn the_server_gets_a_normal_request() {
    let mut net = Net::new(settings());
    net.server("a.example", |r| {
        assert_eq!(r.option(N::URI_HOST), Some(&b"a.example"[..]));
        assert_eq!(r.path(), ["x", "é"]);
        assert_eq!(r.query(), ["q=1&2"]);
        assert_eq!(r.option(N::HOP_LIMIT), Some(&[16][..]));
        // Elective, safe, and unknown to the proxy.
        assert_eq!(r.option(2048), Some(&b"e"[..]));
        // Critical, safe, and unknown to the proxy.
        assert_eq!(r.option(2049), Some(&b"c"[..]));
        assert!(r.option(N::PROXY_URI).is_none() && r.option(N::PROXY_SCHEME).is_none());
        assert!(r.option(N::URI_PORT).is_none());
        text("yes")
    });
    let extra = |mut m: Message| {
        m.options
            .extend([(2048, b"e".to_vec()), (2049, b"c".to_vec())]);
        m
    };
    let uri = "coap://A.example/x/%C3%A9?q=1%262";
    assert_eq!(net.ask(1, extra(get(uri))).payload, b"yes");
    // The same as one string, for a new client.
    let one = Message::new(Type::Confirmable, Code::GET, 0).option(N::PROXY_URI, uri.as_bytes());
    assert_eq!(net.ask(2, extra(one)).payload, b"yes");
}

#[test]
fn requests_that_a_proxy_must_refuse() {
    let mut net = Net::new(settings());
    net.server("a", |_| panic!("no request may arrive"));
    let one = |uri: &str| {
        Message::new(Type::Confirmable, Code::GET, 0).option(N::PROXY_URI, uri.as_bytes())
    };
    for (message, code) in [
        (one("http://a/"), Code::PROXYING_NOT_SUPPORTED),
        (one("coaps://a/"), Code::PROXYING_NOT_SUPPORTED),
        (one("coap://user@a/"), Code::BAD_REQUEST),
        (one("coap://a/#x"), Code::BAD_REQUEST),
        (one("coap://a/%2e%2e/x"), Code::BAD_REQUEST),
        (one("/x"), Code::BAD_REQUEST),
        // Critical and unsafe, then elective and unsafe: 2051 and 2050.
        (get("coap://a/").option(2051, &[]), Code::BAD_OPTION),
        (get("coap://a/").option(2050, &[]), Code::BAD_OPTION),
        (
            get("coap://a/").option(N::HOP_LIMIT, &[1]),
            Code::HOP_LIMIT_REACHED,
        ),
        (
            get("coap://a/").option(N::HOP_LIMIT, &[0]),
            Code::BAD_REQUEST,
        ),
    ] {
        let r = net.ask(1, message.clone());
        assert_eq!(r.code, code, "{message:?}");
    }
    assert!(net.local.is_empty());
}

/// As in CVE-2025-34468: libcoap copied a long name into 256 bytes. Another client must not notice.
#[test]
fn long_host_names_do_no_harm() {
    let mut net = Net::new(settings());
    net.server("a", |_| text("1"));
    for len in [
        1, 63, 64, 253, 254, 255, 256, 257, 1000, 1019, 1027, 1028, 5000,
    ] {
        let name = "h".repeat(len);
        let m = Message::new(Type::Confirmable, Code::GET, 0);
        let by_uri = m
            .clone()
            .option(N::PROXY_URI, format!("coap://{name}").as_bytes());
        let by_host = m
            .option(N::PROXY_SCHEME, b"coap")
            .option(N::URI_HOST, name.as_bytes());
        let seen = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = seen.clone();
        net.server(&name, move |_| {
            count.set(count.get() + 1);
            text("long")
        });
        for m in [by_uri, by_host] {
            let before = seen.get();
            let r = net.ask(1, m);
            // An option has at most 255 bytes for a host. A longer one never reaches a server.
            if len <= 255 {
                assert_eq!(r.payload, b"long", "{len}");
            } else {
                assert_eq!((r.code.class, seen.get()), (4, before), "{len}: {r:?}");
            }
        }
        assert_eq!(net.ask(2, get("coap://a/x")).payload, b"1");
    }
}

#[test]
fn requests_for_the_proxy_itself() {
    let own = Settings {
        hosts: vec!["proxy.example".into()],
        ..settings()
    };
    let mut net = Net::new(own);
    let plain = Message::new(Type::Confirmable, Code::GET, 0).option(N::URI_PATH, b"x");
    for m in [plain.clone(), get("coap://PROXY.example/x")] {
        assert_eq!(net.ask(1, m).payload, b"proxy itself");
    }
    // Without a Uri-Host, the address is our own.
    let own = plain.clone().option(N::PROXY_SCHEME, b"coap");
    assert_eq!(net.ask(1, own).payload, b"proxy itself");
    assert!(net.local.iter().all(|r| r.path() == ["x"]));
    // Here the proxy is the server, so an unknown critical option is an error.
    assert_eq!(net.ask(1, plain.option(2049, &[])).code, Code::BAD_OPTION);
}

#[test]
fn the_cache_answers_until_the_content_is_old() {
    let mut net = Net::new(settings());
    net.server("a", |r| {
        let format = r.option_uint(N::ACCEPT).unwrap_or(0) as u16;
        Response::content(format, b"1").option_uint(N::MAX_AGE, 30)
    });
    net.ask(1, get("coap://a/x"));
    net.wait(10_500);
    let r = net.ask(2, get("coap://a/x"));
    assert_eq!(
        (&r.payload[..], uint(&r, N::MAX_AGE)),
        (&b"1"[..], Some(19))
    );
    assert_eq!(net.asked["a"], 1);
    // Each of these is a different content.
    net.ask(1, get("coap://a/y"));
    net.ask(1, get("coap://a/x?q"));
    net.ask(1, get("coap://a/x").option_uint(N::ACCEPT, 60));
    net.ask(1, get("coap://a/x").option(2048, &[]));
    assert_eq!(net.asked["a"], 5);
    let fetch = |body: &[u8]| request(Code::FETCH, "coap://a/x").payload(body);
    net.ask(1, fetch(b"1"));
    net.ask(1, fetch(b"2"));
    net.ask(2, fetch(b"2"));
    assert_eq!(net.asked["a"], 7);
    net.wait(20_000);
    net.ask(1, get("coap://a/x"));
    assert_eq!(net.asked["a"], 8);
}

#[test]
fn an_old_response_is_checked_and_not_sent_again() {
    let mut net = Net::new(settings());
    net.server("a", |r| {
        if r.option(N::ETAG) == Some(&[1]) {
            return Response::new(Code::VALID).option(N::ETAG, &[1]);
        }
        text(&"long".repeat(1000))
            .option(N::ETAG, &[1])
            .option_uint(N::MAX_AGE, 1)
    });
    let first = net.ask(1, get("coap://a/x"));
    net.wait(5_000);
    let again = net.ask(1, get("coap://a/x"));
    assert_eq!(
        (again.code, &again.payload),
        (Code::CONTENT, &first.payload)
    );
    assert_eq!(uint(&again, N::MAX_AGE), Some(60));
    // A client that has it gets no body, also if it names more tags.
    let known = get("coap://a/x")
        .option(N::ETAG, &[9])
        .option(N::ETAG, &[1]);
    let short = net.ask(2, known);
    assert_eq!((short.code, short.payload.len()), (Code::VALID, 0));
    assert_eq!(
        net.ask(2, get("coap://a/x").option(N::ETAG, &[9])).payload,
        first.payload
    );
}

#[test]
fn a_change_through_the_proxy_empties_the_cache() {
    let mut net = Net::new(settings());
    let mut value = 0;
    net.server("a", move |r| {
        if r.method != Code::GET {
            value += 1;
            let made = Response::new(if r.method == Code::POST {
                Code::CREATED
            } else {
                Code::CHANGED
            });
            return if r.method == Code::POST {
                made.option(N::LOCATION_PATH, b"x")
            } else {
                made
            };
        }
        text(&value.to_string())
    });
    assert_eq!(net.ask(1, get("coap://a/x")).payload, b"0");
    net.ask(1, request(Code::PUT, "coap://a/x").payload(b"new"));
    assert_eq!(net.ask(1, get("coap://a/x")).payload, b"1");
    // The new resource has the address that the server gives.
    net.ask(1, request(Code::POST, "coap://a/list").payload(b"new"));
    assert_eq!(net.ask(1, get("coap://a/x")).payload, b"2");
    // A change of another resource has no effect.
    net.ask(1, request(Code::PUT, "coap://a/y").payload(b"new"));
    assert_eq!(net.ask(1, get("coap://a/x")).payload, b"2");
}

#[test]
fn bodies_of_many_blocks_in_both_directions() {
    let mut net = Net::new(settings());
    net.server("a", |r| Response::new(Code::CHANGED).payload(&r.payload));
    let body: Vec<u8> = (0..20_000u32).map(|i| (i * 7) as u8).collect();
    let r = net.ask(1, request(Code::POST, "coap://a/x").payload(&body));
    assert!(r.payload == body);
    assert_eq!(net.asked["a"], 1);
}

/// A server gives small blocks to an address that it does not know (RFC 9175 section 2.4). With 50 ms for
/// each block of 64 bytes, a file of 200 KB took longer than the 50 seconds that the proxy waits.
#[test]
fn a_proxy_proves_its_address_to_the_server() {
    let new = || {
        let mut net = Net::new(settings());
        net.careful_server("a", |_| text(&"y".repeat(3000)).option(N::OBSERVE, &[]));
        net
    };
    // The first small block, and three of 1,024 bytes. A command runs one time.
    for (code, calls) in [(Code::GET, 4), (Code::POST, 1)] {
        let mut net = new();
        let r = net.ask(1, request(code, "coap://a/x"));
        assert_eq!((r.code, r.payload.len()), (Code::CONTENT, 3000));
        assert_eq!(net.asked["a"], calls);
    }
    // Also to observe, for a client that does not know the option.
    let mut net = new();
    net.careful_server("a", |_| text("0").option(N::OBSERVE, &[]));
    let observe = get("coap://a/x").option(N::OBSERVE, &[]);
    net.proxy
        .receive_client(1, &observe.to_vec().unwrap(), net.now);
    net.run();
    assert_eq!(net.servers["a"].0.observers().count(), 1);
}

#[test]
fn a_server_that_does_not_answer() {
    let mut net = Net::new(settings());
    let ids: Vec<_> = (1..=3).map(|c| net.send(c, get("coap://gone/x"))).collect();
    net.wait(100_000);
    for id in ids {
        assert_eq!(net.result(id).unwrap().code, Code::GATEWAY_TIMEOUT);
    }
}

#[test]
fn a_response_that_the_proxy_does_not_understand() {
    let mut net = Net::new(settings());
    net.server("a", |r| {
        let number = r.path()[0].parse().unwrap();
        text("x").option(number, &[]).option_uint(N::MAX_AGE, 0)
    });
    // Unsafe, critical or not: 5.02. Safe: the client gets it.
    for (number, code) in [
        (2051, Code::BAD_GATEWAY),
        (2050, Code::BAD_GATEWAY),
        (2048, Code::CONTENT),
    ] {
        let r = net.ask(1, get(&format!("coap://a/{number}")));
        assert_eq!(r.code, code, "{number}");
    }
}

#[test]
fn equal_requests_wait_for_one_answer() {
    let mut net = Net::new(settings());
    net.server("a", |_| text("one"));
    // The answer is late.
    let handler = net.servers.get_mut("a").unwrap().1.take();
    let ids: Vec<_> = (1..=20).map(|c| net.send(c, get("coap://a/x"))).collect();
    // One client leaves the proxy a different question.
    let other = net.send(1, get("coap://a/y"));
    net.servers.get_mut("a").unwrap().1 = handler;
    net.wait(10_000);
    for id in ids.into_iter().chain([other]) {
        assert_eq!(net.result(id).unwrap().payload, b"one");
    }
    assert_eq!(net.asked["a"], 2);
    // A change is never shared.
    for c in 1..=3 {
        net.ask(c, request(Code::POST, "coap://a/x"));
    }
    assert_eq!(net.asked["a"], 5);
}

#[test]
fn an_answer_from_before_a_change_is_not_kept() {
    let mut proxy = Proxy::<u8, &str>::new(settings(), 7);
    // Gives what the proxy sends to the server, or to the client if it already has the answer.
    let ask = |proxy: &mut Proxy<u8, &'static str>, who: u8, code| {
        let mut m = request(code, "coap://a/x").token(&[who]);
        m.message_id.0 = who.into();
        proxy.receive_client(who, &m.to_vec().unwrap(), 0);
        while let Some(action) = proxy.action() {
            match action {
                Action::Request(id, r, _) => proxy.forward(id, &r, "a", 0),
                Action::ToServer(_, b) | Action::ToClient(_, b) => return Message::parse(&b).ok(),
            }
        }
        None
    };
    let answer = |proxy: &mut Proxy<u8, &'static str>, to: &Message, code, text: &[u8]| {
        let ack = Message::new(Type::Acknowledgement, code, to.message_id.0);
        let ack = if code == Code::EMPTY {
            ack
        } else {
            ack.token(&to.token).payload(text)
        };
        proxy.receive_server("a", &ack.to_vec().unwrap(), 0);
        while proxy.action().is_some() {}
    };
    // The server has the first question and needs time.
    let slow = ask(&mut proxy, 1, Code::GET).unwrap();
    answer(&mut proxy, &slow, Code::EMPTY, b"");
    let put = ask(&mut proxy, 2, Code::PUT).unwrap();
    answer(&mut proxy, &put, Code::CHANGED, b"");
    // This client must not wait for the old answer.
    let after = ask(&mut proxy, 3, Code::GET).expect("a new question");
    let mut late = Message::new(Type::NonConfirmable, Code::CONTENT, 9).payload(b"old");
    late.token.clone_from(&slow.token);
    proxy.receive_server("a", &late.to_vec().unwrap(), 0);
    while proxy.action().is_some() {}
    let next = ask(&mut proxy, 4, Code::GET);
    assert!(
        next.is_none_or(|m| m.payload != b"old"),
        "the old answer is stored"
    );
    answer(&mut proxy, &after, Code::CONTENT, b"new");
    assert_eq!(ask(&mut proxy, 5, Code::GET).unwrap().payload, b"new");
}

#[test]
fn a_stored_answer_that_goes_during_its_check_is_asked_again() {
    let mut settings = settings();
    settings.max_cache_entries = 1;
    let mut net = Net::new(settings);
    for name in ["a", "b"] {
        net.server(name, |r| match r.option(N::ETAG) {
            Some(_) => Response::new(Code::VALID).option(N::ETAG, &[1]),
            None => text("body")
                .option(N::ETAG, &[1])
                .option_uint(N::MAX_AGE, 1),
        });
    }
    net.ask(1, get("coap://a/x"));
    net.wait(5_000);
    let handler = net.servers.get_mut("a").unwrap().1.take();
    let check = net.send(1, get("coap://a/x"));
    net.ask(2, get("coap://b/y"));
    net.servers.get_mut("a").unwrap().1 = handler;
    net.wait(10_000);
    assert_eq!(net.result(check).unwrap().payload, b"body");
}

/// Two proxies that send requests to each other.
#[test]
fn a_loop_ends_and_names_the_proxies() {
    let named = |name: &str| Settings {
        name: name.into(),
        ..settings()
    };
    let mut proxies = [Proxy::new(named("p0"), 1), Proxy::new(named("p1"), 2)];
    let mut m = get("coap://a/x");
    m.message_id.0 = 77;
    proxies[0].receive_client(9u8, &m.to_vec().unwrap(), 0);
    let mut answer = None;
    // Each proxy sends the next request to its neighbour only after the acknowledgement of the
    // last one, which takes one second.
    for now in (0..40_000).step_by(50) {
        for proxy in &mut proxies {
            proxy.poll(now);
        }
        for me in 0..2 {
            while let Some(action) = proxies[me].action() {
                let other = &mut proxies[1 - me];
                match action {
                    Action::ToClient(9, bytes) => answer = Some(Message::parse(&bytes).unwrap()),
                    Action::ToClient(_, bytes) => other.receive_server(0u8, &bytes, now),
                    Action::ToServer(_, bytes) => {
                        // The next hop is also a proxy, so say again where the request goes.
                        let mut m = Message::parse(&bytes).unwrap();
                        if m.code.is_request() {
                            m = m.option(N::PROXY_SCHEME, b"coap");
                        }
                        other.receive_client(1, &m.to_vec().unwrap(), now);
                    }
                    Action::Request(id, r, _) => proxies[me].forward(id, &r, 0, now),
                }
            }
        }
    }
    let answer = answer.expect("the loop must end");
    // The second time, a proxy finds its own name (RFC 8768 section 4).
    assert_eq!(answer.code, Code::BAD_GATEWAY);
}

#[test]
fn many_clients_share_one_observation() {
    let mut net = Net::new(settings());
    net.server("a", |_| text("0").option(N::OBSERVE, &[]));
    let observe = || get("coap://a/x").option(N::OBSERVE, &[]);
    let ids: Vec<_> = (1..=5).map(|c| net.send(c, observe())).collect();
    for id in &ids {
        assert!(uint(net.result(*id).unwrap(), N::OBSERVE).is_some());
    }
    assert_eq!(net.asked["a"], 1);
    for i in 1..4 {
        net.change("a", &text(&i.to_string()));
        for id in &ids {
            assert_eq!(net.result(*id).unwrap().payload, i.to_string().as_bytes());
        }
    }
    // The notifications also keep the cache fresh for a normal GET.
    assert_eq!(net.ask(9, get("coap://a/x")).payload, b"3");
    assert_eq!(net.asked["a"], 1);
    // The observation at the server ends with the last client.
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(net.servers["a"].0.observers().count(), 1);
        let now = net.now;
        net.clients
            .get_mut(&(i as u8 + 1))
            .unwrap()
            .cancel(*id, now);
        net.run();
    }
    assert_eq!(net.servers["a"].0.observers().count(), 0);
}

#[test]
fn an_observation_that_the_server_does_not_offer_or_ends() {
    let mut net = Net::new(settings());
    net.server("plain", |_| text("0"));
    let id = net.send(1, get("coap://plain/x").option(N::OBSERVE, &[]));
    assert_eq!(uint(net.result(id).unwrap(), N::OBSERVE), None);

    net.server("a", |_| text("0").option(N::OBSERVE, &[]));
    let id = net.send(1, get("coap://a/x").option(N::OBSERVE, &[]));
    net.change("a", &Response::new(Code::NOT_FOUND));
    assert_eq!(net.result(id).unwrap().code, Code::NOT_FOUND);
    // Nothing remains, so the next client starts again.
    let before = net.asked["a"];
    net.wait(61_000);
    let id = net.send(2, get("coap://a/x").option(N::OBSERVE, &[]));
    assert!(uint(net.result(id).unwrap(), N::OBSERVE).is_some());
    assert_eq!(net.asked["a"], before + 1);
}

#[test]
fn a_client_that_disappears_ends_the_observation() {
    let mut net = Net::new(settings());
    net.server("a", |_| text("0").option(N::OBSERVE, &[]));
    net.send(1, get("coap://a/x").option(N::OBSERVE, &[]));
    net.clients.clear();
    net.change("a", &text("1"));
    net.wait(100_000);
    assert_eq!(net.servers["a"].0.observers().count(), 0);
}

/// Encrypted requests are different each time, also if their visible part is the same.
#[test]
fn encrypted_requests_pass_and_are_not_stored() {
    let mut net = Net::new(settings());
    let mut n = 0;
    net.server("a", move |r| {
        assert!(r.option(N::OSCORE).is_some());
        n += 1;
        text(&n.to_string()).option(N::OSCORE, &[])
    });
    let secret = || {
        request(Code::FETCH, "coap://a/")
            .option(N::OSCORE, &[1, 5])
            .payload(b"same")
    };
    assert_eq!(net.ask(1, secret()).payload, b"1");
    assert_eq!(net.ask(2, secret()).payload, b"2");
}

/// RFC 9175 section 2.3: only the client can say that its request is new.
#[test]
fn the_question_of_the_server_goes_to_the_client() {
    let mut net = Net::new(Settings {
        // This proxy has its own Echo values for its clients.
        endpoint: Settings::default().endpoint,
        ..settings()
    });
    net.server("a", |r| match r.option(N::ECHO) {
        Some(b"fresh") => text(&"y".repeat(3000)),
        None => Response::new(Code::UNAUTHORIZED).option(N::ECHO, b"fresh"),
        other => panic!("the server got a value of the proxy: {other:?}"),
    });
    let r = net.ask(1, get("coap://a/x"));
    assert_eq!((r.code, r.payload.len()), (Code::CONTENT, 3000));
    // This client does not answer, and the proxy does not answer for it.
    let asked = net.asked["a"];
    let request = get("coap://a/y").to_vec().unwrap();
    net.proxy.receive_client(9, &request, net.now);
    net.run();
    assert_eq!(net.asked["a"], asked + 1);
}

/// With a value that the server did not ask for, an old request would look new.
#[test]
fn a_proxy_does_not_say_that_a_request_is_new() {
    // The value from one client does not go into the request of another one.
    let mut net = Net::new(settings());
    net.server("a", |r| {
        assert_eq!(r.option(N::ECHO), None);
        text("0")
            .option(N::OSCORE, &[])
            .option(N::ECHO, b"for later")
    });
    for client in 1..=2 {
        let secret = request(Code::FETCH, "coap://a/").option(N::OSCORE, &[1, client]);
        net.ask(client, secret.option(N::OBSERVE, &[]));
    }
    // Between two blocks of an upload, the server did not run the request yet.
    let mut proxy = Proxy::<u8, String>::new(settings(), 7);
    let upload = request(Code::PUT, "coap://a/x").payload(&[1; 1500]);
    proxy.receive_client(1, &upload.to_vec().unwrap(), 0);
    let Some(Action::Request(id, upload, Some(_))) = proxy.action() else {
        panic!("a request");
    };
    proxy.forward(id, &upload, "a".into(), 0);
    let mut next = || match proxy.action() {
        Some(Action::ToServer(_, bytes)) => {
            let m = Message::parse(&bytes).unwrap();
            let mut more = Message::new(Type::Acknowledgement, Code::CONTINUE, m.message_id.0);
            more.token = m.token.clone();
            more = more
                .option(N::BLOCK1, &[0x0e])
                .option(N::ECHO, b"for later");
            proxy.receive_server("a".into(), &more.to_vec().unwrap(), 0);
            m
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(next().payload.len(), 1024);
    let second = next();
    assert_eq!(second.payload.len(), 1500 - 1024);
    assert!(second.options.iter().all(|(n, _)| *n != N::ECHO));
}

#[test]
fn false_addresses_cannot_start_many_name_lookups() {
    let mut proxy = Proxy::<u8, String>::new(Settings::default(), 7);
    let send = |proxy: &mut Proxy<u8, String>, who: u8, uri: &str, echo: Option<Vec<u8>>| {
        let mut m = get(uri);
        m.message_id.0 = u16::from(who) + if echo.is_some() { 1000 } else { 0 };
        m.options.extend(echo.map(|v| (N::ECHO, v)));
        m.options.sort_by_key(|(n, _)| *n);
        proxy.receive_client(who, &m.to_vec().unwrap(), 0);
        proxy.action().expect("an action")
    };
    let open: Vec<_> = (0..2)
        .map(|who| match send(&mut proxy, who, "coap://slow/", None) {
            Action::Request(id, _, Some(_)) => id,
            other => panic!("{other:?}"),
        })
        .collect();
    let Action::ToClient(2, bytes) = send(&mut proxy, 2, "coap://slow/", None) else {
        panic!("a lookup without a proof");
    };
    let question = Message::parse(&bytes).unwrap();
    assert_eq!(question.code, Code::UNAUTHORIZED);
    let echo = question.options.iter().find(|(n, _)| *n == N::ECHO);
    let echo = echo.unwrap().1.clone();
    let is_request = |a: Action<u8, String>| matches!(a, Action::Request(_, _, Some(_)));
    // The value is only for the address that got it.
    let other = send(&mut proxy, 3, "coap://slow/", Some(echo.clone()));
    assert!(!is_request(other));
    assert!(is_request(send(&mut proxy, 2, "coap://slow/", Some(echo))));
    // An address needs no lookup.
    assert!(is_request(send(&mut proxy, 4, "coap://192.0.2.1/", None)));
    for (id, who) in open.into_iter().zip(5..) {
        proxy.complete(id, &text("done"), 0);
        assert!(matches!(proxy.action(), Some(Action::ToClient(..))));
        assert!(is_request(send(&mut proxy, who, "coap://slow/", None)));
    }
}

#[test]
fn too_many_servers() {
    let few = Settings {
        max_servers: 2,
        ..settings()
    };
    let mut net = Net::new(few);
    net.server("ok", |_| text("ok"));
    net.send(1, get("coap://gone1/"));
    net.send(2, get("coap://gone2/"));
    assert_eq!(
        net.ask(3, get("coap://ok/")).code,
        Code::SERVICE_UNAVAILABLE
    );
    net.wait(100_000);
    assert_eq!(net.ask(3, get("coap://ok/")).payload, b"ok");
}

#[test]
fn a_busy_server_gets_no_more_requests_for_some_time() {
    // RFC 8516, in the client. A client of a proxy can have the address in one option.
    for address in [N::URI_PATH, N::PROXY_URI] {
        busy_server(address);
    }
}

fn busy_server(address: u16) {
    let mut client = Client::new(1, 1000);
    let get = |name: &[u8]| Message::new(Type::Confirmable, Code::GET, 0).option(address, name);
    client.send(get(b"a"), 0);
    let m = Message::parse(&client.transmit().unwrap()).unwrap();
    let mut slow = Message::new(
        Type::Acknowledgement,
        Code::TOO_MANY_REQUESTS,
        m.message_id.0,
    );
    slow.token = m.token;
    slow = slow.option_uint(N::MAX_AGE, 10);
    client.receive(&slow.to_vec().unwrap(), 0);
    assert!(client.event().is_some());
    client.send(get(b"a"), 3_000);
    assert!(client.transmit().is_none());
    let Some(ClientEvent::Response(_, r)) = client.event() else {
        panic!("the client must answer itself");
    };
    assert_eq!(
        (r.code, uint(&r, N::MAX_AGE)),
        (Code::TOO_MANY_REQUESTS, Some(7))
    );
    // Another address, and the same one after the wait.
    client.send(get(b"b"), 3_000);
    assert!(client.transmit().is_some());
    let mut client2 = Client::new(1, 1000).nstart(2);
    client2.send(get(b"a"), 0);
    let _ = client2.transmit();
    client.send(get(b"a"), 10_000);
    client.poll(200_000);
    assert!(client.transmit().is_some());
}

#[test]
fn addresses() {
    for (text, normal) in [
        ("coap://h", "coap://h/"),
        ("COAP://H:/a", "coap://h/a"),
        ("coap://h/a/./b/../c", "coap://h/a/c"),
        ("coap://h/a/..", "coap://h/"),
        ("coap://h/../../a/", "coap://h/a/"),
        ("coap://h//", "coap://h//"),
        ("coap://h?a&b", "coap://h/?a&b"),
        (
            "coap://[2001:DB8:0::1]:61616/x",
            "coap://[2001:db8::1]:61616/x",
        ),
        ("coap://h/%7Euser/%2f", "coap://h/~user/%2F"),
        ("coaps+ws://h/", "coaps+ws://h/"),
    ] {
        let uri = Uri::parse(text).expect(text);
        assert_eq!(uri.to_string(), normal, "{text}");
        assert_eq!(Uri::parse(normal).unwrap(), uri);
    }
    for wrong in [
        "",
        "h",
        "/a",
        "coap:h",
        "coap://",
        "coap:///a",
        "coap://h:x/",
        "coap://h:70000/",
        "coap://h:-1/",
        "coap://u@h/",
        "coap://[::1/",
        "coap://[x]/",
        "coap://[::1]x/",
        "coap://h/%",
        "coap://h/%4",
        "coap://h/%zz",
        "coap://h/%ff",
        "coap://h/a b",
        "coap://h/é",
        "coap://h/#",
        "coap://h%2fx/",
        "coap://h%00/",
        "1coap://h/",
        "coap://a:1:2/",
        "coap://h/%2E%2E/",
        "coap://h/a/%2e",
    ] {
        assert!(Uri::parse(wrong).is_err(), "{wrong}");
    }
    assert!(Uri::parse(&format!("coap://h/{}", "a".repeat(256))).is_err());
}

#[test]
fn internal_addresses() {
    for ip in [
        "127.0.0.1",
        "0.0.0.0",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.1.187",
        "255.255.255.255",
        "198.18.0.1",
        "::",
        "::1",
        "fe80::1",
        "fd00::1",
        "ff02::fd",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "2002:7f00:1::",
        "2001:db8::1",
        "64:ff9b:1::1",
    ] {
        assert!(is_internal(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "1.1.1.1",
        "172.32.0.1",
        "100.128.0.1",
        "2606:4700::1111",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
    ] {
        assert!(!is_internal(ip.parse().unwrap()), "{ip}");
    }
}

proptest! {
    #[test]
    fn an_address_survives_text_and_options(
        host in "[a-z]([a-z0-9-]{0,8}[a-z0-9])?|10\\.0\\.0\\.1|2001:db8::1",
        port: Option<u16>,
        path in prop::collection::vec("\\PC{0,6}", 0..4),
        query in prop::collection::vec("\\PC{0,6}", 0..3),
    ) {
        let dots = path.iter().any(|s| s == "." || s == "..");
        prop_assume!(!dots && path != [""]);
        let uri = Uri { scheme: "coap".into(), host, port, path, query };
        prop_assert_eq!(Uri::parse(&uri.to_string()), Ok(uri.clone()));

        // The proxy finds the same address in the options.
        let mut proxy = Proxy::<u8, u8>::new(settings(), 1);
        let mut m = Message::new(Type::Confirmable, Code::GET, 1);
        m.options = uri.proxy_options();
        proxy.receive_client(1, &m.to_vec().unwrap(), 0);
        let Some(Action::Request(_, request, Some(found))) = proxy.action() else {
            return Err(TestCaseError::fail("no request"));
        };
        prop_assert_eq!(request.path(), uri.path.clone());
        prop_assert_eq!(found, uri);
    }
}

/// A smaller Hop-Limit can be a loop, so that request goes to the server too. All but the newest
/// observation stayed at the server for ever.
#[test]
fn observations_with_different_hop_limits_all_end() {
    let mut net = Net::new(settings());
    net.server("a", |_| text("0").option(N::OBSERVE, &[]));
    for round in 0..20 {
        let ask = |hops: u32| {
            let id = round * 3 + hops as u16;
            let m = Message::new(Type::Confirmable, Code::GET, id).token(&[hops as u8]);
            let m = m.option(N::PROXY_URI, b"coap://a/x");
            m.option_uint(N::HOP_LIMIT, hops)
        };
        // They arrive together, before the server answers.
        for hops in [12, 11, 10] {
            let m = ask(hops).option(N::OBSERVE, &[]);
            net.proxy.receive_client(1, &m.to_vec().unwrap(), net.now);
        }
        let mut asked = Vec::new();
        while let Some(action) = net.proxy.action() {
            match action {
                Action::Request(id, request, Some(uri)) => {
                    net.proxy.forward(id, &request, uri.host, net.now);
                }
                Action::ToServer(name, bytes) => asked.push((name, bytes)),
                _ => {}
            }
        }
        for (name, bytes) in asked {
            let server = &mut net.servers.get_mut(&name).unwrap().0;
            if let Event::Request(id, _) = server.receive(0, &bytes, net.now) {
                let r = text("0").option(N::OBSERVE, &[]);
                let (_, bytes) = server.complete(id, &r, net.now).unwrap();
                net.proxy.receive_server(name, &bytes, net.now);
            }
        }
        net.run();
        assert_eq!(net.servers["a"].0.observers().count(), 1);
        for hops in [12, 11, 10] {
            let mut m = ask(hops).option(N::OBSERVE, &[1]);
            m.message_id.0 += 1000;
            net.proxy.receive_client(1, &m.to_vec().unwrap(), net.now);
        }
        net.run();
        net.now += 1000;
        net.proxy.poll(net.now);
        net.run();
        assert_eq!(net.servers["a"].0.observers().count(), 0, "round {round}");
    }
}

/// A server that starts again forgets its observers. The proxy is a client of it, so it must observe
/// again when the state is older than Max-Age (RFC 7641 sections 3.3.1 and 5).
#[test]
fn an_observation_goes_on_after_the_server_starts_again() {
    let mut net = Net::new(settings());
    let observe = || get("coap://a/x").option(N::OBSERVE, &[]);
    net.careful_server("a", |_| text("1").option(N::OBSERVE, &[]));
    net.send(1, observe());
    let other = net.send(2, observe());
    net.careful_server("a", |_| text("2").option(N::OBSERVE, &[]));
    net.wait(60_000);
    let id = net.send(1, observe());
    assert_eq!(net.result(id).unwrap().payload, b"2");
    assert_eq!(net.servers["a"].0.observers().count(), 1);
    net.change("a", &text("3"));
    assert_eq!(net.result(id).unwrap().payload, b"3");
    assert_eq!(net.result(other).unwrap().payload, b"3");
}

#[test]
fn lookups_that_the_program_drops_do_not_block_names() {
    let mut proxy = Proxy::<u8, String>::new(Settings::default(), 7);
    let send = |proxy: &mut Proxy<u8, String>, who: u8, now: u64| {
        let mut m = get("coap://slow/");
        m.message_id.0 = u16::from(who);
        proxy.receive_client(who, &m.to_vec().unwrap(), now);
        proxy.action().expect("an action")
    };
    // The program never answers these two, for example after its own DNS timeout.
    for who in 0..2 {
        assert!(matches!(
            send(&mut proxy, who, 0),
            Action::Request(_, _, Some(_))
        ));
    }
    // The endpoint forgets them after EXCHANGE_LIFETIME. Then other clients can look up names again.
    let later = 400_000;
    proxy.poll(later);
    while proxy.action().is_some() {}
    let next = send(&mut proxy, 2, later);
    assert!(matches!(next, Action::Request(_, _, Some(_))), "{next:?}");
}
