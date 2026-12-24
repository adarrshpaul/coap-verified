//! A small test server that follows the resource names of the ETSI CoAP#4 test list.
#![allow(dead_code)]

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::server::{Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

pub type Peer = u16;

pub fn large() -> Vec<u8> {
    // Contains 0xFF, which must never be read as a payload marker.
    (0..3000u32).map(|i| (i % 256) as u8).collect()
}

pub fn handle(r: &Request) -> Response {
    let path = r.path();
    let path: Vec<_> = path.iter().map(String::as_str).collect();
    match (r.method, path.as_slice()) {
        (Code::GET, ["test"]) => Response::content(0, b"test body"),
        (Code::GET, ["seg1", "seg2", "seg3"]) => Response::content(0, b"deep"),
        (Code::GET, ["query"]) => Response::content(0, r.query().join("&").as_bytes()),
        (Code::GET, ["large"]) => Response::content(42, &large()),
        (Code::PUT, ["create1"]) if r.option(N::IF_NONE_MATCH).is_some() => {
            Response::new(Code::PRECONDITION_FAILED)
        }
        (Code::PUT, _) => Response::new(Code::CHANGED),
        (Code::POST, ["location-query"]) => Response::new(Code::CREATED)
            .option(N::LOCATION_QUERY, b"first=1")
            .option(N::LOCATION_QUERY, b"second=2"),
        (Code::POST, ["test"]) => Response::new(Code::CREATED)
            .option(N::LOCATION_PATH, b"location1")
            .option(N::LOCATION_PATH, b"location2"),
        (Code::POST, ["large-post"]) => {
            let mut body = r.payload.clone();
            body.reverse();
            Response::new(Code::CHANGED).payload(&body)
        }
        (Code::DELETE, ["test"]) => Response::new(Code::DELETED),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

/// Settings for tests of other rules: the peers have proved their address.
pub fn trusted() -> Config {
    Config {
        verify_addresses: false,
        ..Config::default()
    }
}

pub struct Server {
    pub endpoint: Endpoint<Peer>,
    pub calls: usize,
}

impl Server {
    pub fn new(config: Config) -> Self {
        Self {
            endpoint: Endpoint::new(config, 0x1234_5678_9abc),
            calls: 0,
        }
    }

    /// Sends one datagram and runs the handler at once.
    pub fn send(&mut self, bytes: &[u8], now: u64) -> Option<Message> {
        match self.endpoint.receive(1, bytes, now) {
            Event::None => None,
            Event::Send(b) => Some(Message::parse(&b).unwrap()),
            Event::Request(id, r) => {
                self.calls += 1;
                // None: the client does not want this response (RFC 7967).
                let (_, b) = self.endpoint.complete(id, &handle(&r), now)?;
                Some(Message::parse(&b).unwrap())
            }
        }
    }

    pub fn ask(&mut self, m: Message) -> Message {
        self.send(&m.to_vec().unwrap(), 0).expect("a response")
    }

    /// Sends a request and leaves the handler running.
    pub fn start(&mut self, m: Message, now: u64) -> (ExchangeId, Request) {
        match self.endpoint.receive(1, &m.to_vec().unwrap(), now) {
            Event::Request(id, r) => (id, r),
            e => panic!("expected a request, got {e:?}"),
        }
    }
}

pub fn request(t: Type, code: Code, mid: u16, path: &str) -> Message {
    path.split('/').fold(
        Message::new(t, code, mid).token(&[0xc0, mid as u8]),
        |m, s| m.option(N::URI_PATH, s.as_bytes()),
    )
}

pub fn con(code: Code, mid: u16, path: &str) -> Message {
    request(Type::Confirmable, code, mid, path)
}

pub fn find(m: &Message, number: u16) -> Vec<&[u8]> {
    m.options
        .iter()
        .filter(|(n, _)| *n == number)
        .map(|(_, v)| v.as_slice())
        .collect()
}
