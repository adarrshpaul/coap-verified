//! The resources of the ETSI CoAP plugtest, for the checker of Eclipse Californium.
//! `tests/interop/etsi.py` runs it.
//!
//! The ETSI test list is older than RFC 9175, so its clients cannot prove their address. This
//! server switches the address check off. Do not copy that line.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, OptionNumber as N};

/// Path and attributes.
const LINKS: [(&str, &[(&str, &str)]); 7] = [
    ("/link1", &[("rt", "Type1 Type2"), ("if", "If1")]),
    ("/link2", &[("rt", "Type2 Type3"), ("if", "If2")]),
    ("/link3", &[("rt", "Type1 Type3"), ("if", "foo")]),
    ("/large", &[("rt", "block"), ("sz", "1280")]),
    ("/obs", &[("rt", "observe"), ("obs", "")]),
    ("/path", &[("ct", "40")]),
    ("/test", &[("ct", "0")]),
];

/// The filter of RFC 6690 section 4.1.
fn discover(query: &[String]) -> Response {
    let filter = query.first().and_then(|q| q.split_once('='));
    let matches = |value: &str, wanted: &str| match wanted.strip_suffix('*') {
        Some(prefix) => value.starts_with(prefix),
        None => value == wanted,
    };
    let shown = LINKS.iter().filter(|(path, attributes)| match filter {
        None => true,
        Some(("href", wanted)) => matches(path, wanted),
        Some((name, wanted)) => attributes
            .iter()
            .filter(|(n, _)| *n == name)
            .any(|(_, v)| v.split(' ').any(|v| matches(v, wanted))),
    });
    let text: Vec<String> = shown
        .map(|(path, attributes)| {
            let attribute = |(n, v): &(&str, &str)| match *v {
                "" => format!(";{n}"),
                v => format!(";{n}=\"{v}\""),
            };
            format!(
                "<{path}>{}",
                attributes.iter().map(attribute).collect::<String>()
            )
        })
        .collect();
    Response::content(40, text.join(",").as_bytes())
}

struct State {
    validate: (Vec<u8>, u32),
    created: bool,
    observed: Vec<u8>,
    observed_format: u32,
    ticks: u32,
    uploaded: Vec<u8>,
    /// Sent to all observers now.
    notify: Option<Response>,
    forget_observers: bool,
}

impl State {
    fn observed(&self) -> Response {
        let mut body = self.observed.clone();
        if body.is_empty() {
            body = format!("tick {}", self.ticks).into_bytes();
        }
        Response::new(Code::CONTENT)
            .option_uint(N::CONTENT_FORMAT, self.observed_format)
            .option_uint(N::OBSERVE, 0)
            .option_uint(N::MAX_AGE, 2)
            .payload(&body)
    }

    fn handle(&mut self, r: &Request) -> Response {
        let path = r.path();
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        let ok = |text: &str| Response::content(0, text.as_bytes());
        match (r.method, path.as_slice()) {
            (Code::GET, [".well-known", "core"]) => discover(&r.query()),
            (Code::GET, ["test" | "separate"]) | (Code::GET, ["seg1", "seg2", "seg3"]) => {
                ok("hello")
            }
            (Code::PUT, ["test"]) => Response::new(Code::CHANGED),
            (Code::POST, ["test"]) => Response::new(Code::CREATED)
                .option(N::LOCATION_PATH, b"location1")
                .option(N::LOCATION_PATH, b"location2")
                .option(N::LOCATION_PATH, b"location3"),
            (Code::DELETE, ["test"]) => Response::new(Code::DELETED),
            (Code::GET, ["query"]) => ok(&format!("query: {}", r.query().join("&"))),
            (Code::POST, ["location-query"]) => Response::new(Code::CREATED)
                .option(N::LOCATION_QUERY, b"first=1")
                .option(N::LOCATION_QUERY, b"second=2"),
            (Code::GET, ["multi-format"]) => match r.option_uint(N::ACCEPT) {
                None | Some(0) => ok("hello"),
                Some(41) => Response::content(41, b"<text>hello</text>"),
                Some(50) => Response::content(50, br#"{"text":"hello"}"#),
                Some(60) => Response::content(60, b"\xa1\x64text\x65hello"),
                Some(_) => Response::error(Code::NOT_ACCEPTABLE, "text, XML, JSON or CBOR"),
            },
            (Code::GET, ["validate"]) => {
                let etag = self.validate.1.to_be_bytes();
                if r.option(N::ETAG) == Some(&etag) {
                    return Response::new(Code::VALID).option(N::ETAG, &etag);
                }
                Response::content(0, &self.validate.0).option(N::ETAG, &etag)
            }
            (Code::PUT, ["validate"]) => {
                let etag = self.validate.1.to_be_bytes();
                if r.option(N::IF_MATCH).is_some_and(|given| given != etag) {
                    return Response::new(Code::PRECONDITION_FAILED);
                }
                self.validate = (r.payload.clone(), self.validate.1 + 1);
                Response::new(Code::CHANGED)
                    .option_uint(N::CONTENT_FORMAT, 0)
                    .payload(b"changed")
            }
            (Code::PUT, ["create1"]) => {
                if self.created && r.option(N::IF_NONE_MATCH).is_some() {
                    return Response::new(Code::PRECONDITION_FAILED);
                }
                self.created = true;
                Response::new(Code::CREATED)
            }
            (Code::GET, ["large"]) => Response::content(0, &[b'x'; 1280]),
            (Code::PUT, ["large-update"]) => {
                self.uploaded.clone_from(&r.payload);
                Response::new(Code::CHANGED)
            }
            (Code::GET, ["large-update"]) => Response::content(0, &self.uploaded),
            (Code::POST, ["large-create"]) => {
                Response::new(Code::CREATED).option(N::LOCATION_PATH, b"large-update")
            }
            (Code::POST, ["large-post"]) => Response::new(Code::CHANGED)
                .option_uint(N::CONTENT_FORMAT, 0)
                .payload(&r.payload.to_ascii_uppercase()),
            (Code::GET, ["path"]) => Response::content(40, b"</path/sub1>,</path/sub2>"),
            (Code::GET, ["path", sub]) => ok(sub),
            (Code::GET, ["obs" | "obs-non"]) => self.observed(),
            (Code::DELETE, ["obs"]) => {
                self.notify = Some(Response::new(Code::NOT_FOUND));
                self.observed.clear();
                Response::new(Code::DELETED)
            }
            (Code::PUT, ["obs"]) => {
                let format = r.option_uint(N::CONTENT_FORMAT).unwrap_or(0);
                if format != self.observed_format {
                    // RFC 7641 section 4.2: the format of an observation cannot change.
                    self.observed_format = format;
                    self.notify = Some(Response::new(Code::NOT_ACCEPTABLE));
                }
                self.observed.clone_from(&r.payload);
                self.notify.get_or_insert(self.observed());
                Response::new(Code::CHANGED)
            }
            (Code::POST, ["obs-reset"]) => {
                self.forget_observers = true;
                Response::new(Code::CHANGED)
            }
            _ => Response::error(Code::NOT_FOUND, "no such resource"),
        }
    }
}

fn main() -> std::io::Result<()> {
    let address = std::env::args().nth(1).unwrap_or("127.0.0.1:5683".into());
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let config = Config {
        verify_addresses: false,
        max_observers: 100,
        ack_delay_ms: 200,
        policy: Policy {
            recognize: vec![N::IF_MATCH, N::IF_NONE_MATCH],
            // The checker wants blocks of 64 bytes.
            block_szx: Some(2),
            ..Policy::default()
        },
        ..Config::default()
    };
    let mut endpoint = Endpoint::<SocketAddr>::new(config, 1);
    let mut state = State {
        validate: (b"first".to_vec(), 1),
        created: false,
        observed: Vec::new(),
        observed_format: 0,
        ticks: 0,
        uploaded: Vec::new(),
        notify: None,
        forget_observers: false,
    };
    let start = Instant::now();
    let mut slow: Vec<(u64, ExchangeId, Response)> = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let now = start.elapsed().as_millis() as u64;
        let mut out = endpoint.poll(now);
        let (due, later): (Vec<_>, _) = slow.into_iter().partition(|s| s.0 <= now);
        slow = later;
        for (_, id, response) in due {
            out.extend(endpoint.complete(id, &response, now));
        }
        if now / 1500 > u64::from(state.ticks) {
            state.ticks += 1;
            state.notify.get_or_insert(state.observed());
        }
        let observers: Vec<_> = endpoint.observers().map(|(id, ..)| id).collect();
        if std::mem::take(&mut state.forget_observers) {
            observers.iter().for_each(|id| endpoint.cancel(*id));
        } else if let Some(response) = state.notify.take() {
            out.extend(
                observers
                    .iter()
                    .filter_map(|id| endpoint.notify(*id, &response, now)),
            );
        }
        for (peer, bytes) in out {
            socket.send_to(&bytes, peer)?;
        }
        socket.set_read_timeout(Some(Duration::from_millis(20)))?;
        let Ok((len, peer)) = socket.recv_from(&mut buf) else {
            continue;
        };
        match endpoint.receive(peer, &buf[..len], now) {
            Event::None => {}
            Event::Send(bytes) => {
                socket.send_to(&bytes, peer)?;
            }
            Event::Request(id, request) => {
                let response = state.handle(&request);
                if request.path() == ["separate"] {
                    // Later than the empty acknowledgement.
                    slow.push((now + 600, id, response));
                } else if let Some((peer, bytes)) = endpoint.complete(id, &response, now) {
                    socket.send_to(&bytes, peer)?;
                }
            }
        }
    }
}
