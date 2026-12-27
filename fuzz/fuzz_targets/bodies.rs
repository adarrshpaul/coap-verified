//! Encrypted requests with large bodies in both directions, over a network that loses, repeats and
//! mixes messages. The fuzzer chooses the sizes and what the network does. Each command runs one
//! time at most, and each body that arrives is exact.
#![no_main]
use std::collections::VecDeque;

use coap_verified::client::{Client, ClientEvent, RequestId};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::oscore::{Binding, Context};
use coap_verified::server::{Policy, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

const JOBS: usize = 24;
/// How many large answers the server keeps.
const KEPT: usize = 8;
// Around each limit: one block inside (512), one block outside (1024), and many blocks.
const SIZES: [usize; 12] = [
    0, 1, 511, 512, 513, 1000, 1023, 1024, 1025, 1100, 3000, 9000,
];

fn body(seed: usize, size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 7 + i / 256 + seed) as u8).collect()
}

struct Job {
    code: Code,
    up: usize,
    down: usize,
    id: RequestId,
    binding: Binding,
    got: Vec<u8>,
    runs: usize,
    /// `Some(true)`: the full answer is here.
    end: Option<bool>,
    /// How many requests there were before the newest one of this job.
    at: usize,
    /// The replay window has 32 places. A large upload arrives late, and then it can be too old.
    late: bool,
}

struct Net {
    now: u64,
    asked: usize,
    client: Client,
    device: Context,
    endpoint: Endpoint<u8>,
    server: Context,
    jobs: Vec<Job>,
    /// The commands with a large answer, in the order in which they ran.
    large: Vec<usize>,
    /// `true`: to the server.
    wire: VecDeque<(bool, Vec<u8>)>,
}

impl Net {
    fn ask(
        &mut self,
        code: Code,
        job: usize,
        payload: &[u8],
        more: &[(u16, Vec<u8>)],
    ) -> (RequestId, Binding) {
        let mut m = Message::new(Type::Confirmable, code, 0)
            .option(N::URI_PATH, &[b'a' + job as u8])
            .payload(payload);
        m.options.extend_from_slice(more);
        let (m, binding) = self.device.protect_request(&m).unwrap();
        self.asked += 1;
        (self.client.send(m, self.now), binding)
    }

    fn start(&mut self, choice: u8, sizes: u8) {
        let number = self.jobs.len();
        let code = [Code::GET, Code::POST, Code::PUT, Code::DELETE][usize::from(choice % 4)];
        let up = match code {
            Code::POST | Code::PUT => SIZES[usize::from(sizes >> 4) % SIZES.len()],
            _ => 0,
        };
        let down = SIZES[usize::from(sizes & 15) % SIZES.len()];
        let (id, binding) = self.ask(code, number, &body(number, up), &[]);
        let (got, runs, end) = (Vec::new(), 0, None);
        self.jobs.push(Job {
            code,
            up,
            down,
            id,
            binding,
            got,
            runs,
            end,
            at: self.asked,
            late: false,
        });
    }

    fn deliver(&mut self, to_server: bool, bytes: &[u8]) {
        if !to_server {
            return self.client.receive(bytes, self.now);
        }
        match self.endpoint.receive(1, bytes, self.now) {
            Event::None => {}
            Event::Send(reply) => self.wire.push_back((false, reply)),
            Event::Request(id, outer) => {
                let reply = match self.server.open(&outer, &Policy::default()) {
                    Ok((inner, mut binding)) => {
                        let number = usize::from(inner.option(N::URI_PATH).unwrap()[0] - b'a');
                        let job = &mut self.jobs[number];
                        assert_eq!(inner.payload, body(number, job.up), "a damaged upload");
                        job.runs += 1;
                        if job.code != Code::GET {
                            assert_eq!(job.runs, 1, "a command ran two times");
                            if job.down > 512 {
                                self.large.push(number);
                            }
                        }
                        let r = Response::content(0, &body(number + 100, job.down));
                        self.server.seal(&mut binding, &r)
                    }
                    Err(reply) => reply,
                };
                if let Some((_, bytes)) = self.endpoint.complete(id, &reply, self.now) {
                    self.wire.push_back((false, bytes));
                }
            }
        }
    }

    /// Everything that the two sides want to do now.
    fn settle(&mut self) {
        while let Some(event) = self.client.event() {
            let (id, answer) = match event {
                ClientEvent::Response(id, r) => (id, Some(r)),
                ClientEvent::Rejected(id) | ClientEvent::Failed(id) | ClientEvent::TimedOut(id) => {
                    (id, None)
                }
                ClientEvent::Stale(_) => continue,
            };
            let number = self
                .jobs
                .iter()
                .position(|j| j.id == id)
                .expect("an unknown request");
            let job = &mut self.jobs[number];
            assert!(job.end.is_none(), "an event after the end");
            let answer = answer.and_then(|r| {
                self.device
                    .unprotect_response(&mut job.binding, &r.into())
                    .ok()
            });
            if matches!(&answer, Some(m) if m.code == Code::REQUEST_ENTITY_INCOMPLETE) {
                // A command that ran keeps its answer, until there are too many newer ones.
                let at = self
                    .large
                    .iter()
                    .position(|n| *n == number)
                    .expect("it ran");
                assert!(self.large.len() - 1 - at >= KEPT, "the answer is gone");
            }
            let Some(m) = answer.filter(|m| m.code.class == 2) else {
                job.end = Some(false);
                job.late = self.asked - job.at >= 32;
                continue;
            };
            job.got.extend_from_slice(&m.payload);
            let find = |n| m.options.iter().find(|o| o.0 == n).cloned();
            let block = find(N::BLOCK2).map_or(0, |(_, v)| {
                v.iter().fold(0, |n, b| n << 8 | usize::from(*b))
            });
            if block & 8 == 0 {
                assert_eq!(job.got, body(number + 100, job.down), "a damaged answer");
                job.end = Some(true);
                continue;
            }
            let next = ((block >> 4) + 1) << 4 | (block & 7);
            let value = next
                .to_be_bytes()
                .into_iter()
                .skip_while(|b| *b == 0)
                .collect();
            let mut more = vec![(N::BLOCK2, value)];
            more.extend(find(N::ETAG));
            let code = job.code;
            let (id, binding) = self.ask(code, number, &[], &more);
            let job = &mut self.jobs[number];
            (job.id, job.binding, job.at) = (id, binding, self.asked);
        }
        while let Some(bytes) = self.client.transmit() {
            self.wire.push_back((true, bytes));
        }
    }

    fn wait(&mut self, ms: u64) {
        self.now += ms;
        self.client.poll(self.now);
        for (_, bytes) in self.endpoint.poll(self.now) {
            self.wire.push_back((false, bytes));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((setup, mut rest)) = data.split_first() else {
        return;
    };
    let config = Config {
        verify_addresses: setup & 1 == 1,
        policy: Policy {
            recognize: vec![N::OSCORE],
            ..Policy::default()
        },
        ..Config::default()
    };
    let keys = |own, peer| Context::new(&[7; 16], b"", own, peer, None).unwrap();
    let mut net = Net {
        now: 0,
        asked: 0,
        client: Client::new(1, 100_000).nstart(usize::from(setup >> 1 & 7) + 1),
        device: keys(b"c", b"s"),
        endpoint: Endpoint::new(config, 9),
        server: keys(b"s", b"c"),
        jobs: Vec::new(),
        large: Vec::new(),
        wire: VecDeque::new(),
    };
    // The network did nothing bad.
    let mut calm = true;
    while let [what, value, tail @ ..] = rest {
        rest = tail;
        match what % 8 {
            0 | 1 if net.jobs.len() < JOBS => net.start(what >> 3, *value),
            2 => {
                calm = false;
                net.wait(u64::from(*value) * 100);
            }
            kind if !net.wire.is_empty() => {
                // Most messages arrive in their order.
                let at = if what >> 3 < 24 {
                    0
                } else {
                    usize::from(*value) % net.wire.len()
                };
                calm &= at == 0 && kind > 4;
                let (to, bytes) = net.wire[at].clone();
                if kind != 3 {
                    net.wire.remove(at);
                }
                if kind != 4 {
                    net.deliver(to, &bytes);
                }
            }
            _ => {}
        }
        net.settle();
    }
    // Now the network is good, so each request ends.
    for _ in 0..20_000 {
        if let Some((to, bytes)) = net.wire.pop_front() {
            net.deliver(to, &bytes);
        } else if net.jobs.iter().all(|j| j.end.is_some()) {
            break;
        } else {
            let at = [net.client.next_deadline(), net.endpoint.next_deadline()];
            let at = at
                .into_iter()
                .flatten()
                .min()
                .expect("a request that never ends");
            net.wait(at.saturating_sub(net.now).max(1));
        }
        net.settle();
    }
    for (i, job) in net.jobs.iter().enumerate() {
        let end = job.end.expect("a request that never ends");
        assert!(
            !calm || end || job.late || net.large.len() > KEPT,
            "request {i} failed on a good network"
        );
    }
});
