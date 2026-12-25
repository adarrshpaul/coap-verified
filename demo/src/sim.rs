//! One incident, repeatable from a number: a phone opens and locks a door with OSCORE, somebody
//! records the messages, the lock loses power, and the recording is sent again.
//!
//! `state_saved` is the only difference between the two runs. With it, the lock keeps its OSCORE
//! state as RFC 8613 appendix B.1 says. Without it, the lock starts again with an empty replay
//! window. That is a wrong use of the library, and it is how our own first example worked.

use std::collections::{BTreeMap, HashSet};

use coap_verified::client::{Client, ClientEvent};
use coap_verified::endpoint::{Config, Endpoint, Event};
use coap_verified::oscore::{Binding, Context, State};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

use crate::{hex, quote};

/// What the checker tests after each event.
pub const PROPERTY: &str = "no request is accepted twice";
pub const RULE: &str = "RFC 8613, section 7.4 and appendix B.1";

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub seed: u32,
    /// Percent of packets that the network loses.
    pub loss: u8,
    /// Percent of packets that arrive up to 3 seconds late, behind newer ones.
    pub late: u8,
    pub state_saved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Virtual milliseconds.
    pub at: u64,
    pub who: &'static str,
    pub what: String,
    pub bytes: Vec<u8>,
    /// The lock after this step: the next sequence number that it expects, how many commands
    /// ran, and the door.
    pub expects: u64,
    pub ran: u32,
    pub open: bool,
    /// This step breaks [`PROPERTY`].
    pub broken: bool,
}

#[derive(Debug)]
pub struct Trace {
    pub settings: Settings,
    pub steps: Vec<Step>,
    pub lost: u32,
    pub delayed: u32,
    /// The packet that the attacker recorded, and the number that it repeats.
    pub recorded: Vec<u8>,
    pub number: u64,
}

impl Trace {
    pub fn broken_at(&self) -> Option<usize> {
        self.steps.iter().position(|s| s.broken)
    }

    pub fn to_json(&self) -> String {
        let steps: Vec<String> = self
            .steps
            .iter()
            .map(|s| {
                format!(
                    r#"{{"at":{},"who":{},"what":{},"hex":"{}","expects":{},"ran":{},"open":{},"broken":{}}}"#,
                    s.at,
                    quote(s.who),
                    quote(&s.what),
                    hex(&s.bytes),
                    s.expects,
                    s.ran,
                    s.open,
                    s.broken
                )
            })
            .collect();
        format!(
            r#"{{"property":{},"rule":{},"seed":{},"loss":{},"late":{},"state_saved":{},"lost":{},"delayed":{},"recorded":"{}","number":{},"broken_at":{},"steps":[{}]}}"#,
            quote(PROPERTY),
            quote(RULE),
            self.settings.seed,
            self.settings.loss,
            self.settings.late,
            self.settings.state_saved,
            self.lost,
            self.delayed,
            hex(&self.recorded),
            self.number,
            self.broken_at().map_or("null".into(), |i| i.to_string()),
            steps.join(",")
        )
    }
}

/// The first step at which two runs differ.
pub fn divergence(a: &Trace, b: &Trace) -> Option<usize> {
    let same = |(x, y): (&Step, &Step)| x == y;
    let i = a
        .steps
        .iter()
        .zip(&b.steps)
        .take_while(|p| same(*p))
        .count();
    (i < a.steps.len() || i < b.steps.len()).then_some(i)
}

/// SplitMix64. The number `n` for a seed is always the same, so two runs meet the same network.
fn random(seed: u32, n: u64) -> u64 {
    let mut z =
        (u64::from(seed) << 32 | 0x5eed).wrapping_add(n.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

const PHONE: u16 = 1;
const ATTACKER: u16 = 2;

enum Job {
    ToLock(u16, Vec<u8>),
    ToPhone(Vec<u8>),
    /// The next line of the script.
    Next,
}

/// What happens, in this order. The phone waits for its answer before the next line.
const SCRIPT: [Act; 8] = [
    Act::Unlock,
    Act::Lock,
    Act::Unlock,
    Act::Lock,
    Act::PowerLoss,
    Act::Replay,
    Act::Unlock,
    Act::Lock,
];

#[derive(Clone, Copy, PartialEq)]
enum Act {
    Unlock,
    Lock,
    PowerLoss,
    Replay,
}

fn keys(me: &[u8], other: &[u8]) -> Context {
    // Fixed keys: the run must be repeatable. A real device has a random secret.
    Context::new(&[7; 16], b"salt", me, other, None).expect("the IDs are valid")
}

fn policy() -> Policy {
    Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    }
}

fn endpoint(seed: u32, boot: u64) -> Endpoint<u16> {
    let config = Config {
        policy: policy(),
        // OSCORE proves the sender here. The replay window is the subject of this run.
        verify_addresses: false,
        ..Config::default()
    };
    Endpoint::new(config, random(seed, 1_000_000 + boot).into())
}

struct World {
    settings: Settings,
    now: u64,
    jobs: BTreeMap<(u64, u64), Job>,
    count: u64,
    client: Client,
    phone: Context,
    waiting: Option<(Binding, &'static [u8])>,
    lock: Endpoint<u16>,
    device: Context,
    /// The permanent memory of the lock.
    saved: State,
    accepted: HashSet<Vec<u8>>,
    line: usize,
    trace: Trace,
    ran: u32,
    open: bool,
}

pub fn run(settings: Settings) -> Trace {
    let seed = settings.seed;
    let mut w = World {
        settings,
        now: 0,
        jobs: BTreeMap::from([((1000, 0), Job::Next)]),
        count: 0,
        client: Client::new(random(seed, 999_999), 1024),
        phone: keys(b"phone", b"lock"),
        waiting: None,
        lock: endpoint(seed, 0),
        device: keys(b"lock", b"phone"),
        saved: State::default(),
        accepted: HashSet::new(),
        line: 0,
        trace: Trace {
            settings,
            steps: Vec::new(),
            lost: 0,
            delayed: 0,
            recorded: Vec::new(),
            number: 0,
        },
        ran: 0,
        open: false,
    };
    w.saved = w.device.reserve(8);
    while w.advance() {}
    w.trace
}

impl World {
    fn note(&mut self, who: &'static str, what: impl Into<String>, bytes: &[u8]) {
        self.trace.steps.push(Step {
            at: self.now,
            who,
            what: what.into(),
            bytes: bytes.to_vec(),
            expects: self.device.state().received,
            ran: self.ran,
            open: self.open,
            broken: false,
        });
    }

    fn later(&mut self, delay: u64, job: Job) {
        self.count += 1;
        self.jobs.insert((self.now + delay, self.count), job);
    }

    /// The network decides from the seed and the number of the packet.
    fn transmit(&mut self, who: &'static str, what: &str, bytes: Vec<u8>, job: fn(Vec<u8>) -> Job) {
        let fate = random(self.settings.seed, self.count);
        let (loss, late) = (u64::from(self.settings.loss), u64::from(self.settings.late));
        let delay = 20 + (fate >> 8) % 80;
        if fate % 100 < loss {
            self.trace.lost += 1;
            self.count += 1;
            self.note(who, format!("{what}: lost"), &bytes);
        } else if (fate >> 32) % 100 < late {
            self.trace.delayed += 1;
            let delay = delay + 1000 + (fate >> 16) % 2000;
            self.note(who, format!("{what}: {delay} ms late"), &bytes);
            self.later(delay, job(bytes));
        } else {
            self.note(who, what, &bytes);
            self.later(delay, job(bytes));
        }
    }

    /// One event. False at the end.
    fn advance(&mut self) -> bool {
        let timers = [self.client.next_deadline(), self.lock.next_deadline()];
        // The timer of the lock also forgets old exchanges. Nobody waits for that at the end.
        let timer = match self.waiting {
            Some(_) => timers.into_iter().flatten().min(),
            None => None,
        };
        let job = self.jobs.keys().next().map(|k| k.0);
        match (job, timer) {
            (None, None) => return false,
            (Some(at), t) if t.is_none_or(|t| at <= t) => {
                self.now = at;
                match self.jobs.pop_first().expect("there is a job").1 {
                    Job::ToLock(from, bytes) => self.lock_receives(from, &bytes),
                    Job::ToPhone(bytes) => self.phone_receives(&bytes),
                    Job::Next => self.next_line(),
                }
            }
            (_, t) => {
                self.now = self.now.max(t.expect("there is a timer"));
                self.client.poll(self.now);
                for (_, bytes) in self.lock.poll(self.now) {
                    self.transmit("lock", "answer again", bytes, Job::ToPhone);
                }
                self.phone_works("command again");
            }
        }
        true
    }

    fn next_line(&mut self) {
        let Some(&act) = SCRIPT.get(self.line) else {
            return;
        };
        self.line += 1;
        match act {
            Act::Unlock => self.command(b"0", None),
            Act::Lock => self.command(b"1", None),
            Act::PowerLoss => {
                self.lock = endpoint(self.settings.seed, 1);
                self.device = keys(b"lock", b"phone");
                let how = if self.settings.state_saved {
                    let echo = random(self.settings.seed, 2_000_000).to_be_bytes();
                    self.device.restore(self.saved, echo);
                    self.saved = self.device.reserve(8);
                    "power loss, saved state restored"
                } else {
                    "power loss, starts without its state"
                };
                self.note("lock", how, &[]);
                self.later(2000, Job::Next);
            }
            Act::Replay => {
                let mut bytes = self.trace.recorded.clone();
                // A different message ID, or the lock would only repeat its old answer.
                bytes[3] ^= 0x55;
                self.note("attacker", "sends the recorded unlock", &bytes);
                self.later(30, Job::ToLock(ATTACKER, bytes));
                self.later(4000, Job::Next);
            }
        }
    }

    fn command(&mut self, body: &'static [u8], echo: Option<&[u8]>) {
        let mut m = Message::new(Type::Confirmable, Code::PUT, 0)
            .option(N::URI_PATH, b"door")
            .payload(body);
        if let Some(echo) = echo {
            m = m.option(N::ECHO, echo);
        }
        let (m, binding) = self.phone.protect_request(&m).expect("it has numbers left");
        self.waiting = Some((binding, body));
        self.client.send(m, self.now);
        let what = match (body, echo) {
            (_, Some(_)) => "same command with the Echo value",
            (b"0", _) => "unlock",
            _ => "lock",
        };
        self.phone_works(what);
    }

    fn phone_works(&mut self, what: &str) {
        while let Some(bytes) = self.client.transmit() {
            if self.trace.recorded.is_empty() {
                self.trace.recorded = bytes.clone();
            }
            self.transmit("phone", what, bytes, |b| Job::ToLock(PHONE, b));
        }
        while let Some(event) = self.client.event() {
            let Some((mut binding, body)) = self.waiting.take() else {
                continue;
            };
            let ClientEvent::Response(_, r) = event else {
                self.note("phone", "gives up, no answer", &[]);
                self.later(3000, Job::Next);
                continue;
            };
            let mut m = Message::new(Type::Acknowledgement, r.code, 0).payload(&r.payload);
            m.options = r.options;
            let Ok(inner) = self.phone.unprotect_response(&mut binding, &m) else {
                self.waiting = Some((binding, body));
                continue;
            };
            let echo = inner.options.iter().find(|(n, _)| *n == N::ECHO);
            if let (Code::UNAUTHORIZED, Some((_, echo))) = (inner.code, echo) {
                self.command(body, Some(echo));
            } else {
                self.note("phone", format!("reads {}", inner.code), &[]);
                self.later(3000, Job::Next);
            }
        }
    }

    fn phone_receives(&mut self, bytes: &[u8]) {
        self.client.receive(bytes, self.now);
        self.phone_works("command");
    }

    fn lock_receives(&mut self, from: u16, bytes: &[u8]) {
        match self.lock.receive(from, bytes, self.now) {
            Event::None => {}
            Event::Send(reply) => self.answer(from, "same answer again, nothing runs", reply),
            Event::Request(id, request) => {
                let (response, what) = self.handle(&request);
                if let Some((to, reply)) = self.lock.complete(id, &response, self.now) {
                    self.answer(to, what, reply);
                }
            }
        }
    }

    fn answer(&mut self, to: u16, what: &str, bytes: Vec<u8>) {
        if to == PHONE {
            self.transmit("lock", what, bytes, Job::ToPhone);
        } else {
            self.note("lock", what, &bytes);
        }
    }

    fn handle(&mut self, request: &Request) -> (Response, &'static str) {
        let option = request.option(N::OSCORE).unwrap_or_default().to_vec();
        match self.device.open(request, &policy()) {
            Ok((inner, mut binding)) => {
                let again = !self.accepted.insert(option.clone());
                self.open = inner.payload == b"0";
                self.ran += 1;
                let number = binding.piv().iter().fold(0, |n, b| n << 8 | u64::from(*b));
                let door = if self.open { "unlocks" } else { "locks" };
                self.note("lock", format!("accepts number {number}, {door}"), &[]);
                if again {
                    self.trace.number = number;
                    let step = self.trace.steps.last_mut().expect("just written");
                    step.broken = true;
                }
                let response = self
                    .device
                    .seal(&mut binding, &Response::new(Code::CHANGED));
                (response, "answers 2.04")
            }
            Err(refusal) => {
                let what = "refuses: prove that it is new (4.01, Echo)";
                (refusal, what)
            }
        }
    }
}
