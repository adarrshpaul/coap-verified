//! Compares the server with a second, very simple one: lists and loops, no indexes, no timers.
//! Both get the same random traces, with small random limits so that every table is often full.
//! A difference prints the seed and the last steps.

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId, ObserverId};
use coap_verified::server::Response;
use coap_verified::{Code, Message, OptionNumber as N, Type};
use std::collections::{BTreeMap, BTreeSet};

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % n
    }
}

/// What the rules say about one received message.
#[derive(Debug, PartialEq)]
enum Expect {
    Nothing,
    /// The same bytes as before.
    Same(Vec<u8>),
    Code(Code),
    /// The handler runs with this body.
    Run(Vec<u8>),
}

/// The peer and its message. A copy is equal, and a new request with a used message ID is not.
type Key = (u8, Message);

struct Exchange {
    key: Key,
    confirmable: bool,
    token: Vec<u8>,
    observe: bool,
    expires: u64,
    /// `None`: in progress. `Some(None)`: finished without a stored answer.
    done: Option<Option<Vec<u8>>>,
    /// Not a GET or FETCH. Those are forgotten first.
    command: bool,
    acked: bool,
    id: Option<ExchangeId>,
}

/// A Confirmable message of the server, and how often it was sent.
struct Sent {
    peer: u8,
    mid: u16,
    times: u32,
    observer: Option<u64>,
}

struct Observer {
    peer: u8,
    token: Vec<u8>,
    /// The state changed while a notification was on its way.
    next: bool,
}

struct Upload {
    key: (u8, Code),
    body: Vec<u8>,
    expires: u64,
}

struct Model {
    config: Config,
    exchanges: Vec<Exchange>,
    /// In the order in which the requests finished.
    finished: Vec<Key>,
    uploads: Vec<Upload>,
    observers: BTreeMap<u64, Observer>,
    sent: Vec<Sent>,
}

impl Model {
    fn tick(&mut self, now: u64) {
        self.exchanges.retain(|e| e.expires > now);
        let all = &self.exchanges;
        let known = |k: &Key| all.iter().any(|e| e.key == *k);
        self.finished.retain(known);
        self.uploads.retain(|u| u.expires > now);
    }

    fn remember(&mut self, e: Exchange) -> bool {
        while self.exchanges.len() >= self.config.max_exchanges {
            if self.finished.is_empty() {
                return false;
            }
            // A client with a quarter of the places loses its own oldest request.
            let own = |k: &Key| k.0 == e.key.0;
            let many = self.finished.iter().filter(|k| own(k)).count() * 4;
            let fair = many >= self.config.max_exchanges;
            let command = |k: &Key| {
                let mut all = self.exchanges.iter();
                all.any(|e| e.key == *k && e.command)
            };
            let places = 0..self.finished.len();
            // The reads of all clients go first.
            let place = places
                .clone()
                .find(|i| !command(&self.finished[*i]))
                .or_else(|| places.clone().find(|i| !fair || own(&self.finished[*i])));
            let key = self.finished.remove(place.unwrap());
            self.exchanges.retain(|e| e.key != key);
        }
        if e.done.is_some() {
            self.finished.push(e.key.clone());
        }
        self.exchanges.push(e);
        true
    }

    fn end_observer(&mut self, id: u64) {
        self.observers.remove(&id);
        self.sent.retain(|s| s.observer != Some(id));
    }

    fn receive(&mut self, peer: u8, m: &Message, now: u64) -> Expect {
        let confirmable = m.msg_type == Type::Confirmable;
        let same = |e: &&mut Exchange| e.key.0 == peer && e.key.1 == *m;
        if let Some(e) = self.exchanges.iter_mut().find(same) {
            return match &e.done {
                Some(Some(reply)) => Expect::Same(reply.clone()),
                None if e.confirmable => {
                    e.acked = true;
                    Expect::Code(Code::EMPTY)
                }
                _ => Expect::Nothing,
            };
        }
        let uint = |number| {
            let o = m.options.iter().find(|(n, _)| *n == number);
            o.map(|(_, v)| v.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)))
        };
        let observe = uint(N::OBSERVE);
        if observe.is_some() {
            let old = |(_, o): &(&u64, &Observer)| o.peer == peer && o.token == m.token;
            if let Some(id) = self.observers.iter().find(old).map(|(id, _)| *id) {
                self.end_observer(id);
            }
            // Also one that waits for its first answer.
            if observe != Some(0) {
                let same = |e: &&mut Exchange| e.key.0 == peer && e.token == m.token;
                for e in self.exchanges.iter_mut().filter(same) {
                    e.observe = false;
                }
            }
        }
        let busy = |e: &&Exchange| e.key.0 == peer && e.done.is_none();
        let full = self.exchanges.iter().filter(busy).count() >= self.config.max_per_peer;
        let mut body = m.payload.clone();
        let mut quick = None;
        if let Some(value) = uint(N::BLOCK1).filter(|v| *v != 0) {
            let (num, more) = (value as usize >> 4, value & 8 != 0);
            if !more && full {
                return Expect::Nothing;
            }
            match self.join((peer, m.code), num, more, &m.payload, now) {
                Ok(joined) => body = joined,
                Err(code) => quick = Some(code),
            }
        }
        if quick.is_none() && full {
            return Expect::Nothing;
        }
        let e = Exchange {
            key: (peer, m.clone()),
            confirmable,
            token: m.token.clone(),
            observe: observe == Some(0) && m.code == Code::GET,
            expires: now + if confirmable { 247_000 } else { 145_000 },
            command: quick.is_some() || !matches!(m.code, Code::GET | Code::FETCH),
            done: quick.map(|_| None),
            acked: false,
            id: None,
        };
        let stored = self.remember(e);
        match quick {
            Some(code) => Expect::Code(code),
            None if stored => Expect::Run(body),
            None => Expect::Nothing,
        }
    }

    fn join(
        &mut self,
        key: (u8, Code),
        num: usize,
        more: bool,
        payload: &[u8],
        now: u64,
    ) -> Result<Vec<u8>, Code> {
        let place = self.uploads.iter().position(|u| u.key == key);
        let wrong_size = more && payload.len() != 16 || payload.len() > 16;
        let mut body = Vec::new();
        if num == 0 && wrong_size {
            return Err(Code::BAD_REQUEST);
        }
        if num > 0 {
            let stored = place.map_or(&[][..], |i| &self.uploads[i].body);
            // The newest block again, with a new message ID.
            if more && stored.len() == num * 16 + 16 && stored[num * 16..] == *payload {
                return Err(Code::CONTINUE);
            }
            if stored.len() != num * 16 {
                return Err(Code::REQUEST_ENTITY_INCOMPLETE);
            }
            if wrong_size {
                return Err(Code::BAD_REQUEST);
            }
            body = self.uploads.remove(place.unwrap()).body;
        }
        if body.len() + payload.len() > self.config.max_body {
            return Err(Code::REQUEST_ENTITY_TOO_LARGE);
        }
        body.extend(payload);
        if !more {
            return Ok(body);
        }
        self.uploads.retain(|u| u.key != key);
        let of = |all: &[Upload], peer| all.iter().filter(|u| u.key.0 == peer).count();
        let own = of(&self.uploads, key.0);
        // The client with the most uploads gives its oldest one to a client with fewer.
        while self.uploads.len() >= self.config.max_transfers && own < self.config.max_per_peer {
            let peers = self.uploads.iter().map(|u| u.key.0);
            let most = peers.max_by_key(|p| (of(&self.uploads, *p), *p)).unwrap();
            if of(&self.uploads, most) <= own + 1 {
                break;
            }
            let its = self.uploads.iter().enumerate();
            let its = its.filter(|(_, u)| u.key.0 == most);
            let oldest = its.min_by_key(|(_, u)| (u.expires, u.key.1)).unwrap().0;
            self.uploads.remove(oldest);
        }
        if self.uploads.len() >= self.config.max_transfers || own >= self.config.max_per_peer {
            return Err(Code::SERVICE_UNAVAILABLE);
        }
        let expires = now + self.config.transfer_lifetime_ms;
        self.uploads.push(Upload { key, body, expires });
        Err(Code::CONTINUE)
    }
}

fn check(seed: u64, steps: usize) -> [u32; 6] {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let config = Config {
        max_exchanges: 1 + rng.below(12) as usize,
        max_per_peer: 1 + rng.below(4) as usize,
        max_transfers: 1 + rng.below(4) as usize,
        max_body: 16 + rng.below(50) as usize,
        max_observers: rng.below(5) as usize,
        transfer_lifetime_ms: 1 + rng.below(300_000),
        ack_delay_ms: rng.below(1900),
        verify_addresses: false,
        ..Config::default()
    };
    let mids = 2 + rng.below(20);
    let patience = [300, 5_000, 100_000][rng.below(3) as usize];
    let mut server = Endpoint::<u8>::new(config.clone(), seed.into());
    let mut model = Model {
        config,
        exchanges: vec![],
        finished: vec![],
        uploads: vec![],
        observers: BTreeMap::new(),
        sent: vec![],
    };
    // Near the end of 32 bits, so that an overflow would show.
    let mut now = u64::from(u32::MAX) - 100_000;
    let mut log: Vec<String> = vec![];
    let mut all: Vec<Key> = vec![];
    let mut count = [0; 6];
    for _ in 0..steps {
        let fail = |log: &[String], text: String| -> ! {
            let last = log[log.len().saturating_sub(25)..].join("\n");
            panic!("seed {seed}: {text}\n{last}")
        };
        match rng.below(12) {
            0..=5 => {
                let peer = rng.below(3) as u8;
                let t = [Type::Confirmable, Type::NonConfirmable][(rng.below(4) == 0) as usize];
                let code = [Code::GET, Code::PUT, Code::POST][rng.below(3) as usize];
                let mut m = Message::new(t, code, rng.below(mids) as u16);
                m.token = vec![rng.below(3) as u8];
                if code == Code::GET {
                    if rng.below(3) > 0 {
                        m = m.option_uint(N::OBSERVE, (rng.below(4) == 0) as u32);
                    }
                } else if rng.below(3) > 0 {
                    let more = rng.below(3) > 0;
                    let num = rng.below(4) as u32;
                    let len = if more && rng.below(20) > 0 {
                        16
                    } else {
                        rng.below(18)
                    };
                    m = m.option_uint(N::BLOCK1, num << 4 | u32::from(more) << 3);
                    m.payload = vec![rng.below(256) as u8; len as usize];
                }
                // Often a copy of an earlier one, also of an old one.
                let (peer, m) = match rng.below(3) {
                    0 if !all.is_empty() => all[rng.below(all.len() as u64) as usize].clone(),
                    _ => (peer, m),
                };
                all.push((peer, m.clone()));
                let bytes = m.to_vec().unwrap();
                log.push(format!("{now}: from {peer}: {m:?}"));
                let expect = model.receive(peer, &m, now);
                let event = server.receive(peer, &bytes, now);
                let ok = match (&expect, &event) {
                    (Expect::Nothing, Event::None) => true,
                    (Expect::Same(a), Event::Send(b)) => {
                        count[0] += 1;
                        a == b
                    }
                    (Expect::Code(code), Event::Send(b)) => {
                        let reply = Message::parse(b).unwrap();
                        let e = model.exchanges.iter_mut();
                        let e = { e }.find(|e| e.key.0 == peer && e.key.1 == m);
                        if let Some(e) = e.filter(|e| e.done.is_some()) {
                            e.done = Some(e.confirmable.then(|| b.clone()));
                        }
                        reply.code == *code
                    }
                    (Expect::Run(body), Event::Request(id, r)) => {
                        count[1] += 1;
                        if let Some(e) = model.exchanges.last_mut() {
                            e.id = Some(*id);
                        }
                        r.payload == *body
                    }
                    _ => false,
                };
                if !ok {
                    fail(&log, format!("expected {expect:?}, got {event:?}"));
                }
            }
            6 | 7 => {
                // A handler finishes.
                let open: Vec<_> = model.exchanges.iter().filter_map(|e| e.id).collect();
                if open.is_empty() {
                    continue;
                }
                let id = open[rng.below(open.len() as u64) as usize];
                let mut r = Response::content(0, &vec![7; rng.below(100) as usize]);
                if rng.below(5) == 0 {
                    r.code = Code::NOT_FOUND;
                }
                r = r.option(N::OBSERVE, b"");
                log.push(format!("{now}: complete {id:?} {}", r.code));
                let sent = server.complete(id, &r, now);
                let place = model.exchanges.iter().position(|e| e.id == Some(id));
                let e = &mut model.exchanges[place.unwrap()];
                e.id = None;
                let Some((peer, bytes)) = sent else {
                    fail(&log, "no answer".into());
                };
                let m = Message::parse(&bytes).unwrap();
                let separate = e.acked && e.confirmable;
                let mid = e.key.1.message_id.0;
                let good = peer == e.key.0
                    && m.token == e.token
                    && m.code == r.code
                    && m.payload == r.payload
                    && match (separate, e.confirmable) {
                        (true, _) => m.msg_type == Type::Confirmable,
                        (_, true) => m.msg_type == Type::Acknowledgement && m.message_id.0 == mid,
                        _ => m.msg_type == Type::NonConfirmable,
                    };
                if !good {
                    fail(&log, format!("wrong answer {m:?}"));
                }
                let ack = vec![0x60, 0, (mid >> 8) as u8, mid as u8];
                e.done = Some(match (separate, e.confirmable) {
                    (true, _) => Some(ack),
                    (_, true) => Some(bytes),
                    _ => None,
                });
                let (key, token, observe) = (e.key.clone(), e.token.clone(), e.observe);
                model.finished.push(key);
                let own = model.observers.values().filter(|o| o.peer == peer).count();
                let accepted = observe
                    && r.code == Code::CONTENT
                    && own < model.config.max_per_peer
                    && model.observers.len() < model.config.max_observers;
                if accepted != m.options.iter().any(|(n, _)| *n == N::OBSERVE) {
                    fail(&log, format!("observe should be {accepted}"));
                }
                let mut observer = None;
                if accepted {
                    count[2] += 1;
                    let old = |o: &Observer| o.peer == peer && o.token == token;
                    let old = model.observers.iter().find(|(_, o)| old(o));
                    if let Some(id) = old.map(|(id, _)| *id) {
                        model.end_observer(id);
                    }
                    observer = server.observers().map(|(id, ..)| id.0).max();
                    let o = Observer {
                        peer,
                        token,
                        next: false,
                    };
                    model.observers.insert(observer.unwrap(), o);
                }
                if separate {
                    let mid = m.message_id.0;
                    model.sent.push(Sent {
                        peer,
                        mid,
                        times: 1,
                        observer,
                    });
                }
            }
            8 => {
                // The state changes.
                let Some(id) = model.observers.keys().next_back().copied() else {
                    continue;
                };
                log.push(format!("{now}: notify {id}"));
                let last = rng.below(6) == 0;
                let r = Response::new(if last { Code::NOT_FOUND } else { Code::CONTENT });
                let sent = server.notify(ObserverId(id), &r, now);
                let waits = model.sent.iter().any(|s| s.observer == Some(id));
                if waits != sent.is_none() {
                    fail(&log, format!("waits: {waits}, sent: {sent:?}"));
                }
                if let Some((peer, bytes)) = sent {
                    count[3] += 1;
                    let mid = Message::parse(&bytes).unwrap().message_id.0;
                    let observer = (!last).then_some(id);
                    if last {
                        model.end_observer(id);
                    }
                    model.sent.push(Sent {
                        peer,
                        mid,
                        times: 1,
                        observer,
                    });
                } else if last {
                    // It waits, and ends the observation later: too much for this model.
                    server.cancel(ObserverId(id));
                    model.end_observer(id);
                } else if let Some(o) = model.observers.get_mut(&id) {
                    o.next = true;
                }
            }
            9 => {
                // A client answers a message of the server, or an unknown one.
                let some = rng.below(model.sent.len() as u64 + 1) as usize;
                let used = |mid: &u16| model.sent.iter().any(|s| (s.peer, s.mid) == (1, *mid));
                let unknown = (9..).find(|mid| !used(mid)).unwrap();
                let (peer, mid) = model
                    .sent
                    .get(some)
                    .map_or((1, unknown), |s| (s.peer, s.mid));
                let reset = rng.below(3) == 0;
                let t = if reset {
                    Type::Reset
                } else {
                    Type::Acknowledgement
                };
                log.push(format!("{now}: {t:?} from {peer} for {mid}"));
                let bytes = Message::new(t, Code::EMPTY, mid).to_vec().unwrap();
                let event = server.receive(peer, &bytes, now);
                let mut next = None;
                if some < model.sent.len() {
                    let observer = model.sent.remove(some).observer;
                    if let Some(id) = observer.filter(|_| reset) {
                        model.end_observer(id);
                    }
                    let o = observer.and_then(|id| model.observers.get_mut(&id));
                    if o.is_some_and(|o| std::mem::take(&mut o.next)) {
                        next = observer;
                    }
                }
                match (next, event) {
                    (None, Event::None) => {}
                    (Some(id), Event::Send(b)) => {
                        let mid = Message::parse(&b).unwrap().message_id.0;
                        let observer = Some(id);
                        model.sent.push(Sent {
                            peer,
                            mid,
                            times: 1,
                            observer,
                        });
                    }
                    (next, event) => fail(&log, format!("next {next:?}, got {event:?}")),
                }
            }
            _ => {
                now += rng.below(patience);
                log.push(format!("{now}: time"));
            }
        }
        for (peer, bytes) in server.poll(now) {
            let m = Message::parse(&bytes).unwrap();
            if m.code == Code::EMPTY {
                let same =
                    |e: &&mut Exchange| (e.key.0, e.key.1.message_id) == (peer, m.message_id);
                let mut all: Vec<_> = model.exchanges.iter_mut().filter(same).collect();
                let waits = |e: &&mut &mut Exchange| e.confirmable && e.done.is_none() && !e.acked;
                // The acknowledgement can be from the moment before the exchange expired.
                assert!(
                    all.is_empty() || all.iter_mut().any(|e| waits(&e)),
                    "seed {seed}: useless ACK"
                );
                if let Some(e) = all.iter_mut().find(waits) {
                    e.acked = true;
                }
                continue;
            }
            count[4] += 1;
            let sent = model.sent.iter_mut();
            let known = { sent }.find(|s| (s.peer, s.mid) == (peer, m.message_id.0));
            let Some(s) = known else {
                fail(&log, format!("sent again after the answer: {m:?}"));
            };
            s.times += 1;
            if s.times > 5 {
                fail(&log, format!("sent {} times: {m:?}", s.times));
            }
        }
        model.tick(now);
        // An observation ends without a message only after 5 attempts.
        let real: BTreeSet<u64> = server.observers().map(|(id, ..)| id.0).collect();
        let ended = |id: &&u64| !real.contains(id);
        for id in model
            .observers
            .keys()
            .filter(ended)
            .copied()
            .collect::<Vec<_>>()
        {
            count[5] += 1;
            let s = model.sent.iter().find(|s| s.observer == Some(id));
            if s.is_none_or(|s| s.times != 5) {
                fail(&log, format!("observation {id} ended"));
            }
            model.end_observer(id);
        }
        if real.len() != model.observers.len() || server.len() != model.exchanges.len() {
            let sizes = (real.len(), model.observers.len());
            let all = (server.len(), model.exchanges.len());
            fail(&log, format!("observers {sizes:?}, exchanges {all:?}"));
        }
    }
    count
}

#[test]
fn the_server_does_the_same_as_a_simple_model() {
    let from_env = |name: &str, default| {
        let v = std::env::var(name).ok();
        v.map_or(default, |v| v.parse::<u64>().unwrap())
    };
    let first = from_env("MODEL_SEED", 0);
    let runs = from_env("MODEL_RUNS", if cfg!(miri) { 3 } else { 3000 });
    let mut total = [0u64; 6];
    for seed in first..first + runs {
        for (t, n) in total.iter_mut().zip(check(seed, 300)) {
            *t += u64::from(n);
        }
    }
    let [same, ran, observed, notified, again, silent] = total;
    println!("{runs} traces: {ran} requests ran, {same} repeated answers, {observed} observations");
    println!("{notified} notifications, {again} retransmissions, {silent} silent observers ended");
    if runs >= 1000 {
        assert!(
            total.iter().all(|n| *n > 100),
            "the traces miss something: {total:?}"
        );
    }
}
