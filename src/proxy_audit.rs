//! Counts everything again after each random step. A request that no table shows stays for ever, and
//! the server at the other end sends to it for ever.

use super::*;
use alloc::string::ToString;

fn audit(p: &Proxy<u8, u8>) {
    let (entries, bytes) = p.cache.len();
    assert!(entries <= 2 && bytes <= p.settings.max_cache_bytes, "cache");
    for (key, number) in &p.open {
        let up = &p.upstream[&(key.target, *number)];
        assert!(!up.live && up.key == *key, "open");
    }
    for (key, number) in &p.live {
        let up = &p.upstream[&(key.target, *number)];
        assert!(up.live && up.key == *key, "live");
    }
    for ((server, number), up) in &p.upstream {
        assert_eq!(up.key.target, *server);
        assert!(!p.servers[server].is_idle(), "nobody waits for the answer");
        if up.live {
            assert_eq!(p.live.get(&up.key), Some(number), "a lost observation");
            assert!(up
                .observers
                .iter()
                .all(|id| p.endpoint.observes(ObserverId(*id))));
            assert!(!up.observers.is_empty(), "an observation without observers");
        }
    }
}

/// Clients ask, observe, change and go away. Servers answer in any order, or not at all.
#[test]
fn the_tables_agree_after_each_step() {
    let (seeds, steps): (u64, u32) = if cfg!(miri) { (3, 60) } else { (300, 200) };
    let mut observations = 0;
    for seed in 1..=seeds {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut next = |n: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 11) % n
        };
        let mut settings = Settings {
            max_cache_entries: 2,
            max_cache_bytes: 1_000,
            max_servers: 2,
            ..Settings::default()
        };
        // Else no client can observe.
        settings.endpoint.verify_addresses = false;
        let mut p = Proxy::<u8, u8>::new(settings, 1);
        let (mut now, mut mid, mut version) = (0, 0_u16, 0_u32);
        let mut asked: Vec<(u8, Message)> = Vec::new();
        for _ in 0..steps {
            mid += 1;
            let who = next(3) as u8;
            match next(8) {
                0 => {
                    now += next(4) * 10_000;
                    p.poll(now);
                }
                1..=4 => {
                    let code = [Code::GET, Code::GET, Code::GET, Code::PUT][next(4) as usize];
                    let mut m = Message::new(Type::Confirmable, code, mid);
                    m.token = vec![next(2) as u8];
                    let host = next(3).to_string();
                    m = m
                        .option(N::PROXY_SCHEME, b"coap")
                        .option(N::URI_HOST, host.as_bytes());
                    if code == Code::GET && next(4) > 0 {
                        m = m.option_uint(N::OBSERVE, u32::from(next(4) == 0));
                    }
                    if next(4) == 0 {
                        m = m.option_uint(N::HOP_LIMIT, 2 + next(9) as u32);
                    }
                    p.receive_client(who, &m.to_vec().unwrap(), now);
                }
                _ if asked.is_empty() => {}
                _ => {
                    let at = next(asked.len() as u64) as usize;
                    let (server, request) = asked[at].clone();
                    let observes = request.options.iter().any(|(n, _)| *n == N::OBSERVE);
                    if !observes || next(4) == 0 {
                        asked.remove(at);
                    }
                    version += 1;
                    let code = if request.code == Code::PUT {
                        Code::CHANGED
                    } else {
                        [Code::CONTENT, Code::CONTENT, Code::VALID, Code::NOT_FOUND]
                            [next(4) as usize]
                    };
                    let mut m = Message::new(Type::NonConfirmable, code, mid);
                    m.token.clone_from(&request.token);
                    m = m
                        .option(N::ETAG, b"1")
                        .option(2048 + 4 * next(500) as u16, b"x");
                    if observes && next(4) > 0 {
                        m = m.option_uint(N::OBSERVE, version);
                    }
                    p.receive_server(server, &m.to_vec().unwrap(), now);
                }
            }
            while let Some(action) = p.action() {
                match action {
                    Action::ToServer(server, bytes) => {
                        let m = Message::parse(&bytes).unwrap();
                        if m.code.is_request() {
                            asked.push((server, m));
                        }
                    }
                    Action::Request(id, request, Some(uri)) => {
                        p.forward(id, &request, uri.host.parse().unwrap(), now);
                    }
                    _ => {}
                }
            }
            audit(&p);
            observations += p.live.len();
        }
        // The clients go away. Then nothing may stay.
        let ids: Vec<_> = p.endpoint.observers().map(|(id, ..)| id).collect();
        ids.into_iter().for_each(|id| p.endpoint.cancel(id));
        p.drop_observers(now);
        for _ in 0..1000 {
            let Some(at) = p.next_deadline() else {
                break;
            };
            now = now.max(at);
            p.poll(now);
        }
        assert!(p.upstream.is_empty() && p.open.is_empty() && p.live.is_empty());
        assert!(p.endpoint.is_empty());
    }
    assert!(
        cfg!(miri) || observations > 10_000,
        "{observations}: the test is too easy"
    );
}
