//! Three clients of one device log in, get other rights, are revoked and expire, in any order.
//! A simple list of valid tokens says who can do what.
#![no_main]
use std::collections::BTreeSet;

use coap_verified::ace::*;
use coap_verified::oscore::{Context, Material};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use libfuzzer_sys::fuzz_target;

const METHODS: [Code; 3] = [Code::GET, Code::POST, Code::PUT];

struct Client {
    context: Option<Context>,
    /// ID of its secret, bits for the methods, and end of its newest token.
    material: u64,
    rights: u8,
    expires: u64,
    hash: Vec<u8>,
}

fn policy() -> Policy {
    Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    }
}

fn received(m: &Message) -> Option<Request> {
    match accept(&m.to_vec().ok()?, &policy()) {
        Incoming::Request(r) => Some(r),
        _ => None,
    }
}

fn rights(bits: u8) -> Rights {
    let methods = METHODS
        .iter()
        .enumerate()
        .filter(|(i, _)| bits >> i & 1 == 1);
    let methods: Vec<_> = methods.map(|(_, m)| *m).collect();
    Rights::default().allow("/a", &methods)
}

fuzz_target!(|data: &[u8]| {
    let settings = Settings {
        audience: "lamp".into(),
        max_logins: 8,
        max_revoked: 1_000,
        ..Settings::default()
    };
    let mut device = Guard::new(settings, TokenKey::new(&[7; 16]));
    let key = TokenKey::new(&[7; 16]);
    let mut clients: Vec<Client> = Vec::new();
    for _ in 0..3 {
        clients.push(Client {
            context: None,
            material: 0,
            rights: 0,
            expires: 0,
            hash: Vec::new(),
        });
    }
    let (mut now, mut number) = (1_000, 0_u64);
    let mut revoked: BTreeSet<Vec<u8>> = BTreeSet::new();
    for step in data.chunks_exact(3) {
        let [what, a, b] = [step[0], step[1], step[2]];
        let who = usize::from(what >> 4) % 3;
        let c = &mut clients[who];
        number += 1;
        let mut nonce = [0; 13];
        nonce[..8].copy_from_slice(&number.to_be_bytes());
        let mut claims = Claims {
            audience: Some("lamp".into()),
            expires: now + u64::from(b % 32),
            rights: rights(a & 7),
            ..Claims::default()
        };
        match what & 7 {
            0 => {
                let material = Material::new(&number.to_be_bytes(), &[who as u8 + 1; 16]);
                claims.key = TokenFor::New(material.clone());
                let token = key.issue(&claims, &nonce);
                let grant = Grant {
                    token: token.clone(),
                    expires_in: None,
                    material: Some(material),
                };
                let login = Login::new(&grant, b"c", number.to_be_bytes()).unwrap();
                let r = device.login(
                    &received(&login.request()).unwrap(),
                    nonce[..8].try_into().unwrap(),
                    now,
                );
                let Ok(context) = login.finish(&r) else {
                    // The token is at its end already, or all places are taken.
                    let full = r.code == Code::SERVICE_UNAVAILABLE && device.len() == 8;
                    assert!(claims.expires <= now || full, "{r:?}");
                    continue;
                };
                *c = Client {
                    context: Some(context),
                    material: number,
                    rights: a & 7,
                    expires: claims.expires,
                    hash: token_hash(&token),
                };
            }
            1 => {
                // Different rights for the same login.
                claims.key = TokenFor::Known(c.material.to_be_bytes().into());
                let token = key.issue(&claims, &nonce);
                let Some(context) = &mut c.context else {
                    continue;
                };
                let (m, mut binding) = context.protect_request(&Login::update(&token)).unwrap();
                let Err(r) = device.open(&received(&m).unwrap(), &policy(), now) else {
                    panic!("a new token is not a request for the program");
                };
                if context
                    .unprotect_response(&mut binding, &r.into())
                    .is_ok_and(|r| r.code.class == 2)
                {
                    c.rights = a & 7;
                    c.expires = claims.expires;
                    c.hash = token_hash(&token);
                }
            }
            2 => {
                revoked.insert(c.hash.clone());
                device.revoke(&[c.hash.clone()]);
            }
            3 => now += u64::from(a % 16),
            4 => {
                // Not a client.
                let m = Message::new(Type::Confirmable, Code::POST, 1)
                    .option(N::OSCORE, step)
                    .payload(data);
                if let Some(r) = received(&m) {
                    assert!(device.open(&r, &policy(), now).is_err());
                    let r = device.login(&r, [0; 8], now);
                    assert!(r.code.class != 2);
                }
            }
            _ => {
                let method = usize::from(a) % 3;
                let path = if b & 1 == 0 { "a" } else { "b" };
                let Some(context) = &mut c.context else {
                    continue;
                };
                let m = Message::new(Type::Confirmable, METHODS[method], 1)
                    .option(N::URI_PATH, path.as_bytes());
                let (m, _) = context.protect_request(&m).unwrap();
                let result = device.open(&received(&m).unwrap(), &policy(), now);
                let valid = c.expires > now && !revoked.contains(&c.hash);
                let allowed = path == "a" && c.rights >> method & 1 == 1;
                assert!(result.is_err() || (valid && allowed), "too many rights");
                if let Ok((_, mut access)) = result {
                    let r = device.seal(&mut access, &Response::content(0, b""), now);
                    assert!(r.options.iter().any(|(n, _)| *n == N::OSCORE));
                }
            }
        }
        assert!(device.len() <= 8);
    }
});
