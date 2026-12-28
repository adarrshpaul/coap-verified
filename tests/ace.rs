//! Access tokens (RFC 9200, 9203, 9237, 9770): the normal way, and clients that cheat.
#![cfg(feature = "oscore")]

use coap_verified::ace::*;
use coap_verified::cbor::Value;
use coap_verified::oscore::{Algorithm, Context, Material};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};
use hex_literal::hex;
use proptest::prelude::*;

const NOW: u64 = 1_800_000_000;
const KEY: [u8; 16] = [7; 16];

fn policy() -> Policy {
    Policy {
        recognize: vec![N::OSCORE],
        ..Policy::default()
    }
}

fn request(m: &Message) -> Request {
    match accept(&m.to_vec().unwrap(), &policy()) {
        Incoming::Request(r) => r,
        other => panic!("{other:?}"),
    }
}

fn message(code: Code, path: &str) -> Message {
    let path = path.split('/').filter(|p| !p.is_empty());
    let m = Message::new(Type::Confirmable, code, 1);
    path.fold(m, |m, p| m.option(N::URI_PATH, p.as_bytes()))
}

fn material(n: u8) -> Material {
    Material::new(&[n], &[n; 16])
}

fn claims(n: u8) -> Claims {
    Claims {
        issuer: Some("as".into()),
        audience: Some("lamp".into()),
        expires: NOW + 100,
        rights: Rights::default()
            .allow("/lamp", &[Code::GET])
            .allow("/jobs", &[Code::POST])
            .allow_created("/jobs", &[Code::GET, Code::DELETE]),
        key: TokenFor::New(material(n)),
        ..Claims::default()
    }
}

fn issue(claims: &Claims) -> Vec<u8> {
    TokenKey::new(&KEY).issue(claims, &[9; 13])
}

fn grant(claims: &Claims) -> Grant {
    let material = match &claims.key {
        TokenFor::New(m) => Some(m.clone()),
        TokenFor::Known(_) => None,
    };
    let made = Grant {
        token: issue(claims),
        expires_in: Some(100),
        material,
    };
    assert_eq!(Grant::parse(&made.response().payload), Some(made.clone()));
    made
}

fn guard() -> Guard {
    let settings = Settings {
        audience: "lamp".into(),
        issuer: Some("as".into()),
        token_address: Some("coaps://as.example/token".into()),
        public: Rights::default().allow("/name", &[Code::GET]),
        max_logins: 3,
        max_revoked: 2,
    };
    Guard::new(settings, TokenKey::new(&KEY))
}

fn login(d: &mut Guard, claims: &Claims, random: u8) -> Context {
    let login = Login::new(&grant(claims), b"c", [random; 8]).unwrap();
    let r = d.login(&request(&login.request()), [random ^ 0xff; 8], NOW);
    assert_eq!(r.code, Code::CREATED, "{r:?}");
    login.finish(&r).unwrap()
}

/// Sends an encrypted request. Returns the decrypted code, or the open one.
fn ask(d: &mut Guard, c: &mut Context, m: &Message, reply: &Response, now: u64) -> Code {
    let (m, mut binding) = c.protect_request(m).unwrap();
    let r = match d.open(&request(&m), &policy(), now) {
        Ok((_, mut access)) => d.seal(&mut access, reply, now),
        Err(r) => r,
    };
    if !r.options.iter().any(|(n, _)| *n == N::OSCORE) {
        return r.code;
    }
    let mut outer = Message::new(Type::Acknowledgement, r.code, 1).payload(&r.payload);
    outer.options = r.options;
    c.unprotect_response(&mut binding, &outer).unwrap().code
}

fn get(d: &mut Guard, c: &mut Context, path: &str, now: u64) -> Code {
    let reply = Response::content(0, b"x");
    ask(d, c, &message(Code::GET, path), &reply, now)
}

#[test]
fn rights_of_rfc_9237() {
    let rights = Rights::default()
        .allow("/s/temp", &[Code::GET])
        .allow("/a/led", &[Code::PUT])
        .allow("/a/led", &[Code::GET])
        .allow("/dtls", &[Code::POST]);
    let bytes = hex!("83 82 67 2f732f74656d70 01 82 66 2f612f6c6564 05 82 65 2f64746c73 02");
    assert_eq!(rights.to_vec(), bytes);
    assert_eq!(Rights::parse(&bytes), Some(rights.clone()));
    let limit = Rights::default().allow("/a/led", &[Code::GET, Code::DELETE]);
    let both = rights.only(&limit);
    assert_eq!(both, Rights::default().allow("/a/led", &[Code::GET]));
    // Coffee machine of section 2.3: Dynamic-GET is bit 32, Dynamic-DELETE bit 35.
    let coffee = Rights::default().allow_created("/m", &[Code::GET, Code::DELETE]);
    assert_eq!(coffee.iter().next(), Some(("/m", 0x9_0000_0000)));
    for wrong in [
        &hex!("81 82 61 61 01")[..],
        &hex!("81 82 62 2f61 20"),
        &hex!("a0"),
        b"",
    ] {
        assert_eq!(Rights::parse(wrong), None, "{wrong:x?}");
    }
}

/// The CWT claims of RFC 9203 figure 6 have a scope in text, which only its device knows.
#[test]
fn claims_that_the_device_does_not_know() {
    let mut d = guard();
    let key = TokenKey::new(&KEY);
    let good = Value::parse(&issue(&claims(1))).unwrap();
    assert!(key.read(&good.to_vec()).is_ok());
    let mut wrong = claims(1);
    let unknown = Material {
        id_context: Some(vec![0; 201]),
        ..material(1)
    };
    wrong.key = TokenFor::New(unknown);
    let m = Login::new(&grant(&wrong), b"c", [0; 8]).unwrap().request();
    let r = d.login(&request(&m), [1; 8], NOW);
    assert_eq!(r.code, Code::BAD_REQUEST);
    for (key, value) in [(7, 0), (3, 4), (4, 2), (1, 2)] {
        let Value::Map(mut map) = material(1).to_value() else {
            panic!();
        };
        assert!(Material::from_value(&Value::Map(map.clone())).is_some());
        map.push((Value::Int(key), Value::Int(value)));
        assert_eq!(Material::from_value(&Value::Map(map)), None);
    }
    assert_eq!(
        Material::from_value(&Material::new(b"", &[0; 15]).to_value()),
        None
    );
}

#[test]
fn a_token_can_choose_the_algorithm() {
    let mut d = guard();
    let mut claims = claims(1);
    let material = Material {
        algorithm: Algorithm::A256Gcm,
        ..material(1)
    };
    claims.key = TokenFor::New(material);
    if cfg!(feature = "algorithms") {
        let mut c = login(&mut d, &claims, 1);
        assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::CONTENT);
    } else {
        let message = Login::new(&grant(&claims), b"c", [1; 8]).unwrap().request();
        let r = d.login(&request(&message), [2; 8], NOW);
        assert_eq!(r.code, Code::BAD_REQUEST);
    }
}

#[test]
fn master_salt_of_rfc_9203() {
    let salt = hex!("f9af838368e353e78888e1426bd94e6f");
    let (n1, n2) = (hex!("018a278f7faab55a"), hex!("25a8991cd700ac01"));
    let whole = hex!("50f9af838368e353e78888e1426bd94e6f 48018a278f7faab55a 4825a8991cd700ac01");
    let m = Material {
        salt: salt.to_vec(),
        ..material(1)
    };
    let mut a = m.context(&n1, &n2, &[0, 0], &[0x16, 0x45]).unwrap();
    let mut b = Context::new(&m.secret, &whole, &[0, 0], &[0x16, 0x45], None).unwrap();
    let get = message(Code::GET, "/x");
    let (a, b) = (a.protect_request(&get), b.protect_request(&get));
    assert_eq!(a.unwrap().0, b.unwrap().0);
}

#[test]
fn only_what_the_token_permits() {
    let mut d = guard();
    let mut c = login(&mut d, &claims(1), 1);
    assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::CONTENT);
    assert_eq!(get(&mut d, &mut c, "/name", NOW), Code::CONTENT);
    for path in ["/", "/door", "/lamp/x", "/lam", "/Lamp"] {
        assert_eq!(get(&mut d, &mut c, path, NOW), Code::FORBIDDEN, "{path}");
    }
    let tricks = [
        message(Code::GET, "/lamp").option(N::URI_QUERY, b"all"),
        message(Code::GET, "/lamp").option(N::URI_PATH, b""),
        message(Code::GET, "").option(N::URI_PATH, b"/lamp"),
        message(Code::GET, "")
            .option(N::URI_PATH, b"")
            .option(N::URI_PATH, b"lamp"),
    ];
    for m in tricks {
        let code = ask(&mut d, &mut c, &m, &Response::content(0, b""), NOW);
        assert_eq!(code, Code::FORBIDDEN, "{m:?}");
    }
    let put = message(Code::PUT, "/lamp");
    let code = ask(&mut d, &mut c, &put, &Response::new(Code::CHANGED), NOW);
    assert_eq!(code, Code::METHOD_NOT_ALLOWED);
    // Without encryption there is no access. The answer says where to get a token.
    let r = d.open(&request(&message(Code::GET, "/lamp")), &policy(), NOW);
    let r = r.unwrap_err();
    assert_eq!(r.code, Code::UNAUTHORIZED);
    let hints = Value::parse(&r.payload).unwrap();
    assert_eq!(
        hints.get(1).unwrap().as_text(),
        Some("coaps://as.example/token")
    );
    assert_eq!(hints.get(5).unwrap().as_text(), Some("lamp"));
}

#[test]
fn created_resources_belong_to_their_client() {
    let mut d = guard();
    let (mut a, mut b) = (login(&mut d, &claims(1), 1), login(&mut d, &claims(2), 2));
    assert_eq!(get(&mut d, &mut a, "/jobs/7", NOW), Code::FORBIDDEN);
    let created = Response::new(Code::CREATED)
        .option(N::LOCATION_PATH, b"jobs")
        .option(N::LOCATION_PATH, b"7");
    let post = message(Code::POST, "/jobs");
    assert_eq!(ask(&mut d, &mut a, &post, &created, NOW), Code::CREATED);
    assert_eq!(get(&mut d, &mut a, "/jobs/7", NOW), Code::CONTENT);
    assert_eq!(get(&mut d, &mut b, "/jobs/7", NOW), Code::FORBIDDEN);
    let put = message(Code::PUT, "/jobs/7");
    let code = ask(&mut d, &mut a, &put, &created, NOW);
    assert_eq!(code, Code::METHOD_NOT_ALLOWED);
}

#[test]
fn wrong_tokens() {
    let mut d = guard();
    let change = |f: &dyn Fn(&mut Claims)| {
        let mut c = claims(1);
        f(&mut c);
        issue(&c)
    };
    let good = issue(&claims(1));
    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 1;
    // The same token in a longer form: it would have a different hash.
    let mut longer = vec![0xd9, 0, 61];
    longer.extend(&good[2..]);
    let cases = [
        (change(&|c| c.expires = NOW), Code::UNAUTHORIZED),
        (
            change(&|c| c.not_before = Some(NOW + 1)),
            Code::UNAUTHORIZED,
        ),
        (
            change(&|c| c.issuer = Some("me".into())),
            Code::UNAUTHORIZED,
        ),
        (
            change(&|c| c.audience = Some("door".into())),
            Code::FORBIDDEN,
        ),
        (change(&|c| c.audience = None), Code::FORBIDDEN),
        (
            change(&|c| c.key = TokenFor::Known(vec![1])),
            Code::BAD_REQUEST,
        ),
        (
            TokenKey::new(&[8; 16]).issue(&claims(1), &[0; 13]),
            Code::UNAUTHORIZED,
        ),
        (flipped, Code::UNAUTHORIZED),
        (longer, Code::BAD_REQUEST),
        (good[1..].to_vec(), Code::BAD_REQUEST),
        (Vec::new(), Code::BAD_REQUEST),
        (good, Code::CREATED),
    ];
    for (i, (token, code)) in cases.into_iter().enumerate() {
        let g = Grant {
            token,
            expires_in: None,
            material: Some(material(1)),
        };
        let m = Login::new(&g, b"c", [0; 8]).unwrap().request();
        assert_eq!(d.login(&request(&m), [1; 8], NOW).code, code, "case {i}");
    }
    let m = message(Code::GET, "/authz-info");
    let r = d.login(&request(&m), [1; 8], NOW);
    assert_eq!(r.code, Code::METHOD_NOT_ALLOWED);
    // A login needs all three values.
    let token = Value::Map(vec![(1.into(), issue(&claims(1))[..].into())]).to_vec();
    let m = message(Code::POST, "/authz-info").payload(&token);
    assert_eq!(d.login(&request(&m), [1; 8], NOW).code, Code::BAD_REQUEST);
}

/// The login is not encrypted, so an attacker can send it again.
#[test]
fn a_repeated_login_does_not_end_the_real_one() {
    let mut d = guard();
    let login = Login::new(&grant(&claims(1)), b"c", [1; 8]).unwrap();
    let recorded = request(&login.request());
    let mut c = login.finish(&d.login(&recorded, [2; 8], NOW)).unwrap();
    assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::CONTENT);
    for i in 0..50 {
        d.login(&recorded, [i; 8], NOW);
        assert!(d.len() <= 3);
        assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::CONTENT);
    }
    // The true client starts again: only then the old keys end.
    let mut new = self::login(&mut d, &claims(1), 77);
    assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::CONTENT);
    assert_eq!(get(&mut d, &mut new, "/lamp", NOW), Code::CONTENT);
    assert_eq!(d.len(), 1);
    assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::UNAUTHORIZED);
}

#[test]
fn logins_have_a_limit() {
    let mut d = guard();
    for n in 1..=3 {
        let mut c = login(&mut d, &claims(n), n);
        assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::CONTENT);
    }
    let m = Login::new(&grant(&claims(4)), b"c", [0; 8])
        .unwrap()
        .request();
    let r = d.login(&request(&m), [1; 8], NOW);
    assert_eq!(r.code, Code::SERVICE_UNAVAILABLE);
}

#[test]
fn an_old_token_ends_everything() {
    let mut d = guard();
    let mut c = login(&mut d, &claims(1), 1);
    let observe = message(Code::GET, "/lamp").option(N::OBSERVE, &[]);
    let (m, _) = c.protect_request(&observe).unwrap();
    let (_, mut access) = d.open(&request(&m), &policy(), NOW).unwrap();
    assert_eq!(d.next_deadline(), Some(NOW + 100));
    let state = Response::content(0, b"on").option(N::OBSERVE, &[]);
    assert_eq!(d.seal(&mut access, &state, NOW + 99).code, Code::CONTENT);
    assert!(!d.poll(NOW + 99));
    let end = d.seal(&mut access, &state, NOW + 100);
    assert_eq!(end.code, Code::UNAUTHORIZED);
    assert!(end.options.iter().all(|(n, _)| *n != N::OBSERVE));
    assert_eq!(get(&mut d, &mut c, "/lamp", NOW + 100), Code::UNAUTHORIZED);
}

#[test]
fn a_new_token_changes_the_rights() {
    let mut d = guard();
    let (mut a, mut b) = (login(&mut d, &claims(1), 1), login(&mut d, &claims(2), 2));
    let update = Claims {
        rights: Rights::default().allow("/door", &[Code::GET]),
        key: TokenFor::Known(vec![1]),
        expires: NOW + 500,
        ..claims(1)
    };
    let m = Login::update(&issue(&update));
    let none = Response::new(Code::CONTENT);
    // Not without encryption, and not by another client.
    assert_eq!(d.login(&request(&m), [0; 8], NOW).code, Code::BAD_REQUEST);
    assert_eq!(ask(&mut d, &mut b, &m, &none, NOW), Code::UNAUTHORIZED);
    assert_eq!(get(&mut d, &mut b, "/door", NOW), Code::FORBIDDEN);
    assert_eq!(ask(&mut d, &mut a, &m, &none, NOW), Code::CREATED);
    assert_eq!(get(&mut d, &mut a, "/door", NOW + 499), Code::CONTENT);
    assert_eq!(get(&mut d, &mut a, "/lamp", NOW + 499), Code::FORBIDDEN);
}

#[test]
fn revoked_tokens() {
    let mut d = guard();
    let mut c = login(&mut d, &claims(1), 1);
    let hash = token_hash(&issue(&claims(1)));
    let list = write_revoked(&[vec![1; 33], hash.clone()]);
    assert_eq!(list[..2], hex!("a100"));
    let list = read_revoked(&list).unwrap();
    assert!(d.revoke(&list));
    assert!(!d.revoke(&list));
    assert_eq!(get(&mut d, &mut c, "/lamp", NOW), Code::UNAUTHORIZED);
    let m = Login::new(&grant(&claims(1)), b"c", [0; 8])
        .unwrap()
        .request();
    let r = d.login(&request(&m), [1; 8], NOW);
    assert_eq!(r.code, Code::UNAUTHORIZED);
    assert_eq!(read_revoked(b"\xa1\x01\x80"), None);
}

/// The device remembers two. Those of the newest list are more important than older ones.
#[test]
fn a_token_that_is_on_the_list_for_a_long_time_stays_refused() {
    let mut d = guard();
    let old = token_hash(&issue(&claims(1)));
    d.revoke(&[old.clone(), vec![1; 33]]);
    d.revoke(&[old, vec![2; 33]]);
    let login = Login::new(&grant(&claims(1)), b"c", [0; 8]).unwrap();
    let r = d.login(&request(&login.request()), [1; 8], NOW);
    assert_eq!(r.code, Code::UNAUTHORIZED);
}

#[test]
fn requests_to_the_authorization_server() {
    // RFC 9200 figure 6, with rights in the form of RFC 9237.
    let all = TokenRequest {
        audience: Some("valve424".into()),
        rights: Some(Rights::default().allow("/v", &[Code::GET])),
        known: Some(vec![1]),
    };
    assert_eq!(TokenRequest::parse(&all.to_vec()), Some(all));
    let minimal = hex!("a2 1818 68 6d79636c69656e74 05 61 61");
    let r = TokenRequest::parse(&minimal).unwrap();
    assert_eq!((r.audience.as_deref(), r.rights), (Some("a"), None));
    assert_eq!(TokenRequest::parse(&hex!("a1 05 01")), None);
    assert_eq!(TokenRequest::parse(&hex!("a1 1821 00")), None);
    assert_eq!(TokenRequest::refusal(1).payload, hex!("a1 181e 01"));
}

#[test]
fn secrets_are_not_in_logs() {
    let text = format!(
        "{:?} {:?}",
        claims(200),
        Login::new(&grant(&claims(200)), b"", [0; 8])
    );
    assert!(!text.contains("200, 200"), "{text}");
}

proptest! {
    #[test]
    fn hostile_bytes_do_no_harm(bytes in proptest::collection::vec(any::<u8>(), 0..200), at in 0..300usize, bit in 0..8) {
        let mut d = guard();
        let _ = Grant::parse(&bytes);
        let _ = TokenRequest::parse(&bytes);
        let _ = read_revoked(&bytes);
        prop_assert!(TokenKey::new(&KEY).read(&bytes).is_err());
        let r = d.login(&request(&message(Code::POST, "/authz-info").payload(&bytes)), [0; 8], NOW);
        prop_assert_ne!(r.code, Code::CREATED);
        // Each changed bit of a token is found.
        let mut token = issue(&claims(1));
        let at = at % token.len();
        token[at] ^= 1u8 << bit;
        prop_assert!(TokenKey::new(&KEY).read(&token).is_err());
    }
}
