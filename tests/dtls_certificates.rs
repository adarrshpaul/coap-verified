//! DTLS with certificates and Connection IDs: good and bad certificates, both versions, and
//! devices that get a new address. `tests/dtls.rs` has the tests of floods and damaged records.
#![cfg(feature = "dtls")]

use coap_verified::dtls::{
    Certificate, ClientEvent, DtlsClient, DtlsError, DtlsServer, Limits, Roots, ServerEvent,
    SessionId,
};
use p256::ecdsa::signature::Signer;
use p256::pkcs8::EncodePrivateKey;
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey,
};

const KEY: &[u8] = b"0123456789abcdef";

enum Key {
    P256(p256::ecdsa::SigningKey, Vec<u8>),
    P384(p384::ecdsa::SigningKey, Vec<u8>),
}

impl Key {
    fn p256(seed: u8) -> Self {
        let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        Key::P256(key, public)
    }

    fn p384(seed: u8) -> Self {
        let key = p384::ecdsa::SigningKey::from_slice(&[seed; 48]).unwrap();
        let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        Key::P384(key, public)
    }

    fn der(&self) -> Vec<u8> {
        match self {
            Key::P256(k, _) => k.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            Key::P384(k, _) => k.to_pkcs8_der().unwrap().as_bytes().to_vec(),
        }
    }
}

impl PublicKeyData for Key {
    fn der_bytes(&self) -> &[u8] {
        let (Key::P256(_, public) | Key::P384(_, public)) = self;
        public
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            Key::P256(..) => &rcgen::PKCS_ECDSA_P256_SHA256,
            Key::P384(..) => &rcgen::PKCS_ECDSA_P384_SHA384,
        }
    }
}

impl SigningKey for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(match self {
            Key::P256(k, _) => {
                let s: p256::ecdsa::DerSignature = k.sign(message);
                s.as_bytes().to_vec()
            }
            Key::P384(k, _) => {
                let s: p384::ecdsa::DerSignature = k.sign(message);
                s.as_bytes().to_vec()
            }
        })
    }
}

fn params(common_name: &str, names: &[&str]) -> CertificateParams {
    let names: Vec<_> = names.iter().map(ToString::to_string).collect();
    let mut p = CertificateParams::new(names).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, common_name);
    p.serial_number = Some(SerialNumber::from(7_u64));
    p.key_identifier_method = KeyIdMethod::PreSpecified(common_name.as_bytes().to_vec());
    p.not_before = date_time_ymd(2020, 1, 1);
    p.not_after = date_time_ymd(2100, 1, 1);
    p
}

struct Authority {
    issuer: Issuer<'static, Key>,
    der: Vec<u8>,
}

impl Authority {
    fn authority_params(name: &str) -> CertificateParams {
        let mut p = params(name, &[]);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        p
    }

    fn new(name: &str, key: Key) -> Self {
        let p = Self::authority_params(name);
        let der = p.self_signed(&key).unwrap().der().to_vec();
        Self {
            issuer: Issuer::new(p, key),
            der,
        }
    }

    /// An authority below this one.
    fn below(&self, name: &str, key: Key) -> Self {
        let p = Self::authority_params(name);
        let der = p.signed_by(&key, &self.issuer).unwrap().der().to_vec();
        Self {
            issuer: Issuer::new(p, key),
            der,
        }
    }

    fn sign(&self, p: &CertificateParams, key: &Key) -> Vec<u8> {
        p.signed_by(key, &self.issuer).unwrap().der().to_vec()
    }

    fn certificate(&self, p: &CertificateParams, key: &Key) -> Certificate {
        Certificate::from_der(vec![self.sign(p, key)], &key.der()).unwrap()
    }

    fn roots(&self) -> Roots {
        Roots::from_der(std::slice::from_ref(&self.der)).unwrap()
    }
}

fn authority() -> Authority {
    Authority::new("root", Key::p256(1))
}

fn server_params() -> CertificateParams {
    let mut p = params("the server", &["coap.example", "192.0.2.7"]);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p
}

fn device_params(name: &str) -> CertificateParams {
    let mut p = params(name, &[]);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p
}

fn server(own: &Certificate, clients: Option<&Roots>) -> DtlsServer<u32> {
    let key = |id: &[u8]| (id == b"lamp").then(|| KEY.to_vec());
    let s = DtlsServer::new(Limits::default(), key, 0).unwrap();
    s.with_certificate(own, clients).unwrap()
}

/// Exchanges datagrams until nobody has one. Returns the events of the server.
fn run(s: &mut DtlsServer<u32>, c: &mut DtlsClient, from: u32, now: u64) -> Vec<ServerEvent> {
    loop {
        let mut quiet = true;
        while let Some(d) = c.transmit() {
            assert!(d.len() <= 1200);
            s.receive(from, &d, now);
            quiet = false;
        }
        while let Some((to, d)) = s.transmit() {
            assert!(d.len() <= 1200);
            if to == from {
                c.receive(&d, now);
            }
            quiet = false;
        }
        if quiet {
            return std::iter::from_fn(|| s.event()).collect();
        }
    }
}

fn session(events: &[ServerEvent]) -> Option<(SessionId, Vec<u8>)> {
    events.iter().find_map(|e| match e {
        ServerEvent::Connected(id, who) => Some((*id, who.clone())),
        _ => None,
    })
}

/// The message arrives on both sides.
fn works(s: &mut DtlsServer<u32>, c: &mut DtlsClient, id: SessionId, from: u32, now: u64) -> bool {
    c.send(b"question", now);
    let events = run(s, c, from, now);
    let asked = events.contains(&ServerEvent::Message(id, b"question".to_vec()));
    s.send(id, b"answer", now);
    run(s, c, from, now);
    let answers: Vec<_> = std::iter::from_fn(|| c.event()).collect();
    asked && answers.contains(&ClientEvent::Message(b"answer".to_vec()))
}

/// Lets the time pass until both sides are finished with the handshake.
fn finish(s: &mut DtlsServer<u32>, c: &mut DtlsClient) -> Vec<ServerEvent> {
    let mut events = run(s, c, 1, 0);
    let mut now = 0;
    while events.is_empty() {
        let Some(at) = c.next_deadline().filter(|at| *at < 100_000) else {
            break;
        };
        now = at.max(now + 1);
        c.poll(now);
        s.poll(now);
        events.extend(run(s, c, 1, now));
    }
    events
}

#[test]
fn both_sides_know_the_other_one_by_its_certificate() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let device = ca.certificate(&device_params("lamp-7"), &Key::p256(3));
    for name in ["coap.example", "192.0.2.7"] {
        let mut s = server(&own, Some(&ca.roots()));
        let mut c = DtlsClient::with_certificate(name, &ca.roots(), Some(&device), 0).unwrap();
        c.send(b"early", 0);
        let events = run(&mut s, &mut c, 1, 0);
        let (id, who) = session(&events).unwrap();
        assert_eq!(who, b"lamp-7");
        assert!(events.contains(&ServerEvent::Message(id, b"early".to_vec())));
        assert_eq!(c.event(), Some(ClientEvent::Connected));
        assert_eq!((c.version(), s.version(id)), (Some(13), Some(13)));
        assert!(works(&mut s, &mut c, id, 1, 5));
        c.close(6);
        assert_eq!(run(&mut s, &mut c, 1, 6), [ServerEvent::Closed(id)]);
        assert_eq!(c.failure(), None);
    }
}

#[test]
fn one_server_has_devices_with_shared_keys_and_with_certificates() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let mut s = server(&own, None);
    let mut with_key = DtlsClient::new(b"lamp", KEY, 0).unwrap();
    let (a, who) = session(&run(&mut s, &mut with_key, 1, 0)).unwrap();
    assert_eq!((who, s.version(a)), (b"lamp".to_vec(), Some(12)));
    // This server does not ask for certificates, so it does not know who this is.
    let roots = ca.roots();
    let mut with_roots = DtlsClient::with_certificate("coap.example", &roots, None, 0).unwrap();
    let (b, who) = session(&run(&mut s, &mut with_roots, 2, 0)).unwrap();
    assert_eq!((who, s.version(b)), (Vec::new(), Some(13)));
    assert!(works(&mut s, &mut with_key, a, 1, 5));
    assert!(works(&mut s, &mut with_roots, b, 2, 5));
}

/// libcoap with a new OpenSSL offers DTLS 1.3 with its shared key, which only DTLS 1.2 has here.
#[test]
fn a_device_that_offers_a_key_and_dtls_13_gets_dtls_12() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let both = [0, 43, 0, 5, 4, 0xfe, 0xfc, 0xfe, 0xfd];
    let only_13 = [0, 43, 0, 3, 2, 0xfe, 0xfc];
    let key = [0, 41, 0, 0];
    // The kind of the answer: 2 is the ServerHello of DTLS 1.3, 3 is the HelloVerifyRequest.
    for (extensions, kind) in [
        (both.to_vec(), 2),
        ([&both[..], &key].concat(), 3),
        ([&only_13[..], &key].concat(), 2),
    ] {
        let more = extensions.len() as u8;
        let head = [22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 58 + more];
        let message = [1, 0, 0, 46 + more, 0, 0, 0, 0, 0, 0, 0, 46 + more];
        let ciphers = [0, 0, 0, 4, 0x13, 1, 0xc0, 0xa8, 1, 0, 0, more];
        let body = [&[0xfe, 0xfd][..], &[5; 32], &ciphers, &extensions].concat();
        let mut s = server(&own, None);
        s.receive(1, &[&head[..], &message, &body].concat(), 0);
        assert_eq!(s.transmit().map(|(_, d)| d[13]), Some(kind));
    }
}

#[test]
fn a_client_refuses_a_wrong_server() {
    let ca = authority();
    let key = Key::p256(2);
    let other = Authority::new("root", Key::p256(9));
    let mut expired = server_params();
    expired.not_after = date_time_ymd(2021, 1, 1);
    let mut later = server_params();
    later.not_before = date_time_ymd(2099, 1, 1);
    let mut wrong_use = server_params();
    wrong_use.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    // The key of a device signs a certificate for a server.
    let device = Key::p256(3);
    let false_authority = Authority {
        der: ca.sign(&device_params("lamp-7"), &device),
        issuer: Issuer::new(device_params("lamp-7"), device),
    };
    let false_chain = vec![
        false_authority.sign(&server_params(), &key),
        false_authority.der.clone(),
    ];
    let cases = [
        ("coap.example", other.certificate(&server_params(), &key)),
        ("coap.example", ca.certificate(&expired, &key)),
        ("coap.example", ca.certificate(&later, &key)),
        ("coap.example", ca.certificate(&wrong_use, &key)),
        (
            "coap.example",
            Certificate::from_der(false_chain, &key.der()).unwrap(),
        ),
        ("example", ca.certificate(&server_params(), &key)),
        ("www.coap.example", ca.certificate(&server_params(), &key)),
        ("192.0.2.8", ca.certificate(&server_params(), &key)),
        ("the server", ca.certificate(&server_params(), &key)),
    ];
    for (i, (name, own)) in cases.iter().enumerate() {
        let mut s = server(own, None);
        let c = DtlsClient::with_certificate(name, &ca.roots(), None, 0);
        if *name == "the server" {
            assert!(matches!(c, Err(DtlsError::Certificate(_))));
            continue;
        }
        let mut c = c.unwrap();
        c.send(b"secret", 0);
        assert!(finish(&mut s, &mut c).is_empty(), "case {i}");
        assert_eq!(c.event(), Some(ClientEvent::Closed), "case {i}");
        assert!(
            c.failure().unwrap().contains("ertificate"),
            "{:?}",
            c.failure()
        );
        assert!(s.is_empty());
    }
}

#[test]
fn a_server_refuses_a_wrong_device() {
    let ca = authority();
    let other = Authority::new("root", Key::p256(9));
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let key = Key::p256(3);
    let mut expired = device_params("lamp-7");
    expired.not_after = date_time_ymd(2021, 1, 1);
    let mut nameless = device_params("");
    nameless.distinguished_name = rcgen::DistinguishedName::new();
    let cases = [
        None,
        Some(other.certificate(&device_params("lamp-7"), &key)),
        Some(ca.certificate(&expired, &key)),
        Some(ca.certificate(&nameless, &key)),
        // The certificate of the server is not one of a device.
        Some(ca.certificate(&server_params(), &key)),
    ];
    for (i, device) in cases.iter().enumerate() {
        let mut s = server(&own, Some(&ca.roots()));
        let roots = ca.roots();
        let mut c =
            DtlsClient::with_certificate("coap.example", &roots, device.as_ref(), 0).unwrap();
        c.send(b"command", 0);
        let events = finish(&mut s, &mut c);
        assert!(events.is_empty() && s.is_empty(), "case {i}: {events:?}");
    }
}

#[test]
fn the_name_of_a_device_is_its_first_dns_name_then_its_common_name() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let mut p = params("common", &["first.example", "second.example"]);
    for expected in ["first.example", "common"] {
        let device = ca.certificate(&p, &Key::p256(3));
        let mut s = server(&own, Some(&ca.roots()));
        let roots = ca.roots();
        let mut c = DtlsClient::with_certificate("coap.example", &roots, Some(&device), 0).unwrap();
        let (id, who) = session(&run(&mut s, &mut c, 1, 0)).unwrap();
        assert_eq!(who, expected.as_bytes());
        assert_eq!(s.identity(id), Some(expected.as_bytes()));
        s.revoke(expected.as_bytes());
        assert!(s.is_empty());
        p.subject_alt_names.clear();
    }
}

#[test]
fn chains_and_both_curves_work() {
    for root_key in [Key::p256(1), Key::p384(1)] {
        let root = Authority::new("root", root_key);
        let middle = root.below("middle", Key::p384(4));
        for key in [Key::p256(2), Key::p384(2)] {
            let leaf = middle.sign(&server_params(), &key);
            let full = Certificate::from_der(vec![leaf.clone(), middle.der.clone()], &key.der());
            let short = Certificate::from_der(vec![leaf], &key.der());
            for (own, good) in [(full.unwrap(), true), (short.unwrap(), false)] {
                let mut s = server(&own, None);
                let roots = root.roots();
                let mut c = DtlsClient::with_certificate("coap.example", &roots, None, 0).unwrap();
                assert_eq!(session(&finish(&mut s, &mut c)).is_some(), good);
            }
        }
    }
}

#[test]
fn a_key_of_a_different_certificate_is_refused_at_once() {
    let ca = authority();
    let der = ca.sign(&server_params(), &Key::p256(2));
    for (chain, key) in [
        (vec![der.clone()], Key::p256(3).der()),
        (vec![der.clone()], Key::p384(2).der()),
        (vec![der.clone()], b"not a key".to_vec()),
        (vec![], Key::p256(2).der()),
        (vec![b"not a certificate".to_vec()], Key::p256(2).der()),
    ] {
        let made = Certificate::from_der(chain, &key);
        assert!(matches!(made, Err(DtlsError::Certificate(_))));
    }
    let text = format!("{:?}", ca.certificate(&server_params(), &Key::p256(2)));
    assert_eq!(text, "Certificate { certificates: 1, .. }");
    assert!(Roots::from_pem(b"").is_err() && Roots::from_der(&[]).is_err());
}

/// One session with a shared key (DTLS 1.2) and one with certificates (DTLS 1.3).
fn sessions() -> (DtlsServer<u32>, [(DtlsClient, SessionId); 2]) {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let mut s = server(&own, None);
    let mut a = DtlsClient::new(b"lamp", KEY, 0).unwrap();
    let (first, _) = session(&run(&mut s, &mut a, 1, 0)).unwrap();
    let mut b = DtlsClient::with_certificate("coap.example", &ca.roots(), None, 0).unwrap();
    let (second, _) = session(&run(&mut s, &mut b, 2, 0)).unwrap();
    (s, [(a, first), (b, second)])
}

fn next_datagram(c: &mut DtlsClient, message: &[u8]) -> Vec<u8> {
    while c.transmit().is_some() {}
    c.send(message, 1);
    c.transmit().unwrap()
}

#[test]
fn a_session_continues_after_the_device_gets_a_new_address() {
    let (mut s, clients) = sessions();
    for (i, (mut c, id)) in clients.into_iter().enumerate() {
        let home = i as u32 + 1;
        let new = home + 10;
        assert!(s.is_proven(id));
        c.send(b"question", 2);
        let events = run(&mut s, &mut c, new, 2);
        let message = ServerEvent::Message(id, b"question".to_vec());
        assert_eq!(events, [ServerEvent::Moved(id), message]);
        assert_eq!(s.address(id), Some(&new));
        // The device did not prove the new address yet.
        assert!(!s.is_proven(id));
        assert!(works(&mut s, &mut c, id, new, 3));
        // Back at the first address.
        assert!(works(&mut s, &mut c, id, home, 4));
        assert!(s.is_proven(id));
    }
}

#[test]
fn a_copied_or_changed_datagram_does_not_move_a_session() {
    let (mut s, clients) = sessions();
    for (i, (mut c, id)) in clients.into_iter().enumerate() {
        let home = i as u32 + 1;
        let held_back = next_datagram(&mut c, b"1");
        let newer = next_datagram(&mut c, b"2");
        for byte in 0..newer.len() {
            let mut bad = newer.clone();
            bad[byte] ^= 1;
            s.receive(66, &bad, 2);
        }
        assert_eq!(s.event(), None);
        assert_eq!(s.address(id), Some(&home));
        s.receive(home, &newer, 2);
        // The same one again, and an older one that never arrived.
        s.receive(66, &newer, 2);
        s.receive(66, &held_back, 2);
        let events: Vec<_> = std::iter::from_fn(|| s.event()).collect();
        let message = |m: &[u8]| ServerEvent::Message(id, m.to_vec());
        assert_eq!(events, [message(b"2"), message(b"1")]);
        assert_eq!(s.address(id), Some(&home));
        while let Some((to, _)) = s.transmit() {
            assert_eq!(to, home);
        }
        assert!(works(&mut s, &mut c, id, home, 3));
    }
}

#[test]
fn a_moved_device_does_not_take_the_address_of_a_different_one() {
    let (mut s, [(mut a, first), (mut b, second)]) = sessions();
    // The router gives the old address of b to a.
    a.send(b"hello", 2);
    assert!(run(&mut s, &mut a, 2, 2).contains(&ServerEvent::Moved(first)));
    assert!(works(&mut s, &mut b, second, 2, 3));
    assert!(works(&mut s, &mut a, first, 2, 4));
    // And b moves too.
    assert!(works(&mut s, &mut b, second, 1, 5));
    assert!(works(&mut s, &mut a, first, 2, 6));
    assert_eq!(s.len(), 2);
}

#[test]
fn a_new_device_at_an_old_address_does_not_end_the_session_that_moved() {
    let (mut s, [_, (mut b, second)]) = sessions();
    // The server does not know yet that b has gone.
    let mut other = DtlsClient::new(b"lamp", KEY, 3).unwrap();
    let events = run(&mut s, &mut other, 2, 3);
    let (id, _) = session(&events).unwrap();
    assert!(!events.contains(&ServerEvent::Closed(second)));
    assert!(works(&mut s, &mut other, id, 2, 4));
    assert!(works(&mut s, &mut b, second, 12, 4));
}

#[test]
fn the_cookie_of_both_versions_comes_before_large_answers() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let mut s = server(&own, Some(&ca.roots()));
    let mut hello = DtlsClient::with_certificate("coap.example", &ca.roots(), None, 0).unwrap();
    let mut received = 0;
    while let Some(d) = hello.transmit() {
        received += d.len();
        s.receive(9, &d, 0);
    }
    let answer = |s: &mut DtlsServer<u32>| -> usize {
        std::iter::from_fn(|| s.transmit())
            .map(|(_, d)| d.len())
            .sum()
    };
    let first = answer(&mut s);
    assert!(
        first > 0 && first <= received,
        "{first} bytes for {received}"
    );
    // Nothing more goes to an address that never answers.
    for now in (0..60_000).step_by(500) {
        s.poll(now);
    }
    assert_eq!(answer(&mut s), 0);
    assert_eq!(s.next_deadline(), None);
}

/// Else somebody could record the cookies of many addresses and use all of them later. After the
/// alert, a device can start again (RFC 9147 section 5.1).
#[test]
fn a_cookie_of_dtls_13_is_for_one_address_and_a_short_time() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    for (wait, port, good) in [
        (0, 1, true),
        (59_000, 1, true),
        (119_000, 1, false),
        (0, 2, false),
    ] {
        let mut s = server(&own, None);
        let mut c = DtlsClient::with_certificate("coap.example", &ca.roots(), None, 0).unwrap();
        s.receive(1, &c.transmit().unwrap(), 50_000);
        c.receive(&s.transmit().unwrap().1, 0);
        while let Some(d) = c.transmit() {
            s.receive(port, &d, 50_000 + wait);
        }
        while let Some((_, d)) = s.transmit() {
            c.receive(&d, 0);
        }
        let expected = if good {
            ClientEvent::Connected
        } else {
            ClientEvent::Closed
        };
        assert_eq!(c.event(), Some(expected), "port {port} after {wait} ms");
    }
}

/// The smallest hello with the largest question, whole and in pieces.
#[test]
fn a_false_address_gets_at_most_three_times_the_bytes() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    // One cipher suite with a long hash, no compression, DTLS 1.3, and a group without its key.
    let body = [
        &[0xfe, 0xfd][..],
        &[7; 32],
        &[0, 0, 0, 2, 0x13, 0x02, 1, 0, 0, 15],
        &[0, 43, 0, 3, 2, 0xfe, 0xfc, 0, 10, 0, 4, 0, 2, 0, 29],
    ]
    .concat();
    let piece = |number: u8, from: usize, to: usize| {
        let (all, here) = (body.len() as u8, (to - from) as u8);
        let head = [22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, number, 0, 12 + here];
        let message = [1, 0, 0, all, 0, 0, 0, 0, from as u8, 0, 0, here];
        [&head[..], &message, &body[from..to]].concat()
    };
    let all = body.len();
    let whole = vec![(0, 0, 0, all)];
    // The server repeats its question for a copy of any piece, but waits longer each time.
    let with_copies = |from, to| {
        let copies = (2..6).map(|number| (750 << number, number, from, to));
        let pieces = [(0, 0, 0, 36), (0, 1, 36, all)].into_iter();
        pieces.chain(copies).collect()
    };
    let small = [(0, 36), (0, 1), (36, 37)].map(|(from, to)| with_copies(from, to));
    for sends in [whole].into_iter().chain(small) {
        let (mut s, mut received, mut sent) = (server(&own, None), 0, 0);
        for (now, number, from, to) in sends {
            let d = piece(number, from, to);
            received += d.len();
            s.receive(9, &d, now);
            s.poll(now);
            let answers = std::iter::from_fn(|| s.transmit());
            sent += answers.map(|(_, d)| d.len()).sum::<usize>();
            assert!(sent <= 3 * received, "{sent} for {received}");
        }
        assert!(sent > 0);
    }
}

/// Strangers with hellos of DTLS 1.3, or only with the first piece of one. The device has a shared key
/// or a certificate.
#[test]
fn a_flood_of_hellos_with_certificates_stops_nobody() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let device = ca.certificate(&device_params("lamp-7"), &Key::p256(3));
    let few = Limits {
        handshakes: 5,
        ..Limits::default()
    };
    let client = |own| DtlsClient::with_certificate("coap.example", &ca.roots(), own, 0).unwrap();
    let mut stranger = client(None);
    let whole = stranger.transmit().unwrap();
    let piece = cut(whole.clone(), &mut 0).swap_remove(0);
    for (mut c, version) in [
        (DtlsClient::new(b"lamp", KEY, 0).unwrap(), 12),
        (client(Some(&device)), 13),
    ] {
        let s = DtlsServer::new(few.clone(), |_: &[u8]| Some(KEY.to_vec()), 0).unwrap();
        let mut s = s.with_certificate(&own, Some(&ca.roots())).unwrap();
        for now in 0..5 {
            for port in (1000..1020).step_by(2) {
                s.receive(port, &whole, now);
                s.receive(port + 1, &piece, now);
            }
            while s.transmit().is_some() {}
            while let Some(d) = c.transmit() {
                s.receive(1, &d, now);
            }
            while let Some((_, d)) = s.transmit() {
                c.receive(&d, now);
            }
        }
        assert_eq!(c.event(), Some(ClientEvent::Connected), "DTLS {version}");
        assert_eq!(c.version(), Some(version));
    }
}

/// xorshift, so that a failure repeats.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Gives all plaintext records of a device new numbers, and cuts each hello in pieces of 200 bytes, as
/// OpenSSL does on a network with small packets.
fn cut(mut d: Vec<u8>, next: &mut u64) -> Vec<Vec<u8>> {
    let mut number = || {
        *next += 1;
        (*next - 1).to_be_bytes()
    };
    if d[0] == 22 && d[13] == 1 {
        let (head, body) = d.split_at(25);
        let start = u16::from_be_bytes([d[20], d[21]]);
        let pieces = body.chunks(200).enumerate().map(|(i, part)| {
            let mut piece = head.to_vec();
            piece[5..11].copy_from_slice(&number()[2..]);
            piece[11..13].copy_from_slice(&(12 + part.len() as u16).to_be_bytes());
            piece[20..22].copy_from_slice(&(start + 200 * i as u16).to_be_bytes());
            piece[22..25].copy_from_slice(&(part.len() as u32).to_be_bytes()[1..]);
            [piece, part.to_vec()].concat()
        });
        return pieces.collect();
    }
    let mut at = 0;
    while d.len() > at + 13 && matches!(d[at], 20..=22) && d[at + 3..at + 5] == [0, 0] {
        d[at + 5..at + 11].copy_from_slice(&number()[2..]);
        at += 13 + usize::from(u16::from_be_bytes([d[at + 11], d[at + 12]]));
    }
    vec![d]
}

/// The network loses 15 of 100 packets, doubles 5 and changes their order. Returns `false` if the
/// client used all its attempts. Else, the session must work also after the last late packet.
fn connects_over_a_bad_network(mut s: DtlsServer<u32>, mut c: DtlsClient, seed: u64) -> bool {
    let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut network: Vec<(u64, bool, Vec<u8>)> = Vec::new();
    let (mut next, mut now) = (0, 0);
    let (mut client_is_ready, mut events) = (false, Vec::new());
    while !client_is_ready || events.is_empty() || !network.is_empty() {
        let up: Vec<_> = std::iter::from_fn(|| c.transmit()).collect();
        let up = up.into_iter().flat_map(|d| cut(d, &mut next));
        let up: Vec<_> = up.map(|d| (true, d)).collect();
        let down = std::iter::from_fn(|| s.transmit()).map(|(_, d)| (false, d));
        for (to_server, d) in up.into_iter().chain(down) {
            let copies = match r.below(100) {
                0..15 => 0,
                15..20 => 2,
                _ => 1,
            };
            for _ in 0..copies {
                network.push((now + r.below(160), to_server, d.clone()));
            }
        }
        let arrives = network.iter().map(|(at, ..)| *at);
        let timers = [c.next_deadline(), s.next_deadline()].into_iter().flatten();
        now = arrives.chain(timers).min().unwrap().max(now);
        c.poll(now);
        s.poll(now);
        while let Some(i) = network.iter().position(|(at, ..)| *at <= now) {
            let (_, to_server, d) = network.swap_remove(i);
            if to_server {
                s.receive(1, &d, now);
            } else {
                c.receive(&d, now);
            }
        }
        match c.event() {
            Some(ClientEvent::Connected) => client_is_ready = true,
            Some(ClientEvent::Closed) => return false,
            _ => {}
        }
        events.extend(std::iter::from_fn(|| s.event()));
    }
    assert_eq!(events.len(), 1, "seed {seed}");
    let (id, _) = session(&events).unwrap();
    assert!(works(&mut s, &mut c, id, 1, now), "seed {seed}");
    true
}

#[test]
fn hellos_in_pieces_connect_over_a_bad_network() {
    let ca = authority();
    let own = ca.certificate(&server_params(), &Key::p256(2));
    let device = ca.certificate(&device_params("lamp-7"), &Key::p256(3));
    for with_certificate in [true, false] {
        let connects = |seed: &u64| {
            let c = if with_certificate {
                DtlsClient::with_certificate("coap.example", &ca.roots(), Some(&device), 0)
            } else {
                DtlsClient::new(b"lamp", KEY, 0)
            };
            connects_over_a_bad_network(server(&own, Some(&ca.roots())), c.unwrap(), *seed)
        };
        // About 1 of 200 loses the same message each time.
        let count = (1..=200).filter(connects).count();
        assert!(count >= 190, "{count} of 200, {with_certificate}");
    }
}
