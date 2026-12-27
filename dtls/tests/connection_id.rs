//! Changes of coap-verified: Connection IDs (RFC 9146, RFC 9147) and checks of certificates.
#![cfg(feature = "rcgen")]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{CertificateVerifier, Config, Dtls, DtlsCertificate, Error, Output, ProtocolVersion};

struct Side {
    dtls: Dtls,
    /// Datagrams to the other side.
    sent: Vec<Vec<u8>>,
    received: Vec<Vec<u8>>,
    connected: bool,
    error: Option<Error>,
}

impl Side {
    fn new(dtls: Dtls) -> Self {
        Side {
            dtls,
            sent: Vec::new(),
            received: Vec::new(),
            connected: false,
            error: None,
        }
    }

    fn poll(&mut self) {
        let mut buffer = [0; 4096];
        loop {
            match self.dtls.poll_output(&mut buffer) {
                Output::Packet(p) => self.sent.push(p.to_vec()),
                Output::ApplicationData(d) => self.received.push(d.to_vec()),
                Output::Connected => self.connected = true,
                Output::Timeout(_) => return,
                _ => {}
            }
        }
    }

    fn take(&mut self, datagrams: Vec<Vec<u8>>) {
        for datagram in datagrams {
            if let Err(e) = self.dtls.handle_packet(&datagram) {
                self.error.get_or_insert(e);
            }
            self.poll();
        }
    }
}

struct Pair {
    client: Side,
    server: Side,
    now: Instant,
}

impl Pair {
    fn new(kind: &str, client: Config, server: Config) -> Self {
        let now = Instant::now();
        let cert = || generate_self_signed_certificate().unwrap();
        let make = |config, active: bool, kind: &str| {
            let make = match kind {
                "1.2" => Dtls::new_12,
                "1.3" => Dtls::new_13,
                _ => Dtls::new_auto,
            };
            let mut dtls = make(Arc::new(config), cert(), now);
            dtls.set_active(active);
            Side::new(dtls)
        };
        let (c, s) = match kind {
            "auto client, 1.2" => ("auto", "1.2"),
            "auto client, 1.3" => ("auto", "1.3"),
            "auto server, 1.2" => ("1.2", "auto"),
            "auto server, 1.3" => ("1.3", "auto"),
            both => (both, both),
        };
        let mut pair = Pair {
            client: make(client, true, c),
            server: make(server, false, s),
            now,
        };
        for _ in 0..40 {
            pair.round();
            pair.now += Duration::from_millis(20);
        }
        pair
    }

    fn round(&mut self) {
        for side in [&mut self.client, &mut self.server] {
            if side.error.is_none() {
                side.dtls.handle_timeout(self.now).unwrap();
            }
            side.poll();
        }
        let sent = std::mem::take(&mut self.client.sent);
        self.server.take(sent);
        let sent = std::mem::take(&mut self.server.sent);
        self.client.take(sent);
    }

    fn connected(&self) -> bool {
        self.client.connected && self.server.connected
    }
}

const KINDS: [&str; 7] = [
    "1.2",
    "1.3",
    "auto",
    "auto client, 1.2",
    "auto client, 1.3",
    "auto server, 1.2",
    "auto server, 1.3",
];

fn with(id: Option<&[u8]>) -> Config {
    Config::default().with_connection_id(id)
}

/// One datagram with application data from `from`.
fn data(from: &mut Side, content: &[u8]) -> Vec<u8> {
    from.sent.clear();
    from.dtls.send_application_data(content).unwrap();
    from.poll();
    assert_eq!(from.sent.len(), 1);
    from.sent.remove(0)
}

/// The Connection ID in an encrypted record, if it has one.
fn id_of<'a>(datagram: &'a [u8], version: Option<ProtocolVersion>, len: usize) -> Option<&'a [u8]> {
    if version == Some(ProtocolVersion::DTLS1_3) {
        (datagram[0] & 0x10 != 0).then(|| &datagram[1..1 + len])
    } else {
        (datagram[0] == 25).then(|| &datagram[11..11 + len])
    }
}

#[test]
fn both_sides_get_the_connection_id_that_they_chose() {
    let long = [7; 255];
    let ids: [(Option<&[u8]>, Option<&[u8]>); 8] = [
        (Some(b"client"), Some(b"server-1")),
        (Some(b""), Some(b"server-1")),
        (Some(b"client"), Some(b"")),
        (Some(b""), Some(b"")),
        (Some(b"client"), None),
        (None, Some(b"server-1")),
        (None, None),
        (Some(&long), Some(&long)),
    ];
    for kind in KINDS {
        for (own, theirs) in ids {
            let mut p = Pair::new(kind, with(own), with(theirs));
            let what = format!("{kind} {own:?} {theirs:?}");
            assert!(
                p.connected(),
                "{what}: {:?} {:?}",
                p.client.error,
                p.server.error
            );
            let version = p.server.dtls.protocol_version();
            let both = own.is_some() && theirs.is_some();
            let expected =
                |id: Option<&[u8]>| id.filter(|id| both && !id.is_empty()).map(<[u8]>::to_vec);

            for size in [0, 1, 900] {
                let content = vec![b'x'; size];
                let up = data(&mut p.client, &content);
                let len = theirs.unwrap_or(b"").len();
                assert_eq!(
                    id_of(&up, version, len).map(<[u8]>::to_vec),
                    expected(theirs),
                    "{what}"
                );
                let down = data(&mut p.server, &content);
                let len = own.unwrap_or(b"").len();
                assert_eq!(
                    id_of(&down, version, len).map(<[u8]>::to_vec),
                    expected(own),
                    "{what}"
                );
                p.server.received.clear();
                p.client.received.clear();
                p.server.take(vec![up]);
                p.client.take(vec![down]);
                assert_eq!(p.server.received, [content.clone()], "{what}");
                assert_eq!(p.client.received, [content], "{what}");
            }
        }
    }
}

#[test]
fn a_record_with_a_changed_or_missing_connection_id_is_dropped() {
    for kind in ["1.2", "1.3"] {
        let mut p = Pair::new(kind, with(Some(b"client")), with(Some(b"server-1")));
        let good = data(&mut p.client, b"on");
        p.server.received.clear();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            p.server.take(vec![bad]);
        }
        let start = if kind == "1.2" { 11 } else { 1 };
        let mut without = good.clone();
        without.drain(start..start + 8);
        p.server.take(vec![without.clone()]);
        without[0] = if kind == "1.2" { 23 } else { good[0] & !0x10 };
        p.server.take(vec![without]);
        for end in 0..good.len() {
            p.server.take(vec![good[..end].to_vec()]);
        }
        assert!(p.server.received.is_empty(), "{kind}");
        assert_eq!(p.server.error, None, "{kind}");
        // The real one still arrives, and arrives one time.
        let before = p.server.dtls.newest_record();
        p.server.take(vec![good.clone(), good]);
        assert_eq!(p.server.received, [b"on".to_vec()], "{kind}");
        assert!(p.server.dtls.newest_record() > before, "{kind}");
    }
}

#[test]
fn the_newest_record_does_not_change_for_an_old_one() {
    for kind in ["1.2", "1.3"] {
        let mut p = Pair::new(kind, with(Some(b"")), with(Some(b"server-1")));
        let first = data(&mut p.client, b"1");
        let second = data(&mut p.client, b"2");
        p.server.received.clear();
        p.server.take(vec![second]);
        let newest = p.server.dtls.newest_record();
        p.server.take(vec![first]);
        assert_eq!(p.server.received.len(), 2, "{kind}");
        assert_eq!(p.server.dtls.newest_record(), newest, "{kind}");
    }
}

/// Keeps each chain that it gets.
struct Check {
    answer: bool,
    seen: Mutex<Vec<Vec<Vec<u8>>>>,
}

impl CertificateVerifier for Check {
    fn verify(&self, chain: &[&[u8]]) -> bool {
        let chain = chain.iter().map(|c| c.to_vec()).collect();
        self.seen.lock().unwrap().push(chain);
        self.answer
    }
}

fn checked(answer: bool, chain: Vec<Vec<u8>>) -> (Config, Arc<Check>) {
    let check = Arc::new(Check {
        answer,
        seen: Mutex::new(Vec::new()),
    });
    let config = Config::builder()
        .certificate_verifier(check.clone())
        .certificate_chain(chain)
        .require_client_certificate(true)
        .build()
        .unwrap();
    (config, check)
}

#[test]
fn the_verifier_sees_the_full_chain_of_the_peer() {
    for kind in KINDS {
        let (client, client_check) = checked(true, vec![b"client CA".to_vec()]);
        let (server, server_check) = checked(true, vec![b"one".to_vec(), b"two".to_vec()]);
        let p = Pair::new(kind, client, server);
        assert!(
            p.connected(),
            "{kind}: {:?} {:?}",
            p.client.error,
            p.server.error
        );
        let seen = client_check.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{kind}");
        assert_eq!(seen[0][1..], [b"one".to_vec(), b"two".to_vec()], "{kind}");
        let seen = server_check.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{kind}");
        assert_eq!(seen[0][1..], [b"client CA".to_vec()], "{kind}");
    }
}

#[test]
fn a_refused_certificate_ends_the_handshake_on_both_sides() {
    for kind in KINDS {
        for client_refuses in [true, false] {
            let (client, _) = checked(!client_refuses, vec![]);
            let (server, _) = checked(client_refuses, vec![]);
            let p = Pair::new(kind, client, server);
            let (refuses, other) = if client_refuses {
                (&p.client, &p.server)
            } else {
                (&p.server, &p.client)
            };
            assert!(!refuses.connected, "{kind}");
            assert!(refuses.received.is_empty());
            assert!(
                matches!(refuses.error, Some(Error::CertificateError(_))),
                "{kind}: {:?}",
                refuses.error
            );
            let told = format!("{:?}", other.error);
            assert!(
                told.contains("FatalAlert { description: 42 }"),
                "{kind}: {told}"
            );
        }
    }
}

#[test]
fn a_client_without_a_certificate_sends_an_empty_list() {
    let key = generate_self_signed_certificate()
        .unwrap()
        .private_key
        .clone();
    for kind in ["1.2", "1.3"] {
        let now = Instant::now();
        let (config, check) = checked(false, vec![]);
        let none = DtlsCertificate {
            certificate: Vec::new(),
            private_key: key.clone(),
        };
        let make = if kind == "1.2" {
            Dtls::new_12
        } else {
            Dtls::new_13
        };
        let mut client = make(Arc::new(Config::default()), none, now);
        client.set_active(true);
        let server = make(
            Arc::new(config),
            generate_self_signed_certificate().unwrap(),
            now,
        );
        let mut p = Pair {
            client: Side::new(client),
            server: Side::new(server),
            now,
        };
        for _ in 0..10 {
            p.round();
            p.now += Duration::from_millis(20);
        }
        assert!(!p.server.connected, "{kind}");
        assert!(p.server.error.is_some(), "{kind}");
        assert!(check.seen.lock().unwrap().is_empty(), "{kind}");
    }
}

#[test]
fn a_server_without_a_certificate_refuses_every_client() {
    for kind in ["1.2", "1.3"] {
        let now = Instant::now();
        let good = || generate_self_signed_certificate().unwrap();
        let none = DtlsCertificate {
            certificate: Vec::new(),
            private_key: good().private_key.clone(),
        };
        let make = if kind == "1.2" {
            Dtls::new_12
        } else {
            Dtls::new_13
        };
        let mut client = make(Arc::new(Config::default()), good(), now);
        client.set_active(true);
        let mut p = Pair {
            client: Side::new(client),
            server: Side::new(make(Arc::new(Config::default()), none, now)),
            now,
        };
        for _ in 0..10 {
            p.round();
            p.now += Duration::from_millis(20);
        }
        assert!(!p.client.connected, "{kind}");
        assert!(p.server.error.is_some(), "{kind}");
    }
}
