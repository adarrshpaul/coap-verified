//! Somebody without a key controls the network between a device and a DTLS server: loss, copies,
//! damaged and invented datagrams, false addresses. The device has a shared key (DTLS 1.2) or a
//! certificate (DTLS 1.3). The random numbers of the handshake are not part of the input, so the
//! same input can take a different path.
#![no_main]
use coap_verified::dtls::{
    Certificate, ClientEvent, DtlsClient, DtlsServer, Limits, Roots, ServerEvent,
};
use libfuzzer_sys::fuzz_target;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use std::sync::LazyLock;

const KEY: &[u8] = b"0123456789abcdef";
const DEVICE: u8 = 1;

struct Certificates {
    server: Certificate,
    device: Certificate,
    roots: Roots,
}

static CERTIFICATES: LazyLock<Certificates> = LazyLock::new(|| {
    let mut root = CertificateParams::new([]).unwrap();
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let roots = [root.self_signed(&key).unwrap().der().to_vec()];
    let issuer = Issuer::new(root, key);
    let new = |name: &str| {
        let mut p = CertificateParams::new([name.to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        let der = p.signed_by(&key, &issuer).unwrap().der().to_vec();
        Certificate::from_der(vec![der], &key.serialize_der()).unwrap()
    };
    Certificates {
        server: new("server"),
        device: new("lamp"),
        roots: Roots::from_der(&roots).unwrap(),
    }
});

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((b, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *b
    }

    fn position(&mut self, len: usize) -> usize {
        usize::from(u16::from_be_bytes([self.byte(), self.byte()])) % len.max(1)
    }

    /// What arrives in place of `datagram`.
    fn attack(&mut self, datagram: &[u8], old: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut d = datagram.to_vec();
        match self.byte() % 8 {
            0 => return vec![],
            1 => return vec![d.clone(), d],
            2 => {
                let at = self.position(d.len());
                d[at] ^= 1 << (self.byte() % 8);
                return vec![d, datagram.to_vec()];
            }
            3 => d.truncate(self.position(datagram.len())),
            4 => {
                let at = self.position(old.len());
                return vec![old[at].clone(), d];
            }
            5 => {
                let len = usize::from(self.byte() % 64).min(self.0.len());
                let (raw, rest) = self.0.split_at(len);
                self.0 = rest;
                return vec![raw.to_vec(), d];
            }
            _ => {}
        }
        vec![d]
    }
}

struct World {
    server: DtlsServer<u8>,
    device: DtlsClient,
    now: u64,
    old: Vec<Vec<u8>>,
    connected: bool,
    ready: bool,
    sent: Vec<Vec<u8>>,
    /// The device logs in again, so its old session ends.
    again: bool,
}

impl World {
    fn step(&mut self, input: &mut Input) {
        while let Some(d) = self.device.transmit() {
            self.old.push(d.clone());
            for d in input.attack(&d, &self.old) {
                // Also with a false sender.
                let from = if input.byte() % 8 == 1 { 2 } else { DEVICE };
                self.server.receive(from, &d, self.now);
            }
        }
        while let Some((_, d)) = self.server.transmit() {
            self.old.push(d.clone());
            for d in input.attack(&d, &self.old) {
                self.device.receive(&d, self.now);
            }
        }
        self.events();
    }

    fn events(&mut self) {
        while let Some(event) = self.server.event() {
            match event {
                ServerEvent::Connected(_, who) => {
                    assert_eq!(who, b"lamp");
                    self.ready = true;
                }
                ServerEvent::Message(_, m) => {
                    let at = self.sent.iter().position(|s| *s == m);
                    self.sent.remove(at.expect("a false or repeated message"));
                }
                ServerEvent::Closed(_) => assert!(self.again, "a forged end of a session"),
                ServerEvent::Moved(_) => {}
            }
        }
        while let Some(event) = self.device.event() {
            match event {
                ClientEvent::Connected => self.connected = true,
                ClientEvent::Message(_) => panic!("the server sent nothing"),
                // A handshake can fail, because its first messages have no protection. In DTLS 1.3, the
                // device is connected before it knows that its last messages arrived.
                ClientEvent::Closed => {
                    let no_answer = self.device.failure() == Some("timeout: handshake");
                    assert!(!self.connected || no_answer, "a forged end of the session");
                    self.connected = false;
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let limits = Limits {
        sessions: 4,
        handshakes: 2,
        ..Limits::default()
    };
    let key = |id: &[u8]| (id == b"lamp").then(|| KEY.to_vec());
    let Certificates {
        server,
        device,
        roots,
    } = &*CERTIFICATES;
    let with_certificate = input.byte() % 2 == 1;
    let device = |now| match with_certificate {
        true => DtlsClient::with_certificate("server", roots, Some(device), now).unwrap(),
        false => DtlsClient::new(b"lamp", KEY, now).unwrap(),
    };
    let server = DtlsServer::new(limits, key, 0)
        .unwrap()
        .with_certificate(server, Some(roots));
    let mut w = World {
        server: server.unwrap(),
        device: device(0),
        now: 0,
        old: vec![],
        connected: false,
        ready: false,
        sent: vec![],
        again: false,
    };
    for number in 0..24u8 {
        if input.0.is_empty() {
            break;
        }
        if w.connected && w.device.send(&[number], w.now) {
            w.sent.push(vec![number]);
        }
        w.step(&mut input);
        w.now += u64::from(input.byte()) * 20;
        w.server.poll(w.now);
        w.device.poll(w.now);
        w.step(&mut input);
    }
    // The attack is over. The open session works, and a device can log in.
    let mut quiet = Input(&[6; 4096]);
    if w.connected && w.ready {
        w.step(&mut quiet);
        assert!(w.device.send(b"last", w.now));
        w.sent.push(b"last".to_vec());
        w.step(&mut quiet);
        assert!(!w.sent.contains(&b"last".to_vec()), "the session is lost");
    }
    // A new hello cannot end a login at the same address before that one is too old, because
    // the sender can be false.
    w.now += 120_000;
    w.server.poll(w.now);
    w.again = true;
    w.device = device(w.now);
    w.connected = false;
    for _ in 0..8 {
        w.step(&mut quiet);
    }
    assert!(w.connected, "no login after the attack");
    // All devices are gone. Then nothing stays, and no timer runs for ever.
    for _ in 0..1000 {
        let Some(at) = w.server.next_deadline() else {
            break;
        };
        w.now = w.now.max(at);
        w.server.poll(w.now);
    }
    assert!(w.server.is_empty() && w.server.next_deadline().is_none());
});
