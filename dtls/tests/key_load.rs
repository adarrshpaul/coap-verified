//! Loading a private key computes the public one. That was 9 of 10 parts of the work for the first hello, so a
//! stranger must not cause it.
#![cfg(all(feature = "rcgen", feature = "rust-crypto"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::crypto::rust_crypto::default_provider;
use dimpl::crypto::{CryptoProvider, KeyProvider, SigningKey};
use dimpl::{Config, CryptoError, Dtls, DtlsCertificate, Output};

#[derive(Debug)]
struct Counting(AtomicUsize);

impl KeyProvider for Counting {
    fn load_private_key(&self, der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        self.0.fetch_add(1, Relaxed);
        default_provider().key_provider.load_private_key(der)
    }
}

type New = fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls;

fn packets(dtls: &mut Dtls, connected: &mut bool) -> Vec<Vec<u8>> {
    let (mut buffer, mut packets) = (vec![0; 4096], Vec::new());
    loop {
        match dtls.poll_output(&mut buffer) {
            Output::Packet(p) => packets.push(p.to_vec()),
            Output::Connected => *connected = true,
            Output::Timeout(_) => return packets,
            _ => {}
        }
    }
}

#[test]
fn a_hello_without_a_cookie_does_not_load_the_key() {
    let clients: [(&str, New); 2] = [("1.2", Dtls::new_12), ("1.3", Dtls::new_13)];
    for (version, new) in clients {
        let keys: &'static Counting = Box::leak(Box::new(Counting(AtomicUsize::new(0))));
        let provider = CryptoProvider {
            key_provider: keys,
            ..default_provider()
        };
        let config = Config::builder().with_crypto_provider(provider).build();
        let config = Arc::new(config.expect("config"));
        keys.0.store(0, Relaxed);
        let own = generate_self_signed_certificate().expect("certificate");
        let mut now = Instant::now();
        let mut server = Dtls::new_auto(config, own.clone(), now);
        server.set_active(false);
        let mut client = new(Arc::new(Config::default()), own, now);
        client.set_active(true);

        let (mut here, mut there) = (false, false);
        client.handle_timeout(now).expect("client");
        for hello in packets(&mut client, &mut there) {
            server.handle_packet(&hello).expect("hello");
        }
        let question = packets(&mut server, &mut here);
        assert!(!question.is_empty(), "{version}: no question for a cookie");
        assert_eq!(
            keys.0.load(Relaxed),
            0,
            "{version}: a stranger loads the key"
        );

        // With the cookie, the server signs with its key.
        for q in question {
            client.handle_packet(&q).expect("question");
        }
        for _ in 0..20 {
            now += std::time::Duration::from_millis(10);
            client.handle_timeout(now).expect("client");
            server.handle_timeout(now).expect("server");
            for p in packets(&mut client, &mut there) {
                server.handle_packet(&p).expect("from the client");
            }
            for p in packets(&mut server, &mut here) {
                client.handle_packet(&p).expect("from the server");
            }
        }
        assert!(here && there, "{version}: not connected");
        assert_eq!(keys.0.load(Relaxed), 1, "{version}");
    }
}
