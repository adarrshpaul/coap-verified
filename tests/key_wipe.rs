//! Looks at each block of the heap when it is freed: no key may be in it.
//! One test function, because the allocator belongs to the whole process.
//!
//! This does not see the stack. A compiler can leave copies there, and `hkdf` 0.12 does not erase
//! its own state.
#![cfg(feature = "group")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::RwLock;

use coap_verified::edhoc::{Identity, Initiator, Responder};
use coap_verified::group::{Group, Settings};
use coap_verified::oscore::{Context, StoreCipher};
use hkdf::Hkdf;
use p256::{ecdh::diffie_hellman, PublicKey, SecretKey};
use sha2::{Digest, Sha256};

struct Watcher;
static KEYS: RwLock<[Option<[u8; 16]>; 40]> = RwLock::new([None; 40]);
static WATCH: AtomicBool = AtomicBool::new(false);
/// Bit n: key n was in a freed block.
static LEAKED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Watcher {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // Zeroes, so that no byte is without a value.
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if WATCH.load(SeqCst) {
            let block = std::slice::from_raw_parts(p, l.size());
            if let Ok(keys) = KEYS.try_read() {
                for (n, key) in keys.iter().enumerate() {
                    if key.is_some_and(|k| block.windows(16).any(|w| w == k)) {
                        LEAKED.fetch_or(1 << n, SeqCst);
                    }
                }
            }
        }
        System.dealloc(p, l);
    }
}

#[global_allocator]
static HEAP: Watcher = Watcher;

/// The names of the keys that `work` left in freed memory.
fn leaks(keys: &[(&'static str, &[u8])], work: impl FnOnce()) -> Vec<&'static str> {
    let mut names = Vec::new();
    let mut list = [None; 40];
    for (name, key) in keys {
        // P-256 numbers are in memory with the lowest byte first.
        let mut turned = key.to_vec();
        turned.reverse();
        for form in [*key, &turned] {
            list[names.len()] = Some(form[..16].try_into().unwrap());
            names.push(*name);
        }
    }
    *KEYS.write().unwrap() = list;
    LEAKED.store(0, SeqCst);
    WATCH.store(true, SeqCst);
    work();
    WATCH.store(false, SeqCst);
    let found = LEAKED.load(SeqCst);
    (0..names.len())
        .filter(|n| found >> n & 1 == 1)
        .map(|n| names[n])
        .collect()
}

fn oscore_key(
    secret: &[u8],
    salt: &[u8],
    id: &[u8],
    context: Option<&[u8]>,
    kind: &str,
) -> [u8; 16] {
    let text = |major: u8, b: &[u8]| {
        assert!(b.len() < 24);
        [&[major | b.len() as u8], b].concat()
    };
    let context = context.map_or(vec![0xf6], |c| text(0x40, c));
    let kind = text(0x60, kind.as_bytes());
    let info = [&[0x85][..], &text(0x40, id), &context, &[10], &kind, &[16]].concat();
    let mut key = [0; 16];
    let kdf = Hkdf::<Sha256>::new(Some(salt), secret);
    kdf.expand(&info, &mut key).unwrap();
    key
}

fn ecdh(private: [u8; 32], public: &PublicKey) -> Vec<u8> {
    let private = SecretKey::from_slice(&private).unwrap();
    let shared = diffie_hellman(private.to_nonzero_scalar(), public.as_affine());
    shared.raw_secret_bytes().to_vec()
}

fn public(private: [u8; 32]) -> PublicKey {
    SecretKey::from_slice(&private).unwrap().public_key()
}

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    Sha256::digest(parts.concat()).to_vec()
}

#[test]
fn freed_memory_has_no_keys() {
    let (secret, salt) = ([0x51; 16], [0x52; 8]);

    // The watcher works.
    let key = oscore_key(&secret, &salt, &[1], None, "Key");
    assert_eq!(leaks(&[("copy", &key)], || drop(key.to_vec())), ["copy"]);

    // OSCORE. The first round key of AES is the key itself.
    let other = oscore_key(&secret, &salt, &[2], None, "Key");
    let keys: [(_, &[u8]); 2] = [("sender", &key), ("recipient", &other)];
    let work = || drop(Box::new(Context::new(&secret, &salt, &[1], &[2], None)));
    assert_eq!(leaks(&keys, work), [""; 0]);
    let store = "coap-verified store";
    let key = oscore_key(&secret, &salt, &[1], None, store);
    let work = || drop(Box::new(StoreCipher::new(&secret, &salt, &[1])));
    assert_eq!(leaks(&[("store", &key)], work), [""; 0]);

    // A group.
    let (a, b) = ([0x61; 32], [0x62; 32]);
    let gid = [9; 3];
    let make = |id, kind| oscore_key(&secret, &salt, id, Some(&gid), kind);
    let (mine, theirs, signature) = (make(&[1], "Key"), make(&[2], "Key"), make(&[], "SEKey"));
    let shared = ecdh(a, &public(b));
    let prk = Hkdf::<Sha256>::extract(Some(&salt), &secret).0;
    let echo = [0x77; 16];
    let keys: [(_, &[u8]); 7] = [
        ("private key", &a),
        ("sender", &mine),
        ("member", &theirs),
        ("signature", &signature),
        ("shared secret", &shared),
        ("PRK", &prk),
        ("Echo secret", &echo),
    ];
    let member = Identity::for_group(&b, "b").unwrap();
    let work = || {
        let settings = Settings {
            master_secret: &secret,
            master_salt: &salt,
            id: &gid,
            manager: &[8; 20],
        };
        let me = Identity::for_group(&a, "a").unwrap();
        let mut group = Box::new(Group::new(&settings, &[1], me).unwrap());
        group.restore(100, echo);
        group.add(&[2], member.credential().clone()).unwrap();
    };
    // 0x61 and the Echo secret read the same in both directions, which is no problem.
    assert_eq!(leaks(&keys, work), [""; 0]);

    // EDHOC, both sides. The keys follow RFC 9528 section 4.1.
    let (i, r, x, y) = ([0x11; 32], [0x12; 32], [0x13; 32], [0x14; 32]);
    let phone = Identity::new(&i, &[5], "phone").unwrap();
    let lock = Identity::new(&r, &[6], "lock").unwrap();
    let (phone_public, lock_public) = (phone.credential().clone(), lock.credential().clone());
    let bstr = |b: &[u8]| [&[0x58, 32], b].concat();
    let run = |keys: &[(&'static str, &[u8])]| {
        let mut messages = Vec::new();
        let found = leaks(keys, || {
            let phone = Identity::new(&i, &[5], "phone").unwrap();
            let lock = Identity::new(&r, &[6], "lock").unwrap();
            let (client, message_1) = Initiator::new(phone, &[1], x).unwrap();
            let mut server = Box::new(Responder::new(lock, vec![phone_public.clone()], 4));
            let (message_2, _) = server.receive(&message_1, true, y, 0);
            let known = [lock_public.clone()];
            let session = Box::new(client.receive(&known, &message_2.payload).unwrap());
            let (_, done) = server.receive(&session.message_3(), true, [0x15; 32], 0);
            assert!(done.is_some());
            // This exchange never ends, so its keys are in the list of the server.
            server.receive(&message_1, true, y, 0);
            messages = vec![message_1, message_2.payload.clone()];
        });
        (messages, found)
    };
    let (messages, _) = run(&[]);
    // The first byte of message 1 only says that the exchange is new. Message 2 is a byte string.
    let start = messages[1].len() - {
        let n = messages[1][1] as usize;
        if messages[1][0] == 0x58 {
            n
        } else {
            messages[1].len() - 1
        }
    };
    let g_y = &messages[1][start..start + 32];
    let th_2 = hash(&[&bstr(g_y), &bstr(&hash(&[&messages[0][1..]]))]);
    let g_xy = ecdh(x, &public(y));
    let g_rx = ecdh(x, &public(r));
    let g_iy = ecdh(y, &public(i));
    let prk_2e = Hkdf::<Sha256>::extract(Some(&th_2), &g_xy).0;
    let mut salt_3 = [0; 32];
    let info = [&[1][..], &bstr(&th_2), &[0x18, 32]].concat();
    let kdf = Hkdf::<Sha256>::from_prk(&prk_2e).unwrap();
    kdf.expand(&info, &mut salt_3).unwrap();
    let prk_3e2m = Hkdf::<Sha256>::extract(Some(&salt_3), &g_rx).0;
    let keys: [(_, &[u8]); 9] = [
        ("long-term keys", &i),
        ("long-term keys", &r),
        ("ephemeral keys", &x),
        ("ephemeral keys", &y),
        ("G_XY", &g_xy),
        ("G_RX", &g_rx),
        ("G_IY", &g_iy),
        ("PRK_2e", &prk_2e),
        ("PRK_3e2m", &prk_3e2m),
    ];
    let (_, found) = run(&keys);
    assert_eq!(found, [""; 0]);

    // DTLS, both sides. The key is also a part of the secret that all other keys come from.
    #[cfg(feature = "dtls")]
    {
        const KEY: &[u8; 16] = b"a key of 16 byte";
        let found = leaks(&[("shared key", KEY)], || {
            use coap_verified::dtls::{ClientEvent, DtlsClient, DtlsServer, Limits};
            let mut server = DtlsServer::new(Limits::default(), |_| Some(KEY.to_vec()), 0);
            let server = server.as_mut().unwrap();
            let mut client = DtlsClient::new(b"lamp", KEY, 0).unwrap();
            for _ in 0..4 {
                while let Some(d) = client.transmit() {
                    server.receive(1, &d, 0);
                }
                while let Some((_, d)) = server.transmit() {
                    client.receive(&d, 0);
                }
            }
            assert_eq!(client.event(), Some(ClientEvent::Connected));
        });
        assert_eq!(found, [""; 0]);

        // With certificates, in DTLS 1.3.
        let scalar: [u8; 32] = std::array::from_fn(|i| i as u8 + 0x31);
        let own = authority::Authority(p256::ecdsa::SigningKey::from_slice(&scalar).unwrap());
        let (certificate, der) = own.certificate();
        let found = leaks(&[("private key", &scalar)], || {
            use coap_verified::dtls::{
                Certificate, ClientEvent, DtlsClient, DtlsServer, Limits, Roots,
            };
            let roots = Roots::from_der(std::slice::from_ref(&certificate)).unwrap();
            let own = Certificate::from_der(vec![certificate.clone()], &der).unwrap();
            let mut server = DtlsServer::new(Limits::default(), |_| None, 0)
                .and_then(|s| s.with_certificate(&own, None))
                .unwrap();
            let mut client = DtlsClient::with_certificate("a.example", &roots, None, 0).unwrap();
            for _ in 0..6 {
                while let Some(d) = client.transmit() {
                    server.receive(1, &d, 0);
                }
                while let Some((_, d)) = server.transmit() {
                    client.receive(&d, 0);
                }
            }
            assert_eq!(client.event(), Some(ClientEvent::Connected));
        });
        assert_eq!(found, [""; 0]);
    }
}

#[cfg(feature = "dtls")]
mod authority {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use p256::pkcs8::EncodePrivateKey;

    pub struct Authority(pub SigningKey);

    impl rcgen::PublicKeyData for Authority {
        fn der_bytes(&self) -> &[u8] {
            let point = self.0.verifying_key().to_sec1_point(false);
            // A test needs this for its whole life.
            Box::leak(point.as_bytes().into())
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }

    impl rcgen::SigningKey for Authority {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let signature: Signature = self.0.sign(message);
            Ok(signature.to_der().as_bytes().to_vec())
        }
    }

    impl Authority {
        pub fn certificate(&self) -> (Vec<u8>, Vec<u8>) {
            let mut p = rcgen::CertificateParams::new(["a.example".to_string()]).unwrap();
            p.serial_number = Some(rcgen::SerialNumber::from(1));
            p.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(vec![1]);
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(2090, 1, 1);
            let der = self.0.to_pkcs8_der().unwrap().as_bytes().to_vec();
            (p.self_signed(self).unwrap().der().to_vec(), der)
        }
    }
}
