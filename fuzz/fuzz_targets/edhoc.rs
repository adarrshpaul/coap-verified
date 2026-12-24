//! Any bytes for each reader of EDHOC. The input also goes through the encryption, as an
//! attacker with a valid key would send it: the fuzzer cannot find a valid MAC by chance.
#![no_main]
use std::sync::LazyLock;

use coap_verified::edhoc::{Credential, Identity, Initiator, Responder};
use libfuzzer_sys::fuzz_target;

static LOCK: LazyLock<Identity> = LazyLock::new(|| Identity::new(&[5; 32], b"l", "d").unwrap());
static PHONE: LazyLock<Identity> = LazyLock::new(|| Identity::new(&[6; 32], b"p", "A").unwrap());
static SERVER: LazyLock<Responder> =
    LazyLock::new(|| Responder::new(LOCK.clone(), vec![PHONE.credential().clone()], 4));
static CLIENT: LazyLock<(Initiator, Vec<u8>)> =
    LazyLock::new(|| Initiator::new(PHONE.clone(), &[1], [11; 32]).unwrap());

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let known = [LOCK.credential().clone()];
    match kind % 4 {
        0 => {
            let first = [&[0xf5], data].concat();
            SERVER.clone().receive(&first, true, [22; 32], 0);
        }
        1 => {
            let _ = CLIENT.0.receive(&known, data);
        }
        2 => {
            let _ = Credential::from_ccs(data);
        }
        _ => {
            let mut server = SERVER.clone();
            let (r, _) = server.receive(&CLIENT.1, true, [22; 32], 0);
            // The key stream is the same each time, so this reaches the reader of the text.
            let mut changed = r.payload.clone();
            for (a, b) in changed.iter_mut().skip(34).zip(data) {
                *a ^= b;
            }
            let _ = CLIENT.0.receive(&known, &changed);
            let (_, new) = server.receive(data, true, [3; 32], 0);
            assert!(new.is_none(), "a client without the key got in");
        }
    }
});
