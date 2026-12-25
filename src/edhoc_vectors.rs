//! The exchange of RFC 9529 section 3 (method 3, suite 2), byte for byte, and the invalid
//! messages of its section 4. The hex values are copied from the RFC by a script.

use super::*;
use hex_literal::hex;

const X: [u8; 32] = hex!("368ec1f69aeb659ba37d5a8d45b21bdc0299dceaa8ef235f3ca42ce3530f9525");
const Y: [u8; 32] = hex!("e2f4126777205e853b437d6eaca1e1f753cdcc3e2c69fa884b0a1a640977e418");
const SK_R: [u8; 32] = hex!("72cc4761dbd4c78f758931aa589d348d1ef874a7e303ede2f140dcf3e6aa4aac");
const SK_I: [u8; 32] = hex!("fb13adeb6518cee5f88417660841142e830a81fe334380a953406a1305e8706b");
const CRED_R: [u8; 95] = hex!("a2026b6578616d706c652e65647508a101a501020241322001215820bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f02258204519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072");
const CRED_I: [u8; 107] = hex!("a2027734322d35302d33312d46462d45462d33372d33322d333908a101a5010202412b2001215820ac75e9ece3e50bfc8ed60399889522405c47bf16df96660a41298cb4307f7eb62258206e5de611388a4b8a8211334ac7d37ecb52a387d257e6db3c2a93df21ff3affc8");
const MESSAGE_1: [u8; 39] =
    hex!("0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b637");
const MESSAGE_2: [u8; 45] = hex!(
    "582b419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d59862a1eef9e0e7e1886fcd"
);
const MESSAGE_3: [u8; 19] = hex!("52e562097bc417dd5919485ac7891ffd90a9fc");
const MESSAGE_4: [u8; 9] = hex!("4828c966b7ca304f83");
const SECRET: [u8; 16] = hex!("f9868f6a3aca78a05d1485b35030b162");
const SALT: [u8; 8] = hex!("ada24c7dbfc85eeb");
const PRK_4E3M: [u8; 32] = hex!("81cc8a298e357044e3c466bb5c0a1e507e01d49238aeba138df94635407c0ff7");
const TH_4: [u8; 32] = hex!("c902b1e3a4326c93c5551f5f3aa6c5ecc0246806765612e52b5d99e6059d6b6e");

fn initiator() -> (Initiator, Vec<u8>) {
    let me = Identity::from_ccs(&SK_I, &CRED_I).unwrap();
    // The Initiator prefers suite 6, which the Responder refused before.
    Initiator::with_suites(me, &[0x37], X, &[0x82, 6, 2]).unwrap()
}

fn responder() -> Responder {
    let me = Identity::from_ccs(&SK_R, &CRED_R).unwrap();
    Responder::new(me, vec![Credential::from_ccs(&CRED_I).unwrap()], 4)
}

#[test]
fn the_initiator_makes_the_messages_of_the_rfc() {
    let (i, message_1) = initiator();
    assert_eq!(message_1[1..], MESSAGE_1);
    let known = [Credential::from_ccs(&CRED_R).unwrap()];
    let s = i.receive(&known, &MESSAGE_2).unwrap();
    assert_eq!(
        (&s.c_r[..], &s.message_3[..]),
        (&[0x27][..], &MESSAGE_3[..])
    );
    assert_eq!((*s.prk_4e3m, s.th_4), (PRK_4E3M, TH_4));
    let (secret, salt) = oscore_keys(&s.prk_4e3m, &s.th_4);
    assert_eq!((*secret, *salt), (SECRET, SALT));
    s.check_message_4(&MESSAGE_4).unwrap();
}

#[test]
fn the_responder_makes_the_messages_of_the_rfc() {
    let r = responder();
    let g_x = point(2, &MESSAGE_1[6..38]).unwrap();
    let y = private_key(&Y).unwrap();
    // The RFC has the C_R 0x27. `Responder` uses longer ones.
    let (message_2, prk_3e2m, th_3) = r.second(&y, &g_x, &hash(&[&MESSAGE_1]), &[0x27]);
    assert_eq!(message_2, MESSAGE_2);
    let pending = Pending {
        c_r: [0; 5],
        c_i: vec![0x37],
        y,
        prk_3e2m,
        th_3,
        expires: 0,
        proven: true,
    };
    let (_, message_4) = r.verify(&pending, &MESSAGE_3).unwrap();
    assert_eq!(message_4, MESSAGE_4);
}

/// RFC 9529 section 4: a correct implementation refuses each of them.
#[test]
fn invalid_messages_of_the_rfc() {
    use EdhocError::*;
    let all: [(&[u8], EdhocError); 9] = [
        // First message of section 3.1: only suite 6. The RFC answers with error 2, suite 2.
        (
            &hex!("03065820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
            UnsupportedSuite,
        ),
        (
            &hex!("8403025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
            InvalidMessage,
        ),
        (
            &hex!("03025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa9410e"),
            InvalidMessage,
        ),
        (
            &hex!("0381025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
            InvalidMessage,
        ),
        (
            &hex!("03027820206169722073706565642 06F66206120756E6C6164656E207377616C6C6F77200e"),
            InvalidMessage,
        ),
        (
            &hex!(
                "0382021818 5820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"
            ),
            UnsupportedSuite,
        ),
        (
            &hex!("03025820ffffffff00000001000000000000000000000000ffffffffffffffffffffffff0e"),
            InvalidPublicKey,
        ),
        (
            &hex!("03025820a04e73601df544a70ba7ea1e57030f7d4b4eb7f673924e58d54ca77a5e7d4d4a0e"),
            InvalidPublicKey,
        ),
        (
            &hex!("03005820edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0e"),
            UnsupportedSuite,
        ),
    ];
    for (n, (message_1, expected)) in all.into_iter().enumerate() {
        let got = responder().first(message_1, [9; 32], 0).err();
        assert_eq!(got, Some(expected), "{n}");
        let payload = [&[0xf5], message_1].concat();
        let (r, none) = responder().receive(&payload, true, [9; 32], 0);
        assert!(none.is_none() && r.code == Code::BAD_REQUEST);
        let suite = expected == UnsupportedSuite;
        assert_eq!(r.payload == [2, 2], suite);
    }
    // Section 4.1.5: two elements in message_2.
    let known = [Credential::from_ccs(&CRED_R).unwrap()];
    let two = hex!("5820419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d54B9862a11de42a95d785386a");
    assert_eq!(
        initiator().0.receive(&known, &two).err(),
        Some(InvalidMessage)
    );
    // Sections 4.1.6, 4.1.7 and 4.2.5: PLAINTEXT_2 with a wrong ID_CRED or a short MAC.
    for plain in [
        &hex!("27a10442321048fa5efa2ebf920bf3")[..],
        &hex!("27413248fa5efa2ebf920bf3"),
        &hex!("273244fa5efa2e"),
    ] {
        let mut r = Reader(plain);
        assert_eq!(r.identifier(), Some(&[0x27][..]));
        assert_eq!(proof(&mut r).err(), Some(InvalidMessage));
    }
}

/// A hostile client chooses these bytes. A reader that calls itself would run out of stack.
#[test]
fn deep_or_endless_cbor_is_refused() {
    use super::{claims_len, Credential};
    for item in [0x81, 0xa1, 0xc1, 0x9f, 0xbf, 0x5f, 0x7f, 0xff, 0x9b, 0xbb] {
        let deep = vec![item; 100_000];
        assert_eq!(claims_len(&deep), None, "{item:#x}");
        assert!(Credential::from_ccs(&deep[..500]).is_err());
    }
    // 65,535 pairs in three bytes.
    assert_eq!(claims_len(&[0xb9, 0xff, 0xff]), None);
}
