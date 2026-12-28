#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

#[path = "dtls13/common.rs"]
mod common;

#[path = "ossl/mod.rs"]
mod ossl_helper;

use std::sync::Arc;
use std::time::Instant;

use dimpl::crypto::Dtls13CipherSuite;
use dimpl::{Config, ConfigBuilder, Dtls, DtlsCertificate, NamedGroup, ProtocolVersion};

use crate::common::{complete_dtls13_handshake, deliver_packets, drain_outputs};
use crate::ossl_helper::{DtlsCertOptions, OsslDtlsCert};

fn certificate() -> DtlsCertificate {
    let cert = OsslDtlsCert::new(DtlsCertOptions::default());
    DtlsCertificate {
        certificate: cert.x509.to_der().expect("certificate DER"),
        private_key: cert.pkey.private_key_to_pkcs8().expect("private key DER"),
    }
}

fn cookie_extensions_start(body: &[u8], msg_type: u8) -> Option<usize> {
    let mut pos = 0;
    match msg_type {
        0x01 => {
            pos += 2 + 32;
            let sid_len = *body.get(pos)? as usize;
            pos += 1 + sid_len;
            let cookie_len = *body.get(pos)? as usize;
            pos += 1 + cookie_len;
            let suites_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
            pos += 2 + suites_len;
            let compression_len = *body.get(pos)? as usize;
            pos += 1 + compression_len;
        }
        0x02 => {
            pos += 2 + 32;
            let sid_len = *body.get(pos)? as usize;
            pos += 1 + sid_len + 2 + 1;
        }
        _ => return None,
    }

    Some(pos)
}

fn shrink_dtls13_cookie_extension_inner_len(packet: &mut [u8]) -> bool {
    const RECORD_HEADER_LEN: usize = 13;
    const HANDSHAKE_HEADER_LEN: usize = 12;
    const COOKIE_EXTENSION: u16 = 0x002C;

    if packet.len() < RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN || packet[0] != 22 {
        return false;
    }

    let handshake = &mut packet[RECORD_HEADER_LEN..];
    let msg_type = handshake[0];
    let body_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    if handshake.len() < HANDSHAKE_HEADER_LEN + body_len {
        return false;
    }

    let body = &mut handshake[HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + body_len];
    let mut pos = match cookie_extensions_start(body, msg_type) {
        Some(pos) => pos,
        None => return false,
    };
    if body.len() < pos + 2 {
        return false;
    }

    let extensions_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let extensions_end = pos + extensions_len;
    if body.len() < extensions_end {
        return false;
    }

    while pos + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let extension_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        let extension_body = pos + 4;
        let next = extension_body + extension_len;
        if next > extensions_end {
            return false;
        }

        if extension_type == COOKIE_EXTENSION && extension_len > 2 {
            let cookie_len = u16::from_be_bytes([body[extension_body], body[extension_body + 1]]);
            if cookie_len == 0 {
                return false;
            }
            body[extension_body..extension_body + 2]
                .copy_from_slice(&(cookie_len - 1).to_be_bytes());
            return true;
        }

        pos = next;
    }

    false
}

#[test]
fn dtls13_client_rejects_hrr_cookie_extension_trailing_bytes() {
    let _ = env_logger::try_init();

    let client_cert = certificate();
    let server_cert = certificate();
    let config = cookie_config();
    let now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    client.handle_timeout(now).expect("client timeout");
    let client_out = drain_outputs(&mut client);
    assert!(!client_out.packets.is_empty(), "client should send CH1");
    for packet in &client_out.packets {
        server.handle_packet(packet).expect("server receives CH1");
    }

    server.handle_timeout(now).expect("server timeout");
    let server_out = drain_outputs(&mut server);
    let mut hrr = server_out
        .packets
        .into_iter()
        .next()
        .expect("server should emit HRR");
    assert!(
        shrink_dtls13_cookie_extension_inner_len(&mut hrr),
        "fixture should contain a Cookie extension"
    );

    client
        .handle_packet(&hrr)
        .expect("malformed HRR Cookie extension should be discarded");

    client
        .handle_timeout(now)
        .expect("client timeout after error");
    let client_out = drain_outputs(&mut client);
    assert!(
        client_out.packets.is_empty(),
        "client must not send CH2 after malformed HRR Cookie"
    );
}

fn cookie_config() -> Arc<Config> {
    Arc::new(
        Config::builder()
            .kx_groups(&[NamedGroup::X25519])
            .build()
            .expect("DTLS 1.3 cookie fixture config"),
    )
}

#[test]
fn dtls13_server_rejects_clienthello_cookie_extension_trailing_bytes() {
    let _ = env_logger::try_init();

    let client_cert = certificate();
    let server_cert = certificate();
    let config = cookie_config();
    let now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    client.handle_timeout(now).expect("client timeout");
    let client_out = drain_outputs(&mut client);
    for packet in &client_out.packets {
        server.handle_packet(packet).expect("server receives CH1");
    }

    server.handle_timeout(now).expect("server timeout");
    let server_out = drain_outputs(&mut server);
    let hrr = server_out
        .packets
        .first()
        .expect("server should emit HRR")
        .clone();
    client
        .handle_packet(&hrr)
        .expect("client receives valid HRR");

    client
        .handle_timeout(now)
        .expect("client timeout after HRR");
    let client_out = drain_outputs(&mut client);
    let mut ch2 = client_out
        .packets
        .into_iter()
        .next()
        .expect("client should emit CH2 with cookie");
    assert!(
        shrink_dtls13_cookie_extension_inner_len(&mut ch2),
        "fixture should contain a Cookie extension"
    );

    server
        .handle_packet(&ch2)
        .expect("malformed ClientHello Cookie extension should be discarded");
}

#[test]
fn dtls13_cookie_only_retry_preserves_key_share() {
    const COOKIE: u16 = 44;
    const KEY_SHARE: u16 = 51;

    let config = cookie_config();
    let now = Instant::now();
    let mut client = Dtls::new_13(Arc::clone(&config), certificate(), now);
    client.set_active(true);
    let mut server = Dtls::new_13(config, certificate(), now);
    server.set_active(false);
    server.handle_timeout(now).expect("start server");
    assert!(drain_outputs(&mut server).packets.is_empty());

    client.handle_timeout(now).expect("send CH1");
    let ch1 = drain_outputs(&mut client).packets;
    assert_eq!(ch1.len(), 1);
    let key_share = hello_extension(&ch1[0], 1, KEY_SHARE).expect("CH1 key_share");

    server.handle_packet(&ch1[0]).expect("receive CH1");
    let hrr = drain_outputs(&mut server).packets;
    assert_eq!(hrr.len(), 1);
    let cookie = hello_extension(&hrr[0], 2, COOKIE).expect("HRR cookie");
    assert!(
        hello_extension(&hrr[0], 2, KEY_SHARE).is_none(),
        "cookie-only HRR"
    );

    client.handle_packet(&hrr[0]).expect("receive HRR");
    let ch2 = drain_outputs(&mut client).packets;
    assert_eq!(ch2.len(), 1);
    assert_eq!(hello_extension(&ch2[0], 1, COOKIE), Some(cookie));
    assert_eq!(hello_extension(&ch2[0], 1, KEY_SHARE), Some(key_share));
}

fn hello_extension(packet: &[u8], message_type: u8, extension_type: u16) -> Option<&[u8]> {
    assert_eq!(packet[0], 22);
    assert_eq!(&packet[3..5], &[0, 0]);
    assert_eq!(packet[13], message_type);
    assert_eq!(&packet[19..22], &[0, 0, 0]);
    assert_eq!(&packet[14..17], &packet[22..25]);
    let body = &packet[25..];
    let start = cookie_extensions_start(body, message_type).expect("hello extensions");
    let length = u16::from_be_bytes([body[start], body[start + 1]]) as usize;
    let mut extensions = &body[start + 2..start + 2 + length];
    while !extensions.is_empty() {
        let kind = u16::from_be_bytes([extensions[0], extensions[1]]);
        let length = u16::from_be_bytes([extensions[2], extensions[3]]) as usize;
        if kind == extension_type {
            return Some(&extensions[4..4 + length]);
        }
        extensions = &extensions[4 + length..];
    }
    None
}

#[test]
fn dtls13_first_server_response_omits_disabled_cookie() {
    const COOKIE: u16 = 44;

    let config = Config::builder()
        .use_server_cookie(false)
        .build()
        .expect("config without cookies");
    let config = Arc::new(config);
    let now = Instant::now();
    let mut client = Dtls::new_auto(Arc::clone(&config), certificate(), now);
    client.set_active(true);
    let mut server = Dtls::new_13(config, certificate(), now);
    server.handle_timeout(now).expect("start server");
    drain_outputs(&mut server);

    client.handle_timeout(now).expect("send first ClientHello");
    let hello = drain_outputs(&mut client).packets;
    assert_eq!(hello.len(), 1);
    server
        .handle_packet(&hello[0])
        .expect("receive ClientHello");
    let reply = drain_outputs(&mut server).packets;
    let first = reply.first().expect("first server response");
    assert!(
        hello_extension(first, 2, COOKIE).is_none(),
        "cookies disabled"
    );
}

/// A change of coap-verified: the server that sent the HelloRetryRequest is gone, and a new one knows
/// only the cookie. The client has a key share for one group, and perhaps the servers want the other.
#[test]
fn a_new_server_continues_from_the_cookie() {
    let now = Instant::now();
    let suites = [
        Dtls13CipherSuite::AES_128_GCM_SHA256,
        Dtls13CipherSuite::AES_256_GCM_SHA384,
    ];
    let groups = [NamedGroup::X25519, NamedGroup::Secp256r1];
    let new = |builder: ConfigBuilder, secret, old| {
        let config = builder.build().unwrap().with_cookie_secret(secret, old);
        let mut dtls = Dtls::new_auto(Arc::new(config), certificate(), now);
        dtls.handle_timeout(now).unwrap();
        dtls
    };
    for case in 0..8 {
        let (suite, group) = (suites[case & 1], groups[case >> 1 & 1]);
        let config = Config::builder().dtls13_cipher_suites(&suites);
        let mut client = new(config.kx_groups(&groups), [0; 32], None);
        client.set_active(true);
        client.handle_timeout(now).unwrap();
        let server = |suite, secret, old| {
            let config = Config::builder().dtls13_cipher_suites(&[suite]);
            new(config.kx_groups(&[group]), secret, old)
        };

        let mut first = server(suite, [1; 32], None);
        deliver_packets(&drain_outputs(&mut client).packets, &mut first);
        deliver_packets(&drain_outputs(&mut first).packets, &mut client);
        let hello = drain_outputs(&mut client).packets;
        assert_eq!(hello.len(), 1);
        let hello = &hello[0];

        // Another secret, another suite, and each changed byte of the cookie.
        let refuses = |mut server: Dtls, hello: &[u8]| {
            server.expect_second_hello();
            server.handle_packet(hello).unwrap_err();
            let illegal_parameter = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 2, 47];
            assert_eq!(drain_outputs(&mut server).packets, [illegal_parameter]);
        };
        refuses(server(suite, [2; 32], Some([3; 32])), hello);
        refuses(server(suites[!case & 1], [1; 32], None), hello);
        let cookie = &hello_extension(hello, 1, 44).unwrap()[2..];
        let start = hello
            .windows(cookie.len())
            .position(|w| w == cookie)
            .unwrap();
        for at in start..start + cookie.len() {
            let mut changed = hello.clone();
            changed[at] ^= 1;
            refuses(server(suite, [1; 32], None), &changed);
        }

        let (secret, old) = [([1; 32], None), ([2; 32], Some([1; 32]))][case >> 2];
        let mut second = server(suite, secret, old);
        second.expect_second_hello();
        second.handle_packet(hello).unwrap();
        complete_dtls13_handshake(&mut client, &mut second, now);
        assert_eq!(second.protocol_version(), Some(ProtocolVersion::DTLS1_3));
    }
}
