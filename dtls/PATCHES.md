# coap-verified-dtls

A copy of [dimpl](https://github.com/algesten/dimpl) 0.10.0 by Martin Algesten and contributors, with the changes that
CoAP needs. The licenses are the same: [MIT](LICENSE-MIT.txt) or [Apache-2.0](LICENSE-APACHE.txt). The original
[README](UPSTREAM-README.md) and [list of changes](CHANGELOG.md) are here too. Errors in this copy are ours: please
report them to coap-verified, not to dimpl.

Use the `dtls` module of [coap-verified](https://github.com/adarrshpaul/coap-verified), not this crate. If you want DTLS
for WebRTC, use the original.

## What is different

| Change | Reason |
|---|---|
| Connection IDs for DTLS 1.2 (RFC 9146) and 1.3 (RFC 9147). `Config::with_connection_id`, `own_connection_id`, `peer_connection_id`, `newest_record` | A device behind a router gets a new address, and its session must go on |
| `Config::with_cookie_secret` and `Dtls::expect_second_hello`. In DTLS 1.3, the cookie has the hash of the first hello, the cipher suite and the group (RFC 9147 section 5.1) | A server for many devices must not remember a device before it returns its cookie, else a flood of false hellos stops all new devices |
| `CertificateVerifier`, `certificate_verifier`, `certificate_chain` | The original gives the certificate of the other side to the program after the handshake. CoAP needs an authority, and a refusal with an alert |
| The suite `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8` | RFC 7252 section 9.1.3.3 requires it |
| A client without a certificate sends an empty list. A server without a certificate refuses clients that need one | The original stops the program with a panic |
| The clock is `web_time`, and it also works in the first second of a program | WebAssembly has no `std::time::Instant` |
| The self-test of the built-in cryptography runs one time in a program, not for each `Config`. Your own provider is tested each time | The test takes 2.4 ms, 30 times as long as a login with a shared key, and each client has a `Config` |
| A private key is loaded when it must sign, not for each new handshake. So a damaged key is an error at that time | Loading computes the public key. That was 9 of 10 parts of the work for a first hello, which anybody can send |
| `Buf`, `DtlsCertificate` and the shared key are erased when their memory is given back | The original leaves the keys of a session, the shared key and the private key in freed memory |
| A peer can repeat a flight with other pieces and in other datagrams, in any order. No copy of an old message stays in the receive queue, and pieces of the second hello can come before its first piece. When the queue is full, a handshake message takes the place of early data | OpenSSL does this when a packet is lost. In the original, one old copy at the wrong place blocks the queue: the handshake never ends, or the session is open but gives no more messages |
| DTLS 1.3 answers a repeated message one time in each waiting period, as DTLS 1.2 does | A few copies used all resends of the server at once |
| The record numbers of an ACK are in increasing order | RFC 9147 section 7 |
| A client that offers a shared key with both versions gets DTLS 1.2, if the server has shared keys | This code has no shared keys in DTLS 1.3. libcoap with OpenSSL 4 offers both |
| DTLS 1.2: no common cipher and no extended master secret give an alert, after the cookie. DTLS 1.3: so does a wrong cookie | The original says nothing, and the device waits until its time is over |
| No `aws-lc-rs` provider, and no tests with wolfSSL | Rust only, so that it also runs as WebAssembly |

The tests of the original run in our CI, with the changes that these points need. The new ones are in
[`tests/connection_id.rs`](tests/connection_id.rs), [`tests/network.rs`](tests/network.rs) and
[`tests/key_load.rs`](tests/key_load.rs). DTLS 1.3 with Connection IDs
is tested only between two copies of this code, because the OpenSSL and libcoap versions that we use do not have it.

No independent person has reviewed these changes.
