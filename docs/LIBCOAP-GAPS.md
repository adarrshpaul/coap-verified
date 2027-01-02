# What libcoap covers and this library does not

This page is a work list. Each item says what [libcoap](https://github.com/obgm/libcoap) has, what we have, what to build
and when it's done. Take one and say so in [issue 55](https://github.com/adarrshpaul/coap-verified/issues/55).

**Checked on 2026-12-30** against libcoap 4.3.5b: its readme, public headers and installed programs. Where an item says
*development branch*, we read commit `38f5613`. We read what libcoap offers; we didn't run each feature. If a line about
libcoap is wrong, please open an issue.

## The list

Size is a rough guess: S is one module, M touches several, L is new design.

| # | Gap | libcoap | Here | Size |
|---|---|---|---|---|
| [G1](#g1) | WebSocket client | Yes | Done in TypeScript and Python | M |
| [G2](#g2) | TCP beyond Rust | Yes (C) | Rust only | M |
| [G3](#g3) | Q-Block beyond Rust | Yes (C) | Rust only | M |
| [G4](#g4) | Extended tokens in the client | Yes | Client doesn't use them | S |
| [G5](#g5) | DTLS raw public keys | With GnuTLS, wolfSSL, TinyDTLS | No | M |
| [G6](#g6) | DTLS certificates other than ECDSA | Through its TLS libraries | ECDSA only | M |
| [G7](#g7) | DTLS server names (SNI) | Yes | No | S |
| [G8](#g8) | Lists of withdrawn certificates | Yes | No | M |
| [G9](#g9) | Keys in hardware (PKCS#11) | With OpenSSL, GnuTLS | No | M |
| [G10](#g10) | Group OSCORE: Ed25519, more credentials | Development branch | ES256, one credential type | M |
| [G11](#g11) | Observations survive a restart | Yes | No | M |
| [G12](#g12) | Unix domain sockets | Yes | No | S |
| [G13](#g13) | Command-line client and server | Yes | Examples only | S |
| [G14](#g14) | Microcontrollers | Contiki-NG, ESP-IDF, LwIP, RIOT-OS | Server only, never on a chip | L |
| [G15](#g15) | A C interface | It is a C library | No | L |

## Each item

<a id="g1"></a>
### G1. WebSocket client
- **libcoap:** CoAP over WebSockets (RFC 8323), `ws` and `wss`; `coap_ws_set_host_request` is for the client side.
- **Here:** done in TypeScript and Python: `connect` takes `coap+ws://` and `coaps+ws://`. Rust has the connection
  ([`Connection::new_ws`](../src/connection.rs)) without the socket. Tests: [`ws.py`](../tests/interop/ws.py),
  [`connection_ws`](../tests/connection_ws.rs) and a [fuzz target](../fuzz/fuzz_targets/connection_ws.rs).
- **Done when:** our client reads and observes a resource of `coap-server` over WebSockets, in a test.

<a id="g2"></a>
### G2. TCP in TypeScript, Python and the gateway
- **libcoap:** TCP and TLS (RFC 8323), client and server.
- **Here:** Rust client and server only ([`stream.rs`](../src/stream.rs), [`connection.rs`](../src/connection.rs)).
- **Build:** a TCP server and `coap+tcp://` in `connect`, through [`bindings/shared`](../bindings/shared); then the
  gateway.
- **Done when:** both packages pass the TCP tests that Rust passes, with libcoap in both roles.

<a id="g3"></a>
### G3. Q-Block in TypeScript, Python and the gateway
- **libcoap:** Q-Block (RFC 9177).
- **Here:** Rust client and server ([`qblock.rs`](../src/qblock.rs)).
- **Build:** the same through [`bindings/shared`](../bindings/shared) and the gateway.
- **Done when:** a body of 1 MB goes both ways with libcoap over a network that loses packets, in each language.

<a id="g4"></a>
### G4. `client` uses extended tokens by itself
- **libcoap:** RFC 8974, with `coap_context_set_max_token_size`.
- **Here:** all transports carry long tokens and [`stateless.rs`](../src/stateless.rs) puts state in them. [`client.rs`](../src/client.rs) doesn't.
- **Build:** let the client ask if the server takes long tokens (RFC 8974 section 2.2), then use them on request.
- **Done when:** the client keeps no state for a stateless request to `coap-server`, in a test.

<a id="g5"></a>
### G5. DTLS with raw public keys (RFC 7250)
- **libcoap:** with GnuTLS 3.6.6+, wolfSSL 5.6.4+ and TinyDTLS.
- **Here:** shared keys and ECDSA certificates ([`dtls.rs`](../src/dtls.rs), [`dtls`](../dtls)). RFC 7252 requires raw public
  keys for one of its security modes.
- **Build:** the certificate type extensions in our copy of the DTLS crate, then the three languages.
- **Done when:** a handshake with libcoap works in both roles with only public keys.

<a id="g6"></a>
### G6. Certificates other than ECDSA
- **libcoap:** certificates through OpenSSL, GnuTLS, Mbed TLS or wolfSSL.
- **Here:** ECDSA only.
- **Build:** decide first if RSA is wanted: small devices rarely use it. If yes, add it in [`dtls`](../dtls).
- **Done when:** OpenSSL and libcoap connect with an RSA certificate in both roles, or the decision not to is written here.

<a id="g7"></a>
### G7. Server names in the handshake (SNI)
- **libcoap:** a callback selects the certificate or key by the name the client asked for.
- **Here:** none, so one server has one identity.
- **Build:** send the name from the client, and let the server choose by it.
- **Done when:** one server answers two names with two certificates, tested with OpenSSL and libcoap.

<a id="g8"></a>
### G8. Lists of withdrawn certificates
- **libcoap:** `check_cert_revocation` and `allow_no_crl`.
- **Here:** a certificate stays valid until it expires.
- **Build:** take a CRL, or a function that says if a certificate is withdrawn, in the server and the client.
- **Done when:** a withdrawn certificate is refused in a test, in all three languages.

<a id="g9"></a>
### G9. Keys in hardware (PKCS#11)
- **libcoap:** with OpenSSL and GnuTLS.
- **Here:** the private key is bytes in memory.
- **Build:** let the program give a signing function, so the key can stay in a chip or a service.
- **Done when:** a handshake works with a key in SoftHSM.

<a id="g10"></a>
### G10. Group OSCORE: Ed25519 and more credential types
- **libcoap:** not in release 4.3.5b. The development branch lists RFC 10021, with fields for group and pairwise mode, an
  Ed25519 example, and CWT, CCS, X.509 and C509 credentials. It's behind `COAP_OSCORE_GROUP_SUPPORT`.
- **Here:** group and pairwise mode with ES256 and CCS credentials ([`group.rs`](../src/group.rs)), in Rust.
- **Build:** Ed25519 signatures; then X.509 credentials.
- **Done when:** a member with libcoap's development branch and a member with this library read each other.
- **Related, not a libcoap gap as far as we saw:** our library doesn't hand out group keys ([RFC 9594](https://www.rfc-editor.org/rfc/rfc9594)).

<a id="g11"></a>
### G11. Observations survive a restart
- **libcoap:** `coap_persist_startup` and related functions save observers.
- **Here:** after a restart of a server with `Endpoint`, each client must register again.
- **Build:** export and import the observers of [`endpoint.rs`](../src/endpoint.rs). Don't reuse an OSCORE number.
- **Done when:** a libcoap client gets the next notification after the server restarts.

<a id="g12"></a>
### G12. Unix domain sockets
- **libcoap:** Unix domain sockets as an address (`COAP_AF_UNIX_SUPPORT`).
- **Here:** UDP, TCP and WebSockets.
- **Build:** an option in the Rust server and client and in the UDP servers of the packages.
- **Done when:** a test sends a request over a socket file.

<a id="g13"></a>
### G13. Command-line client and server
- **libcoap:** `coap-client`, `coap-server` and `coap-rd`.
- **Here:** [examples](../examples) that you run from the source.
- **Build:** one program for `get`, `put`, `post`, `delete`, `observe` and a test server.
- **Done when:** `cargo install` gives the command, and the README uses it to try the library.

<a id="g14"></a>
### G14. Microcontrollers
- **libcoap:** supports Contiki-NG, Espressif ESP-IDF, LwIP and RIOT-OS.
- **Here:** [`fixed.rs`](../src/fixed.rs) is a server without a heap; CI compiles it for a chip without an operating system, and
  it has never run on a real one. The client, OSCORE and EDHOC need a heap.
- **Build:** first run the server on one real board and measure flash and memory. Then a client without a heap, then OSCORE.
- **Done when:** a board talks to `coap-client` with OSCORE, and the sizes are written here.

<a id="g15"></a>
### G15. A C interface
- **libcoap:** a C library.
- **Here:** Rust, TypeScript and Python.
- **Build:** decide first if it's wanted. If yes, a small interface for the server and client without a heap.
- **Done when:** a C program in CI serves one resource.

## Different by design

libcoap lets you choose among five TLS libraries. We use one DTLS implementation
([our changed copy of dimpl](../dtls/PATCHES.md)), and have no plan to add a choice.

## How to work on an item

1. Say which item in [issue 55](https://github.com/adarrshpaul/coap-verified/issues/55).
2. Write the test first, against libcoap where libcoap can do it: see [`tests/interop`](../tests/interop).
3. One item in each pull request. Update its row here and in [RFC coverage](RFC-COVERAGE.md).
4. Treat all input as hostile: add a fuzz target or an attack test for each new parser.
