# CoAP libraries side by side

Which library has what, so that you can choose. Checked on 2026-12-28 in the documentation and the source code of each
project. If a cell about your library is wrong, please open an issue.

- **Yes**: the project says so, or its source has it.
- **Part**: only some of it, or the project calls it experimental. The notes say what.
- **–**: we found nothing in the documentation, and did not find it in the source. That is not proof that it is missing.

This table is about the libraries. [RFC coverage](RFC-COVERAGE.md) is stricter: it also counts our gateway, cloud functions and
each language, so a row can be **Yes** here and **Part** there.

What each **Part** of our own column leaves out is in the [README](../README.md#what-part-means-here) and in
[RFC coverage](RFC-COVERAGE.md). What libcoap covers and we don't is a [work list](LIBCOAP-GAPS.md).

For our own column, **Yes** also needs a test. We did not test the features of the others, except where a note says it.

| | coap-verified | libcoap | aiocoap | Californium | go-coap | coap-rs, coap-lite | Zephyr |
|---|---|---|---|---|---|---|---|
| Version | 0.3 | 4.3.5b | 0.4.18 | 4.0.0-M6 | 3.10.0 | 0.29.0, 0.13.3 | 4.5.1 |
| Language | Rust; TypeScript and Python packages | C | Python | Java | Go | Rust | C |
| On GitHub since | **October 2026** | 2015 | 2014 | 2015 | 2018 | 2015, 2019 | |
| License | MIT or Apache-2.0 | BSD-2-Clause | MIT | EPL-2.0 or EDL-1.0 | Apache-2.0 | MIT; MIT or Apache-2.0 | Apache-2.0 |
| In a package registry | Yes | Yes | Yes | Yes | Yes | Yes | part of the system |
| **Transport** | | | | | | | |
| Microcontrollers | Part ¹ | Yes | – | No | – | Part ² | Yes |
| Block-wise (7959) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Observe (7641) | Yes ⁸ | Yes | Part | Yes | Yes | Yes | Yes |
| Q-Block (9177) | Yes, in Rust ⁹ | Yes | – | – ³ | Part | – | – |
| TCP (8323) | Yes, in Rust ¹¹ | Yes | Yes | Part | Yes | – | Part (client) |
| WebSockets (8323) | Part ¹⁸ | Yes | Yes | – | – | – | – |
| Extended tokens (8974) | Part | Yes | – | – | – | – | – |
| Echo, Request-Tag (9175) | Yes ¹⁰ | Yes | Part | Part | Yes | – | Part |
| Forwarding proxy | Yes | Yes | Yes | Yes | Part | – | – |
| Proxy between HTTP and CoAP (8075) | Part (tables only) | – | – | Yes | – | – | – |
| **Security** | | | | | | | |
| DTLS | 1.2 and 1.3 ¹² | Yes, 1.3 with wolfSSL | Part | 1.2 | 1.2 and 1.3 | Part | Yes |
| DTLS Connection ID (9146) | Yes ¹³ | Yes | – | Yes | Yes | – | Yes |
| DTLS return routability check (9853) | No ¹⁵ | – | – | Part ¹⁶ | Yes | – | – |
| DTLS with raw public keys (7250) | No | Yes | No | Yes | – | – | – |
| OSCORE (8613) | Yes ¹⁴ | Yes ⁴ | Part | Yes | Yes | – | Yes |
| New OSCORE keys after a restart (B.2) | Yes | Yes ⁴ | – | Yes | – | – | – |
| Group OSCORE (10021) | Part | Yes ¹⁷ | Part ⁵ | – | – | – | – |
| EDHOC (9528) | Part: method 3, suite 2 | – | Part | – | – | Part | Part |
| Access tokens (ACE, 9200) | Part | – | – | – | – | – | – |
| **Services** | | | | | | | |
| Resource Directory (9176) | Yes | Part (example) | Yes | – | – | – | – |
| DNS over CoAP (9953) | Part | – | – | – | – | – | – |
| SenML (8428) | Part | – | – | – | – | – | – |
| Handlers for cloud functions | Yes ⁶ | – | – | – | – | – | – |
| Several servers share DTLS sessions | Yes, in the gateway ⁷ | – | – | Yes | – | – | – |
| **How it is checked** | | | | | | | |
| Fuzzing in public CI | Yes | Yes, OSS-Fuzz | – | – | Yes | – | – |
| Model-checking proofs | Part: 7, for short inputs | – | – | – | – | – | – |

1. The server in `fixed` needs no heap, and CI compiles it for a chip without an operating system. It has not run on a real
   chip. The client, OSCORE and EDHOC need a heap.
2. coap-lite works without the standard library but needs a heap.
3. The option numbers are there. We found no code for the transfer.
4. We used it: our tests talk to it.
5. An earlier draft of the RFC. We used it: our tests talk to it.
6. Tested in the local runtime of Cloudflare, with sample events for the others, and with database emulators.
7. Tested with three real gateway programs on one computer.
8. Client, server and proxy, in all three languages. Not through our gateway.
9. Client and server, tested with libcoap. Not in the TypeScript and Python packages, and not in our gateway.
10. Client and server. In a cloud function, the gateway or the UDP server in front asks for the Echo value, not the function.
11. Client and server, also inside TLS, tested with aiocoap and libcoap. Not in the TypeScript and Python packages, and not in
    our gateway.
12. Client and server, in all three languages, tested with libcoap and OpenSSL. ECDSA certificates with both versions, shared
    keys with 1.2 only. No RSA, no raw public keys, no lists of withdrawn certificates.
13. In the library and in the gateway. Both are tested with Mbed TLS. With DTLS 1.3, we tested only our client with our
    server, because the other programs in our tests do not have it.
14. With seven algorithms, and `Proxy-Uri`. No independent review.
15. Until a device proves its new address with an Echo option, our server sends it only small answers.
16. In a separate branch that the project calls experimental.
17. In the development branch (`38f5613`), not in release 4.3.5b. Checked on 2026-12-30.
18. Client in TypeScript (Node 22 or newer) and Python (`coap-verified[ws]`). A server only in Cloudflare Workers and Azure
    Web PubSub, from the TypeScript package.

## Which one to use

- **You need something proven in production today:** libcoap for C and small devices, Californium for Java, go-coap for Go,
  aiocoap for Python. They have had years of use. Ours has had two months and no independent review.
- **Your handler runs in a cloud function, or devices without storage need encryption in Rust:** ours is made for that.
- **You need DTLS 1.3:** go-coap, or libcoap with wolfSSL. Ours has it too, but nobody has reviewed it.

TypeScript and Python do not have all parts of the Rust library. TCP, Q-Block, EDHOC and groups are only in Rust: see
[RFC coverage](RFC-COVERAGE.md).
[The same packets, read by five libraries](LIBRARIES.md) compares the parsers with a program instead of by reading.

## Sources

[libcoap](https://github.com/obgm/libcoap) (README, ChangeLog, source at `38f5613`),
[aiocoap](https://aiocoap.readthedocs.io/en/latest/) (feature list, state of OSCORE and EDHOC, source at `8a9ff35`),
[Californium](https://github.com/eclipse-californium/californium) (READMEs, source at `f3be8e9`),
[go-coap](https://github.com/plgd-dev/go-coap) (README, release notes, source at `5b5c94d`),
[coap-rs](https://github.com/Covertness/coap-rs) and [coap-lite](https://github.com/martindisch/coap-lite) (READMEs, source),
[Zephyr](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap.html) (documentation, source).
